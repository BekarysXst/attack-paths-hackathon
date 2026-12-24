#!/usr/bin/env python3
"""Anonymized local state push-agent for Attack Paths lab nodes (SPEC 2.1, 4)."""

from __future__ import annotations

import argparse
import base64
import glob
import hashlib
import ipaddress
import json
import logging
import os
import re
import shlex
import signal
import socket
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable, Collection, Iterable, Sequence
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from datetime import UTC, datetime
from functools import partial
from pathlib import Path
from typing import Any

import yaml

SCHEMA_VERSION = "1.0.0"

DEFAULT_BACKEND_URL = "http://172.28.0.10:8000"
DEFAULT_INTERVAL_SEC = 10.0
DEFAULT_INVENTORY_PATH = "/app/config/inventory.yaml"
DEFAULT_LAB_KEYS_DIR = "/etc/lab-keys"

PASSWD_PATH = Path("/etc/passwd")
GROUP_PATH = Path("/etc/group")
SSHD_CONFIG_PATH = "/etc/ssh/sshd_config"
SSHD_LOG_PATH = Path("/var/log/lab-sshd.log")
MAX_SSHD_LOG_CHUNK = 1024 * 1024
MAX_REJECTED_KEYS = 200
DECOY_DIR = "decoys"
CLOCK_ROUNDING_SEC = 0.05  # process start times come in ticks
RELOAD_GRACE_SEC = 3.0

ADMIN_GROUPS: frozenset[str] = frozenset({"sudo", "wheel", "admin"})
NON_LOGIN_SHELLS: frozenset[str] = frozenset({"nologin", "false", "sync", "halt", "shutdown"})
DEFAULT_AUTHORIZED_KEYS_FILES: tuple[str, ...] = (
    ".ssh/authorized_keys",
    ".ssh/authorized_keys2",
)

PROBE_TIMEOUT_SEC = 0.7
MAX_PROBE_TARGETS = 64
MAX_KEY_FILES_PER_ACCOUNT = 256
MAX_KEY_DIR_DEPTH = 4
MAX_KEY_DIR_ENTRIES = 2048
MAX_KEY_FILE_BYTES = 64 * 1024
MIN_REPORT_GAP_SEC = 1.0
WATCH_TICK_SEC = 1.0
RETRY_AFTER_FAILURE_SEC = 3.0
TASK_POLL_SEC = 1.0
TASK_TIMEOUT_SEC = 20.0

PROBE_PORTS: tuple[tuple[int, str], ...] = (
    (22, "ssh"),
    (8080, "http"),
    (8000, "http"),
    (5432, "db"),
)

SERVICE_BY_PORT: dict[int, str] = {
    22: "ssh",
    8080: "http",
    8000: "http",
    5432: "db",
    9090: "backup",
}

SSH_KEY_TYPES: frozenset[str] = frozenset(
    {
        "ssh-ed25519",
        "ssh-rsa",
        "ssh-dss",
        "ecdsa-sha2-nistp256",
        "ecdsa-sha2-nistp384",
        "ecdsa-sha2-nistp521",
        "sk-ssh-ed25519@openssh.com",
        "sk-ecdsa-sha2-nistp256@openssh.com",
    }
)

FORBIDDEN_SECRET_PATTERNS: tuple[str, ...] = (
    "BEGIN OPENSSH PRIVATE KEY",
    "BEGIN RSA PRIVATE KEY",
    "BEGIN PRIVATE KEY",
    "BEGIN EC PRIVATE KEY",
    "BEGIN ENCRYPTED PRIVATE KEY",
    "$1$",
    "$5$",
    "$6$",
    "$y$",
    "$2a$",
    "$2b$",
    "$2y$",
)

PROC_NAMES_RE = re.compile(r'\("([^"]+)",pid=')
# `openssl ecparam -genkey` writes a block with curve parameters before the key itself.
PRIVATE_KEY_HEADER_RE = re.compile(
    rb"^-----BEGIN (?:(?:[A-Z0-9]+ )*PRIVATE KEY|EC PARAMETERS)-----"
)
ENCRYPTED_PEM_RE = re.compile(
    rb"^-----BEGIN (?:ENCRYPTED PRIVATE KEY-----|[A-Z0-9 ]+-----\r?\nProc-Type: 4,ENCRYPTED)"
)
KEYGEN_LINE_RE = re.compile(r"^\d+ (SHA256:[A-Za-z0-9+/]{43}) (.*) \([^()]+\)$")
REJECTED_KEY_RE = re.compile(
    r"Failed publickey for (?:invalid user )?(.{1,256}?) from ([0-9a-fA-F.:]{2,45}) port \d+ ssh2: "
    r"\S+ (SHA256:[A-Za-z0-9+/]{43})$"
)
PLAIN_USER_RE = re.compile(r"[A-Za-z0-9_.-]{1,64}")
SSHD_TITLE_RE = re.compile(r"^sshd: \S*sshd(.*?) \[listener\]")
NEUTRAL_CONNECTION = "user=nobody,host=127.0.0.1,addr=127.0.0.1,laddr=127.0.0.1,lport=1"
MATCH_LINE_RE = re.compile(r"^\s*Match\s", re.IGNORECASE)
SSHD_VALUE_FLAGS: frozenset[str] = frozenset("CEbcfghkopu")
INCLUDE_LINE_RE = re.compile(r"^\s*Include\s+(.+)$", re.IGNORECASE)

ProbeKey = tuple[str, int, str]
Listener = tuple[str, int, str]

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [lab-agent] %(levelname)s %(message)s",
    stream=sys.stdout,
)
logger = logging.getLogger("lab-agent")

_last_notes: dict[str, str] = {}


def _log_once(topic: str, message: str) -> None:
    """Log a condition only when it changes, so a 10 s heartbeat does not flood the log."""
    if _last_notes.get(topic) != message:
        _last_notes[topic] = message
        if message:
            logger.info(message)


def _run(argv: list[str], timeout_sec: float = 5.0, pass_fds: Sequence[int] = ()) -> str | None:
    """Run a local read-only command without a shell; return stdout or None on failure.

    The output may hold broken UTF-8: the kernel cuts process names in the middle of a letter.
    """
    try:
        proc = subprocess.run(
            argv,
            capture_output=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout_sec,
            check=False,
            stdin=subprocess.DEVNULL,
            pass_fds=tuple(pass_fds),
        )
    except (OSError, subprocess.SubprocessError):
        return None
    return proc.stdout if proc.returncode == 0 else None


@dataclass(frozen=True)
class LocalAccount:
    """Account from /etc/passwd that can open a login shell."""

    user: str
    uid: int
    home: str
    shell: str
    is_admin: bool
    groups: frozenset[str] | None = None  # None: membership is not known for certain


@dataclass
class SshdState:
    """Effective sshd settings merged over daemons and `Match` blocks."""

    running: bool = False
    config_known: bool = False
    config_ports: list[int] = field(default_factory=list)
    password_authentication: bool | None = None
    permit_root_login: str | None = None
    pubkey_authentication: bool | None = None
    key_patterns: dict[str, list[str]] = field(default_factory=dict)
    refused_users: set[str] = field(default_factory=set)
    # Accounts that may not use a password although some other account may (`Match User`).
    keys_only_users: set[str] = field(default_factory=set)
    strict_modes: bool = False  # True only when every daemon certainly checks file owners
    config_files: list[str] = field(default_factory=lambda: [SSHD_CONFIG_PATH])


@dataclass(frozen=True)
class WatchSet:
    """Files and directories whose metadata reveals a local change."""

    files: tuple[str, ...] = ()
    dirs: tuple[str, ...] = ()


@dataclass(frozen=True)
class Ack:
    """Backend answer to a report; `probe_targets=None` means the field was absent."""

    probe_targets: list[Any] | None = None
    report_now: bool = False


def _sanitize_text(value: str | None, max_len: int) -> str | None:
    """Trim text to max_len and strip any accidental secret-like marker."""
    if value is None:
        return None
    cleaned = value.strip()
    if not cleaned:
        return None
    for marker in FORBIDDEN_SECRET_PATTERNS:
        if marker in cleaned:
            return "[redacted]"
    return cleaned[:max_len]


def _load_inventory(path: Path) -> dict[str, Any]:
    """Load lab inventory YAML; return empty structure if missing."""
    if not path.is_file():
        logger.warning("Inventory file not found at %s", path)
        return {}
    with path.open("r", encoding="utf-8") as fh:
        data = yaml.safe_load(fh)
    return data if isinstance(data, dict) else {}


def _extract_networks(
    inventory: dict[str, Any],
) -> tuple[dict[str, ipaddress.IPv4Network], ipaddress.IPv4Network]:
    """Return (app_networks_map, mgmt_network_cidr) from inventory."""
    app_nets: dict[str, ipaddress.IPv4Network] = {}
    mgmt_cidr = ipaddress.IPv4Network("172.28.0.0/24")

    for net in inventory.get("networks", []):
        if not isinstance(net, dict):
            continue
        net_id = str(net.get("id", "")).strip()
        cidr_raw = str(net.get("cidr", "")).strip()
        if not net_id or not cidr_raw:
            continue
        try:
            cidr = ipaddress.IPv4Network(cidr_raw, strict=False)
        except ValueError:
            continue
        layer = str(net.get("layer", "")).strip().lower()
        included = bool(net.get("included_in_model", layer == "application"))
        if layer == "management" or net_id == "mgmt":
            mgmt_cidr = cidr
        elif layer == "application" and included:
            app_nets[net_id] = cidr

    if not app_nets:
        app_nets = {
            "user": ipaddress.IPv4Network("172.29.0.0/24"),
            "core": ipaddress.IPv4Network("172.30.0.0/24"),
        }
    return app_nets, mgmt_cidr


def _extract_allowed_mgmt_ports(inventory: dict[str, Any], node_id: str) -> set[int]:
    """Return ports explicitly permitted on mgmt for this node's working_operations."""
    allowed: set[int] = {22}
    for op in inventory.get("working_operations", []):
        if not isinstance(op, dict) or op.get("node_id") != node_id:
            continue
        endpoint = str(op.get("endpoint", "")).strip()
        if not endpoint:
            continue
        parsed = urllib.parse.urlparse(endpoint)
        if parsed.port:
            allowed.add(int(parsed.port))
    return allowed


def _resolve_node_identity(inventory: dict[str, Any]) -> tuple[str, str]:
    """Resolve (node_id, agent_id) from environment and inventory."""
    raw_host = socket.gethostname().strip()
    inferred_node = raw_host.removeprefix("lab-") if raw_host else "unknown"
    node_id = (os.environ.get("NODE_ID") or inferred_node).strip()[:64]

    agent_id = (os.environ.get("AGENT_ID") or "").strip()
    if not agent_id:
        for node in inventory.get("nodes", []):
            if isinstance(node, dict) and node.get("id") == node_id:
                agent_id = str(node.get("agent_id") or "").strip()
                break
    if not agent_id:
        agent_id = f"agent-{node_id}"
    return node_id, agent_id[:64]


def _get_local_ipv4_interfaces() -> list[tuple[str, ipaddress.IPv4Address]]:
    """Collect active local IPv4 addresses and their interface names via `ip`."""
    results: list[tuple[str, ipaddress.IPv4Address]] = []
    try:
        proc = subprocess.run(
            ["ip", "-4", "-o", "addr", "show"],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return results

    if proc.returncode != 0:
        return results

    for line in proc.stdout.splitlines():
        parts = line.split()
        if len(parts) < 4:
            continue
        iface = parts[1]
        if "inet" not in parts:
            continue
        inet_idx = parts.index("inet")
        if inet_idx + 1 >= len(parts):
            continue
        ip_cidr = parts[inet_idx + 1]
        ip_str = ip_cidr.split("/", 1)[0]
        try:
            addr = ipaddress.IPv4Address(ip_str)
        except ValueError:
            continue
        results.append((iface, addr))
    return results


def _split_addr_port(raw_local: str) -> tuple[str, int] | None:
    """Split `ss` local address:port token into (normalized_address, port)."""
    if ":" not in raw_local:
        return None
    addr_part, port_str = raw_local.rsplit(":", 1)
    if not port_str.isdigit():
        return None
    port = int(port_str)
    if port < 1 or port > 65535:
        return None

    addr = addr_part.strip()
    if addr.startswith("[") and addr.endswith("]"):
        addr = addr[1:-1]
    if "%" in addr:
        addr = addr.split("%", 1)[0]
    if addr.startswith("::ffff:"):
        mapped = addr.removeprefix("::ffff:")
        try:
            ipaddress.IPv4Address(mapped)
            addr = mapped
        except ValueError:
            pass
    return addr, port


def _infer_service_name(
    port: int, proc_name: str | None, ssh_ports: frozenset[int] = frozenset()
) -> str:
    """Map a listener to a service label; the sshd process wins over the port number."""
    proc_name = (proc_name or "").replace("\ufffd", "").strip()
    low = proc_name.lower()
    if low == "ssh":
        return "ssh-forward"  # the client forwards a port, this is not a login service
    if "sshd" in low or low == "dropbear":
        return "ssh"
    if not low and port in ssh_ports:
        return "ssh"
    if low and port == 22:
        return low[:64]
    if port in SERVICE_BY_PORT:
        return SERVICE_BY_PORT[port]
    if low:
        if "postgres" in low:
            return "db"
        if any(name in low for name in ("uvicorn", "gunicorn", "nginx", "httpd")):
            return "http"
        return low[:64]
    return f"tcp-{port}"


def _parse_ss_listeners(ssh_ports: frozenset[int] = frozenset()) -> list[Listener]:
    """Return list of (bind_address, port, service) from `ss -tlnp`."""
    stdout = _run(["ss", "-tlnp"])
    if stdout is None:
        return _parse_proc_net_tcp(ssh_ports)

    listeners: list[Listener] = []
    for line in stdout.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("State"):
            continue
        parts = stripped.split()
        if len(parts) < 5 or parts[0] != "LISTEN":
            continue
        parsed = _split_addr_port(parts[3])
        if parsed is None:
            continue
        bind_addr, port = parsed
        names = PROC_NAMES_RE.findall(stripped)
        proc_name = next((n for n in names if "sshd" in n), names[0] if names else None)
        listeners.append((bind_addr, port, _infer_service_name(port, proc_name, ssh_ports)))
    return listeners


def _parse_proc_net_tcp(ssh_ports: frozenset[int] = frozenset()) -> list[Listener]:
    """Fallback TCP listener reader from /proc/net/tcp when `ss` is unavailable."""
    listeners: list[tuple[str, int, str]] = []
    proc_path = Path("/proc/net/tcp")
    if not proc_path.is_file():
        return listeners
    for line in proc_path.read_text(encoding="utf-8", errors="ignore").splitlines()[1:]:
        parts = line.split()
        if len(parts) < 4 or parts[3] != "0A":
            continue
        local_hex = parts[1]
        if ":" not in local_hex:
            continue
        ip_hex, port_hex = local_hex.split(":", 1)
        if len(ip_hex) != 8:
            continue
        try:
            raw_bytes = bytes.fromhex(ip_hex)
            addr = str(ipaddress.IPv4Address(raw_bytes[::-1]))
            port = int(port_hex, 16)
        except ValueError:
            continue
        if 1 <= port <= 65535:
            listeners.append((addr, port, _infer_service_name(port, None, ssh_ports)))
    return listeners


def collect_listening_services(
    local_ipv4s: list[tuple[str, ipaddress.IPv4Address]],
    app_networks: dict[str, ipaddress.IPv4Network],
    mgmt_network: ipaddress.IPv4Network,
    ssh_ports: frozenset[int] = frozenset(),
) -> tuple[list[dict[str, Any]], list[Listener]]:
    """Collect open TCP listening services mapped to application zones (excluding mgmt)."""
    raw_listeners = _parse_ss_listeners(ssh_ports)

    active_app_zones = sorted(
        {
            net_id
            for _, ip_addr in local_ipv4s
            if not ip_addr.is_loopback
            for net_id, cidr in app_networks.items()
            if ip_addr in cidr
        }
    )

    ipv4_wildcard_ports = {
        (port, service)
        for bind_addr, port, service in raw_listeners
        if bind_addr in ("0.0.0.0", "*")
    }

    seen: set[tuple[int, str, str]] = set()
    services: list[dict[str, Any]] = []

    for bind_addr, port, service in raw_listeners:
        if bind_addr in ("127.0.0.1", "::1"):
            continue

        if bind_addr == "::" and (port, service) in ipv4_wildcard_ports:
            # Dual-stack wildcard already represented by 0.0.0.0
            continue

        zones: list[str] = []
        if bind_addr in ("0.0.0.0", "*", "::"):
            zones = list(active_app_zones)
        else:
            try:
                ip_obj = ipaddress.ip_address(bind_addr)
            except ValueError:
                continue
            if ip_obj.is_loopback:
                continue
            if isinstance(ip_obj, ipaddress.IPv4Address):
                if ip_obj in mgmt_network:
                    # Strictly exclude mgmt-only listeners from application zones
                    continue
                zones = sorted(net_id for net_id, cidr in app_networks.items() if ip_obj in cidr)

        if not zones:
            continue

        dedup_key = (port, bind_addr, service)
        if dedup_key in seen:
            continue
        seen.add(dedup_key)

        services.append(
            {
                "port": port,
                "protocol": "tcp",
                "service": service[:64],
                "bind_address": bind_addr[:64],
                "zones": zones,
            }
        )

    services.sort(key=lambda item: (int(item["port"]), str(item["bind_address"])))
    return services, raw_listeners


def read_local_accounts(
    passwd_path: Path | None = None, group_path: Path | None = None
) -> list[LocalAccount]:
    """List accounts able to log in: sshd looks at the shell, a system uid does not stop it."""
    try:
        passwd_lines = (
            (passwd_path or PASSWD_PATH).read_text(encoding="utf-8", errors="ignore").splitlines()
        )
    except OSError:
        return []
    try:
        group_lines = (
            (group_path or GROUP_PATH).read_text(encoding="utf-8", errors="ignore").splitlines()
        )
    except OSError:
        group_lines = []

    admin_gids: set[str] = set()
    admin_members: set[str] = set()
    names_by_gid: dict[str, list[str]] = {}
    groups_of: dict[str, set[str]] = {}
    for line in group_lines:
        parts = line.split(":")
        if len(parts) < 4:
            continue
        members = [name.strip() for name in parts[3].split(",") if name.strip()]
        names_by_gid.setdefault(parts[2], []).append(parts[0])
        for name in members:
            groups_of.setdefault(name, set()).add(parts[0])
        if parts[0] in ADMIN_GROUPS:
            admin_gids.add(parts[2])
            admin_members.update(members)
    # Two groups with one number: which name sshd compares is not certain.
    groups_certain = all(len(names) == 1 for names in names_by_gid.values())

    accounts: list[LocalAccount] = []
    for line in passwd_lines:
        parts = line.split(":")
        if len(parts) != 7 or not parts[0] or re.fullmatch(r"[0-9]{1,10}", parts[2]) is None:
            continue
        user, _, uid_raw, gid, _, home, shell = parts
        uid = int(uid_raw)
        shell = shell.strip() or "/bin/sh"  # an empty field means the system default shell
        if user == "nobody" or uid == 65534:
            continue
        if os.path.basename(shell) in NON_LOGIN_SHELLS:
            continue
        is_admin = uid == 0 or gid in admin_gids or user in admin_members
        groups = (
            frozenset({*names_by_gid[gid], *groups_of.get(user, ())})
            if groups_certain and gid in names_by_gid
            else None
        )
        accounts.append(LocalAccount(user[:64], uid, home or "/", shell, is_admin, groups))
    return accounts


def _password_login_state(user: str) -> str:
    """Translate `passwd -S` into a coarse state; password data itself is never read here.

    NP (empty password) stays `unknown`: sshd refuses empty passwords by default.
    """
    stdout = _run(["passwd", "-S", user], timeout_sec=3)
    fields = stdout.split() if stdout else []
    if len(fields) < 2 or fields[0] != user:
        return "unknown"
    return {"P": "enabled", "PS": "enabled", "L": "locked", "LK": "locked"}.get(
        fields[1], "unknown"
    )


def collect_local_accounts(
    accounts: Sequence[LocalAccount], refused_users: Iterable[str] = ()
) -> list[dict[str, Any]]:
    """Describe login accounts without any password material.

    A password of an account that sshd refuses (AllowUsers and others) or lets in by key only
    (`Match User`) opens nothing: `locked`.
    """
    refused = set(refused_users)
    return [
        {
            "user": account.user,
            "is_admin": account.is_admin,
            "login_shell": True,
            "pwd_login": (
                "locked" if account.user in refused else _password_login_state(account.user)
            ),
        }
        for account in accounts
    ]


def _sshd_processes() -> list[tuple[int, str]]:
    """Return (pid, command line) of live sshd processes (zombies are ignored)."""
    found: list[tuple[int, str]] = []
    for comm_path in glob.glob("/proc/[0-9]*/comm"):
        proc_dir = Path(comm_path).parent
        try:
            if Path(comm_path).read_text(encoding="utf-8", errors="ignore").strip() != "sshd":
                continue
            stat = (proc_dir / "stat").read_text(encoding="utf-8", errors="ignore")
            if stat.rsplit(")", 1)[-1].split()[:1] == ["Z"]:
                continue
            raw = (proc_dir / "cmdline").read_bytes()
        except OSError:
            continue
        title = raw.replace(b"\0", b" ").decode("utf-8", errors="ignore").strip()
        found.append((int(proc_dir.name), title))
    return found


def _started_at(pid: int) -> float | None:
    """Wall-clock start of a process; a reload by SIGHUP does not change it."""
    try:
        stat = Path(f"/proc/{pid}/stat").read_text(encoding="utf-8", errors="ignore")
        uptime = float(Path("/proc/uptime").read_text(encoding="utf-8").split()[0])
        ticks = int(stat.rsplit(")", 1)[-1].split()[19])
    except (OSError, ValueError, IndexError):
        return None
    return time.time() - uptime + ticks / os.sysconf("SC_CLK_TCK") + CLOCK_ROUNDING_SEC


def _is_pid_file_of(path: str, pids: Collection[int]) -> bool:
    try:
        return int(Path(path).read_text(encoding="utf-8", errors="ignore")) in pids
    except (OSError, ValueError):
        return False


def _daemon_options(title: str) -> tuple[str, ...]:
    """Extract -f/-p/-o options of an sshd listener so `sshd -T` sees the same settings."""
    match = SSHD_TITLE_RE.match(title)
    if match is None:
        return ()
    try:
        tokens = shlex.split(match.group(1))
    except ValueError:
        tokens = match.group(1).split()
    options: list[str] = []
    idx = 0
    while idx < len(tokens):
        token = tokens[idx]
        idx += 1
        if len(token) < 2 or token[0] != "-":
            continue
        # Like getopt: flags may be joined, a value may follow its letter with or without a space.
        at = next((i for i, ch in enumerate(token) if i and ch in SSHD_VALUE_FLAGS), None)
        if at is None:
            continue
        flag, value = f"-{token[at]}", token[at + 1 :]
        if not value:
            if idx >= len(tokens):
                break
            value = tokens[idx]
            idx += 1
        if flag not in ("-f", "-p", "-o"):
            continue
        if flag == "-o" and "=" not in value and idx < len(tokens):
            value = f"{value}={tokens[idx]}"  # quoting is lost in the process title
            idx += 1
        options += [flag, value]
    return tuple(options)


def _config_lines(path: str, depth: int = 0) -> Iterable[str]:
    """Yield sshd_config lines including files pulled in by `Include`."""
    try:
        lines = Path(path).read_text(encoding="utf-8", errors="ignore").splitlines()
    except OSError:
        return
    for line in lines:
        yield line
        include = INCLUDE_LINE_RE.match(line)
        if include is None or depth >= 4:
            continue
        for pattern in include.group(1).split():
            pattern = pattern.strip('"')
            if not pattern.startswith("/"):
                pattern = f"/etc/ssh/{pattern}"
            for nested in sorted(glob.glob(pattern)):
                yield from _config_lines(nested, depth + 1)


def _config_has_match(path: str) -> bool:
    return any(MATCH_LINE_RE.match(line) for line in _config_lines(path))


def _config_path(options: Sequence[str]) -> str:
    return options[options.index("-f") + 1] if "-f" in options else SSHD_CONFIG_PATH


def _effective_sshd(
    options: Sequence[str], connection: str | None = None
) -> dict[str, list[str]] | None:
    """Run `sshd -T` (optionally for one connection) and return lower-cased directives."""
    argv = ["sshd", "-T", *options]
    if connection is not None:
        argv += ["-C", connection]
    stdout = _run(argv)
    if stdout is None:
        if connection is None and _config_has_match(_config_path(options)):
            # `Match LocalPort` makes sshd ask for a connection: name one that matches nothing.
            return _effective_sshd(options, NEUTRAL_CONNECTION)
        return None
    values: dict[str, list[str]] = {}
    for line in stdout.splitlines():
        parts = line.strip().split(None, 1)
        if len(parts) == 2:
            values.setdefault(parts[0].lower(), []).append(parts[1].strip())
    return values


def _flag(values: dict[str, list[str]], key: str, default: str) -> bool:
    return values.get(key, [default])[0].lower() == "yes"


def _accepts_password(values: dict[str, list[str]]) -> bool:
    """Password login works directly or through PAM keyboard-interactive."""
    return _flag(values, "passwordauthentication", "yes") or (
        _flag(values, "kbdinteractiveauthentication", "no") and _flag(values, "usepam", "no")
    )


def _daemon_ports(values: dict[str, list[str]]) -> list[int]:
    """Every port of a daemon, including those written in ListenAddress."""
    raw = [
        *values.get("port", []),
        *(v.rpartition(":")[2] for v in values.get("listenaddress", [])),
    ]
    return sorted({int(port) for port in raw if port.isascii() and port.isdigit()}) or [22]


def _wildcard_match(value: str, pattern: str) -> bool:
    regex = "".join(".*" if ch == "*" else "." if ch == "?" else re.escape(ch) for ch in pattern)
    return re.fullmatch(regex, value) is not None


def _user_pattern_matches(user: str, peer_ip: str | None, pattern: str) -> bool | None:
    """Match an AllowUsers/DenyUsers item; None when the answer is not certain."""
    if "!" in pattern or '"' in pattern or pattern.count("@") > 1:
        return None
    name, _, host = pattern.partition("@")
    if not _wildcard_match(user, name):
        return False
    if not host:
        return True
    if peer_ip is None:
        return None
    if "/" in host:
        try:
            return ipaddress.ip_address(peer_ip) in ipaddress.ip_network(host, strict=True)
        except ValueError:
            return None
    # A name in the pattern depends on DNS, which the agent does not ask.
    return _wildcard_match(peer_ip, host) if re.fullmatch(r"[0-9.*?]+", host) else None


def _sshd_refuses(account: LocalAccount, values: dict[str, list[str]], peer_ip: str | None) -> bool:
    """True only when the login is surely refused.

    By AllowUsers, DenyUsers, AllowGroups or DenyGroups, or by PermitRootLogin for uid 0 under
    another name (for `root` itself the setting is reported and the model applies it).
    """
    if _is_root_alias(account) and _root_login(values) == "no":
        return True

    def items(key: str) -> list[str]:
        return [item for line in values.get(key, []) for item in line.split()]

    def group(pattern: str) -> bool | None:
        if account.groups is None or "!" in pattern or '"' in pattern:
            return None
        return any(_wildcard_match(name, pattern) for name in account.groups)

    def user(pattern: str) -> bool | None:
        return _user_pattern_matches(account.user, peer_ip, pattern)

    for deny, allow, matches in (
        ("denyusers", "allowusers", user),
        ("denygroups", "allowgroups", group),
    ):
        if any(matches(pattern) is True for pattern in items(deny)):
            return True
        allowed = [matches(pattern) for pattern in items(allow)]
        if allowed and all(answer is False for answer in allowed):
            return True
    return False


ROOT_LOGIN_ORDER: tuple[str, ...] = ("no", "forced-commands-only", "prohibit-password", "yes")


def _root_login(values: dict[str, list[str]]) -> str:
    raw = values.get("permitrootlogin", ["prohibit-password"])[0].lower()
    return "prohibit-password" if raw == "without-password" else raw


def _is_root_alias(account: LocalAccount) -> bool:
    return account.uid == 0 and account.user != "root"


def _most_permissive_root(options: Iterable[str]) -> str:
    return max(options, key=lambda v: ROOT_LOGIN_ORDER.index(v) if v in ROOT_LOGIN_ORDER else -1)


def _reload_pending(
    config_files: Sequence[str],
    pid_files: Sequence[str],
    *,
    started: float | None = None,
    strict: bool = False,
) -> bool:
    """True when the settings of one sshd were edited after that daemon last read them.

    sshd reads them when it starts and rewrites its PID file on start and on reload. A fresh
    edit gets a few seconds: a script normally reloads the daemon right after it. `strict` gives
    no such time and treats an unknown moment of loading as pending: for answers that would hide
    a path.
    """
    sources = [Path(path) for path in config_files]
    if SSHD_CONFIG_PATH in config_files:
        sources += [Path(f"{SSHD_CONFIG_PATH}.d"), *Path(f"{SSHD_CONFIG_PATH}.d").glob("*.conf")]
    try:
        edited = max(path.stat().st_mtime for path in sources if path.exists())
        written = [Path(path).stat().st_mtime for path in pid_files]
        loaded = min(written) if started is None else max([started, *written])
    except (OSError, ValueError):
        return strict
    return edited > loaded and (strict or time.time() - edited > RELOAD_GRACE_SEC)


def query_sshd(
    accounts: Sequence[LocalAccount], connections: Sequence[tuple[str, str]]
) -> SshdState:
    """Read effective sshd settings for every running daemon.

    `connections` are (peer_ip, local_ip) pairs of the lab. They matter only when the
    configuration has `Match` blocks: one node-wide flag cannot express a per-user answer, so
    the most permissive value is reported (an extra warning is safer than a missed path).
    """
    processes = _sshd_processes()
    titles = [title for _, title in processes]
    state = SshdState(running=bool(titles))
    daemons = sorted({_daemon_options(title) for title in titles if SSHD_TITLE_RE.match(title)})
    results: list[dict[str, list[str]]] = []
    stale = unproven = False  # settings surely / possibly edited after the daemon read them
    per_user: dict[str, list[dict[str, list[str]]]] = {}
    refusals: dict[str, set[bool]] = {}
    uncertain: set[str] = set()
    failed = False

    for options in daemons or [()]:
        base = _effective_sshd(options)
        if base is None:
            failed = True
            continue
        for raw in base.get("port", []):
            if raw.isdigit() and int(raw) not in state.config_ports:
                state.config_ports.append(int(raw))
        config_path = _config_path(options)
        if config_path not in state.config_files:
            state.config_files.append(config_path)
        pids = [pid for pid, title in processes if _daemon_options(title) == options]
        starts = [at for pid in pids if (at := _started_at(pid)) is not None]
        started = min(starts, default=None)
        pid_files = base.get("pidfile", [])
        if started is not None:  # a second daemon may have taken over the default PID file
            pid_files = [path for path in pid_files if _is_pid_file_of(path, pids)]
        stale |= _reload_pending([config_path], pid_files, started=started)
        unproven |= _reload_pending([config_path], pid_files, started=started, strict=True)

        scoped: list[dict[str, list[str]]] = []
        if _config_has_match(config_path):
            cases = [
                (account, peer_ip, local_ip, port)
                for account in accounts
                for peer_ip, local_ip in connections or [("127.0.0.1", "127.0.0.1")]
                for port in _daemon_ports(base)
            ]
            specs = [
                f"user={account.user},host={peer_ip},addr={peer_ip},laddr={local_ip},lport={port}"
                for account, peer_ip, local_ip, port in cases
            ]
            with ThreadPoolExecutor(max_workers=8) as pool:
                answers = list(pool.map(partial(_effective_sshd, options), specs))
            for (account, peer_ip, _, _), values in zip(cases, answers, strict=True):
                if values is not None:
                    scoped.append(values)
                    per_user.setdefault(account.user, []).append(values)
                    refusals.setdefault(account.user, set()).add(
                        _sshd_refuses(account, values, peer_ip if connections else None)
                    )
                else:
                    refusals.setdefault(account.user, set()).add(False)
                    uncertain.add(account.user)
        if not scoped:
            scoped = [base]
            for account in accounts:
                per_user.setdefault(account.user, []).append(base)
                refusals.setdefault(account.user, set()).update(
                    _sshd_refuses(account, base, peer_ip)
                    for peer_ip in [peer for peer, _ in connections] or [None]
                )
        results += scoped

    for user, variants in per_user.items():
        patterns: list[str] = []
        for values in variants:
            for pattern in values.get("authorizedkeysfile", [""])[0].split():
                if pattern not in patterns:
                    patterns.append(pattern)
        state.key_patterns[user] = patterns or list(DEFAULT_AUTHORIZED_KEYS_FILES)

    if failed or not results:
        _log_once("sshd", "sshd -T failed: settings are reported as unknown")
        return state
    if state.running and stale:
        # `sshd -T` shows the edited files, the daemon still follows the old ones.
        _log_once("sshd", "sshd config changed without reload: settings are reported as unknown")
        return state

    if state.running and not unproven:
        state.refused_users = {user for user, answers in refusals.items() if answers == {True}}
        # sshd looks at uid 0, not at the name; people and the model look at the name `root`.
        state.keys_only_users = {
            account.user
            for account in accounts
            if _is_root_alias(account)
            and account.user not in uncertain
            and (variants := per_user.get(account.user))
            and all(_root_login(values) != "yes" for values in variants)
        }
        if any(_accepts_password(values) for values in results):
            state.keys_only_users |= {
                user
                for user, variants in per_user.items()
                if user not in uncertain and not any(_accepts_password(v) for v in variants)
            }
        state.strict_modes = not failed and all(
            _flag(values, "strictmodes", "no") for values in results
        )
    passwords = {_accepts_password(values) for values in results}
    pubkeys = {_flag(values, "pubkeyauthentication", "yes") for values in results}
    root_values = per_user.get("root") or results
    root_logins = {_root_login(values) for values in root_values}
    state.config_known = True
    state.password_authentication = True in passwords
    state.pubkey_authentication = True in pubkeys
    state.permit_root_login = _most_permissive_root(sorted(root_logins))
    mixed = [
        name
        for name, options in (
            ("PasswordAuthentication", passwords),
            ("PubkeyAuthentication", pubkeys),
            ("PermitRootLogin", root_logins),
        )
        if len(options) > 1
    ]
    _log_once(
        "sshd",
        f"sshd settings differ by user, address or daemon ({', '.join(mixed)}): "
        "the most permissive value is reported"
        if mixed
        else "",
    )
    return state


def sshd_report(state: SshdState, listeners: Sequence[Listener]) -> dict[str, Any]:
    """Build the contract section; live listeners win over ports from the config file."""
    live_ports = sorted({port for _, port, service in listeners if service == "ssh"})
    ports = live_ports if state.running and live_ports else list(state.config_ports)
    if state.running and state.config_known and set(ports) != set(state.config_ports):
        _log_once("sshd-ports", "sshd_config ports differ from live listeners: reload is pending")
    else:
        _log_once("sshd-ports", "")
    return {
        "running": state.running,
        "ports": ports,
        "config_known": state.config_known,
        "password_authentication": state.password_authentication,
        "permit_root_login": state.permit_root_login,
        "pubkey_authentication": state.pubkey_authentication,
    }


def _tokenize_authorized_key_line(line: str) -> list[str]:
    """Split an authorized_keys line into tokens while respecting double quotes."""
    tokens: list[str] = []
    current: list[str] = []
    in_quotes = False
    escaped = False

    for ch in line:
        if escaped:
            current.append(ch)
            escaped = False
            continue
        if ch == "\\" and in_quotes:
            current.append(ch)
            escaped = True
            continue
        if ch == '"':
            in_quotes = not in_quotes
            current.append(ch)
            continue
        if ch.isspace() and not in_quotes:
            if current:
                tokens.append("".join(current))
                current = []
            continue
        current.append(ch)

    if current:
        tokens.append("".join(current))
    return tokens


def _split_csv_unquoted(text: str) -> list[str]:
    """Split comma-separated SSH options outside double quotes."""
    items: list[str] = []
    current: list[str] = []
    in_quotes = False
    escaped = False

    for ch in text:
        if escaped:
            current.append(ch)
            escaped = False
            continue
        if ch == "\\" and in_quotes:
            current.append(ch)
            escaped = True
            continue
        if ch == '"':
            in_quotes = not in_quotes
            current.append(ch)
            continue
        if ch == "," and not in_quotes:
            item = "".join(current).strip()
            if item:
                items.append(item)
            current = []
            continue
        current.append(ch)

    item = "".join(current).strip()
    if item:
        items.append(item)
    return items


def _option_values(options_str: str, name: str) -> list[str]:
    """Values of a repeated `name="value"` option without the quotes."""
    values: list[str] = []
    for opt in _split_csv_unquoted(options_str):
        if opt.lower().startswith(f"{name}="):
            raw = opt[len(name) + 1 :].strip()
            values.append(raw[1:-1] if len(raw) >= 2 and raw[0] == raw[-1] == '"' else raw)
    return values


def _extract_from_restrictions(options_str: str) -> list[str]:
    """Extract `from=...` patterns; order and `!` negations are kept for OpenSSH semantics."""
    return [
        pattern.strip()
        for value in _option_values(options_str, "from")
        for pattern in value.split(",")
        if pattern.strip()
    ]


def _key_line_options(line: str) -> str:
    """Options written before the key type in an authorized_keys line."""
    options: list[str] = []
    for token in _tokenize_authorized_key_line(line.strip()):
        if _is_ssh_key_type(token):
            break
        options.append(token)
    return " ".join(options)


def _is_certificate_authority(line: str) -> bool:
    """`cert-authority` lines trust a CA, not the listed key itself."""
    options = _split_csv_unquoted(_key_line_options(line))
    return any(opt.lower() == "cert-authority" for opt in options)


def _is_expired(line: str, now: float) -> bool:
    """True when `expiry-time` has passed; an unreadable date keeps the key in the report."""
    for value in _option_values(_key_line_options(line), "expiry-time"):
        digits = re.fullmatch(r"([0-9]{8}|[0-9]{12}|[0-9]{14})(Z|UTC)?", value.upper())
        if digits is None:
            continue
        layout = "%Y%m%d%H%M%S"[: {8: 6, 12: 10, 14: 12}[len(digits[1])]]
        try:
            moment = datetime.strptime(digits[1], layout)
            # Without `Z` sshd reads the date in the time zone of the node.
            if (moment.replace(tzinfo=UTC) if digits[2] else moment).timestamp() < now:
                return True
        except (ValueError, OverflowError, OSError):
            continue
    return False


def _compute_pubkey_sha256(key_b64: str) -> str | None:
    """Compute OpenSSH-compatible SHA256 fingerprint from base64 public key body."""
    try:
        raw = base64.b64decode(key_b64, validate=True)
    except (ValueError, TypeError):
        return None
    digest = hashlib.sha256(raw).digest()
    encoded = base64.b64encode(digest).decode("ascii").rstrip("=")
    return f"SHA256:{encoded}"


def _is_ssh_key_type(token: str) -> bool:
    return token in SSH_KEY_TYPES or token.startswith(
        ("ssh-", "ecdsa-sha2-", "sk-ssh-", "sk-ecdsa-")
    )


def _parse_pubkey_line(line: str) -> tuple[str, str | None, list[str]] | None:
    """Parse an authorized_keys or *.pub line into (key_id, comment, from_restrictions)."""
    stripped = line.strip()
    if not stripped or stripped.startswith("#"):
        return None

    tokens = _tokenize_authorized_key_line(stripped)
    keytype_idx: int | None = None
    for idx, tok in enumerate(tokens):
        if _is_ssh_key_type(tok):
            keytype_idx = idx
            break

    if keytype_idx is None or keytype_idx + 1 >= len(tokens):
        return None

    options_str = " ".join(tokens[:keytype_idx])
    from_restrictions = [
        _sanitize_text(pattern, 256) or "" for pattern in _extract_from_restrictions(options_str)
    ]
    key_b64 = tokens[keytype_idx + 1]
    key_id = _compute_pubkey_sha256(key_b64)
    if key_id is None:
        return None

    comment_raw = " ".join(tokens[keytype_idx + 2 :]).strip()
    comment = _sanitize_text(comment_raw, 128) if comment_raw else None
    return key_id, comment, from_restrictions


def authorized_keys_paths(account: LocalAccount, patterns: Sequence[str]) -> list[str]:
    """Expand AuthorizedKeysFile patterns (%h, %u, %U, %%) the way sshd does."""
    tokens = {"%%": "%", "%h": account.home, "%u": account.user, "%U": str(account.uid)}
    paths: list[str] = []
    for pattern in patterns:
        if pattern.lower() == "none":
            continue
        path = re.sub(r"%[%huU]", lambda m: tokens[m.group(0)], pattern)
        if not path.startswith("/"):
            path = f"{account.home.rstrip('/')}/{path}"
        if path not in paths:
            paths.append(path)
    return paths


def _sshd_ignores_file(path: Path, account: LocalAccount) -> bool:
    """True when StrictModes makes sshd skip the file: a foreign owner or writable by everyone.

    Checked like sshd does: the real file and its directories up to the home (or the root).
    Debian allows some group-writable files, so the group bit alone never hides a key.
    """
    try:
        real, home = path.resolve(strict=True), Path(account.home).resolve()
        for item in (real, *real.parents):
            info = item.stat()
            if info.st_uid not in (0, account.uid) or info.st_mode & 0o002:
                return True
            if item == home:
                break
    except (OSError, RuntimeError):
        return False
    return False


def collect_authorized_keys(
    accounts: Sequence[LocalAccount],
    key_patterns: dict[str, list[str]],
    refused_users: Iterable[str] = (),
    strict_modes: bool = False,
) -> list[dict[str, Any]]:
    """Collect public keys that open a login account; a repeated line is one entry."""
    entries: list[dict[str, Any]] = []
    seen: set[tuple[Any, ...]] = set()
    refused = set(refused_users)
    now = time.time()
    for account in accounts:
        if account.user in refused:
            continue
        patterns = key_patterns.get(account.user) or list(DEFAULT_AUTHORIZED_KEYS_FILES)
        for raw_path in authorized_keys_paths(account, patterns):
            path = Path(raw_path)
            try:
                if not path.is_file():
                    continue
                content = path.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue
            if strict_modes and _sshd_ignores_file(path, account):
                _log_once(
                    f"modes:{raw_path}",
                    f"sshd ignores {_shown(path)}: foreign owner or writable by everyone",
                )
                continue
            _log_once(f"modes:{raw_path}", "")
            for line in content.splitlines():
                parsed = _parse_pubkey_line(line)
                if parsed is None or _is_certificate_authority(line) or _is_expired(line, now):
                    continue
                key_id, comment, from_restrictions = parsed
                signature = (account.user, key_id, tuple(from_restrictions), raw_path)
                if signature in seen:
                    continue
                seen.add(signature)
                entries.append(
                    {
                        "target_user": account.user,
                        "key_id": key_id[:128],
                        "key_comment": comment,
                        "from_restrictions": from_restrictions,
                        "target_is_admin": account.is_admin,
                        "source_path": raw_path[:256],
                    }
                )
    return entries


def _lab_label_ids(lab_keys_dir: Path) -> set[str]:
    """Fingerprints of keys the lab issued to this node; a label alone is not possession."""
    found: set[str] = set()
    for pub_path in sorted(lab_keys_dir.glob("*.pub")):
        found |= {key_id for key_id, _ in _read_public_file(pub_path)}
    return found


def _read_public_file(path: Path) -> list[tuple[str, str | None]]:
    """Return (fingerprint, comment) of every public key in a `.pub` file."""
    try:
        if not path.is_file():
            return []
        content = path.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return []
    parsed = [_parse_pubkey_line(line) for line in content.splitlines()]
    return [(item[0], item[1]) for item in parsed if item is not None]


def _shown(path: Path) -> str:
    """File name safe for the log: names on disk may hold broken UTF-8."""
    return str(path).encode("utf-8", errors="replace").decode("utf-8")


def _is_private_key_file(path: Path) -> bool:
    """Detect a private key by its first line only; the body is not read."""
    try:
        if not path.is_file():
            return False
        with path.open("rb", buffering=0) as fh:
            return PRIVATE_KEY_HEADER_RE.match(fh.readline(80)) is not None
    except OSError:
        return False


def _public_half_of_copy(path: Path) -> tuple[str, str | None] | None:
    """(fingerprint, comment) that ssh-keygen finds in the key file alone.

    ssh-keygen prefers a neighbouring `.pub`, which may belong to another key, and refuses a
    file with loose permissions. The kernel copies the file to an anonymous memory file, where
    neither matters; the body does not pass through this process and never reaches the disk.
    """
    source = os.open(path, os.O_RDONLY | os.O_NONBLOCK)
    try:
        size = os.fstat(source).st_size
        if not 0 < size <= MAX_KEY_FILE_BYTES:
            return None
        copy = os.memfd_create("public-half")
        try:
            os.fchmod(copy, 0o600)
            done = 0
            while done < size and (sent := os.sendfile(copy, source, done, size - done)):
                done += sent
            name = f"/proc/self/fd/{copy}"
            stdout = _run(
                ["ssh-keygen", "-l", "-E", "sha256", "-f", name], timeout_sec=3, pass_fds=(copy,)
            )
            match = KEYGEN_LINE_RE.match(stdout.splitlines()[0].strip()) if stdout else None
            if match is not None:
                comment = match.group(2).strip()
                known = comment != "no comment" and not comment.startswith(name)
                return match.group(1), comment if known else None
            # Some PEM files are readable only this way; `-y` prints the public key.
            stdout = _run(
                ["ssh-keygen", "-y", "-P", "", "-f", name], timeout_sec=3, pass_fds=(copy,)
            )
            parsed = _parse_pubkey_line(stdout) if stdout else None
            return None if parsed is None else (parsed[0], parsed[1])
        finally:
            os.close(copy)
    finally:
        os.close(source)


def _public_half(path: Path) -> tuple[str, str | None] | None:
    """Return (fingerprint, comment) of a key pair without touching the private body.

    Only an encrypted PEM file hides its public half. Then the neighbouring `.pub` is the only
    source, and the log says that the answer rests on it.
    """
    try:
        own = _public_half_of_copy(path)
        with path.open("rb", buffering=0) as fh:
            encrypted = ENCRYPTED_PEM_RE.match(fh.readline(80) + fh.readline(80)) is not None
    except OSError:
        return None
    neighbours = _read_public_file(Path(f"{path}.pub"))
    if own is not None:
        key_id = own[0]
        comment = own[1] or next((c for k, c in neighbours if k == key_id), None)
        if any(k != key_id for k, _ in neighbours):
            _log_once(f"pub:{path}", f"{_shown(path)}.pub belongs to another key and is ignored")
        return key_id, _sanitize_text(comment, 128)
    if encrypted and neighbours:
        _log_once(
            f"pub:{path}",
            f"Key file {_shown(path)} is encrypted, its fingerprint is taken from the .pub file",
        )
        return neighbours[0]
    return None


def _ssh_dir_tree(account: LocalAccount) -> tuple[list[Path], list[Path]]:
    """List (directories, files) of ~/.ssh with its subdirectories, within limits.

    Linked directories are not entered. A linked file counts only while it stays in the home.
    """
    root = Path(account.home) / ".ssh"
    borders = {os.path.realpath(account.home), os.path.realpath(root)}
    dirs: list[Path] = []
    files: list[Path] = []
    pending = [(root, 1)]
    seen = 0
    while pending:
        directory, depth = pending.pop(0)
        try:
            entries = sorted(os.scandir(directory), key=lambda e: e.name)
        except OSError:
            continue
        dirs.append(directory)
        for entry in entries:
            seen += 1
            if seen > MAX_KEY_DIR_ENTRIES:
                _log_once(f"tree:{root}", f"Too many files in {_shown(root)}, the rest is skipped")
                return dirs, files
            path = Path(entry.path)
            if entry.is_dir(follow_symlinks=False):
                if depth < MAX_KEY_DIR_DEPTH:
                    pending.append((path, depth + 1))
                else:
                    _log_once(f"tree:{path}", f"Directory {_shown(path)} is too deep, skipped")
            elif entry.is_symlink():
                target = os.path.realpath(path)
                if any(os.path.commonpath((border, target)) == border for border in borders):
                    files.append(path)
                else:
                    _log_once(
                        f"tree:{path}",
                        f"Link {_shown(path)} leaves the home, not searched for keys",
                    )
            else:
                files.append(path)
    return dirs, files


def _collect_ssh_dir_keys(account: LocalAccount) -> list[dict[str, Any]]:
    """Report key pairs lying in the account's ~/.ssh (a lone `.pub` is not possession)."""
    ssh_dir = Path(account.home) / ".ssh"
    admin_only = account.uid == 0 or ssh_dir.is_relative_to("/root")
    identities: list[dict[str, Any]] = []
    checked = 0
    for path in _ssh_dir_tree(account)[1]:
        if not _is_private_key_file(path):
            continue
        checked += 1
        if checked > MAX_KEY_FILES_PER_ACCOUNT:
            _log_once(f"many:{ssh_dir}", f"Too many keys in {_shown(ssh_dir)}, the rest is skipped")
            break
        public = _public_half(path)
        if public is None:
            _log_once(
                f"key:{path}", f"Key file {_shown(path)} found, but its fingerprint is unavailable"
            )
            continue
        identities.append(
            {
                "user": account.user,
                "key_id": public[0],
                "key_comment": public[1],
                "requires_admin": admin_only,
                "origin": "ssh_dir",
            }
        )
    return identities


def collect_public_key_identities(
    lab_keys_dir: Path, accounts: Sequence[LocalAccount]
) -> list[dict[str, Any]]:
    """Collect keys whose private file lies on the node, one entry per fingerprint.

    `lab_label` marks the key issued to the node itself, `ssh_dir` a key brought from elsewhere.
    The same key readable by an ordinary user makes the admin-only copy irrelevant.
    """
    issued = _lab_label_ids(lab_keys_dir)
    # Read on both sides of the search: a decoy may be planted or removed right now.
    decoys = _lab_label_ids(lab_keys_dir / DECOY_DIR)
    found = [item for account in accounts for item in _collect_ssh_dir_keys(account)]
    decoys |= _lab_label_ids(lab_keys_dir / DECOY_DIR)
    best: dict[str, dict[str, Any]] = {}
    for item in found:
        if item["key_id"] in issued:
            item["origin"] = "lab_label"
        if item["key_id"] in decoys:
            item["origin"] = "decoy"
        known = best.get(item["key_id"])
        if known is None or (known["requires_admin"] and not item["requires_admin"]):
            best[item["key_id"]] = item
    return list(best.values())


def _probe_tcp(target_ip: str, port: int, timeout_sec: float = PROBE_TIMEOUT_SEC) -> bool:
    """Attempt a TCP connect to target_ip:port with bounded timeout."""
    try:
        with socket.create_connection((target_ip, port), timeout=timeout_sec):
            return True
    except OSError:
        return False


def normalize_probe_targets(
    raw_targets: Iterable[Any], inventory: dict[str, Any], node_id: str
) -> list[ProbeKey]:
    """Keep valid targets on registered peers only: the agent never probes outside the lab."""
    known = {
        str(node.get("id")) for node in inventory.get("nodes", []) if isinstance(node, dict)
    } - {node_id}
    targets: list[ProbeKey] = []
    for item in raw_targets:
        if not isinstance(item, dict):
            continue
        port, peer_id = item.get("port"), item.get("node_id")
        if peer_id not in known or not isinstance(port, int) or isinstance(port, bool):
            continue
        if not 1 <= port <= 65535:
            continue
        service = str(item.get("service") or _infer_service_name(port, None))[:64]
        target = (str(peer_id), port, service)
        if target not in targets:
            targets.append(target)
        if len(targets) >= MAX_PROBE_TARGETS:
            break
    return targets


def app_addresses(
    app_networks: dict[str, ipaddress.IPv4Network],
    local_ipv4s: Sequence[tuple[str, ipaddress.IPv4Address]],
) -> dict[str, str]:
    """Own address in every application network, also in one connected after the start."""
    found: dict[str, str] = {}
    for net_id, cidr in app_networks.items():
        for _, addr in local_ipv4s:
            if addr in cidr:
                found.setdefault(net_id, str(addr))
    return found


def with_reported_addresses(
    inventory: dict[str, Any], raw_targets: Iterable[Any]
) -> dict[str, Any]:
    """Inventory copy where a peer has the addresses it reported itself.

    A node connected to one more network has no address there in the inventory. Only addresses
    inside the lab application networks are taken, so probes never leave the lab.
    """
    app_networks, _ = _extract_networks(inventory)
    reported: dict[str, dict[str, str]] = {}
    for item in raw_targets:
        addresses = item.get("addresses") if isinstance(item, dict) else None
        if not isinstance(addresses, dict):
            continue
        for net_id, raw in addresses.items():
            try:
                inside = ipaddress.IPv4Address(raw) in app_networks[net_id]
            except (KeyError, ValueError):
                continue
            if inside:
                reported.setdefault(str(item.get("node_id")), {})[net_id] = str(raw)
    nodes = []
    for node in inventory.get("nodes", []):
        extra = reported.get(str(node.get("id"))) if isinstance(node, dict) else None
        if extra:
            known = node.get("addresses")
            node = {**node, "addresses": {**(known if isinstance(known, dict) else {}), **extra}}
        nodes.append(node)
    return {**inventory, "nodes": nodes}


def build_probe_plan(
    node_id: str,
    inventory: dict[str, Any],
    app_networks: dict[str, ipaddress.IPv4Network],
    local_ipv4s: Sequence[tuple[str, ipaddress.IPv4Address]],
    targets: Sequence[ProbeKey],
) -> list[tuple[str, str, str, int, str]]:
    """List (network, peer, ip, port, service) probes: base ports plus requested targets.

    Networks come from the inventory and from actual interfaces, so an interface added by hand
    is noticed too.
    """
    nodes = [n for n in inventory.get("nodes", []) if isinstance(n, dict)]
    current = next((n for n in nodes if n.get("id") == node_id), None)
    if current is None:
        return []
    my_nets = {str(net) for net in current.get("app_networks", [])} | {
        net_id
        for net_id, cidr in app_networks.items()
        if any(addr in cidr for _, addr in local_ipv4s)
    }
    services: dict[str, dict[int, str]] = {}
    for peer in nodes:
        peer_id = str(peer.get("id", "")).strip()
        if peer_id and peer_id != node_id:
            services[peer_id] = dict(PROBE_PORTS)
    for peer_id, port, service in targets:
        if peer_id in services:
            services[peer_id][port] = service

    plan: list[tuple[str, str, str, int, str]] = []
    for net_id in sorted(my_nets & set(app_networks)):
        for peer in nodes:
            peer_id = str(peer.get("id", "")).strip()
            addresses = peer.get("addresses")
            if peer_id not in services or not isinstance(addresses, dict):
                continue
            target_ip = str(addresses.get(net_id) or "").strip()
            if not target_ip:
                continue
            for port, service in sorted(services[peer_id].items()):
                plan.append((net_id, peer_id, target_ip, port, service))
    return plan


def collect_peer_reachability(
    plan: Sequence[tuple[str, str, str, int, str]],
) -> list[dict[str, Any]]:
    """Probe TCP connectivity to lab peers in parallel."""
    if not plan:
        return []
    with ThreadPoolExecutor(max_workers=min(96, len(plan))) as pool:
        outcomes = list(pool.map(lambda task: _probe_tcp(task[2], task[3]), plan))
    results = [
        {
            "network": net_id[:32],
            "target_node": peer_id[:64],
            "port": port,
            "service": service[:64],
            "reachable": reachable,
        }
        for (net_id, peer_id, _, port, service), reachable in zip(plan, outcomes, strict=True)
    ]
    results.sort(
        key=lambda item: (str(item["network"]), str(item["target_node"]), int(str(item["port"])))
    )
    return results


def _route_attr(parts: list[str], key: str) -> str:
    """Extract value following a keyword like `dev` or `via` in `ip route` tokens."""
    if key in parts:
        idx = parts.index(key)
        if idx + 1 < len(parts):
            return parts[idx + 1]
    return ""


def check_mgmt_isolation(
    node_id: str,
    local_ipv4s: list[tuple[str, ipaddress.IPv4Address]],
    app_networks: dict[str, ipaddress.IPv4Network],
    mgmt_network: ipaddress.IPv4Network,
    inventory: dict[str, Any],
    raw_listeners: list[tuple[str, int, str]],
) -> tuple[bool, str | None]:
    """Verify mgmt routing and service bindings do not leak into application zones."""
    mgmt_ifaces = {iface for iface, addr in local_ipv4s if addr in mgmt_network}
    has_app_iface = any(
        any(addr in cidr for cidr in app_networks.values()) for _, addr in local_ipv4s
    )

    issues: list[str] = []

    # 1. Check IPv4 forwarding if node spans both mgmt and an application network.
    ip_forward_path = Path("/proc/sys/net/ipv4/ip_forward")
    if mgmt_ifaces and has_app_iface and ip_forward_path.is_file():
        try:
            if ip_forward_path.read_text(encoding="utf-8").strip() == "1":
                issues.append(
                    "Включена IPv4-маршрутизация (ip_forward=1) между mgmt и прикладной сетью"
                )
        except OSError:
            pass

    # 2. Check routing table for application CIDRs routed over mgmt interface/gateway.
    try:
        proc = subprocess.run(
            ["ip", "-4", "route", "show"],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
        if proc.returncode == 0:
            for line in proc.stdout.splitlines():
                parts = line.split()
                if not parts or parts[0] == "default":
                    continue
                try:
                    dst_net = ipaddress.IPv4Network(parts[0], strict=False)
                except ValueError:
                    continue
                matches_app = any(dst_net.overlaps(cidr) for cidr in app_networks.values())
                if not matches_app:
                    continue
                dev = _route_attr(parts, "dev")
                via = _route_attr(parts, "via")
                via_in_mgmt = False
                if via:
                    try:
                        via_in_mgmt = ipaddress.IPv4Address(via) in mgmt_network
                    except ValueError:
                        via_in_mgmt = False
                if dev in mgmt_ifaces or via_in_mgmt:
                    issues.append(
                        f"Маршрут прикладной сети {dst_net} направлен через mgmt (dev={dev or '-'})"
                    )
    except (OSError, subprocess.SubprocessError):
        pass

    # 3. Check explicit mgmt-IP listener bindings (other than sshd & declared health endpoints).
    allowed_mgmt_ports = _extract_allowed_mgmt_ports(inventory, node_id)
    for bind_addr, port, service in raw_listeners:
        if service == "ssh":
            continue  # Administration goes through mgmt, whatever port sshd was moved to.
        try:
            addr_obj = ipaddress.ip_address(bind_addr)
        except ValueError:
            continue
        if (
            isinstance(addr_obj, ipaddress.IPv4Address)
            and addr_obj in mgmt_network
            and port not in allowed_mgmt_ports
        ):
            issues.append(f"Служба {service}:{port} явно привязана к mgmt-адресу {bind_addr}")

    if issues:
        note = "; ".join(issues)
        return False, _sanitize_text(note, 256)
    return True, "Изоляция mgmt соблюдена: маршрутизация и прикладные службы не смешиваются с mgmt"


def _stat_key(path: str) -> tuple[Any, ...]:
    try:
        info = os.stat(path)
    except OSError:
        return (path, None)
    return (path, info.st_mtime_ns, info.st_size, info.st_ino, info.st_mode, info.st_uid)


def _listener_lines() -> tuple[str, ...]:
    """Local addresses of listening TCP sockets, read without spawning a process."""
    found: set[str] = set()
    for proc_path in ("/proc/net/tcp", "/proc/net/tcp6"):
        try:
            lines = Path(proc_path).read_text(encoding="ascii", errors="ignore").splitlines()
        except OSError:
            continue
        for line in lines[1:]:
            parts = line.split()
            if len(parts) > 3 and parts[3] == "0A":
                found.add(parts[1])
    return tuple(sorted(found))


def _route_lines() -> tuple[str, ...]:
    """Connected networks: changes when an interface is attached or detached."""
    try:
        lines = Path("/proc/net/route").read_text(encoding="ascii", errors="ignore").splitlines()
    except OSError:
        return ()
    return tuple(sorted(" ".join(p[:2] + p[7:8]) for p in (ln.split() for ln in lines[1:])))


class RejectedKeyLog:
    """Reads new lines of the sshd journal and counts keys it refused.

    Only lines about refused keys change the state: probes of the neighbours write to the same
    journal every few seconds, and reacting to them would make the agents wake each other forever.
    """

    def __init__(self, path: Path = SSHD_LOG_PATH) -> None:
        self.path = path
        self._offset = 0
        self._inode = 0
        self._tail = b""
        self.counts: dict[tuple[str, str, str], int] = {}

    def refresh(self) -> tuple[tuple[tuple[str, str, str], int], ...]:
        """Take new lines into account and return a comparable state."""
        try:
            with self.path.open("rb") as fh:
                info = os.fstat(fh.fileno())
                if info.st_size < self._offset or info.st_ino != self._inode:
                    self._offset, self._tail, self._inode = 0, b"", info.st_ino
                fh.seek(self._offset)
                # To the very end: a partial count would look like a recreated node.
                while chunk := fh.read(MAX_SSHD_LOG_CHUNK):
                    self._take(chunk)
        except OSError:
            pass
        return tuple(sorted(self.counts.items()))

    def _take(self, chunk: bytes) -> None:
        self._offset += len(chunk)
        *lines, tail = (self._tail + chunk).split(b"\n")
        self._tail = tail[-4096:]
        for line in lines:
            if b"publickey" not in line:
                continue
            match = REJECTED_KEY_RE.match(line.decode("utf-8", errors="replace").strip())
            if match is None:
                continue
            user, source_ip, key_id = match.groups()
            key = (key_id, user if PLAIN_USER_RE.fullmatch(user) else "?", source_ip)
            # The latest entries stay: a storm of other keys must not push out a new one.
            self.counts[key] = self.counts.pop(key, 0) + 1
            if len(self.counts) > MAX_REJECTED_KEYS:
                del self.counts[next(iter(self.counts))]

    def report(self) -> list[dict[str, Any]]:
        """Entries for the node report: fingerprints and addresses only."""
        return [
            {"key_id": key_id, "user": user, "source_ip": source_ip, "count": count}
            for (key_id, user, source_ip), count in self.refresh()
        ]


def state_signature(watched: WatchSet) -> tuple[Any, ...]:
    """Cheap fingerprint of local state: file metadata, listeners and routes."""
    items: list[Any] = [_stat_key(path) for path in watched.files]
    for directory in watched.dirs:
        items.append(_stat_key(directory))
        try:
            names = sorted(os.listdir(directory))[:256]
        except OSError:
            continue
        items += [_stat_key(os.path.join(directory, name)) for name in names]
    return (tuple(items), _listener_lines(), _route_lines())


class NodeCollector:
    """Collects reports and knows which files to watch between them."""

    def __init__(self, inventory_path: Path, lab_keys_dir: Path) -> None:
        self.inventory_path = inventory_path
        self.lab_keys_dir = lab_keys_dir
        self.sshd = SshdState()
        self.rejected = RejectedKeyLog()
        self.raw_targets: list[Any] = []

    def accept_targets(self, raw_targets: list[Any]) -> list[ProbeKey]:
        """Remember what the backend asks to probe, with the addresses peers reported."""
        self.raw_targets = raw_targets
        inventory = _load_inventory(self.inventory_path)
        node_id, _ = _resolve_node_identity(inventory)
        return normalize_probe_targets(raw_targets, inventory, node_id)

    def signature(self) -> tuple[Any, ...]:
        """Fingerprint of everything a report depends on, cheap enough for every second."""
        # The /etc directory itself changes when account tools replace their files in it.
        files = [str(PASSWD_PATH), str(GROUP_PATH), "/etc", *self.sshd.config_files]
        dirs = [f"{SSHD_CONFIG_PATH}.d", str(self.lab_keys_dir), str(self.lab_keys_dir / DECOY_DIR)]
        for account in read_local_accounts():
            patterns = self.sshd.key_patterns.get(account.user) or DEFAULT_AUTHORIZED_KEYS_FILES
            files += authorized_keys_paths(account, patterns)
            dirs += [str(path) for path in _ssh_dir_tree(account)[0]] or [
                f"{account.home.rstrip('/')}/.ssh"
            ]
        return (*state_signature(WatchSet(tuple(files), tuple(dirs))), self.rejected.refresh())

    def collect(self, targets: Sequence[ProbeKey] = ()) -> tuple[dict[str, Any], set[ProbeKey]]:
        """Collect one anonymized AgentNodeReport and the set of probed (node, port, service)."""
        # Stamped first: the report must not look newer than the state it describes.
        reported_at = datetime.now(UTC)
        inventory = _load_inventory(self.inventory_path)
        node_id, agent_id = _resolve_node_identity(inventory)
        app_networks, mgmt_network = _extract_networks(inventory)
        local_ipv4s = _get_local_ipv4_interfaces()
        accounts = read_local_accounts()

        reachable = with_reported_addresses(inventory, self.raw_targets)
        self.sshd = query_sshd(accounts, _lab_connections(reachable, app_networks, local_ipv4s))
        ssh_ports = frozenset(self.sshd.config_ports if self.sshd.running else ())
        listening_services, raw_listeners = collect_listening_services(
            local_ipv4s, app_networks, mgmt_network, ssh_ports
        )
        plan = build_probe_plan(node_id, reachable, app_networks, local_ipv4s, targets)
        mgmt_isolation_ok, mgmt_isolation_notes = check_mgmt_isolation(
            node_id, local_ipv4s, app_networks, mgmt_network, inventory, raw_listeners
        )
        report = {
            "schema_version": SCHEMA_VERSION,
            "node_id": node_id,
            "agent_id": agent_id,
            "reported_at": reported_at.isoformat(),
            "app_addresses": app_addresses(app_networks, local_ipv4s),
            "listening_services": listening_services,
            "sshd_config": sshd_report(self.sshd, raw_listeners),
            "authorized_keys": collect_authorized_keys(
                accounts,
                self.sshd.key_patterns,
                self.sshd.refused_users,
                self.sshd.strict_modes,
            ),
            "public_key_identities": collect_public_key_identities(self.lab_keys_dir, accounts),
            "local_accounts": collect_local_accounts(
                accounts, self.sshd.refused_users | self.sshd.keys_only_users
            ),
            "peer_reachability": collect_peer_reachability(plan),
            "rejected_keys": self.rejected.report(),
            "mgmt_isolation_ok": mgmt_isolation_ok,
            "mgmt_isolation_notes": mgmt_isolation_notes,
        }
        probed = {(peer_id, port, service) for _, peer_id, _, port, service in plan}
        return report, probed | set(targets)


def _lab_connections(
    inventory: dict[str, Any],
    app_networks: dict[str, ipaddress.IPv4Network],
    local_ipv4s: Sequence[tuple[str, ipaddress.IPv4Address]],
) -> list[tuple[str, str]]:
    """List (peer_ip, local_ip) pairs over shared application networks for `sshd -T -C`."""
    pairs: list[tuple[str, str]] = []
    for net_id, cidr in app_networks.items():
        local = next((str(addr) for _, addr in local_ipv4s if addr in cidr), None)
        if local is None:
            continue
        for node in inventory.get("nodes", []):
            addresses = node.get("addresses") if isinstance(node, dict) else None
            peer = str(addresses.get(net_id) or "") if isinstance(addresses, dict) else ""
            if peer and peer != local:
                pairs.append((peer, local))
    return pairs


def parse_ack(body: bytes) -> Ack:
    """Read optional ack fields; an older backend simply does not send them."""
    try:
        data = json.loads(body)
    except ValueError:
        return Ack()
    if not isinstance(data, dict):
        return Ack()
    targets = data.get("probe_targets")
    return Ack(
        probe_targets=targets if isinstance(targets, list) else None,
        report_now=data.get("report_now") is True,
    )


def _refusal_reason(exc: urllib.error.HTTPError) -> str:
    """Reason written by the backend; it never quotes the report."""
    try:
        data = json.loads(exc.read(10_000))
        parts = [data.get("message"), *(d.get("reason") for d in data.get("details") or [])]
    except (OSError, ValueError, AttributeError):
        return "no reason given"
    texts = dict.fromkeys(" ".join(str(part).split()) for part in parts if part)
    return _sanitize_text("; ".join(texts), 300) or "no reason given"


def post_report(
    backend_url: str,
    agent_id: str,
    agent_token: str,
    report: dict[str, Any],
) -> Ack | None:
    """Send the report to /api/v1/agent/reports; None means it was not accepted."""
    endpoint = f"{backend_url.rstrip('/')}/api/v1/agent/reports"
    body = json.dumps(report, ensure_ascii=False, separators=(",", ":")).encode("utf-8", "replace")
    headers = {
        "Content-Type": "application/json",
        "X-Agent-Id": agent_id,
        "X-Agent-Token": agent_token,
    }
    req = urllib.request.Request(endpoint, data=body, headers=headers, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            logger.info(
                "Report accepted by backend (node=%s, status=%s, listeners=%d, peers=%d)",
                report["node_id"],
                resp.status,
                len(report["listening_services"]),
                len(report["peer_reachability"]),
            )
            return parse_ack(resp.read(1_000_000))
    except urllib.error.HTTPError as exc:
        logger.warning(
            "Backend rejected report (HTTP %s, %d bytes sent): %s",
            exc.code,
            len(body),
            _refusal_reason(exc),
        )
        return None
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        logger.warning("Failed to send report to %s: %s", endpoint, exc)
        return None


class AgentRunner:
    """Heartbeat loop: reports every interval and right after a local change or a request.

    Reports never start more often than once per MIN_REPORT_GAP_SEC.
    """

    def __init__(
        self,
        *,
        collect: Callable[[list[ProbeKey]], tuple[dict[str, Any], set[ProbeKey]]],
        send: Callable[[dict[str, Any]], Ack | None],
        signature: Callable[[], Any],
        interval_sec: float,
        clock: Callable[[], float] = time.monotonic,
        sleep: Callable[[float], Any] = time.sleep,
        should_stop: Callable[[], bool] = lambda: False,
        normalize: Callable[[list[Any]], list[ProbeKey]] = list,
    ) -> None:
        self.collect = collect
        self.send = send
        self.signature = signature
        self.interval_sec = interval_sec
        self.clock = clock
        self.sleep = sleep
        self.should_stop = should_stop
        self.normalize = normalize
        self.targets: list[ProbeKey] = []

    def _signature_or_none(self) -> Any:
        """A file that cannot be examined must not stop the reports."""
        try:
            return self.signature()
        except Exception as exc:
            _log_once("signature", f"Local changes are not watched: {type(exc).__name__}")
            return None

    def _report_once(self) -> float:
        """Collect and send one report; return the delay before the next one is due."""
        try:
            report, probed = self.collect(self.targets)
            ack = self.send(report)
        except Exception as exc:
            logger.exception("Error while collecting/sending node report: %s", exc)
            return min(RETRY_AFTER_FAILURE_SEC, self.interval_sec)
        if ack is None:
            return min(RETRY_AFTER_FAILURE_SEC, self.interval_sec)
        if ack.probe_targets is not None:
            self.targets = self.normalize(ack.probe_targets)
        if ack.report_now or set(self.targets) - probed:
            return MIN_REPORT_GAP_SEC
        return self.interval_sec

    def run(self) -> None:
        while not self.should_stop():
            started = self.clock()
            # Taken before collection, so a change made meanwhile is still noticed afterwards.
            seen = self._signature_or_none()
            due = started + self._report_once()
            while not self.should_stop():
                earliest = started + MIN_REPORT_GAP_SEC
                now = self.clock()
                if now >= due:
                    break
                if now >= earliest and self._signature_or_none() != seen:
                    logger.info("Local change detected, reporting immediately")
                    break
                wake_at = earliest if now < earliest else now + WATCH_TICK_SEC
                self.sleep(max(0.01, min(due, wake_at) - now))


def _words(*names: str) -> re.Pattern[str]:
    return re.compile("|".join(re.escape(name) for name in names))


_USER = re.compile(r"[a-z_][a-z0-9_-]{0,31}")
_FINGERPRINT = re.compile(r"SHA256:[A-Za-z0-9+/]{43}")
_NETWORK = _words("user", "core")

# The only commands this node runs for the operator. The server cannot widen this list:
# whatever it sends is matched here word by word and started without a shell.
ALLOWED_TASKS: dict[str, tuple[str, tuple[tuple[re.Pattern[str], ...], ...]]] = {
    "remediate": (
        "/usr/local/bin/lab-remediate.sh",
        (
            (_words("revoke-key", "restore-key"), _USER, _FINGERPRINT),
            (_words("lock-account", "unlock-account"), _USER),
            (_words("restrict-ssh", "restore-ssh"), _NETWORK),
            (
                _words(
                    "disable-ssh-password-auth",
                    "enable-ssh-password-auth",
                    "restrict-ssh-user",
                    "restore-ssh-user",
                    "revoke-bak-root-key",
                    "restore-bak-root-key",
                    "revoke-ws-key",
                    "restore-ws-key",
                    "patch-sim-web-01",
                    "restore-sim-web-01",
                    "remove-web-app-cred",
                    "restore-web-app-cred",
                    "plant-decoy",
                    "remove-decoy",
                ),
            ),
        ),
    ),
    "weakness": (
        "/usr/local/bin/lab-weakness.sh",
        (
            (
                _words("apply", "undo"),
                _words("trust-key", "new-account", "ssh-port", "from-limit", "open-key-web"),
            ),
            (_words("apply"), _words("copy-key-source")),
            (
                _words("apply"),
                _words("copy-key-target"),
                _words("ssh-ed25519"),
                re.compile(r"[A-Za-z0-9+/=]{68}"),
                _words("jury-copied-key"),
            ),
            (_words("undo"), _words("copy-key-source", "copy-key-target")),
        ),
    ),
}


def task_argv(task: Any) -> list[str] | None:
    """Command line of an operator task, or None if this node does not allow it."""
    if not isinstance(task, dict):
        return None
    tool, args = task.get("tool"), task.get("args")
    if not isinstance(tool, str) or tool not in ALLOWED_TASKS:
        return None
    if not isinstance(args, list) or not all(isinstance(arg, str) for arg in args):
        return None
    program, forms = ALLOWED_TASKS[tool]
    for form in forms:
        if len(form) == len(args) and all(
            pattern.fullmatch(arg) for pattern, arg in zip(form, args, strict=True)
        ):
            return [program, *args]
    return None


def run_task(task: Any) -> tuple[bool, str]:
    """Run one allowed task; return success and the last line of its output."""
    argv = task_argv(task)
    if argv is None:
        return False, "Команда не входит в белый список узла"
    # The node token stays with the agent: child processes get a clean environment.
    env = {"PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"}
    try:
        done = subprocess.run(
            argv,
            env=env,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            errors="replace",
            timeout=TASK_TIMEOUT_SEC,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return False, "Команда не уложилась в отведённое время"
    except OSError:
        return False, "Команду не удалось запустить"
    lines = (done.stdout if done.returncode == 0 else done.stderr).strip().splitlines()
    return done.returncode == 0, lines[-1][:300] if lines else ""


class TaskWorker:
    """Asks the backend for operator tasks and runs them; the backend never connects to a node."""

    def __init__(
        self,
        *,
        fetch: Callable[[], list[Any] | None],
        report: Callable[[str, bool, str], bool],
        run: Callable[[Any], tuple[bool, str]] = run_task,
        sleep: Callable[[float], Any] = time.sleep,
        should_stop: Callable[[], bool] = lambda: False,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.clock = clock
        self.fetch = fetch
        self.report = report
        self.run_one = run
        self.sleep = sleep
        self.should_stop = should_stop

    def step(self) -> float:
        """Handle the tasks waiting now; return the pause before the next request.

        The backend gives up on a command after a while. A command is never started later than
        that, even when an earlier one of the same batch took long.
        """
        asked_at = self.clock()
        tasks = self.fetch()
        if tasks is None:
            return RETRY_AFTER_FAILURE_SEC
        for task in tasks:
            task_id = task.get("id") if isinstance(task, dict) else None
            if not isinstance(task_id, str):
                continue
            limit = task.get("expires_in_sec")
            if isinstance(limit, int | float) and self.clock() >= asked_at + limit:
                ok, output = False, "Срок команды истёк, узел её не выполнял"
            else:
                ok, output = self.run_one(task)
            logger.info("Operator task finished (ok=%s)", ok)
            if not self.report(task_id, ok, output):
                self.sleep(1.0)
                self.report(task_id, ok, output)
        return TASK_POLL_SEC

    def run(self) -> None:
        while not self.should_stop():
            try:
                pause = self.step()
            except Exception as exc:
                logger.exception("Error while handling operator tasks: %s", exc)
                pause = RETRY_AFTER_FAILURE_SEC
            self.sleep(pause)


def call_backend(
    backend_url: str, path: str, agent_token: str, body: dict[str, Any] | None = None
) -> Any | None:
    """JSON request to the backend with the node token; None means it was not answered."""
    request = urllib.request.Request(
        f"{backend_url.rstrip('/')}/api/v1{path}",
        data=None if body is None else json.dumps(body, ensure_ascii=False).encode("utf-8"),
        headers={"Content-Type": "application/json", "X-Agent-Token": agent_token},
        method="GET" if body is None else "POST",
    )
    try:
        with urllib.request.urlopen(request, timeout=5) as resp:
            return json.loads(resp.read(1_000_000))
    except (urllib.error.URLError, TimeoutError, OSError, ValueError) as exc:
        _log_once("tasks", f"Operator tasks are not available: {type(exc).__name__}")
        return None


def start_task_worker(
    backend_url: str, node_id: str, agent_token: str, stop: threading.Event
) -> None:
    """Serve operator tasks in a background thread next to the report loop."""

    def fetch() -> list[Any] | None:
        answer = call_backend(backend_url, f"/agent/tasks?node_id={node_id}", agent_token)
        tasks = answer.get("tasks") if isinstance(answer, dict) else None
        return tasks if isinstance(tasks, list) else None

    def report(task_id: str, ok: bool, output: str) -> bool:
        body = {"node_id": node_id, "task_id": task_id, "ok": ok, "output": output}
        return call_backend(backend_url, "/agent/tasks/result", agent_token, body) is not None

    worker = TaskWorker(fetch=fetch, report=report, sleep=stop.wait, should_stop=stop.is_set)
    threading.Thread(target=worker.run, name="operator-tasks", daemon=True).start()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Lab node anonymized state agent")
    parser.add_argument(
        "--once",
        action="store_true",
        help="Collect and emit a single report, then exit.",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Print collected report JSON to stdout without posting to backend.",
    )
    args = parser.parse_args(argv)

    backend_url = os.environ.get("BACKEND_URL", DEFAULT_BACKEND_URL).strip() or DEFAULT_BACKEND_URL
    agent_token = os.environ.get("AGENT_TOKEN", "")
    inventory_path = Path(os.environ.get("INVENTORY_PATH", DEFAULT_INVENTORY_PATH))
    lab_keys_dir = Path(os.environ.get("LAB_KEYS_DIR", DEFAULT_LAB_KEYS_DIR))

    try:
        interval_sec = max(
            1.0, float(os.environ.get("REPORT_INTERVAL_SEC", str(DEFAULT_INTERVAL_SEC)))
        )
    except ValueError:
        interval_sec = DEFAULT_INTERVAL_SEC

    collector = NodeCollector(inventory_path, lab_keys_dir)
    if args.dry_run:
        report, _ = collector.collect()
        print(json.dumps(report, ensure_ascii=False, indent=2))
        return 0

    def _send(report: dict[str, Any]) -> Ack | None:
        return post_report(backend_url, report["agent_id"], agent_token, report)

    if args.once or os.environ.get("AGENT_ONCE", "").lower() in ("1", "true", "yes"):
        report, _ = collector.collect()
        return 0 if _send(report) is not None else 1

    stop = threading.Event()

    def _handle_signal(_signum: int, _frame: Any) -> None:
        stop.set()

    signal.signal(signal.SIGTERM, _handle_signal)
    signal.signal(signal.SIGINT, _handle_signal)

    inventory = _load_inventory(inventory_path)
    node_id, _ = _resolve_node_identity(inventory)
    start_task_worker(backend_url, node_id, agent_token, stop)
    AgentRunner(
        collect=collector.collect,
        send=_send,
        signature=collector.signature,
        interval_sec=interval_sec,
        sleep=stop.wait,
        should_stop=stop.is_set,
        normalize=collector.accept_targets,
    ).run()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
