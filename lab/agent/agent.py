#!/usr/bin/env python3
"""Anonymized local state push-agent for Attack Paths lab nodes (SPEC 2.1, 4)."""

from __future__ import annotations

import argparse
import base64
import hashlib
import ipaddress
import json
import logging
import os
import re
import signal
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import yaml

SCHEMA_VERSION = "1.0.0"

DEFAULT_BACKEND_URL = "http://172.28.0.10:8000"
DEFAULT_INTERVAL_SEC = 10.0
DEFAULT_INVENTORY_PATH = "/app/config/inventory.yaml"
DEFAULT_LAB_KEYS_DIR = "/etc/lab-keys"

AUTHORIZED_KEYS_TARGETS: tuple[tuple[str, str], ...] = (
    ("ops", "/home/ops/.ssh/authorized_keys"),
    ("root", "/root/.ssh/authorized_keys"),
)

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
    "$6$",
    "$y$",
    "$2b$",
)

PROC_NAME_RE = re.compile(r'users:\(\("([^"]+)"')

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [lab-agent] %(levelname)s %(message)s",
    stream=sys.stdout,
)
logger = logging.getLogger("lab-agent")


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


def _infer_service_name(port: int, proc_name: str | None) -> str:
    """Map port or process name to a concise anonymized service label."""
    if port in SERVICE_BY_PORT:
        return SERVICE_BY_PORT[port]
    if proc_name:
        low = proc_name.lower()
        if "sshd" in low:
            return "ssh"
        if "postgres" in low:
            return "db"
        if any(name in low for name in ("uvicorn", "gunicorn", "nginx", "httpd")):
            return "http"
        return low[:64]
    return f"tcp-{port}"


def _parse_ss_listeners() -> list[tuple[str, int, str]]:
    """Return list of (bind_address, port, service) from `ss -tlnp`."""
    try:
        proc = subprocess.run(
            ["ss", "-tlnp"],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return _parse_proc_net_tcp()

    if proc.returncode != 0:
        return _parse_proc_net_tcp()

    listeners: list[tuple[str, int, str]] = []
    for line in proc.stdout.splitlines():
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
        match = PROC_NAME_RE.search(stripped)
        proc_name = match.group(1) if match else None
        listeners.append((bind_addr, port, _infer_service_name(port, proc_name)))
    return listeners


def _parse_proc_net_tcp() -> list[tuple[str, int, str]]:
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
            listeners.append((addr, port, _infer_service_name(port, None)))
    return listeners


def collect_listening_services(
    local_ipv4s: list[tuple[str, ipaddress.IPv4Address]],
    app_networks: dict[str, ipaddress.IPv4Network],
    mgmt_network: ipaddress.IPv4Network,
) -> tuple[list[dict[str, Any]], list[tuple[str, int, str]]]:
    """Collect open TCP listening services mapped to application zones (excluding mgmt)."""
    raw_listeners = _parse_ss_listeners()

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
                zones = sorted(
                    net_id for net_id, cidr in app_networks.items() if ip_obj in cidr
                )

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


def _is_sshd_running() -> bool:
    """Check if an sshd daemon process is running via /proc."""
    proc_root = Path("/proc")
    if proc_root.is_dir():
        for entry in proc_root.iterdir():
            if not entry.name.isdigit():
                continue
            comm_path = entry / "comm"
            try:
                if comm_path.read_text(encoding="utf-8", errors="ignore").strip() == "sshd":
                    return True
            except OSError:
                continue
    try:
        proc = subprocess.run(
            ["pgrep", "-x", "sshd"],
            capture_output=True,
            text=True,
            timeout=3,
            check=False,
        )
        return proc.returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


def collect_sshd_config() -> dict[str, Any]:
    """Collect effective non-secret sshd configuration via `sshd -T`."""
    running = _is_sshd_running()
    ports: list[int] = []
    password_auth = False
    permit_root_login = "no"
    pubkey_auth = True

    try:
        proc = subprocess.run(
            ["sshd", "-T"],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        proc = None

    if proc is not None and proc.returncode == 0:
        for line in proc.stdout.splitlines():
            parts = line.strip().split(None, 1)
            if len(parts) != 2:
                continue
            key, val = parts[0].lower(), parts[1].strip()
            if key == "port" and val.isdigit():
                port_num = int(val)
                if 1 <= port_num <= 65535 and port_num not in ports:
                    ports.append(port_num)
            elif key == "passwordauthentication":
                password_auth = val.lower() == "yes"
            elif key == "permitrootlogin":
                permit_root_login = val.lower()
            elif key == "pubkeyauthentication":
                pubkey_auth = val.lower() == "yes"
    else:
        ports = []

    return {
        "running": running,
        "ports": ports,
        "password_authentication": password_auth,
        "permit_root_login": permit_root_login,
        "pubkey_authentication": pubkey_auth,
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


def _extract_from_restrictions(options_str: str) -> list[str]:
    """Extract `from=...` address restrictions from SSH key options."""
    restrictions: list[str] = []
    for opt in _split_csv_unquoted(options_str):
        if opt.lower().startswith("from="):
            raw_val = opt[5:].strip()
            if len(raw_val) >= 2 and raw_val[0] == '"' and raw_val[-1] == '"':
                raw_val = raw_val[1:-1]
            for pattern in raw_val.split(","):
                cleaned = pattern.strip()
                if cleaned:
                    restrictions.append(cleaned)
    return restrictions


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

    for marker in FORBIDDEN_SECRET_PATTERNS:
        if marker in stripped:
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
    from_restrictions = _extract_from_restrictions(options_str) if options_str else []
    key_b64 = tokens[keytype_idx + 1]
    key_id = _compute_pubkey_sha256(key_b64)
    if key_id is None:
        return None

    comment_raw = " ".join(tokens[keytype_idx + 2 :]).strip()
    comment = _sanitize_text(comment_raw, 128) if comment_raw else None
    return key_id, comment, from_restrictions


def collect_authorized_keys() -> list[dict[str, Any]]:
    """Collect trusted public keys from ops and root authorized_keys files."""
    entries: list[dict[str, Any]] = []
    for target_user, raw_path in AUTHORIZED_KEYS_TARGETS:
        path = Path(raw_path)
        if not path.is_file():
            continue
        try:
            content = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        for line in content.splitlines():
            parsed = _parse_pubkey_line(line)
            if parsed is None:
                continue
            key_id, comment, from_restrictions = parsed
            entries.append(
                {
                    "target_user": target_user,
                    "key_id": key_id[:128],
                    "key_comment": comment,
                    "from_restrictions": from_restrictions,
                    "source_path": raw_path,
                }
            )
    return entries


def collect_public_key_identities(lab_keys_dir: Path) -> list[dict[str, Any]]:
    """Collect node public key identities strictly from `*.pub` files in lab_keys_dir."""
    identities: list[dict[str, Any]] = []
    if not lab_keys_dir.is_dir():
        return identities

    for pub_path in sorted(lab_keys_dir.glob("*.pub")):
        if not pub_path.is_file():
            continue
        try:
            content = pub_path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue

        stem = pub_path.stem.lower()
        for line in content.splitlines():
            parsed = _parse_pubkey_line(line)
            if parsed is None:
                continue
            key_id, comment, _ = parsed
            user = "ops"
            if (
                stem == "root"
                or stem.endswith("-root")
                or stem.endswith("_root")
                or (comment and comment.lower().startswith(("root@", "root-")))
            ):
                user = "root"
            identities.append(
                {
                    "user": user,
                    "key_id": key_id[:128],
                    "key_comment": comment,
                }
            )
    return identities


def _probe_tcp(target_ip: str, port: int, timeout_sec: float = 1.0) -> bool:
    """Attempt a TCP connect to target_ip:port with bounded timeout."""
    try:
        with socket.create_connection((target_ip, port), timeout=timeout_sec):
            return True
    except OSError:
        return False


def collect_peer_reachability(
    node_id: str,
    inventory: dict[str, Any],
    app_networks: dict[str, ipaddress.IPv4Network],
) -> list[dict[str, Any]]:
    """Probe TCP connectivity (1s timeout) to peers in shared application networks."""
    nodes = [n for n in inventory.get("nodes", []) if isinstance(n, dict)]
    current_node = next((n for n in nodes if n.get("id") == node_id), None)
    if current_node is None:
        return []

    my_app_nets = [
        str(net_id)
        for net_id in current_node.get("app_networks", [])
        if str(net_id) in app_networks
    ]
    if not my_app_nets:
        return []

    tasks: list[tuple[str, str, str, int, str]] = []
    for net_id in my_app_nets:
        for peer in nodes:
            peer_id = str(peer.get("id", "")).strip()
            if not peer_id or peer_id == node_id:
                continue
            addresses = peer.get("addresses")
            if not isinstance(addresses, dict):
                continue
            target_ip = str(addresses.get(net_id, "")).strip()
            if not target_ip:
                continue
            for port, service in PROBE_PORTS:
                tasks.append((net_id, peer_id, target_ip, port, service))

    if not tasks:
        return []

    results: list[dict[str, Any]] = []
    with ThreadPoolExecutor(max_workers=min(16, len(tasks))) as pool:
        future_map = {
            pool.submit(_probe_tcp, target_ip, port, 1.0): (net_id, peer_id, port, service)
            for net_id, peer_id, target_ip, port, service in tasks
        }
        for future in as_completed(future_map):
            net_id, peer_id, port, service = future_map[future]
            try:
                reachable = bool(future.result())
            except Exception:
                reachable = False
            results.append(
                {
                    "network": net_id[:32],
                    "target_node": peer_id[:64],
                    "port": port,
                    "service": service[:64],
                    "reachable": reachable,
                }
            )

    results.sort(
        key=lambda item: (str(item["network"]), str(item["target_node"]), int(item["port"]))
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
        try:
            addr_obj = ipaddress.ip_address(bind_addr)
        except ValueError:
            continue
        if (
            isinstance(addr_obj, ipaddress.IPv4Address)
            and addr_obj in mgmt_network
            and port not in allowed_mgmt_ports
        ):
            issues.append(
                f"Служба {service}:{port} явно привязана к mgmt-адресу {bind_addr}"
            )

    if issues:
        note = "; ".join(issues)
        return False, _sanitize_text(note, 256)
    return True, "Изоляция mgmt соблюдена: маршрутизация и прикладные службы не смешиваются с mgmt"


def build_report(
    inventory_path: Path,
    lab_keys_dir: Path,
) -> dict[str, Any]:
    """Collect all anonymized local node facts into an AgentNodeReport dict."""
    inventory = _load_inventory(inventory_path)
    node_id, agent_id = _resolve_node_identity(inventory)
    app_networks, mgmt_network = _extract_networks(inventory)
    local_ipv4s = _get_local_ipv4_interfaces()

    listening_services, raw_listeners = collect_listening_services(
        local_ipv4s, app_networks, mgmt_network
    )
    sshd_config = collect_sshd_config()
    authorized_keys = collect_authorized_keys()
    public_key_identities = collect_public_key_identities(lab_keys_dir)
    peer_reachability = collect_peer_reachability(node_id, inventory, app_networks)
    mgmt_isolation_ok, mgmt_isolation_notes = check_mgmt_isolation(
        node_id,
        local_ipv4s,
        app_networks,
        mgmt_network,
        inventory,
        raw_listeners,
    )

    return {
        "schema_version": SCHEMA_VERSION,
        "node_id": node_id,
        "agent_id": agent_id,
        "reported_at": datetime.now(UTC).isoformat(),
        "listening_services": listening_services,
        "sshd_config": sshd_config,
        "authorized_keys": authorized_keys,
        "public_key_identities": public_key_identities,
        "peer_reachability": peer_reachability,
        "mgmt_isolation_ok": mgmt_isolation_ok,
        "mgmt_isolation_notes": mgmt_isolation_notes,
    }


def post_report(
    backend_url: str,
    agent_id: str,
    agent_token: str,
    report: dict[str, Any],
) -> bool:
    """Send anonymized report via HTTP POST to backend /api/v1/agent/reports."""
    endpoint = f"{backend_url.rstrip('/')}/api/v1/agent/reports"
    body = json.dumps(report, ensure_ascii=False).encode("utf-8")
    headers = {
        "Content-Type": "application/json",
        "X-Agent-Id": agent_id,
        "X-Agent-Token": agent_token,
    }
    req = urllib.request.Request(endpoint, data=body, headers=headers, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            if 200 <= resp.status < 300:
                logger.info(
                    "Report accepted by backend (node=%s, status=%s, listeners=%d, peers=%d)",
                    report["node_id"],
                    resp.status,
                    len(report["listening_services"]),
                    len(report["peer_reachability"]),
                )
                return True
            logger.warning("Unexpected backend HTTP status: %s", resp.status)
            return False
    except urllib.error.HTTPError as exc:
        logger.warning("Backend rejected report (HTTP %s)", exc.code)
        return False
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        logger.warning("Failed to send report to %s: %s", endpoint, exc)
        return False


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

    stop_requested = False

    def _handle_signal(_signum: int, _frame: Any) -> None:
        nonlocal stop_requested
        stop_requested = True

    signal.signal(signal.SIGTERM, _handle_signal)
    signal.signal(signal.SIGINT, _handle_signal)

    run_once = args.once or os.environ.get("AGENT_ONCE", "").lower() in ("1", "true", "yes")

    while not stop_requested:
        started = time.monotonic()
        try:
            report = build_report(inventory_path=inventory_path, lab_keys_dir=lab_keys_dir)
            if args.dry_run:
                print(json.dumps(report, ensure_ascii=False, indent=2))
            else:
                post_report(
                    backend_url=backend_url,
                    agent_id=report["agent_id"],
                    agent_token=agent_token,
                    report=report,
                )
        except Exception as exc:
            logger.exception("Error while collecting/sending node report: %s", exc)

        if run_once or stop_requested:
            break

        elapsed = time.monotonic() - started
        sleep_remaining = max(0.5, interval_sec - elapsed)
        deadline = time.monotonic() + sleep_remaining
        while not stop_requested and time.monotonic() < deadline:
            time.sleep(min(0.5, max(0.0, deadline - time.monotonic())))

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
