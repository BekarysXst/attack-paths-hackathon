#!/usr/bin/env python3
"""Reversible edits of sshd_config and authorized_keys on a lab node.

Used only by `lab-remediate.sh` and `lab-weakness.sh`, which a person starts.
Every sshd change is "comment the old lines with a tag + add a drop-in file", so independent
changes can be undone in any order and the original text comes back byte for byte.
"""

from __future__ import annotations

import importlib.util
import ipaddress
import json
import os
import pwd
import re
import signal
import subprocess
import sys
from collections.abc import Callable
from pathlib import Path
from types import ModuleType
from typing import Any

SSHD_CONFIG = Path("/etc/ssh/sshd_config")
SSHD_CONFIG_D = Path("/etc/ssh/sshd_config.d")
BACKUP_DIR = Path("/etc/lab-keys/backups")
STATE_DIR = Path("/var/lib/lab-state")
INVENTORY_PATH = Path("/app/config/inventory.yaml")
AGENT_PATH = Path("/usr/local/bin/lab-agent.py")

LISTEN_DROPIN = SSHD_CONFIG_D / "00-lab-listen.conf"
PASSWORD_OFF_DROPIN = SSHD_CONFIG_D / "00-lab-password.conf"
PASSWORD_ON_DROPIN = SSHD_CONFIG_D / "01-lab-password-on.conf"

LISTEN_DIRECTIVES = ("ListenAddress", "AddressFamily")
PASSWORD_DIRECTIVES = (
    "PasswordAuthentication",
    "KbdInteractiveAuthentication",
    "ChallengeResponseAuthentication",
)

USER_RE = re.compile(r"[a-z_][a-z0-9_-]{0,31}")
FINGERPRINT_RE = re.compile(r"SHA256:[A-Za-z0-9+/]{43}")
TAG_RE = re.compile(r"[a-z][a-z-]{0,31}")
DIRECTIVE_RE = re.compile(r"[A-Za-z]{2,40}")


class LabError(Exception):
    """Expected failure with a message for the operator."""


def load_agent() -> ModuleType:
    """Reuse the agent's parsers: both must read authorized_keys and sshd the same way."""
    spec = importlib.util.spec_from_file_location("lab_agent", AGENT_PATH)
    if spec is None or spec.loader is None:
        raise LabError(f"не найден агент узла: {AGENT_PATH}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    module.logger.disabled = True
    return module


agent = load_agent()


# ------------------------------------------------------------------ sshd_config


def config_files() -> list[Path]:
    return [p for p in [SSHD_CONFIG, *sorted(SSHD_CONFIG_D.glob("*.conf"))] if p.is_file()]


def rewrite(path: Path, text: str) -> None:
    """Write in place so that owner and mode stay as they were."""
    if path.read_text(encoding="utf-8") != text:
        path.write_text(text, encoding="utf-8")


def mark(tag: str, directives: tuple[str, ...]) -> None:
    """Comment active directives with a tag that `unmark` can find later."""
    pattern = re.compile(rf"^(\s*(?:{'|'.join(directives)})\b)", re.IGNORECASE | re.MULTILINE)
    for path in config_files():
        rewrite(path, pattern.sub(rf"#lab:{tag}#\1", path.read_text(encoding="utf-8")))


def unmark(tag: str) -> None:
    pattern = re.compile(rf"^#lab:{tag}#", re.MULTILINE)
    for path in config_files():
        rewrite(path, pattern.sub("", path.read_text(encoding="utf-8")))


def write_dropin(path: Path, lines: list[str]) -> None:
    """Create a drop-in; sshd takes the first value it meets, so names sort before the rest."""
    SSHD_CONFIG_D.mkdir(parents=True, exist_ok=True)
    main = SSHD_CONFIG.read_text(encoding="utf-8")
    if not re.search(rf"^\s*Include\s+{SSHD_CONFIG_D}/\*\.conf", main, re.MULTILINE):
        SSHD_CONFIG.write_text(f"Include {SSHD_CONFIG_D}/*.conf\n{main}", encoding="utf-8")
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def effective() -> dict[str, list[str]]:
    values = agent._effective_sshd(())
    if values is None:
        raise LabError("sshd -T завершился с ошибкой: проверьте /etc/ssh/sshd_config")
    return dict(values)


def application_networks() -> dict[str, Any]:
    nets, _ = agent._extract_networks(agent._load_inventory(INVENTORY_PATH))
    return dict(nets)


def restricted_networks() -> set[str]:
    if not LISTEN_DROPIN.is_file():
        return set()
    match = re.match(r"# restricted: (.*)", LISTEN_DROPIN.read_text(encoding="utf-8"))
    return set(match.group(1).split()) if match else set()


def split_listen(raw: str) -> tuple[str, str]:
    host, _, port = raw.rpartition(":")
    return host.strip("[]"), port


def apply_listen(restricted: set[str]) -> None:
    """Rebuild ListenAddress from the original config minus the restricted networks."""
    LISTEN_DROPIN.unlink(missing_ok=True)
    unmark("listen")
    if not restricted:
        return
    nets = application_networks()
    values = effective()
    ports = values.get("port", ["22"])
    local = [addr for _, addr in agent._get_local_ipv4_interfaces()]
    chosen: list[tuple[str, str]] = []
    for raw in values.get("listenaddress", []):
        host, port = split_listen(raw)
        if host in ("0.0.0.0", "::"):
            addresses = [a for a in local if not a.is_loopback]
        else:
            try:
                addresses = [ipaddress.IPv4Address(host)]
            except ValueError:
                continue
        for address in addresses:
            blocked = any(address in nets[net] for net in restricted if net in nets)
            if not blocked and (str(address), port) not in chosen:
                chosen.append((str(address), port))
    if not chosen:
        chosen = [("127.0.0.1", port) for port in ports]

    hosts = list(dict.fromkeys(host for host, _ in chosen))
    if sorted(chosen) == sorted((host, port) for host in hosts for port in ports):
        # Without an explicit port the restriction keeps working after `Port` is changed.
        listen = [f"ListenAddress {host}" for host in hosts]
    else:
        listen = [f"ListenAddress {host}:{port}" for host, port in chosen]
    mark("listen", LISTEN_DIRECTIVES)
    write_dropin(
        LISTEN_DROPIN,
        [f"# restricted: {' '.join(sorted(restricted))}", "AddressFamily inet", *listen],
    )


def set_listen(network: str, *, restrict: bool) -> None:
    nets = application_networks()
    if network not in nets:
        raise LabError(f"неизвестная сеть: допустимы {', '.join(sorted(nets))}")
    current = restricted_networks()
    before = {path: path.read_text(encoding="utf-8") for path in config_files()}
    try:
        apply_listen(current | {network} if restrict else current - {network})
    except LabError:
        # A broken config must not silently lose a restriction that is already in place.
        for path, text in before.items():
            path.write_text(text, encoding="utf-8")
        raise


def ssh_open_in(network: str) -> str:
    """Check live listeners: a daemon with its own config file may ignore the restriction."""
    inventory_nets = application_networks()
    mgmt = agent._extract_networks(agent._load_inventory(INVENTORY_PATH))[1]
    services, _ = agent.collect_listening_services(
        agent._get_local_ipv4_interfaces(), inventory_nets, mgmt
    )
    return "yes" if any(s["service"] == "ssh" and network in s["zones"] for s in services) else "no"


def extra_daemons() -> list[tuple[int, tuple[str, ...]]]:
    """Listeners started by hand with their own -f/-p/-o; the main sshd has no such options."""
    found = []
    for pid, title in agent._sshd_processes():
        options = agent._daemon_options(title) if agent.SSHD_TITLE_RE.match(title) else ()
        if options:
            found.append((pid, options))
    return found


def stopped_state(tag: str) -> Path:
    return STATE_DIR / f"stopped-sshd-{tag}.json"


def stop_extra(tag: str) -> str:
    """Stop extra daemons that still break a measure and remember how to start them again.

    `tag` is a network name or `password`. Their own config files are not edited.
    """
    inventory = agent._load_inventory(INVENTORY_PATH)
    nets, mgmt = agent._extract_networks(inventory)
    local = agent._get_local_ipv4_interfaces()
    services, _ = agent.collect_listening_services(local, nets, mgmt)
    open_ports = {s["port"] for s in services if s["service"] == "ssh" and tag in s["zones"]}
    state = stopped_state(tag)
    saved = json.loads(state.read_text(encoding="utf-8")) if state.is_file() else []
    stopped = 0
    for pid, options in extra_daemons():
        values = agent._effective_sshd(options)
        if tag == "password":
            # `Match` may allow a password to one account only: such a daemon is stopped too.
            harmless = values is not None and not (
                agent._accepts_password(values)
                or agent._config_has_match(agent._config_path(options))
            )
        else:
            harmless = values is not None and not open_ports & set(agent._daemon_ports(values))
        if harmless:
            continue
        if list(options) not in saved:
            saved.append(list(options))
        # The record goes first: an interrupted run must stay reversible.
        state.write_text(json.dumps(saved), encoding="utf-8")
        os.kill(pid, signal.SIGTERM)
        stopped += 1
    return str(stopped)


def start_extra(tag: str) -> str:
    """Start again what `stop_extra` stopped, unless another active measure forbids it."""
    state = stopped_state(tag)
    if not state.is_file():
        return "0"
    running = [list(options) for _, options in extra_daemons()]
    started = 0
    for options in json.loads(state.read_text(encoding="utf-8")):
        if options not in running:
            subprocess.run(["/usr/sbin/sshd", *options], check=True, timeout=10)
            started += 1
    state.unlink()
    for network in sorted(restricted_networks()):
        stop_extra(network)
    if PASSWORD_OFF_DROPIN.is_file():
        stop_extra("password")
    return str(started)


def disable_password() -> None:
    PASSWORD_OFF_DROPIN.unlink(missing_ok=True)
    mark("password", PASSWORD_DIRECTIVES)
    write_dropin(
        PASSWORD_OFF_DROPIN, ["PasswordAuthentication no", "KbdInteractiveAuthentication no"]
    )


def enable_password() -> None:
    """Undo `disable_password`; without it switch password login on explicitly."""
    if PASSWORD_OFF_DROPIN.is_file():
        PASSWORD_OFF_DROPIN.unlink()
        unmark("password")
    elif not agent._accepts_password(effective()):
        write_dropin(PASSWORD_ON_DROPIN, ["PasswordAuthentication yes"])


def password_state() -> str:
    """Effective answer for all accounts, `Match` blocks and running daemons included."""
    pairs = agent._lab_connections(
        agent._load_inventory(INVENTORY_PATH),
        application_networks(),
        agent._get_local_ipv4_interfaces(),
    )
    state = agent.query_sshd(agent.read_local_accounts(), pairs)
    if not state.config_known:
        return "unknown"
    return "yes" if state.password_authentication else "no"


# ------------------------------------------------------------------ authorized_keys


def key_files(user: str) -> list[Path]:
    """authorized_keys paths that sshd really uses for this user."""
    try:
        entry = pwd.getpwnam(user)
    except KeyError as exc:
        raise LabError(f"учётной записи {user} нет на узле") from exc
    account = agent.LocalAccount(user, entry.pw_uid, entry.pw_dir, entry.pw_shell, False)
    state = agent.query_sshd([account], [])
    patterns = state.key_patterns.get(user) or list(agent.DEFAULT_AUTHORIZED_KEYS_FILES)
    return [Path(p) for p in agent.authorized_keys_paths(account, patterns)]


def line_matches(line: str, key: str) -> bool:
    parsed = agent._parse_pubkey_line(line)
    return parsed is not None and key in (parsed[0], parsed[1])


def backup_path(user: str, fingerprint: str) -> Path:
    return BACKUP_DIR / f"revoked-{user}-{fingerprint[7:].replace('/', '_')}.json"


def read_lines(path: Path) -> list[str]:
    return path.read_text(encoding="utf-8").splitlines() if path.is_file() else []


def write_lines(path: Path, lines: list[str]) -> None:
    path.write_text("".join(f"{line}\n" for line in lines), encoding="utf-8")


def revoke_key(user: str, fingerprint: str) -> str:
    backup = backup_path(user, fingerprint)
    saved: list[dict[str, Any]] = []
    if backup.is_file():
        saved = json.loads(backup.read_text(encoding="utf-8"))
    removed = 0
    for path in key_files(user):
        lines = read_lines(path)
        hits = [(i, ln) for i, ln in enumerate(lines) if line_matches(ln, fingerprint)]
        if not hits:
            continue
        saved += [{"path": str(path), "index": i, "line": ln} for i, ln in hits]
        # The backup goes first: an interrupted run must not lose the line.
        BACKUP_DIR.mkdir(parents=True, exist_ok=True)
        backup.write_text(json.dumps(saved), encoding="utf-8")
        write_lines(path, [ln for ln in lines if not line_matches(ln, fingerprint)])
        removed += len(hits)
    if removed:
        return f"Ключ {fingerprint} отозван у {user}: удалено строк — {removed}"
    if saved:
        return f"Ключ {fingerprint} уже отозван у {user}"
    raise LabError(f"ключ {fingerprint} не найден в authorized_keys пользователя {user}")


def restore_key(user: str, fingerprint: str) -> str:
    backup = backup_path(user, fingerprint)
    if not backup.is_file():
        if any(line_matches(ln, fingerprint) for p in key_files(user) for ln in read_lines(p)):
            return f"Ключ {fingerprint} уже действует у {user}"
        # The key itself is gone, for example a jury weakness was removed after the measure.
        return f"Ключа {fingerprint} у {user} больше нет, возвращать нечего"
    known_paths = {str(p) for p in key_files(user)}
    restored = 0
    for item in json.loads(backup.read_text(encoding="utf-8")):
        if item["path"] not in known_paths:
            raise LabError(f"путь из резервной копии больше не используется: {item['path']}")
        path = Path(item["path"])
        lines = read_lines(path)
        if item["line"] in lines:
            continue
        lines.insert(min(item["index"], len(lines)), item["line"])
        write_lines(path, lines)
        restored += 1
    backup.unlink()
    return f"Ключ {fingerprint} возвращён пользователю {user}: добавлено строк — {restored}"


def add_key(user: str, line: str) -> None:
    """Trust one more public key, creating ~/.ssh with the permissions sshd requires."""
    if agent._parse_pubkey_line(line) is None:
        raise LabError("на входе нет публичного ключа")
    entry = pwd.getpwnam(user)
    path = key_files(user)[0]
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    lines = read_lines(path)
    created = not path.is_file()
    if line not in lines:
        write_lines(path, [*lines, line])
    if created:
        path.chmod(0o600)
        os.chown(path.parent, entry.pw_uid, entry.pw_gid)
        os.chown(path, entry.pw_uid, entry.pw_gid)


def map_key_lines(user: str, change: Callable[[str], str | None]) -> None:
    """Apply `change` to live lines and to backups, so a later rollback agrees with them."""
    for path in [*key_files(user), *BACKUP_DIR.glob(f"{user}-*.authorized_keys")]:
        if path.is_file():
            lines = read_lines(path)
            changed = [new for new in (change(ln) for ln in lines) if new is not None]
            if changed != lines:
                write_lines(path, changed)
    for path in BACKUP_DIR.glob(f"revoked-{user}-*.json"):
        items = json.loads(path.read_text(encoding="utf-8"))
        kept = [{**i, "line": new} for i in items if (new := change(i["line"])) is not None]
        if kept:
            path.write_text(json.dumps(kept), encoding="utf-8")
        else:
            path.unlink()


def drop_key(user: str, key: str) -> None:
    """Forget a key by fingerprint or comment, backups included; drop an emptied file."""
    map_key_lines(user, lambda ln: None if line_matches(ln, key) else ln)
    for path in key_files(user):
        if path.is_file() and not path.read_text(encoding="utf-8").strip():
            path.unlink()


def limit_state(user: str) -> Path:
    return STATE_DIR / f"limited-{user}.json"


def limit_key(user: str, fingerprint: str, source: str) -> str:
    """Add `from=` to an unrestricted trust line and remember the original line."""
    ipaddress.IPv4Network(source)
    state = limit_state(user)
    originals: dict[str, str] = {}
    if state.is_file():
        originals = json.loads(state.read_text(encoding="utf-8"))

    def change(line: str) -> str:
        if not line_matches(line, fingerprint) or 'from="' in line:
            return line
        separator = " " if line.startswith(("ssh-", "ecdsa-", "sk-")) else ","
        limited = f'from="{source}"{separator}{line}'
        originals[limited] = line
        return limited

    map_key_lines(user, change)
    if not originals:
        return "absent"
    state.write_text(json.dumps(originals), encoding="utf-8")
    return "changed"


def unlimit_key(user: str) -> None:
    state = limit_state(user)
    if state.is_file():
        originals = json.loads(state.read_text(encoding="utf-8"))
        map_key_lines(user, lambda ln: originals.get(ln, ln))
        state.unlink()


# ------------------------------------------------------------------ command line


def check(value: str, pattern: re.Pattern[str], what: str) -> str:
    if pattern.fullmatch(value) is None:
        raise LabError(f"недопустимое значение: {what}")
    return value


def dispatch(command: str, args: list[str]) -> str | None:
    def user() -> str:
        return check(args[0], USER_RE, "имя учётной записи")

    def fingerprint() -> str:
        return check(args[1], FINGERPRINT_RE, "отпечаток вида SHA256:…")

    match command, len(args):
        case "mark", n if n >= 2:
            names = tuple(check(a, DIRECTIVE_RE, "директива sshd") for a in args[1:])
            mark(check(args[0], TAG_RE, "метка"), names)
        case "unmark", 1:
            unmark(check(args[0], TAG_RE, "метка"))
        case "restrict-listen", 1:
            set_listen(args[0], restrict=True)
        case "restore-listen", 1:
            set_listen(args[0], restrict=False)
        case "restore-listen-all", 0:
            apply_listen(set())
        case "ssh-open-in", 1:
            return ssh_open_in(args[0])
        case "stop-extra", 1 if args[0] == "password" or args[0] in application_networks():
            return stop_extra(args[0])
        case "start-extra", 1 if args[0] == "password" or args[0] in application_networks():
            return start_extra(args[0])
        case "disable-password", 0:
            disable_password()
        case "enable-password", 0:
            enable_password()
        case "password-state", 0:
            return password_state()
        case "revoke-key", 2:
            return revoke_key(user(), fingerprint())
        case "restore-key", 2:
            return restore_key(user(), fingerprint())
        case "add-key", 1:
            add_key(user(), sys.stdin.readline().strip())
        case "drop-key", 2:
            drop_key(user(), args[1])
        case "limit-key", 3:
            return limit_key(user(), fingerprint(), args[2])
        case "unlimit-key", 1:
            unlimit_key(user())
        case _:
            raise LabError(f"неизвестная команда или число аргументов: {command}")
    return None


def main(argv: list[str]) -> int:
    if not argv:
        print("Использование: lab-config.py <команда> [аргументы]", file=sys.stderr)
        return 2
    try:
        message = dispatch(argv[0], argv[1:])
    except (LabError, OSError, ValueError, subprocess.SubprocessError) as exc:
        print(f"Ошибка: {exc}", file=sys.stderr)
        return 1
    if message:
        print(message)
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
