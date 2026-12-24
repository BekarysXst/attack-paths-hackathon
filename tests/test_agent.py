"""Unit tests for the lab node agent (lab/agent/agent.py): facts, probes, change detection."""

from __future__ import annotations

import importlib.util
import json
import os
import re
import shutil
import subprocess
import sys
import threading
from datetime import UTC, datetime, timedelta
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from types import ModuleType, SimpleNamespace
from typing import Any

import pytest

from backend.contracts import AgentNodeReport

ROOT = Path(__file__).resolve().parent.parent
AGENT_PATH = ROOT / "lab" / "agent" / "agent.py"
INVENTORY_PATH = ROOT / "config" / "inventory.yaml"


def _load_agent() -> ModuleType:
    spec = importlib.util.spec_from_file_location("lab_agent_under_test", AGENT_PATH)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


agent = _load_agent()

needs_ssh_keygen = pytest.mark.skipif(
    shutil.which("ssh-keygen") is None, reason="ssh-keygen is not installed"
)


def _keygen(path: Path, comment: str = "test@lab", passphrase: str = "", *extra: str) -> str:
    """Create a throwaway key pair in a tmp dir and return its public SHA256 fingerprint."""
    path.parent.mkdir(parents=True, exist_ok=True)
    kind = extra or ("-t", "ed25519")
    subprocess.run(
        ["ssh-keygen", "-q", *kind, "-N", passphrase, "-C", comment, "-f", str(path)],
        check=True,
        capture_output=True,
        stdin=subprocess.DEVNULL,
    )
    key_id = agent._compute_pubkey_sha256(Path(f"{path}.pub").read_text().split()[1])
    assert key_id is not None
    return str(key_id)


def _account(tmp_path: Path, user: str = "ops", uid: int = 1000, *, admin: bool = False) -> Any:
    home = tmp_path / user
    (home / ".ssh").mkdir(parents=True, exist_ok=True)
    return agent.LocalAccount(
        user=user, uid=uid, home=str(home), shell="/bin/bash", is_admin=admin or uid == 0
    )


def _fake_run(handler: Any) -> Any:
    """Build a subprocess.run replacement answering from `handler(argv) -> (rc, stdout)`."""

    def _run(argv: list[str], **_kwargs: Any) -> SimpleNamespace:
        rc, out = handler(argv)
        return SimpleNamespace(returncode=rc, stdout=out, stderr="")

    return _run


# --------------------------------------------------------------------------- 1. accounts


def test_accounts_filter_shell_uid_and_admin_groups(tmp_path: Path) -> None:
    passwd = tmp_path / "passwd"
    passwd.write_text(
        "root:x:0:0:root:/root:/bin/bash\n"
        "daemon:x:1:1::/usr/sbin:/usr/sbin/nologin\n"
        "sync:x:4:65534::/bin:/bin/sync\n"
        "sshd:x:990:65534::/run/sshd:/usr/sbin/nologin\n"
        "nobody:x:65534:65534::/nonexistent:/bin/sh\n"
        "ops:x:1000:1000::/home/ops:/bin/bash\n"
        "temp:x:1001:1001::/home/temp:\n"
        "boss:x:1002:27::/home/boss:/bin/sh\n"
        "helper:x:1003:1003::/home/helper:/bin/zsh\n"
        "blocked:x:1004:1004::/home/blocked:/bin/false\n"
        "toor:x:0:0::/root:/bin/sh\n"
        "broken-line\n",
        encoding="utf-8",
    )
    group = tmp_path / "group"
    group.write_text("root:x:0:\nsudo:x:27:helper\nops:x:1000:\n", encoding="utf-8")

    accounts = agent.read_local_accounts(passwd, group)

    assert [(a.user, a.is_admin) for a in accounts] == [
        ("root", True),
        ("ops", False),
        ("temp", False),
        ("boss", True),
        ("helper", True),
        ("toor", True),
    ]
    assert next(a for a in accounts if a.user == "temp").shell == "/bin/sh"


@pytest.mark.parametrize(
    ("status_line", "expected"),
    [
        ("ops P 2026-12-23 0 99999 7 -1\n", "enabled"),
        ("ops L 2026-12-23 0 99999 7 -1\n", "locked"),
        ("ops NP 2026-12-23 0 99999 7 -1\n", "unknown"),
        ("", "unknown"),
    ],
)
def test_password_login_state(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, status_line: str, expected: str
) -> None:
    calls: list[list[str]] = []

    def handler(argv: list[str]) -> tuple[int, str]:
        calls.append(argv)
        return (0 if status_line else 1), status_line

    monkeypatch.setattr(agent.subprocess, "run", _fake_run(handler))
    report = agent.collect_local_accounts([_account(tmp_path)])
    assert report == [
        {"user": "ops", "is_admin": False, "login_shell": True, "pwd_login": expected}
    ]
    assert calls == [["passwd", "-S", "ops"]]


def test_agent_never_opens_shadow() -> None:
    assert "/etc/shadow" not in AGENT_PATH.read_text(encoding="utf-8")


# --------------------------------------------------------------------------- 2. authorized_keys

PUB_A = "ssh-ed25519 " + "AAAAC3NzaC1lZDI1NTE5AAAAIA" + "A" * 42
PUB_B = "ssh-ed25519 " + "AAAAC3NzaC1lZDI1NTE5AAAAIB" + "A" * 42


def test_authorized_keys_paths_expand_tokens(tmp_path: Path) -> None:
    acc = _account(tmp_path)
    paths = agent.authorized_keys_paths(
        acc, [".ssh/authorized_keys", "%h/.ssh/extra", "/etc/ssh/keys/%u", "/x/100%%/%U", "none"]
    )
    assert paths == [
        f"{acc.home}/.ssh/authorized_keys",
        f"{acc.home}/.ssh/extra",
        "/etc/ssh/keys/ops",
        "/x/100%/1000",
    ]


def test_authorized_keys_for_every_account(tmp_path: Path) -> None:
    ops, temp = _account(tmp_path), _account(tmp_path, "temp", 1001, admin=True)
    Path(ops.home, ".ssh/authorized_keys").write_text(
        f'from="!172.29.0.13,172.29.0.0/24",no-pty {PUB_A} ws@lab\n'
        f"cert-authority {PUB_B} ca@lab\n"
        f'command="/bin/echo \\"hi, there\\"",restrict {PUB_B} forced@lab\n'
        "# comment\nnot a key\nssh-ed25519\nssh-ed25519 ???\n",
        encoding="utf-8",
    )
    Path(temp.home, ".ssh/authorized_keys2").write_text(f"{PUB_B} second@lab\n", encoding="utf-8")

    entries = agent.collect_authorized_keys([ops, temp], {})

    assert [(e["target_user"], e["key_comment"], e["target_is_admin"]) for e in entries] == [
        ("ops", "ws@lab", False),
        ("ops", "forced@lab", False),
        ("temp", "second@lab", True),
    ]
    assert entries[0]["from_restrictions"] == ["!172.29.0.13", "172.29.0.0/24"]
    assert entries[1]["from_restrictions"] == []
    assert entries[2]["source_path"].endswith("/temp/.ssh/authorized_keys2")


def test_authorized_keys_honour_effective_config(tmp_path: Path) -> None:
    ops = _account(tmp_path)
    Path(ops.home, ".ssh/authorized_keys").write_text(f"{PUB_A} ignored\n", encoding="utf-8")
    central = tmp_path / "central"
    central.mkdir()
    (central / "ops").write_text(f"{PUB_B} central\n", encoding="utf-8")
    entries = agent.collect_authorized_keys([ops], {"ops": [f"{central}/%u"]})
    assert [e["key_comment"] for e in entries] == ["central"]


# --------------------------------------------------------------------------- 3. key identities


@needs_ssh_keygen
def test_copied_private_key_is_reported_without_body(tmp_path: Path) -> None:
    ops = _account(tmp_path)
    source = tmp_path / "elsewhere" / "k"
    expected = _keygen(source, "carried@lab")
    copied = Path(ops.home, ".ssh", "backup-of-key")
    shutil.copy(source, copied)

    identities = agent.collect_public_key_identities(tmp_path / "no-labels", [ops])

    assert identities == [
        {
            "user": "ops",
            "key_id": expected,
            "key_comment": "carried@lab",
            "requires_admin": False,
            "origin": "ssh_dir",
        }
    ]
    body_line = copied.read_text(encoding="utf-8").splitlines()[1]
    assert body_line not in json.dumps(identities)


@needs_ssh_keygen
def test_passphrase_and_pem_keys(tmp_path: Path) -> None:
    ops = _account(tmp_path)
    ssh_dir = Path(ops.home, ".ssh")
    locked = _keygen(ssh_dir / "locked", "locked@lab", "test-only")
    # Encrypted PEM hides the public half, so the neighbouring .pub is the only source.
    pem = _keygen(ssh_dir / "pem", "pem@lab", "test-only", "-t", "rsa", "-b", "2048", "-m", "PEM")
    found = {i["key_id"] for i in agent.collect_public_key_identities(tmp_path / "none", [ops])}
    assert found == {locked, pem}


@needs_ssh_keygen
def test_lone_pub_is_not_possession(tmp_path: Path) -> None:
    ops = _account(tmp_path)
    key = Path(ops.home, ".ssh", "id_ed25519")
    _keygen(key)
    key.unlink()
    Path(ops.home, ".ssh", "known_hosts").write_text("host ssh-ed25519 AAAA\n", encoding="utf-8")
    assert agent.collect_public_key_identities(tmp_path / "none", [ops]) == []


@needs_ssh_keygen
def test_identities_deduplicate_and_prefer_non_admin(tmp_path: Path) -> None:
    root, ops = _account(tmp_path, "root", 0), _account(tmp_path)
    shared = Path(root.home, ".ssh", "shared")
    shared_id = _keygen(shared)
    only_root = _keygen(Path(root.home, ".ssh", "own"))
    shutil.copy(shared, Path(ops.home, ".ssh", "copy"))
    labels = tmp_path / "labels"
    labels.mkdir()
    shutil.copy(f"{shared}.pub", labels / "ws.pub")

    identities = agent.collect_public_key_identities(labels, [root, ops])

    by_id = {i["key_id"]: i for i in identities}
    assert len(identities) == 2
    assert by_id[shared_id]["requires_admin"] is False
    assert by_id[shared_id]["origin"] == "lab_label"
    assert by_id[only_root]["requires_admin"] is True
    assert by_id[only_root]["user"] == "root"


# --------------------------------------------------------------------------- 4. sshd


@pytest.mark.parametrize(
    ("port", "proc", "ssh_ports", "expected"),
    [
        (2222, "sshd", (), "ssh"),
        (8000, "sshd", (), "ssh"),
        (8080, "python3", (), "http"),
        (2222, None, (2222,), "ssh"),
        (22, None, (), "ssh"),
        (22, "ncat", (), "ncat"),
        (9999, None, (), "tcp-9999"),
    ],
)
def test_service_name_prefers_process(
    port: int, proc: str | None, ssh_ports: tuple[int, ...], expected: str
) -> None:
    assert agent._infer_service_name(port, proc, frozenset(ssh_ports)) == expected


def _sshd_t(**overrides: str) -> str:
    values = {
        "port": "22",
        "permitrootlogin": "without-password",
        "pubkeyauthentication": "yes",
        "passwordauthentication": "no",
        "kbdinteractiveauthentication": "no",
        "usepam": "yes",
        "authorizedkeysfile": ".ssh/authorized_keys .ssh/authorized_keys2",
    } | overrides
    return "".join(f"{k} {v}\n" for k, v in values.items())


def _patch_sshd(
    monkeypatch: pytest.MonkeyPatch, handler: Any, titles: list[str], has_match: bool = False
) -> None:
    monkeypatch.setattr(agent.subprocess, "run", _fake_run(handler))
    monkeypatch.setattr(agent, "_sshd_processes", lambda: [(0, title) for title in titles])
    monkeypatch.setattr(agent, "_config_has_match", lambda _path: has_match)


LISTENER = "sshd: /usr/sbin/sshd [listener] 0 of 10-100 startups"


def test_sshd_config_failure_is_unknown(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    _patch_sshd(monkeypatch, lambda _a: (255, ""), [LISTENER])
    state = agent.query_sshd([_account(tmp_path)], [])
    report = agent.sshd_report(state, [("0.0.0.0", 2222, "ssh")])
    assert report == {
        "running": True,
        "ports": [2222],
        "config_known": False,
        "password_authentication": None,
        "permit_root_login": None,
        "pubkey_authentication": None,
    }


def test_sshd_ports_follow_listeners_until_reload(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    _patch_sshd(monkeypatch, lambda _a: (0, _sshd_t(port="2222")), [LISTENER])
    state = agent.query_sshd([_account(tmp_path)], [])
    live = agent.sshd_report(state, [("0.0.0.0", 22, "ssh"), ("::", 22, "ssh")])
    assert live["ports"] == [22]
    assert live["config_known"] is True
    assert live["permit_root_login"] == "prohibit-password"
    assert agent.sshd_report(state, [])["ports"] == [2222]


def test_match_block_reports_permissive_value(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    seen: list[str] = []

    def handler(argv: list[str]) -> tuple[int, str]:
        if "-C" not in argv:
            return 0, _sshd_t()
        spec = argv[argv.index("-C") + 1]
        seen.append(spec)
        if spec.startswith("user=temp,"):
            return 0, _sshd_t(passwordauthentication="yes", authorizedkeysfile="/keys/%u")
        return 0, _sshd_t(permitrootlogin="no")

    _patch_sshd(monkeypatch, handler, [LISTENER], has_match=True)
    accounts = [_account(tmp_path, "root", 0), _account(tmp_path, "temp", 1001)]
    state = agent.query_sshd(accounts, [("172.29.0.11", "172.29.0.14")])
    report = agent.sshd_report(state, [("0.0.0.0", 22, "ssh")])

    assert report["password_authentication"] is True
    assert report["permit_root_login"] == "no"
    assert state.key_patterns["temp"] == ["/keys/%u"]
    assert state.key_patterns["root"] == [".ssh/authorized_keys", ".ssh/authorized_keys2"]
    assert all("addr=172.29.0.11" in s and "laddr=172.29.0.14" in s for s in seen)


def test_keyboard_interactive_counts_as_password_login(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    _patch_sshd(
        monkeypatch, lambda _a: (0, _sshd_t(kbdinteractiveauthentication="yes")), [LISTENER]
    )
    state = agent.query_sshd([_account(tmp_path)], [])
    assert state.password_authentication is True


def test_second_daemon_options_are_merged(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    def handler(argv: list[str]) -> tuple[int, str]:
        if "-p" in argv:
            assert argv[2:] == ["-p", "2222", "-o", "PasswordAuthentication=yes"]
            return 0, _sshd_t(port="2222", passwordauthentication="yes")
        return 0, _sshd_t()

    second = "sshd: /usr/sbin/sshd -p 2222 -o PasswordAuthentication yes [listener] 0 of 10-100"
    _patch_sshd(monkeypatch, handler, [LISTENER, second])
    state = agent.query_sshd([_account(tmp_path)], [])
    assert state.config_ports == [22, 2222]
    assert state.password_authentication is True


def test_config_has_match_follows_include(tmp_path: Path) -> None:
    main = tmp_path / "sshd_config"
    (tmp_path / "d").mkdir()
    main.write_text(f"Include {tmp_path}/d/*.conf\n#Match User x\n", encoding="utf-8")
    assert agent._config_has_match(str(main)) is False
    (tmp_path / "d" / "1.conf").write_text("  match User temp\n", encoding="utf-8")
    assert agent._config_has_match(str(main)) is True


def test_ss_listeners_report_moved_ssh(monkeypatch: pytest.MonkeyPatch) -> None:
    out = (
        "State  Recv-Q Send-Q Local Address:Port Peer Address:Port Process\n"
        'LISTEN 0 128 0.0.0.0:2222 0.0.0.0:* users:(("sshd",pid=9,fd=3))\n'
        'LISTEN 0 128 172.29.0.14:2022 0.0.0.0:* users:(("sshd",pid=10,fd=3))\n'
        'LISTEN 0 5 0.0.0.0:8000 0.0.0.0:* users:(("python3",pid=7,fd=3))\n'
    )
    monkeypatch.setattr(agent.subprocess, "run", _fake_run(lambda _a: (0, out)))
    assert agent._parse_ss_listeners() == [
        ("0.0.0.0", 2222, "ssh"),
        ("172.29.0.14", 2022, "ssh"),
        ("0.0.0.0", 8000, "http"),
    ]


# --------------------------------------------------------------------------- 5. probes


def _inventory() -> dict[str, Any]:
    return dict(agent._load_inventory(INVENTORY_PATH))


def test_probe_plan_adds_targets_and_ignores_unknown() -> None:
    inventory = _inventory()
    nets, _ = agent._extract_networks(inventory)
    targets = agent.normalize_probe_targets(
        [
            {"node_id": "app", "port": 2222, "service": "ssh"},
            {"node_id": "app", "port": 8000, "service": "ssh"},
            {"node_id": "ghost", "port": 22, "service": "ssh"},
            {"node_id": "ws", "port": 2222, "service": "ssh"},
            {"node_id": "bak", "port": 99999, "service": "ssh"},
            {"node_id": "bak", "port": "x"},
            "junk",
        ],
        inventory,
        "ws",
    )
    assert targets == [("app", 2222, "ssh"), ("app", 8000, "ssh")]
    plan = agent.build_probe_plan("ws", inventory, nets, [], targets)
    assert ("user", "app", "172.29.0.14", 2222, "ssh") in plan
    assert ("user", "app", "172.29.0.14", 8000, "ssh") in plan
    assert ("user", "app", "172.29.0.14", 8000, "http") not in plan
    assert ("user", "bak", "172.29.0.15", 22, "ssh") in plan
    assert not any(node == "db" for _, node, *_ in plan)


def test_probe_targets_are_capped() -> None:
    raw = [{"node_id": "app", "port": 1000 + i, "service": "x"} for i in range(200)]
    assert len(agent.normalize_probe_targets(raw, _inventory(), "ws")) == 64


def test_probe_plan_uses_new_interface() -> None:
    """`docker network connect core lab-dev` must show up as reachability from dev."""
    inventory = _inventory()
    nets, _ = agent._extract_networks(inventory)
    local = [("eth2", agent.ipaddress.IPv4Address("172.30.0.77"))]
    plan = agent.build_probe_plan("dev", inventory, nets, local, [])
    assert ("core", "db", "172.30.0.16", 22, "ssh") in plan


@pytest.mark.parametrize(
    ("body", "targets", "report_now"),
    [
        (b'{"accepted": true}', None, False),
        (b"not json", None, False),
        (b"[]", None, False),
        (
            b'{"probe_targets": [{"node_id": "app", "port": 22}], "report_now": true}',
            [{"node_id": "app", "port": 22}],
            True,
        ),
        (b'{"probe_targets": "x", "report_now": "yes"}', None, False),
    ],
)
def test_ack_parsing_tolerates_old_backend(
    body: bytes, targets: list[Any] | None, report_now: bool
) -> None:
    ack = agent.parse_ack(body)
    assert ack.probe_targets == targets
    assert ack.report_now is report_now


# --------------------------------------------------------------------------- 6. loop & detection


class FakeWorld:
    """Virtual clock plus scripted acknowledgements for the agent loop."""

    def __init__(self, acks: list[Any], horizon: float) -> None:
        self.now = 0.0
        self.acks = acks
        self.horizon = horizon
        self.sent_at: list[float] = []
        self.sent_targets: list[list[Any]] = []
        self.change_at: float | None = None

    def runner(self, **kwargs: Any) -> Any:
        return agent.AgentRunner(
            collect=self.collect,
            send=self.send,
            signature=lambda: self.change_at is not None and self.now >= self.change_at,
            interval_sec=10.0,
            clock=lambda: self.now,
            sleep=self.sleep,
            should_stop=lambda: self.now >= self.horizon,
            **kwargs,
        )

    def sleep(self, seconds: float) -> None:
        assert seconds > 0
        self.now += seconds

    def collect(self, targets: list[Any]) -> tuple[dict[str, Any], set[Any]]:
        self.sent_targets.append(list(targets))
        self.now += 0.1
        return {"node_id": "ws"}, set(targets)

    def send(self, _report: dict[str, Any]) -> Any:
        self.sent_at.append(self.now)
        return self.acks.pop(0) if self.acks else agent.Ack()


def test_heartbeat_every_interval() -> None:
    world = FakeWorld([], 35)
    world.runner().run()
    assert world.sent_at == pytest.approx([0.1, 10.1, 20.1, 30.1])


def test_local_change_is_sent_within_two_seconds() -> None:
    world = FakeWorld([], 14)
    world.change_at = 4.5
    world.runner().run()
    assert len(world.sent_at) == 2 or world.sent_at[2] >= 14
    assert 4.5 <= world.sent_at[1] <= 6.5


def test_change_during_collection_is_not_lost() -> None:
    world = FakeWorld([], 5)
    world.change_at = 0.05
    world.runner().run()
    assert 1.0 <= world.sent_at[1] <= 2.5


def test_report_now_is_limited_to_once_per_second() -> None:
    world = FakeWorld([agent.Ack(report_now=True) for _ in range(50)], 5.05)
    world.runner().run()
    gaps = [b - a for a, b in zip(world.sent_at, world.sent_at[1:], strict=False)]
    assert 5 <= len(world.sent_at) <= 6
    assert min(gaps) >= 0.999


def test_unprobed_target_triggers_one_extra_report() -> None:
    new = [("app", 2222, "ssh")]
    world = FakeWorld([agent.Ack(probe_targets=new) for _ in range(10)], 9)
    world.runner().run()
    assert world.sent_targets == [[], new]
    assert world.sent_at[1] <= 1.2


def test_failed_send_is_retried_before_next_heartbeat() -> None:
    world = FakeWorld([None], 9)
    world.runner().run()
    assert len(world.sent_at) == 2
    assert 1.0 <= world.sent_at[1] - world.sent_at[0] <= 4.0


def test_targets_survive_old_backend_ack() -> None:
    new = [("app", 2222, "ssh")]
    world = FakeWorld([agent.Ack(probe_targets=new), agent.Ack(probe_targets=None)], 12)
    world.runner().run()
    assert world.sent_targets[-1] == new


def test_signature_notices_jury_edits(tmp_path: Path) -> None:
    ops = _account(tmp_path)
    keys = Path(ops.home, ".ssh", "authorized_keys")
    keys.write_text("one\n", encoding="utf-8")
    watched = agent.WatchSet(files=(str(keys), str(tmp_path / "absent")), dirs=(str(keys.parent),))
    seen = {agent.state_signature(watched)}
    assert agent.state_signature(watched) in seen
    keys.write_text("one\ntwo\n", encoding="utf-8")
    seen.add(agent.state_signature(watched))
    (keys.parent / "copied").write_text("x", encoding="utf-8")
    seen.add(agent.state_signature(watched))
    (tmp_path / "absent").write_text("x", encoding="utf-8")
    seen.add(agent.state_signature(watched))
    assert len(seen) == 4


# --------------------------------------------------------------------------- 7. report & transport


@pytest.fixture
def report_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    passwd = tmp_path / "passwd"
    home = tmp_path / "ops"
    (home / ".ssh").mkdir(parents=True)
    passwd.write_text(f"ops:x:1000:1000::{home}:/bin/bash\n", encoding="utf-8")
    (tmp_path / "group").write_text("ops:x:1000:\n", encoding="utf-8")
    monkeypatch.setattr(agent, "PASSWD_PATH", passwd)
    monkeypatch.setattr(agent, "GROUP_PATH", tmp_path / "group")
    monkeypatch.setenv("NODE_ID", "ws")
    monkeypatch.setenv("AGENT_ID", "agent-ws")
    return tmp_path


def test_report_matches_contract_and_is_stamped_at_start(
    report_env: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    probed_at: list[datetime] = []

    def slow_probe(*_args: Any) -> bool:
        probed_at.append(datetime.now(UTC))
        threading.Event().wait(0.05)
        return False

    monkeypatch.setattr(agent, "_probe_tcp", slow_probe)
    collector = agent.NodeCollector(INVENTORY_PATH, report_env / "labels")
    before = datetime.now(UTC) - timedelta(seconds=1)
    report, probed = collector.collect([("app", 2222, "ssh")])

    parsed = AgentNodeReport.model_validate(report)
    assert before <= parsed.reported_at <= min(probed_at)
    assert [a.user for a in parsed.local_accounts] == ["ops"]
    assert ("app", 2222, "ssh") in probed
    assert any(p.port == 2222 and p.target_node == "app" for p in parsed.peer_reachability)


def test_post_sends_token_and_reads_ack() -> None:
    received: dict[str, str] = {}

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self) -> None:
            received.update({k.lower(): v for k, v in self.headers.items()})
            self.rfile.read(int(self.headers["Content-Length"]))
            body = json.dumps({"accepted": True, "report_now": True}).encode()
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *_args: Any) -> None:
            return

    server = HTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        url = f"http://127.0.0.1:{server.server_port}"
        report = {"node_id": "ws", "listening_services": [], "peer_reachability": []}
        ack = agent.post_report(url, "agent-ws", "test-token", report)
    finally:
        server.shutdown()
        server.server_close()
    assert ack is not None and ack.report_now is True
    assert received["x-agent-token"] == "test-token"
    assert received["x-agent-id"] == "agent-ws"


def test_post_failure_returns_none() -> None:
    report = {"node_id": "ws", "listening_services": [], "peer_reachability": []}
    assert agent.post_report("http://127.0.0.1:9", "agent-ws", "", report) is None


# --------------------------------------------------------------------------- 8. shell scripts


def _bash_scripts() -> list[Path]:
    return sorted([*ROOT.glob("scripts/*.sh"), *ROOT.glob("lab/**/*.sh")])


@pytest.mark.parametrize("script", _bash_scripts(), ids=lambda p: str(p.relative_to(ROOT)))
def test_shell_scripts_parse_and_use_lf(script: Path) -> None:
    assert b"\r" not in script.read_bytes()
    subprocess.run(["bash", "-n", str(script)], check=True)


def _init_env(target: Path) -> dict[str, str]:
    subprocess.run(
        ["bash", str(ROOT / "scripts/init_env.sh")],
        check=True,
        capture_output=True,
        env={**os.environ, "ENV_FILE": str(target), "LAB_KEYS_DIR": str(target.parent / "keys")},
    )
    lines = target.read_text(encoding="utf-8").splitlines()
    return dict(line.split("=", 1) for line in lines if line and not line.startswith("#"))


def test_init_env_creates_and_only_completes(tmp_path: Path) -> None:
    env_file = tmp_path / ".env"
    first = _init_env(env_file)
    tokens = [first[f"AGENT_TOKEN_{n}"] for n in ("WS", "WEB", "DEV", "APP", "BAK", "DB")]
    assert len(set(tokens)) == 6
    assert all(re.fullmatch(r"[0-9a-f]{48}", t) for t in tokens)
    assert re.fullmatch(r"\d{6}", first["OPERATOR_CODE"])
    assert env_file.stat().st_mode & 0o777 == 0o600
    assert _init_env(env_file) == first

    env_file.write_text("CUSTOM=1\nOPERATOR_CODE=keep-me\nAGENT_TOKEN_WS=", encoding="utf-8")
    second = _init_env(env_file)
    assert second["CUSTOM"] == "1"
    assert second["OPERATOR_CODE"] == "keep-me"
    assert re.fullmatch(r"[0-9a-f]{48}", second["AGENT_TOKEN_WS"])
    assert len(second) == 11


@pytest.fixture
def stub_docker(tmp_path: Path) -> tuple[Path, dict[str, str], Path]:
    """Copy of the scripts plus a fake `docker` that only records its arguments."""
    project = tmp_path / "project"
    shutil.copytree(ROOT / "scripts", project / "scripts")
    log = tmp_path / "docker.log"
    log.touch()
    fake = tmp_path / "bin" / "docker"
    fake.parent.mkdir()
    fake.write_text(f'#!/bin/sh\necho "$*" >> "{log}"\n', encoding="utf-8")
    fake.chmod(0o755)
    return project, {**os.environ, "PATH": f"{fake.parent}:{os.environ['PATH']}"}, log


def test_up_builds_shared_image_once(stub_docker: tuple[Path, dict[str, str], Path]) -> None:
    project, env, log = stub_docker
    out = subprocess.run(
        ["bash", "scripts/up.sh"], cwd=project, env=env, check=True, capture_output=True, text=True
    ).stdout
    calls = log.read_text(encoding="utf-8").splitlines()
    assert calls[:2] == ["compose version", "info"], "a missing Docker is reported first"
    assert calls[2:4] == ["compose build lab-ws backend frontend", "compose up -d"]
    secrets = (project / ".env").read_text(encoding="utf-8")
    assert "http://localhost:5173" in out
    assert re.search(r"Код оператора: \d{6}\n", out)
    assert not any(line.split("=")[1] in out for line in secrets.splitlines() if "TOKEN" in line)


@pytest.mark.parametrize("reset_all", ["0", "1"])
def test_reset_touches_only_what_is_needed(
    stub_docker: tuple[Path, dict[str, str], Path], reset_all: str
) -> None:
    project, env, log = stub_docker
    subprocess.run(
        ["bash", "scripts/reset_lab.sh"],
        cwd=project,
        env={**env, "RESET_ALL": reset_all},
        check=True,
        capture_output=True,
    )
    compose = [c for c in log.read_text(encoding="utf-8").splitlines() if c.startswith("compose")]
    if reset_all == "1":
        assert compose == ["compose down -v --remove-orphans -t 2", "compose up -d"]
    else:
        assert compose == [
            "compose up -d --no-deps --force-recreate -V -t 2 "
            "lab-ws lab-web lab-dev lab-app lab-bak lab-db",
            "compose up -d --no-deps backend frontend",
        ]


def test_moved_ssh_on_mgmt_address_keeps_isolation(monkeypatch: pytest.MonkeyPatch) -> None:
    """After M-01 sshd binds mgmt explicitly: moving it to 2222 is not an isolation breach."""
    monkeypatch.setattr(
        agent.subprocess, "run", lambda *_a, **_k: SimpleNamespace(returncode=1, stdout="")
    )
    mgmt = agent.ipaddress.IPv4Network("172.28.0.0/24")

    def verdict(listener: tuple[str, int, str]) -> bool:
        ok, _note = agent.check_mgmt_isolation("app", [], {}, mgmt, {}, [listener])
        return bool(ok)

    assert verdict(("172.28.0.14", 2222, "ssh"))
    assert not verdict(("172.28.0.14", 9999, "http"))


def test_edited_sshd_config_without_reload_is_reported_as_unknown(tmp_path: Path) -> None:
    """`sshd -T` reads files, so an edit the daemon has not loaded must not look effective."""
    config, pid = tmp_path / "sshd_config", tmp_path / "sshd.pid"
    config.write_text("PasswordAuthentication no\n")
    pid.write_text("1\n")
    now = datetime.now(UTC).timestamp()

    def pending(config_age: float, pid_age: float) -> bool:
        os.utime(config, (now - config_age, now - config_age))
        os.utime(pid, (now - pid_age, now - pid_age))
        return bool(agent._reload_pending([str(config)], [str(pid)]))

    assert pending(config_age=10, pid_age=60)
    assert not pending(config_age=60, pid_age=10)
    assert not pending(config_age=1, pid_age=60)  # a script is about to reload the daemon
    assert not agent._reload_pending([str(config)], [str(tmp_path / "absent.pid")])
