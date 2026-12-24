"""Defects of the node agent found by comparing its report with real ssh logins."""

from __future__ import annotations

import base64
import io
import json
import os
import shutil
import subprocess
import time
import urllib.error
from dataclasses import replace
from email.message import Message
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from test_agent import (
    LISTENER,
    _account,
    _fake_run,
    _inventory,
    _keygen,
    _patch_sshd,
    _sshd_t,
    agent,
    needs_ssh_keygen,
)

from backend.api import ApiSettings

LISTEN = 'LISTEN 0 128 0.0.0.0:{port} 0.0.0.0:* users:(("{name}",pid=7,fd=3))\n'


def _trusts(tmp_path: Path, text: str) -> list[dict[str, Any]]:
    account = _account(tmp_path)
    (Path(account.home) / ".ssh" / "authorized_keys").write_text(text, encoding="utf-8")
    entries: list[dict[str, Any]] = agent.collect_authorized_keys([account], {})
    return entries


def _public_line(comment: str = "x") -> str:
    blob = b"\0\0\0\x0bssh-ed25519\0\0\0 " + os.urandom(32)
    return f"ssh-ed25519 {base64.b64encode(blob).decode()} {comment}"


# --------------------------------------------------------------- copied private keys


def _found_keys(tmp_path: Path, account: Any, labels: Path | None = None) -> dict[str, Any]:
    items = agent.collect_public_key_identities(labels or tmp_path / "none", [account])
    return {item["key_id"]: item for item in items}


def test_a_peer_is_probed_at_the_address_it_reported() -> None:
    inventory = _inventory()
    nets, _ = agent._extract_networks(inventory)
    raw = [
        {"node_id": "db", "port": 22, "service": "ssh", "addresses": {"user": "172.29.0.2"}},
        {"node_id": "bak", "port": 22, "service": "ssh", "addresses": {"user": "8.8.8.8", "x": 1}},
    ]
    targets = agent.normalize_probe_targets(raw, inventory, "ws")
    merged = agent.with_reported_addresses(inventory, raw)
    plan = agent.build_probe_plan("ws", merged, nets, [], targets)
    assert ("user", "db", "172.29.0.2", 22, "ssh") in plan
    assert "8.8.8.8" not in {ip for _, _, ip, _, _ in plan}, "probes never leave the lab"
    before = agent.build_probe_plan("ws", inventory, nets, [], targets)
    assert not [p for p in before if p[1] == "db"], "the inventory has no such address"


@needs_ssh_keygen
def test_key_in_a_subdirectory_is_noticed(tmp_path: Path) -> None:
    account = _account(tmp_path)
    near = _keygen(Path(account.home) / ".ssh/keys/old/key")
    _keygen(Path(account.home) / ".ssh/1/2/3/4/5/key")
    assert list(_found_keys(tmp_path, account)) == [near], "depth is limited"


@needs_ssh_keygen
@pytest.mark.parametrize("place", ["key", "keys/key"])
def test_search_stays_inside_the_ssh_directory(tmp_path: Path, place: str) -> None:
    """The border is set by SPEC 2.1: only ~/.ssh of the node accounts is examined."""
    account = _account(tmp_path)
    _keygen(Path(account.home) / place)
    assert _found_keys(tmp_path, account) == {}


@needs_ssh_keygen
def test_links_do_not_lead_out_of_the_home(tmp_path: Path) -> None:
    account = _account(tmp_path)
    ssh_dir = Path(account.home) / ".ssh"
    _keygen(tmp_path / "outside" / "key")
    (ssh_dir / "file").symlink_to(tmp_path / "outside" / "key")
    (ssh_dir / "dir").symlink_to(tmp_path / "outside")
    (ssh_dir / "loop").symlink_to(ssh_dir)
    inside = _keygen(Path(account.home) / "real")
    (ssh_dir / "link").symlink_to(Path(account.home) / "real")
    assert list(_found_keys(tmp_path, account)) == [inside]


@needs_ssh_keygen
def test_new_key_in_a_subdirectory_changes_the_signature(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    account = _account(tmp_path)
    nested = Path(account.home) / ".ssh" / "keys"
    nested.mkdir()
    monkeypatch.setattr(agent, "read_local_accounts", lambda: [account])
    collector = agent.NodeCollector(tmp_path / "none.yaml", tmp_path / "labels")
    before = collector.signature()
    (nested / "copied").write_text("x", encoding="utf-8")
    assert collector.signature() != before


@needs_ssh_keygen
@pytest.mark.parametrize("extra", [(), ("-t", "rsa", "-b", "2048", "-m", "PEM")])
def test_stale_pub_does_not_hide_the_real_key(tmp_path: Path, extra: tuple[str, ...]) -> None:
    account = _account(tmp_path)
    key = Path(account.home) / ".ssh" / "id_ed25519"
    _keygen(key)
    real = _keygen(tmp_path / "other", "real@lab", "", *extra)
    shutil.copyfile(tmp_path / "other", key)  # the old id_ed25519.pub stays
    key.chmod(0o644)
    assert list(_found_keys(tmp_path, account)) == [real]


@needs_ssh_keygen
def test_encrypted_pem_rests_on_the_pub_file_and_says_so(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    account = _account(tmp_path)
    rsa = ("-t", "rsa", "-b", "2048", "-m", "PEM")
    key_id = _keygen(Path(account.home) / ".ssh" / "pem", "pem@lab", "test-only", *rsa)
    agent._last_notes.clear()
    with caplog.at_level("INFO"):
        assert list(_found_keys(tmp_path, account)) == [key_id]
    assert "encrypted" in caplog.text


@needs_ssh_keygen
def test_label_without_a_private_key_is_not_possession(tmp_path: Path) -> None:
    account = _account(tmp_path)
    labels = tmp_path / "labels"
    own = _keygen(tmp_path / "own", "own@lab")
    labels.mkdir()
    shutil.copyfile(tmp_path / "own.pub", labels / "ws.pub")
    assert _found_keys(tmp_path, account, labels) == {}

    shutil.copyfile(tmp_path / "own", Path(account.home) / ".ssh" / "id_ed25519")
    brought = _keygen(Path(account.home) / ".ssh" / "from-dev")
    origins = {k: v["origin"] for k, v in _found_keys(tmp_path, account, labels).items()}
    assert origins == {own: "lab_label", brought: "ssh_dir"}


@needs_ssh_keygen
def test_key_after_many_others_is_reported(tmp_path: Path) -> None:
    account = _account(tmp_path)
    ssh_dir = Path(account.home) / ".ssh"
    _keygen(tmp_path / "filler")
    for number in range(70):
        shutil.copyfile(tmp_path / "filler", ssh_dir / f"a{number:03}")
    last = _keygen(ssh_dir / "zz")
    assert last in _found_keys(tmp_path, account)


# --------------------------------------------------------------- accounts


def test_system_uid_with_login_shell_is_an_account(tmp_path: Path) -> None:
    passwd = tmp_path / "passwd"
    passwd.write_text(
        "svc:x:998:998::/home/svc:/bin/bash\nweb:x:33:33::/var/www:/usr/sbin/nologin\n"
        "nobody:x:65534:65534::/:/bin/sh\nodd:x:²:1::/home/odd:/bin/bash\n",
        encoding="utf-8",
    )
    group = tmp_path / "group"
    group.write_text("", encoding="utf-8")
    assert [a.user for a in agent.read_local_accounts(passwd, group)] == ["svc"]


# --------------------------------------------------------------- trusted keys


@pytest.mark.parametrize(
    ("value", "trusted"),
    [
        ("20200101", False),
        ("202001011200Z", False),
        ("20990101", True),
        ("20990101120000Z", True),
        ("someday", True),  # not readable: a spare path is better than a hidden one
    ],
)
def test_expired_key_is_not_trusted(tmp_path: Path, value: str, trusted: bool) -> None:
    found = _trusts(tmp_path, f'no-pty,expiry-time="{value}" {_public_line()}\n')
    assert bool(found) is trusted


def test_line_with_unknown_option_stays_in_the_report(tmp_path: Path) -> None:
    """sshd refuses such a line, but a newer sshd may know the option: keep the spare path."""
    assert len(_trusts(tmp_path, f"foo-bar {_public_line()}\n")) == 1


def test_secret_like_comment_hides_only_the_comment(tmp_path: Path) -> None:
    found = _trusts(tmp_path, _public_line("note$6$x") + "\n")
    assert [e["key_comment"] for e in found] == ["[redacted]"]


def test_repeated_line_is_one_entry(tmp_path: Path) -> None:
    line = _public_line()
    assert len(_trusts(tmp_path, f"{line}\n{line}\n")) == 1


def test_awkward_authorized_keys_lines(tmp_path: Path) -> None:
    """Forms that sshd accepts (checked by real logins) and the agent must keep accepting."""
    lines = [
        _public_line("win") + "\r",
        "\t " + _public_line("indented"),
        'command="echo \\"a b\\" ssh-rsa",no-pty ' + _public_line("quoted"),
        'FROM="10.0.0.1" ' + _public_line("upper"),
        "# " + _public_line("comment"),
        _public_line("last"),
    ]
    found = _trusts(tmp_path, "\n".join(lines))
    assert [e["key_comment"] for e in found] == ["win", "indented", "quoted", "upper", "last"]
    assert found[3]["from_restrictions"] == ["10.0.0.1"]


def test_report_with_thousands_of_keys_fits_the_server_limit(tmp_path: Path) -> None:
    entries = _trusts(tmp_path, "\n".join(_public_line(f"user{i}@corp") for i in range(3000)))
    size = len(json.dumps(entries, ensure_ascii=False).encode("utf-8"))
    assert size < ApiSettings().max_report_bytes


# --------------------------------------------------------------- services and sshd


def test_cyrillic_process_name_does_not_break_the_report(monkeypatch: pytest.MonkeyPatch) -> None:
    # The kernel cuts a process name at 15 bytes, here in the middle of a letter.
    raw = LISTEN.format(port=7777, name="@").encode().replace(b"@", "базаданных".encode()[:15])
    real_run = subprocess.run

    def run(_argv: list[str], **kwargs: Any) -> Any:
        code = f"import sys; sys.stdout.buffer.write({raw!r})"
        return real_run([agent.sys.executable, "-c", code], **kwargs)

    monkeypatch.setattr(agent.subprocess, "run", run)
    assert agent._parse_ss_listeners() == [("0.0.0.0", 7777, "базадан")]


def test_ssh_client_port_forward_is_not_an_ssh_server(monkeypatch: pytest.MonkeyPatch) -> None:
    out = LISTEN.format(port=2222, name="ssh")
    monkeypatch.setattr(agent.subprocess, "run", _fake_run(lambda _argv: (0, out)))
    assert agent._parse_ss_listeners()[0][2] == "ssh-forward"


@pytest.mark.parametrize(
    ("title", "options"),
    [
        ("-f /etc/ssh/alt.conf -p 2222", ("-f", "/etc/ssh/alt.conf", "-p", "2222")),
        ("-e -o PasswordAuthentication=yes", ("-o", "PasswordAuthentication=yes")),
        ("-p2222", ("-p", "2222")),
        ("-oPasswordAuthentication=yes", ("-o", "PasswordAuthentication=yes")),
        ("-f/etc/ssh/alt.conf", ("-f", "/etc/ssh/alt.conf")),
        ("-eDp2222 -h/key -E /log", ("-p", "2222")),
        ("-oPasswordAuthentication yes", ("-o", "PasswordAuthentication=yes")),
    ],
)
def test_daemon_options_in_both_spellings(title: str, options: tuple[str, ...]) -> None:
    line = f"sshd: /usr/sbin/sshd {title} [listener] 0 of 10-100 startups"
    assert agent._daemon_options(line) == options


def test_loopback_and_foreign_listeners_stay_out(monkeypatch: pytest.MonkeyPatch) -> None:
    out = LISTEN.format(port=7001, name="a") + LISTEN.format(port=7002, name="b").replace(
        "0.0.0.0:7002", "127.0.0.5:7002"
    )
    monkeypatch.setattr(agent.subprocess, "run", _fake_run(lambda _argv: (0, out)))
    net = agent.ipaddress.IPv4Network
    local = [("eth0", agent.ipaddress.IPv4Address("172.29.0.13"))]
    services, _ = agent.collect_listening_services(
        local, {"user": net("172.29.0.0/24")}, net("172.28.0.0/24")
    )
    assert [s["port"] for s in services] == [7001]


@needs_ssh_keygen
def test_report_and_log_have_no_key_body(tmp_path: Path, caplog: pytest.LogCaptureFixture) -> None:
    account = _account(tmp_path)
    key = Path(account.home) / ".ssh" / "id"
    _keygen(key)
    (Path(account.home) / ".ssh" / "broken").write_text(
        "-----BEGIN OPENSSH PRIVATE KEY-----\nQ0FOQVJZ\n", encoding="utf-8"
    )
    with caplog.at_level("INFO"):
        found = agent.collect_public_key_identities(tmp_path / "none", [account])
    text = json.dumps(found) + caplog.text
    body = "".join(key.read_text(encoding="utf-8").splitlines()[1:-1])
    assert len(found) == 1 and "Q0FOQVJZ" not in text
    assert not any(body[i : i + 24] in text for i in range(0, len(body) - 24, 8))


def test_signature_failure_does_not_stop_the_agent() -> None:
    sent: list[int] = []
    state = SimpleNamespace(calls=0)

    def signature() -> int:
        state.calls += 1
        if state.calls == 1:
            raise ValueError("bad passwd line")
        return 0

    def send(_report: dict[str, Any]) -> Any:
        sent.append(1)
        return agent.Ack()

    agent.AgentRunner(
        collect=lambda _targets: ({}, set()),
        send=send,
        signature=signature,
        interval_sec=0.01,
        should_stop=lambda: bool(sent) or state.calls > 50,
        sleep=lambda _sec: None,
    ).run()
    assert sent


# --------------------------------------------------------------- who sshd lets in


def _refused(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    *lines: str,
    pending: bool = False,
    peers: tuple[str, ...] = ("172.29.0.11", "172.29.0.13"),
) -> bool:
    out = _sshd_t() + "".join(f"{line}\n" for line in lines)
    _patch_sshd(monkeypatch, lambda _argv: (0, out), [LISTENER])
    monkeypatch.setattr(
        agent, "_reload_pending", lambda *_a, strict=False, **_k: pending and strict
    )
    account = agent.LocalAccount("ops", 1000, "/home/ops", "/bin/bash", False, frozenset({"ops"}))
    state = agent.query_sshd([account], [(peer, "172.29.0.14") for peer in peers])
    return "ops" in state.refused_users


@pytest.mark.parametrize(
    ("lines", "refused"),
    [
        ((), False),
        (("allowusers root",), True),
        (("allowusers root", "allowusers op?"), False),
        (("allowusers ops@10.0.0.0/8",), True),
        (("allowusers ops@172.29.0.11",), False),  # one of the peers is enough
        (("allowusers ops@172.29.0.0/24",), False),
        (("allowusers ops@office.example",), False),  # depends on DNS
        (("allowusers !root",), False),
        (("denyusers o*",), True),
        (("denyusers ops@172.29.0.11",), False),
        (("denyusers ops@office.example",), False),
        (("allowgroups sudo",), True),
        (("allowgroups sudo", "allowgroups op*"), False),
        (("denygroups ops",), True),
        (("allowusers ops", "denygroups ops"), True),
    ],
)
def test_allow_and_deny_lists(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, lines: tuple[str, ...], refused: bool
) -> None:
    assert _refused(monkeypatch, tmp_path, *lines) is refused


def test_allow_list_waits_for_the_reload(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    assert not _refused(monkeypatch, tmp_path, "allowusers root", pending=True)


def test_refused_account_opens_nothing(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    account = _account(tmp_path)
    keys = Path(account.home) / ".ssh" / "authorized_keys"
    keys.write_text(_public_line() + "\n", encoding="utf-8")
    monkeypatch.setattr(agent.subprocess, "run", _fake_run(lambda _argv: (0, "ops P 2026")))
    assert agent.collect_authorized_keys([account], {}, {"ops"}) == []
    assert agent.collect_local_accounts([account], {"ops"})[0]["pwd_login"] == "locked"
    assert agent.collect_local_accounts([account])[0]["pwd_login"] == "enabled"


@pytest.mark.parametrize(
    ("place", "mode", "ignored"),
    [
        (".ssh/authorized_keys", 0o666, True),
        (".ssh", 0o777, True),
        (".", 0o777, True),
        (".ssh/authorized_keys", 0o660, False),  # Debian allows a private group: keep the path
        (".ssh/authorized_keys", 0o644, False),
    ],
)
def test_file_writable_by_everyone_is_ignored_like_sshd_does(
    tmp_path: Path, place: str, mode: int, ignored: bool
) -> None:
    account = replace(_account(tmp_path), uid=os.getuid())
    home = Path(account.home)
    (home / ".ssh" / "authorized_keys").write_text(_public_line() + "\n", encoding="utf-8")
    for item in (home, home / ".ssh"):
        item.chmod(0o700)
    (home / place).chmod(mode)
    assert len(agent.collect_authorized_keys([account], {})) == 1, "StrictModes is not certain"
    found = agent.collect_authorized_keys([account], {}, strict_modes=True)
    assert (found == []) is ignored


@pytest.mark.skipif(os.getuid() == 0, reason="root is a trusted owner")
def test_file_of_a_foreign_owner_is_ignored(tmp_path: Path) -> None:
    account = replace(_account(tmp_path), uid=os.getuid() + 1)
    keys = Path(account.home) / ".ssh" / "authorized_keys"
    keys.write_text(_public_line() + "\n", encoding="utf-8")
    keys.chmod(0o600)
    assert agent.collect_authorized_keys([account], {}, strict_modes=True) == []


@pytest.mark.parametrize(("value", "pending"), [("yes", False), ("no", False), ("yes", True)])
def test_strict_modes_is_believed_only_after_the_reload(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, value: str, pending: bool
) -> None:
    _patch_sshd(monkeypatch, lambda _argv: (0, _sshd_t() + f"strictmodes {value}\n"), [LISTENER])
    monkeypatch.setattr(
        agent, "_reload_pending", lambda *_a, strict=False, **_k: pending if strict else False
    )
    state = agent.query_sshd([_account(tmp_path)], [])
    assert state.strict_modes is (value == "yes" and not pending)


@pytest.mark.parametrize("edited_later", [False, True])
def test_every_daemon_is_compared_with_its_own_config(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, edited_later: bool
) -> None:
    """A second sshd started later with a newer config must not make the first look outdated."""
    now = time.time()
    first, second = tmp_path / "first", tmp_path / "second"
    for path, age in ((first, 5000), (second, 30 if edited_later else 200)):
        path.write_text("Port 22\n")
        os.utime(path, (now - age, now - age))
    pid_file = tmp_path / "sshd.pid"
    pid_file.write_text("2\n")  # both daemons use the default file, the last one wrote it
    os.utime(pid_file, (now - 100, now - 100))
    out = _sshd_t().replace("pidfile /run/sshd.pid", "") + f"pidfile {pid_file}\n"
    titles = [LISTENER.replace("/sshd ", f"/sshd -f {path} ") for path in (first, second)]
    _patch_sshd(monkeypatch, lambda _argv: (0, out), titles)
    monkeypatch.setattr(agent, "_sshd_processes", lambda: [(1, titles[0]), (2, titles[1])])
    monkeypatch.setattr(agent, "_started_at", {1: now - 4000, 2: now - 100}.get)
    state = agent.query_sshd([_account(tmp_path)], [])
    assert state.config_known is not edited_later


@pytest.mark.parametrize("answers", [True, False])
def test_match_user_opens_the_password_of_that_account_only(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, answers: bool
) -> None:
    def handler(argv: list[str]) -> tuple[int, str]:
        user = argv[-1].partition(",")[0]
        if user == "user=ops" and not answers:
            return 255, ""
        return 0, _sshd_t(passwordauthentication="yes" if user == "user=temp" else "no")

    _patch_sshd(monkeypatch, handler, [LISTENER], has_match=True)
    monkeypatch.setattr(agent, "_reload_pending", lambda *_a, **_k: False)
    accounts = [_account(tmp_path), _account(tmp_path, "temp", 1001)]
    state = agent.query_sshd(accounts, [("172.29.0.11", "172.29.0.14")])
    assert state.password_authentication is True
    assert state.keys_only_users == ({"ops"} if answers else set()), "keep the path when unsure"


def test_password_off_for_everyone_is_not_an_account_lock(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    _patch_sshd(monkeypatch, lambda _argv: (0, _sshd_t()), [LISTENER])
    monkeypatch.setattr(agent, "_reload_pending", lambda *_a, **_k: False)
    assert agent.query_sshd([_account(tmp_path)], []).keys_only_users == set()


@pytest.mark.parametrize(
    ("setting", "refused", "keys_only"),
    [("no", True, True), ("without-password", False, True), ("yes", False, False)],
)
def test_root_login_setting_covers_uid_0_under_another_name(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, setting: str, refused: bool, keys_only: bool
) -> None:
    out = _sshd_t(permitrootlogin=setting, passwordauthentication="yes")
    _patch_sshd(monkeypatch, lambda _argv: (0, out), [LISTENER])
    monkeypatch.setattr(agent, "_reload_pending", lambda *_a, **_k: False)
    names = [("root", 0), ("toor", 0), ("ops", 1000)]
    accounts = [_account(tmp_path / name, name, uid) for name, uid in names]
    state = agent.query_sshd(accounts, [])
    assert state.refused_users == ({"toor"} if refused else set())
    assert state.keys_only_users == ({"toor"} if keys_only else set())


def test_match_local_port_does_not_blind_the_node(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """sshd -T without a connection fails when the config has `Match LocalPort`."""

    def handler(argv: list[str]) -> tuple[int, str]:
        if "-C" not in argv:
            return 255, ""
        open_port = argv[-1].endswith("lport=2222")
        return 0, _sshd_t(passwordauthentication="yes" if open_port else "no") + "port 2222\n"

    _patch_sshd(monkeypatch, handler, [LISTENER], has_match=True)
    state = agent.query_sshd([_account(tmp_path)], [("172.29.0.11", "172.29.0.14")])
    assert (state.config_known, state.config_ports) == (True, [22, 2222])
    assert state.password_authentication is True


# --------------------------------------------------------------- refusals and deadlines


def test_refused_report_leaves_a_reason_in_the_log(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    body = json.dumps({"message": "Тело запроса больше допустимого размера", "details": []})

    def refuse(*_args: Any, **_kwargs: Any) -> Any:
        raise urllib.error.HTTPError("http://b", 413, "x", Message(), io.BytesIO(body.encode()))

    monkeypatch.setattr(agent.urllib.request, "urlopen", refuse)
    report = {"node_id": "ws", "listening_services": [], "peer_reachability": []}
    with caplog.at_level("WARNING"):
        assert agent.post_report("http://b", "agent-ws", "t0ken-value", report) is None
    assert "413" in caplog.text and "больше допустимого" in caplog.text
    assert "t0ken-value" not in caplog.text


def test_command_is_not_started_after_its_deadline() -> None:
    now = [100.0]
    ran: list[str] = []
    answers: list[tuple[str, bool]] = []

    def run(task: dict[str, Any]) -> tuple[bool, str]:
        ran.append(task["id"])
        now[0] += 20  # every command is slow
        return True, ""

    agent.TaskWorker(
        fetch=lambda: [{"id": name, "expires_in_sec": 29.0} for name in ("a", "b", "c")],
        report=lambda task_id, ok, _output: answers.append((task_id, ok)) is None,
        run=run,
        clock=lambda: now[0],
    ).step()
    assert ran == ["a", "b"]
    assert answers == [("a", True), ("b", True), ("c", False)]
