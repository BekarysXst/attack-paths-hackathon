"""Gaps of the node agent found by comparing its report with real ssh logins.

Tests marked "ПАДАЕТ" fail on purpose: each one reproduces a confirmed defect.
"""

from __future__ import annotations

import base64
import json
import os
import shutil
import subprocess
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from test_agent import _account, _fake_run, _keygen, agent, needs_ssh_keygen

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


@needs_ssh_keygen
@pytest.mark.parametrize("place", ["key", "keys/key", ".ssh/keys/key"])
def test_key_copied_beside_ssh_dir_is_noticed(tmp_path: Path, place: str) -> None:
    # ПАДАЕТ: _collect_ssh_dir_keys смотрит только файлы прямо в ~/.ssh. Ведёт к ложным 0 путей.
    # SPEC 2.1 тоже ограничивает поиск ~/.ssh, поэтому исправление меняет и SPEC.
    account = _account(tmp_path)
    key_id = _keygen(Path(account.home) / place)
    found = agent.collect_public_key_identities(tmp_path / "none", [account])
    assert key_id in {item["key_id"] for item in found}


@needs_ssh_keygen
def test_stale_pub_does_not_hide_the_real_key(tmp_path: Path) -> None:
    # ПАДАЕТ: `ssh-keygen -l` берёт отпечаток из соседнего .pub. Ведёт к ложным 0 путей.
    account = _account(tmp_path)
    key = Path(account.home) / ".ssh" / "id_ed25519"
    _keygen(key)
    real = _keygen(tmp_path / "other")
    shutil.copyfile(tmp_path / "other", key)  # the old id_ed25519.pub stays
    found = agent.collect_public_key_identities(tmp_path / "none", [account])
    assert [item["key_id"] for item in found] == [real]


@needs_ssh_keygen
def test_key_after_many_others_is_reported(tmp_path: Path) -> None:
    # ПАДАЕТ: после 64 файлов ключей остальные молча пропущены (MAX_KEY_FILES_PER_ACCOUNT).
    account = _account(tmp_path)
    ssh_dir = Path(account.home) / ".ssh"
    _keygen(tmp_path / "filler")
    for number in range(agent.MAX_KEY_FILES_PER_ACCOUNT):
        shutil.copyfile(tmp_path / "filler", ssh_dir / f"a{number:03}")
        (ssh_dir / f"a{number:03}").chmod(0o600)
    last = _keygen(ssh_dir / "zz")
    found = agent.collect_public_key_identities(tmp_path / "none", [account])
    assert last in {item["key_id"] for item in found}


# --------------------------------------------------------------- accounts


def test_system_uid_with_login_shell_is_an_account(tmp_path: Path) -> None:
    # ПАДАЕТ: uid 1..999 отброшены, хотя sshd пускает такую запись. Ведёт к ложным 0 путей.
    passwd = tmp_path / "passwd"
    passwd.write_text(
        "svc:x:998:998::/home/svc:/bin/bash\nweb:x:33:33::/var/www:/usr/sbin/nologin\n",
        encoding="utf-8",
    )
    group = tmp_path / "group"
    group.write_text("", encoding="utf-8")
    assert [a.user for a in agent.read_local_accounts(passwd, group)] == ["svc"]


# --------------------------------------------------------------- trusted keys


def test_expired_key_is_not_trusted(tmp_path: Path) -> None:
    # ПАДАЕТ: expiry-time не читается. Лишний путь.
    assert _trusts(tmp_path, f'expiry-time="20200101" {_public_line()}\n') == []


def test_line_with_unknown_option_is_not_trusted(tmp_path: Path) -> None:
    # ПАДАЕТ: sshd отвергает строку с неизвестной опцией целиком. Лишний путь.
    assert _trusts(tmp_path, f"foo-bar {_public_line()}\n") == []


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
    # ПАДАЕТ: примерно с 1200 ключей отчёт больше 256 КБ, сервер отвечает 413 и узел «молчит».
    entries = _trusts(tmp_path, "\n".join(_public_line(f"user{i}@corp") for i in range(2000)))
    size = len(json.dumps(entries, ensure_ascii=False).encode("utf-8"))
    assert size < ApiSettings().max_body_bytes


# --------------------------------------------------------------- services and sshd


def test_cyrillic_process_name_does_not_break_the_report(monkeypatch: pytest.MonkeyPatch) -> None:
    # ПАДАЕТ: ядро режет имя процесса на 15 байтах посреди буквы, `ss` отдаёт неверный UTF-8,
    # UnicodeDecodeError срывает весь отчёт, узел «молчит», пока служба работает.
    raw = LISTEN.format(port=7777, name="@").encode().replace(b"@", "базаданных".encode()[:15])
    real_run = subprocess.run

    def run(_argv: list[str], **kwargs: Any) -> Any:
        code = f"import sys; sys.stdout.buffer.write({raw!r})"
        return real_run([agent.sys.executable, "-c", code], **kwargs)

    monkeypatch.setattr(agent.subprocess, "run", run)
    assert [(addr, port) for addr, port, _ in agent._parse_ss_listeners()] == [("0.0.0.0", 7777)]


def test_ssh_client_port_forward_is_not_an_ssh_server(monkeypatch: pytest.MonkeyPatch) -> None:
    # ПАДАЕТ: `ssh -L 0.0.0.0:2222:...` назван службой ssh этого узла. Лишний путь на сам узел,
    # а настоящий путь через проброс не виден.
    out = LISTEN.format(port=2222, name="ssh")
    monkeypatch.setattr(agent.subprocess, "run", _fake_run(lambda _argv: (0, out)))
    assert agent._parse_ss_listeners()[0][2] != "ssh"


@pytest.mark.parametrize(
    ("title", "options"),
    [
        ("-f /etc/ssh/alt.conf -p 2222", ("-f", "/etc/ssh/alt.conf", "-p", "2222")),
        ("-e -o PasswordAuthentication=yes", ("-o", "PasswordAuthentication=yes")),
        # ПАДАЮТ: слитная запись не разбирается, настройки берутся не те. Ложные 0 путей.
        ("-p2222", ("-p", "2222")),
        ("-oPasswordAuthentication=yes", ("-o", "PasswordAuthentication=yes")),
        ("-f/etc/ssh/alt.conf", ("-f", "/etc/ssh/alt.conf")),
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
    # ПАДАЕТ: signature() в AgentRunner.run вызвана вне try, её ошибка завершает процесс агента.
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
