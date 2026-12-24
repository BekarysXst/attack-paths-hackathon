"""A second sshd with its own config ignores the drop-ins, so a measure stops it, reversibly."""

from __future__ import annotations

import signal
import sys
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest
from test_agent import _sshd_t
from test_api import ROOT_DIR

EXTRA = "sshd: /usr/sbin/sshd -f /etc/ssh/sshd2.conf [listener] 0 of 10-100 startups"
MAIN = "sshd: /usr/sbin/sshd -D [listener] 0 of 10-100 startups"
OPTIONS = ("-f", "/etc/ssh/sshd2.conf")


class Node:
    """Processes of a node: the main sshd and a second one on port 2200."""

    def __init__(self) -> None:
        self.running = {1: MAIN, 2: EXTRA}
        self.zones = ["user", "core"]
        self.password = "yes"

    def kill(self, pid: int, sig: int) -> None:
        assert sig == signal.SIGTERM
        del self.running[pid]

    def start(self, argv: list[str], **_kwargs: Any) -> None:
        assert argv == ["/usr/sbin/sshd", *OPTIONS]
        self.running[max(self.running) + 1] = EXTRA


@pytest.fixture()
def lab(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> tuple[ModuleType, Node]:
    source = (ROOT_DIR / "lab" / "base" / "lab-config.py").read_text(encoding="utf-8")
    agent_path = ROOT_DIR / "lab" / "agent" / "agent.py"
    module = ModuleType("lab_config_under_test")
    monkeypatch.setitem(sys.modules, module.__name__, module)
    exec(  # the script finds the agent by its path inside a node
        compile(
            source.replace("/usr/local/bin/lab-agent.py", str(agent_path)), "lab-config", "exec"
        ),
        module.__dict__,
    )
    node = Node()
    monkeypatch.setattr(module, "STATE_DIR", tmp_path)
    monkeypatch.setattr(module, "INVENTORY_PATH", ROOT_DIR / "config" / "inventory.yaml")
    monkeypatch.setattr(module, "PASSWORD_OFF_DROPIN", tmp_path / "password-off.conf")
    monkeypatch.setattr(module, "LISTEN_DROPIN", tmp_path / "listen.conf")
    monkeypatch.setattr(module.os, "kill", node.kill)
    monkeypatch.setattr(module.subprocess, "run", node.start)
    agent = module.agent
    monkeypatch.setattr(agent, "_sshd_processes", lambda: list(node.running.items()))
    monkeypatch.setattr(agent, "_config_has_match", lambda _path: False)
    monkeypatch.setattr(agent, "_get_local_ipv4_interfaces", list)
    monkeypatch.setattr(
        agent,
        "_effective_sshd",
        lambda _options: {
            key: [value]
            for key, _, value in (
                line.partition(" ")
                for line in _sshd_t(port="2200", passwordauthentication=node.password).splitlines()
            )
        },
    )

    def services(*_args: Any) -> tuple[list[dict[str, Any]], list[Any]]:
        ports = [22, 2200] if EXTRA in node.running.values() else [22]
        return [{"port": p, "service": "ssh", "zones": node.zones} for p in ports], []

    monkeypatch.setattr(agent, "collect_listening_services", services)
    return module, node


@pytest.mark.parametrize("tag", ["user", "password"])
def test_second_sshd_is_stopped_and_comes_back(lab: tuple[ModuleType, Node], tag: str) -> None:
    module, node = lab
    assert module.dispatch("stop-extra", [tag]) == "1"
    assert list(node.running.values()) == [MAIN], "the main sshd stays"
    assert module.dispatch("stop-extra", [tag]) == "0"
    assert module.dispatch("start-extra", [tag]) == "1"
    assert sorted(node.running.values()) == sorted([MAIN, EXTRA])
    assert module.dispatch("start-extra", [tag]) == "0", "nothing is started twice"


def test_harmless_second_sshd_keeps_running(lab: tuple[ModuleType, Node]) -> None:
    module, node = lab
    node.zones, node.password = ["core"], "no"
    assert module.dispatch("stop-extra", ["user"]) == "0"
    assert module.dispatch("stop-extra", ["password"]) == "0"
    assert len(node.running) == 2


def test_rollback_of_one_measure_does_not_undo_the_other(lab: tuple[ModuleType, Node]) -> None:
    module, node = lab
    module.dispatch("stop-extra", ["user"])
    module.PASSWORD_OFF_DROPIN.write_text("PasswordAuthentication no\n")
    module.dispatch("start-extra", ["user"])
    assert list(node.running.values()) == [MAIN], "passwords are still forbidden"
    module.PASSWORD_OFF_DROPIN.unlink()
    module.dispatch("start-extra", ["password"])
    assert len(node.running) == 2


def test_unknown_network_is_refused(lab: tuple[ModuleType, Node]) -> None:
    module, _ = lab
    with pytest.raises(module.LabError):
        module.dispatch("stop-extra", ["mgmt"])
