"""A service nobody declared: the system asks, a human answers, the model builds the path."""

from __future__ import annotations

import pytest
from test_foresight import INVENTORY, _paths, _real

from backend.api.attention import build_attention_items
from backend.api.fact_policy import check_manual_fact
from backend.contracts import AttentionItem, Fact, FactSource, FactType, Snapshot
from backend.contracts.api import ManualFactCreateRequest


def _listen(snapshot: Snapshot, node: str, port: int, service: str, *zones: str) -> Snapshot:
    """A new listener, seen by the node itself and reached by `ws` as its agent would report."""

    def fact(kind: FactType, owner: str, attributes: dict[str, object]) -> Fact:
        return Fact(
            id=f"{kind.value}-{owner}-{node}-{port}",
            fact_type=kind,
            node_id=owner,
            target_node_id=node if owner != node else None,
            subject=f"{node}:{port}",
            rationale="проверка",
            attributes={"port": port, **attributes},
            source=FactSource.AUTO,
            observed_at=snapshot.completed_at,
        )

    new = [fact(FactType.OPEN_PORT, node, {"service": service, "zones": list(zones)})]
    if "user" in zones and node != "ws":
        seen = {"network": "user", "target_node": node, "reachable": True}
        new.append(fact(FactType.NETWORK_REACHABILITY, "ws", seen))
    return snapshot.model_copy(update={"facts": [*snapshot.facts, *new]})


def _questions(snapshot: Snapshot) -> list[AttentionItem]:
    items = build_attention_items(INVENTORY, snapshot)
    return [i for i in items if i.kind == "new_service"]


@pytest.fixture(scope="module")
def closed() -> Snapshot:
    snapshot = _real("stand_closed")
    known = [f for f in snapshot.facts if f.attributes.get("port") != 5433]
    return snapshot.model_copy(update={"facts": known})


def test_a_real_proxy_to_the_database_is_noticed() -> None:
    """While this snapshot was taken, a tester ran a proxy to the database on app:5433."""
    (question,) = _questions(_real("stand_closed"))
    assert (question.node_id, question.fact_ids != []) == ("app", True)
    assert "5433" in question.title


def test_working_services_and_ssh_raise_no_questions(closed: Snapshot) -> None:
    assert _questions(closed) == []
    assert _questions(_listen(closed, "app", 2222, "ssh", "user")) == []


@pytest.mark.parametrize(("node", "zones"), [("ws", ("user",)), ("app", ())])
def test_ports_that_lead_nowhere_are_not_asked_about(
    closed: Snapshot, node: str, zones: tuple[str, ...]
) -> None:
    assert _questions(_listen(closed, node, 6379, "redis", *zones)) == []


def test_answer_builds_a_path_and_the_question_disappears(closed: Snapshot) -> None:
    opened = _listen(closed, "app", 6379, "redis", "user", "core")
    (question,) = _questions(opened)
    assert _paths(opened) == []  # nothing is assumed before the answer
    (suggested,) = question.suggested_facts
    body = ManualFactCreateRequest(
        fact_type=suggested.fact_type,
        node_id=suggested.node_id,
        target_node_id=suggested.target_node_id,
        subject=suggested.subject,
        rationale=suggested.rationale,
        author="operator",
        attributes=suggested.attributes,
        is_simulation=True,
        scenario_name=suggested.subject,
    )
    check_manual_fact(body, INVENTORY)
    answer = Fact(
        id="answer",
        fact_type=suggested.fact_type,
        node_id=suggested.node_id,
        target_node_id=suggested.target_node_id,
        subject=suggested.subject,
        rationale=suggested.rationale,
        attributes=suggested.attributes,
        source=FactSource.MANUAL,
        is_simulation=True,
        scenario_name=suggested.subject,
        observed_at=closed.completed_at,
    )
    answered = opened.model_copy(update={"facts": [*opened.facts, answer]})
    assert _questions(answered) == []
    paths = _paths(answered)
    assert paths and all(p.uses_simulation for p in paths)
    assert {(a.to_node, a.port) for p in paths for a in p.actions} >= {("app", 6379)}
