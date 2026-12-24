"""Foresight: an imagined change must give the same answer as the same change made for real."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from test_actions import _snapshot
from test_actions import lab as lab

from backend.api.state import AppState
from backend.contracts import (
    Fact,
    FactType,
    Snapshot,
    SnapshotCompleteness,
    load_catalog_config,
    load_inventory_config,
    load_weights_config,
)
from backend.model import evaluate_model
from backend.plans import apply_measures_to_facts, foresee, paths_after_change
from backend.plans.foresight import list_changes

ROOT = Path(__file__).resolve().parent.parent
INVENTORY = load_inventory_config(ROOT / "config" / "inventory.yaml")
WEIGHTS = load_weights_config(ROOT / "config" / "weights.yaml")
CATALOG = load_catalog_config(ROOT / "config" / "catalog.yaml")


def _real(name: str) -> Snapshot:
    """Facts collected by the agents on the running stand."""
    raw = (ROOT / "tests" / "fixtures" / f"{name}.json").read_text(encoding="utf-8")
    return Snapshot.model_validate(json.loads(raw))


def _path_ids(snapshot: Snapshot, facts: list[Fact] | None = None) -> set[str]:
    result = evaluate_model(
        inventory=INVENTORY,
        weights=WEIGHTS,
        facts=snapshot.facts if facts is None else facts,
        goal_id=snapshot.goal_id,
    )
    return {p.id for p in result.confirmed_paths}


@pytest.fixture(scope="module")
def closed() -> Snapshot:
    return _real("stand_closed")


def test_closed_stand_lists_the_mistakes_that_reopen_it(closed: Snapshot) -> None:
    result = foresee(
        inventory=INVENTORY, weights=WEIGHTS, snapshot=closed, measures=CATALOG.measures
    )
    assert result.closed_now
    assert result.checked_count == len(result.items) > 100
    assert result.opening_count == sum(i.verdict == "opens" for i in result.items) > 0
    opening = {i.id for i in result.items if i.verdict == "opens"}
    assert "grant_key.bak.ws.ops" in opening
    assert "allow_password.bak" in opening
    assert "open_ssh.app.user" in opening
    assert not any(i.verdict == "unclear" for i in result.items)


def test_prediction_equals_what_the_stand_showed_after_the_real_change() -> None:
    """Between these two snapshots `web` was really plugged into the network of the database."""
    before, after = _real("stand_before_web_core"), _real("stand_after_web_core")
    assert _path_ids(before) == set()
    predicted = paths_after_change(
        inventory=INVENTORY, weights=WEIGHTS, snapshot=before, change_id="join_network.web.core"
    )
    assert predicted
    assert {p.id for p in predicted} == _path_ids(after)


def test_every_verdict_matches_a_full_recalculation(closed: Snapshot) -> None:
    result = foresee(inventory=INVENTORY, weights=WEIGHTS, snapshot=closed)
    verdicts = {i.id: i.verdict for i in result.items}
    for change in list_changes(INVENTORY, closed):
        opened = bool(_path_ids(closed, change.apply(list(closed.facts))))
        assert opened == (verdicts[change.id] == "opens"), change.id


def test_strengthening_counts_are_real(closed: Snapshot) -> None:
    result = foresee(
        inventory=INVENTORY, weights=WEIGHTS, snapshot=closed, measures=CATALOG.measures
    )
    assert result.strengthening
    changes = {c.id: c for c in list_changes(INVENTORY, closed)}
    opening = [i.id for i in result.items if i.verdict == "opens"]
    measures = {m.id: m for m in CATALOG.measures}
    for hint in result.strengthening:
        assert not measures[hint.measure_id].breaks_operations
        facts = apply_measures_to_facts(closed.facts, [measures[hint.measure_id]])
        left = [c for c in opening if _path_ids(closed, changes[c].apply(list(facts)))]
        assert len(left) == hint.opening_after < result.opening_count


def test_imagining_leaves_the_snapshot_alone(closed: Snapshot) -> None:
    before = closed.model_dump_json()
    foresee(inventory=INVENTORY, weights=WEIGHTS, snapshot=closed)
    assert closed.model_dump_json() == before


def test_incomplete_data_never_promises_safety(closed: Snapshot) -> None:
    partial = closed.model_copy(update={"completeness": SnapshotCompleteness.INCOMPLETE})
    result = foresee(
        inventory=INVENTORY, weights=WEIGHTS, snapshot=partial, measures=CATALOG.measures
    )
    assert not result.reliable
    assert not result.closed_now
    assert result.strengthening == []
    assert {i.verdict for i in result.items} == {"opens", "unclear"}


def test_api_gives_the_list_and_the_paths(lab: tuple[TestClient, AppState]) -> None:
    client, state = lab
    snapshot_id = _snapshot(client, state)
    listed = client.get(f"/api/v1/foresight/{snapshot_id}")
    assert listed.status_code == 200, listed.text
    opening = [i for i in listed.json()["items"] if i["verdict"] == "opens"]
    assert opening
    detail = client.get(f"/api/v1/foresight/{snapshot_id}/{opening[0]['id']}")
    assert detail.status_code == 200, detail.text
    assert detail.json()["paths"][0]["nodes_involved"] == opening[0]["easiest_route"]
    assert client.get(f"/api/v1/foresight/{snapshot_id}/grant_key.nowhere").status_code == 404
    assert client.get("/api/v1/foresight/snap-none").status_code == 404


def test_real_snapshots_hold_no_secrets(closed: Snapshot) -> None:
    kinds = {f.fact_type for f in closed.facts}
    assert FactType.SSH_KEY_TRUST in kinds
    assert "PRIVATE KEY" not in closed.model_dump_json()
