"""A list of paths cut by length: rounds, forecasts and texts must not depend on what is shown."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest
from test_api import OPERATOR_HEADERS, ROOT_DIR, load_inventory_config
from test_audit_api import _app_report, _clean_baseline, _lab, _push, _start_round, _ws_report

from backend.api import report_builder, rounds
from backend.contracts import ModelEvaluationResult, load_weights_config
from backend.model import evaluate_model


def _shows_nothing(**kwargs: Any) -> ModelEvaluationResult:
    """The model with an empty list by default: every path is «cut»."""
    return evaluate_model(**{"max_paths": 0, **kwargs})


def test_round_finds_and_shows_a_path_that_the_list_limit_cut(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    inv = load_inventory_config(ROOT_DIR / "config" / "inventory.yaml")
    monkeypatch.setattr(report_builder, "evaluate_model", _shows_nothing)
    monkeypatch.setattr(rounds, "evaluate_model", _shows_nothing)
    with _lab(tmp_path) as (client, _):
        round_id = _start_round(client, _clean_baseline(client, inv))["id"]
        _push(client, _app_report(inv, open_ssh=True))
        _push(client, _ws_report(inv, app_ssh=True))

        found = client.get(f"/api/v1/rounds/{round_id}").json()
        assert found["status"] == "awaiting_render" and found["new_path_ids"]
        report = client.get(f"/api/v1/reports/{found['detected_snapshot_id']}").json()
        listed = {p["id"] for p in report["confirmed_paths"]}
        assert set(found["new_path_ids"]) <= listed
        assert report["summary"]["shown_confirmed_count"] == len(listed)

        shown = client.post(
            f"/api/v1/rounds/{round_id}/shown",
            json={
                "snapshot_id": found["detected_snapshot_id"],
                "new_path_ids": found["new_path_ids"],
            },
            headers=OPERATOR_HEADERS,
        )
        assert shown.status_code == 200, shown.text


@pytest.mark.parametrize(("limits", "at_least"), [({"max_paths": 1}, ""), ({}, "не менее ")])
def test_report_says_how_many_paths_are_shown(
    monkeypatch: pytest.MonkeyPatch, limits: dict[str, int], at_least: str
) -> None:
    from test_oracle import CATALOG, INV, WEIGHTS, lab, render, snapshot_of

    limits = limits or {"max_paths": 1, "max_operations": 100}
    monkeypatch.setattr(
        report_builder, "evaluate_model", lambda **kw: evaluate_model(**{**kw, **limits})
    )
    stand = lab()
    snapshot = snapshot_of(stand, render(stand), INV)
    summary = report_builder.build_report(INV, WEIGHTS, CATALOG, snapshot, []).summary
    assert summary.verdict.value == "paths_found"
    total = summary.found_confirmed_count
    assert total > 1 and summary.shown_confirmed_count == 1
    assert f"Показаны 1 самых простых путей из {at_least}{total}" in summary.subheadline
    assert ("не менее" in summary.headline) == bool(at_least)


def test_foresight_does_not_depend_on_the_list_limit(monkeypatch: pytest.MonkeyPatch) -> None:
    """Old paths cut from the list are not new, a new path cut from it is not lost."""
    from test_foresight import _real

    from backend.plans import find_foreseen, foresee, foresight, paths_after_change

    inv = load_inventory_config(ROOT_DIR / "config" / "inventory.yaml")
    weights = load_weights_config(ROOT_DIR / "config" / "weights.yaml")
    before, after = _real("stand_before_web_core"), _real("stand_after_web_core")
    ids = [
        set(
            evaluate_model(
                inventory=inv, weights=weights, facts=s.facts, goal_id=s.goal_id
            ).confirmed_path_ids
        )
        for s in (before, after)
    ]
    change = "join_network.web.core"

    def answers() -> tuple[Any, Any, Any]:
        same: dict[str, Any] = {"inventory": inv, "weights": weights}
        found, *counts = find_foreseen(
            **same, before=before, after=after, new_path_ids=ids[1] - ids[0]
        )
        return (
            foresee(**same, snapshot=before),
            paths_after_change(**same, snapshot=before, change_id=change),
            ([c.id for c in found], counts),
        )

    full = answers()
    assert full[1] and full[2][0] == [change]
    monkeypatch.setattr(foresight, "evaluate_model", _shows_nothing)
    assert answers() == full
