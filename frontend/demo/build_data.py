"""Ответы для автономного макета, посчитанные настоящей моделью.

Из фактов учебного стенда строятся все состояния, до которых можно дойти кнопками макета: правки
плана, готовые слабости, отозванные сведения. Для каждого состояния макет хранит готовый отчёт,
прогнозы наборов правок и «Что если». Запуск из корня репозитория:

    PYTHONPATH=. python frontend/demo/build_data.py
"""

from __future__ import annotations

import gzip
import json
import multiprocessing
import sys
from datetime import UTC, datetime
from itertools import combinations
from pathlib import Path

from backend.api import build_report
from backend.contracts import (
    Fact,
    FactSource,
    FactType,
    OperationCheckResult,
    Report,
    Snapshot,
    load_catalog_config,
    load_inventory_config,
    load_weights_config,
)
from backend.plans import apply_measures_to_facts, derive_measures, preview_remediation_plan
from backend.plans.foresight import foresee, paths_after_change

ROOT = Path(__file__).resolve().parents[2]
FIXTURES = ROOT / "frontend" / "dev" / "fixtures"
OUT = Path(__file__).resolve().parent / "worlds.bin"
INVENTORY = load_inventory_config(ROOT / "config" / "inventory.yaml")
WEIGHTS = load_weights_config(ROOT / "config" / "weights.yaml")
CATALOG = load_catalog_config(ROOT / "config" / "catalog.yaml")
MEASURES = {m.id: m for m in CATALOG.measures}
BASE = Report.model_validate_json((FIXTURES / "base.json").read_text("utf-8"))
MOMENT = datetime(2026, 1, 1, tzinfo=UTC)
WEAK = ["copy-key", "trust-key", "new-account", "open-key-web", "ssh-port", "from-limit"]
COPIED = "SHA256:JuryCopiedKeyJuryCopiedKeyJuryCopiedKeyJury"
MAX_WEAK = 2
# правки, слабости, отозванные сведения, подтверждён ли пароль temp
World = tuple[tuple[str, ...], tuple[str, ...], tuple[str, ...], bool]


def fact(kind: FactType, node: str, fact_id: str, subject: str, **attributes: object) -> Fact:
    return Fact(
        id=fact_id,
        fact_type=kind,
        node_id=node,
        subject=subject,
        attributes=attributes,
        source=FactSource.AUTO,
        observed_at=MOMENT,
        rationale=f"Автоматический отчёт агента agent-{node}",
    )


def reach(src: str, dst: str, port: int, network: str) -> Fact:
    return fact(
        FactType.NETWORK_REACHABILITY,
        src,
        f"auto-reach-{src}-{dst}-{network}-{port}",
        f"Сетевая доступность {src} -> {dst}:{port} ({network}): доступно",
        network=network,
        target_node=dst,
        port=port,
        service="ssh",
        reachable=True,
    )


def key(node: str, key_id: str, comment: str) -> Fact:
    return fact(
        FactType.SSH_KEY_IDENTITY,
        node,
        f"auto-ssh-id-{node}-{comment}",
        f"Публичный SSH-ключ {key_id} на узле {node} (пользователь ops)",
        user="ops",
        key_id=key_id,
        key_comment=comment,
    )


def trust(node: str, key_id: str, comment: str) -> Fact:
    return fact(
        FactType.SSH_KEY_TRUST,
        node,
        f"auto-ssh-trust-{node}-{comment}",
        f"Доверие к SSH-ключу {key_id} для ops@{node}",
        target_user="ops",
        key_id=key_id,
        from_restrictions=[],
        source_path="/home/ops/.ssh/authorized_keys",
        key_comment=comment,
    )


def key_of(node: str) -> str:
    return next(
        str(f.attributes["key_id"])
        for f in BASE.snapshot.facts
        if f.fact_type == FactType.SSH_KEY_IDENTITY and f.node_id == node
    )


def change(item: Fact, subject: str | None = None, **attributes: object) -> Fact:
    return item.model_copy(
        update={
            "attributes": {**item.attributes, **attributes},
            "subject": subject or item.subject,
        }
    )


def is_ssh_port(item: Fact, node: str) -> bool:
    return (
        item.fact_type == FactType.OPEN_PORT
        and item.node_id == node
        and item.attributes.get("service") == "ssh"
    )


def weaken(facts: list[Fact], name: str) -> list[Fact]:
    ws = key_of("ws")
    if name == "copy-key":
        return [
            *facts,
            key("dev", COPIED, "jury-copied-key"),
            trust("bak", COPIED, "jury-copied-key"),
        ]
    if name == "trust-key":
        return [*facts, trust("bak", ws, "key-ws@edu")]
    if name == "new-account":
        account = fact(
            FactType.LOCAL_ACCOUNT,
            "bak",
            "auto-account-bak-temp",
            "Учётная запись temp на bak",
            user="temp",
            is_admin=False,
            login_shell=True,
            pwd_login="enabled",
            expected=False,
        )
        opened = [
            change(f, password_authentication=True) if is_ssh_port(f, "bak") else f for f in facts
        ]
        return [*opened, account]
    if name == "open-key-web":
        port = fact(
            FactType.OPEN_PORT,
            "web",
            "auto-port-web-22",
            "Открытый порт 22/tcp (ssh) на web",
            port=22,
            protocol="tcp",
            service="ssh",
            bind_address="0.0.0.0",
            zones=["user"],
            password_authentication=False,
            permit_root_login="no",
            pubkey_authentication=True,
            sshd_running=True,
        )
        rest = [
            f
            for f in facts
            if not (
                f.fact_type == FactType.NETWORK_REACHABILITY
                and f.node_id == "ws"
                and f.attributes.get("target_node") == "web"
                and f.attributes.get("port") == 22
            )
        ]
        return [*rest, port, trust("web", ws, "key-ws@edu"), reach("ws", "web", 22, "user")]
    if name == "ssh-port":
        moved = []
        for f in facts:
            to_app = (
                f.fact_type == FactType.NETWORK_REACHABILITY
                and f.attributes.get("target_node") == "app"
                and f.attributes.get("port") == 22
            )
            if is_ssh_port(f, "app") or to_app:
                f = change(f, f.subject.replace("22", "2222", 1), port=2222)
            moved.append(f)
        return moved
    if name == "from-limit":
        return [
            change(f, from_restrictions=["172.29.0.11/32"])
            if f.fact_type == FactType.SSH_KEY_TRUST
            and f.node_id == "app"
            and f.attributes.get("key_id") == ws
            else f
            for f in facts
        ]
    raise ValueError(name)


def snapshot_of(world: World, goal: str) -> Snapshot:
    done, weak, revoked, answered = world
    facts = [f.model_copy(update={"observed_at": MOMENT}) for f in BASE.snapshot.facts]
    facts.append(reach("bak", "app", 22, "core"))
    known = {m.id: m for m in [*CATALOG.measures, *derive_measures(INVENTORY, CATALOG, facts)]}
    # Сначала общие правки, потом слабость, потом производные меры: они убирают её саму.
    facts = apply_measures_to_facts(facts, [known[m] for m in done if m in MEASURES])
    for name in weak:
        facts = weaken(facts, name)
    derived = {m.id: m for m in derive_measures(INVENTORY, CATALOG, facts)}
    facts = apply_measures_to_facts(facts, [derived[m] for m in done if m in derived])
    facts = [f for f in facts if f.id not in revoked]
    if answered:
        facts.append(
            Fact(
                id="man-temp-password",
                fact_type=FactType.PASSWORD_REUSE,
                node_id="dev",
                target_node_id="bak",
                subject="Пароль temp@bak совпадает с паролем на dev",
                attributes={
                    "group_id": "grp-ops-01",
                    "nodes": ["dev", "bak"],
                    "target_service": "ssh",
                    "target_access_level": "any",
                    "target_user": "temp",
                },
                source=FactSource.MANUAL,
                observed_at=MOMENT,
                rationale="Владелец стенда подтвердил совпадение пароля temp@bak",
                author="Оператор",
            )
        )
    goal_spec = next(g for g in INVENTORY.goals if g.id == goal)
    return BASE.snapshot.model_copy(
        update={
            "id": "snap",
            "started_at": MOMENT,
            "completed_at": MOMENT,
            "facts": facts,
            "goal_id": goal,
            "target_node": goal_spec.target_node,
            "access_level": goal_spec.access_level,
        }
    )


def compute(job: tuple[World, str]) -> dict[str, object]:
    world, goal = job
    snapshot = snapshot_of(world, goal)
    operations = [OperationCheckResult.model_validate(o) for o in BASE.working_operations]
    report = build_report(INVENTORY, WEIGHTS, CATALOG, snapshot, operations)
    out: dict[str, object] = {"report": report.model_dump(mode="json")}
    derived = derive_measures(INVENTORY, CATALOG, snapshot.facts)
    plan = report.recommended_plan
    selected = list(plan.selected_measure_ids) if plan else []
    if report.confirmed_paths:
        ids = [m.id for m in (*CATALOG.measures, *derived) if "BAD" not in m.id][:11]
        limit = len(ids) if world == START else 3
        previews = {}
        subsets = {tuple(sorted(c)) for n in range(1, limit + 1) for c in combinations(ids, n)}
        subsets |= {(m.id,) for m in CATALOG.measures}
        subsets |= {tuple(sorted({*selected, m})) for m in ids} | {tuple(sorted(selected))}
        for subset in sorted(s for s in subsets if s):
            preview = preview_remediation_plan(
                inventory=INVENTORY,
                weights=WEIGHTS,
                catalog=CATALOG,
                snapshot=snapshot,
                measure_ids=subset,
                goal_id=goal,
                extra_measures=derived,
            )
            previews[",".join(subset)] = preview.model_dump(mode="json")
        out["previews"] = previews
    known = [*CATALOG.measures, *derived]
    forecast = foresee(inventory=INVENTORY, weights=WEIGHTS, snapshot=snapshot, measures=known)
    listing = forecast.model_dump(mode="json")
    out["foresight"] = {
        "list": listing,
        "paths": {
            item["id"]: [
                p.model_dump(mode="json")
                for p in paths_after_change(
                    inventory=INVENTORY, weights=WEIGHTS, snapshot=snapshot, change_id=item["id"]
                )
                or []
            ]
            for item in listing["items"]
            if item["verdict"] == "opens"
        },
    }
    return out


START: World = ((), (), (), False)


def neighbours(world: World, result: dict[str, object]) -> set[World]:
    done, weak, revoked, answered = world
    report = result["report"]
    plan = report["recommended_plan"] or {"measures": []}
    runnable = [
        m["id"] for m in plan["measures"] if m["command_template"].startswith("docker exec")
    ]
    found: set[World] = set()
    usual = done in ((), ("M-01", "M-03"))
    groups = [runnable] if weak else [runnable, *([m] for m in runnable)]
    for group in groups:
        if group and len(done) <= (3 if len(weak) < MAX_WEAK else 2):
            found.add((tuple(sorted({*done, *group})), weak, revoked, answered))
    for name in WEAK:
        room = MAX_WEAK if usual else 1
        if name not in weak and len(weak) < room and not revoked and not answered:
            found.add((done, tuple(sorted((*weak, name))), revoked, answered))
    # Производные меры закрывают саму слабость: без неё их в состоянии нет.
    kept = tuple(m for m in done if m in MEASURES)
    for name in weak:
        found.add((kept, tuple(w for w in weak if w != name), revoked, False))
    if "new-account" in weak and not answered:
        found.add((done, weak, revoked, True))
    if not weak and len(done) <= 2:
        for item in report["snapshot"]["facts"]:
            if item["source"] == "manual":
                found.add((done, weak, tuple(sorted({*revoked, item["id"]})), answered))
    return found


def name_of(world: World, goal: str) -> str:
    done, weak, revoked, answered = world
    parts = ["+".join(done), "+".join(weak), "+".join(revoked), "temp" if answered else "", goal]
    return "|".join(parts)


class Pool:
    """Одинаковые куски ответов хранятся один раз: {"$": номер}."""

    def __init__(self) -> None:
        self.items: list[object] = []
        self.seen: dict[str, int] = {}

    def add(self, value: object) -> object:
        if isinstance(value, dict):
            packed: object = {k: self.add(v) for k, v in value.items()}
        elif isinstance(value, list):
            packed = [self.add(v) for v in value]
        else:
            packed = value
        text = json.dumps(packed, ensure_ascii=False, separators=(",", ":"))
        if len(text) < 24:
            return packed
        if text not in self.seen:
            self.seen[text] = len(self.items)
            self.items.append(packed)
        return {"$": self.seen[text]}


def main() -> None:
    pool, worlds = Pool(), {}
    seen: set[World] = {START}
    level = [START]
    with multiprocessing.Pool() as workers:
        while level:
            jobs = [(world, "db_any") for world in sorted(level)]
            jobs += [(world, "db_admin") for world in sorted(level) if not world[1]]
            found: set[World] = set()
            for (world, goal), result in zip(jobs, workers.map(compute, jobs, 1), strict=True):
                worlds[name_of(world, goal)] = pool.add(result)
                found |= neighbours(world, result)
            level = sorted(found - seen)
            seen |= found
            print(len(worlds), "состояний,", len(pool.items), "кусков", file=sys.stderr, flush=True)
    lab = json.loads((FIXTURES / "lab.json").read_text("utf-8"))
    raw = json.dumps(
        {"lab": lab, "pool": pool.items, "worlds": worlds},
        ensure_ascii=False,
        separators=(",", ":"),
    )
    OUT.write_bytes(gzip.compress(raw.encode(), 9, mtime=0))
    print(f"{OUT}: {OUT.stat().st_size / 1e6:.2f} МБ", file=sys.stderr)


if __name__ == "__main__":
    main()
