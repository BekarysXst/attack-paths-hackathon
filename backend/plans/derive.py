"""Build candidate measures for weaknesses the approved catalog does not cover.

The catalog is written in advance, while a weakness may appear at any moment. For each such weakness
this module proposes the narrowest manual change. Derived measures are marked as requiring the
owner's approval and are used only when approved measures are not enough. Nothing is executed.
"""

from __future__ import annotations

import hashlib
import re
from collections.abc import Mapping, Sequence

from backend.contracts.common import FactType
from backend.contracts.config_schemas import (
    CatalogConfig,
    InventoryConfig,
    MeasureEffectSpec,
    RemediationMeasureSpec,
)
from backend.contracts.domain import Fact
from backend.model.edges import Edge, Holder, Token, build_attack_graph, short_key
from backend.model.facts_index import build_index
from backend.plans.effects import apply_measures_to_facts, broken_operations

_SAFE_USER = re.compile(r"[a-z_][a-z0-9_-]{0,31}")
_SAFE_KEY = re.compile(r"SHA256:[A-Za-z0-9+/]{43}")
_TOOL = "/usr/local/bin/lab-remediate.sh"


def _command(node: str, action: str, *args: str) -> str:
    return " ".join(["docker exec", f"lab-{node}", _TOOL, action, *args])


def _measure_id(kind: str, node: str, *parts: str) -> str:
    digest = hashlib.sha256("|".join((kind, node, *parts)).encode()).hexdigest()[:4].upper()
    return f"N-{kind}-{node.upper()}-{digest}"


def _build(
    *,
    mid: str,
    title: str,
    description: str,
    node: str,
    cost: int,
    affected: str,
    risk: str,
    effect: MeasureEffectSpec,
    command: str,
    verify: str,
    rollback: str,
    fact_ids: Sequence[str],
) -> RemediationMeasureSpec:
    return RemediationMeasureSpec(
        id=mid,
        title=title,
        description=description,
        target_node=node,
        owner=f"Владелец узла {node}",
        ops_cost=cost,
        preconditions=["Владелец узла согласовал изменение"],
        affected_services=[affected],
        service_risk=risk,
        effects=[effect],
        command_template=command,
        verification_step=verify,
        rollback_command=rollback,
        origin="derived",
        needs_owner_approval=True,
        addresses_fact_ids=list(fact_ids),
    )


def _revoke_key(trust: Fact) -> RemediationMeasureSpec:
    node = trust.node_id
    user = str(trust.attributes.get("target_user", "ops"))
    key_id = str(trust.attributes.get("key_id", ""))
    safe = _SAFE_USER.fullmatch(user) is not None and _SAFE_KEY.fullmatch(key_id) is not None
    manual = f"# Вручную: удалить строку этого ключа из authorized_keys пользователя на {node}"
    return _build(
        mid=_measure_id("KEY", node, user, key_id),
        title=f"Отозвать ключ {short_key(trust)} у {user} на узле {node}",
        description=(
            f"Удаляет одну запись доверия из authorized_keys пользователя {user} на {node}. "
            "Остальные ключи не затрагиваются."
        ),
        node=node,
        cost=1,
        affected=f"authorized_keys ({user}) на {node}",
        risk="Низкий: рабочие сервисы стенда не используют вход по этому ключу.",
        effect=MeasureEffectSpec(
            kind="revoke_ssh_key_trust", node_id=node, target_user=user, key_id=key_id
        ),
        command=_command(node, "revoke-key", user, key_id) if safe else manual,
        verify=f"В новом снимке на {node} нет доверия к этому ключу, рабочие сервисы доступны.",
        rollback=_command(node, "restore-key", user, key_id) if safe else manual,
        fact_ids=[trust.id],
    )


def _disable_password(node: str, fact_ids: Sequence[str]) -> RemediationMeasureSpec:
    return _build(
        mid=_measure_id("PWD", node),
        title=f"Отключить вход по паролю в SSH на узле {node}",
        description=f"Ставит PasswordAuthentication no в sshd на {node}. Вход по ключам остаётся.",
        node=node,
        cost=2,
        affected=f"sshd на {node}",
        risk="Низкий: рабочие сервисы стенда не используют вход по паролю.",
        effect=MeasureEffectSpec(kind="disable_ssh_password_auth", node_id=node),
        command=_command(node, "disable-ssh-password-auth"),
        verify=f"В новом снимке SSH на {node} не принимает пароли, рабочие сервисы доступны.",
        rollback=_command(node, "enable-ssh-password-auth"),
        fact_ids=fact_ids,
    )


def _lock_account(account: Fact) -> RemediationMeasureSpec | None:
    node, user = account.node_id, str(account.attributes.get("user", ""))
    if account.attributes.get("expected") is not False or not _SAFE_USER.fullmatch(user):
        return None
    return _build(
        mid=_measure_id("ACC", node, user),
        title=f"Заблокировать новую учётную запись {user} на узле {node}",
        description=f"Блокирует вход по паролю для {user}: записи нет среди штатных на {node}.",
        node=node,
        cost=1,
        affected=f"Учётная запись {user} на {node}",
        risk="Низкий: рабочие сервисы стенда не используют эту учётную запись.",
        effect=MeasureEffectSpec(kind="lock_account", node_id=node, target_user=user),
        command=_command(node, "lock-account", user),
        verify=f"В новом снимке вход по паролю для {user} на {node} заблокирован.",
        rollback=_command(node, "unlock-account", user),
        fact_ids=[account.id],
    )


def _forget_credential(fact: Fact) -> RemediationMeasureSpec:
    node = fact.node_id
    cred = str(fact.attributes.get("cred_id", fact.id))
    target = fact.target_node_id or str(fact.attributes.get("target_node", ""))
    note = "# Вручную: удалить сохранённые данные и сменить их на целевом узле, затем отозвать факт"
    return _build(
        mid=_measure_id("CRED", node, cred),
        title=f"Убрать с узла {node} сохранённый доступ к {target}",
        description=f"Удаляет учётные данные {cred} с узла {node} и отзывает ручной факт о них.",
        node=node,
        cost=2,
        affected=f"Сохранённые учётные данные на {node}",
        risk="Средний: уточните у владельца, кто пользуется этим доступом.",
        effect=MeasureEffectSpec(kind="revoke_stored_credential", node_id=node, cred_id=cred),
        command=note,
        verify="Ручной факт отозван, рабочие сервисы проходят проверку.",
        rollback="# Вручную: вернуть доступ и ручной факт",
        fact_ids=[fact.id],
    )


def _fix_simulation(fact: Fact) -> RemediationMeasureSpec:
    node, name = fact.node_id, str(fact.scenario_name or fact.id)
    note = "# Вручную: исправить службу по инструкции сценария, затем отозвать факт имитации"
    return _build(
        mid=_measure_id("SIM", node, name),
        title=f"Исправить уязвимую службу на узле {node} (имитация {name})",
        description=f"Закрывает учебный сценарий {name} на узле {node} и отзывает его факт.",
        node=node,
        cost=3,
        affected=f"Служба на {node}",
        risk="Средний: нужен короткий перезапуск службы.",
        effect=MeasureEffectSpec(kind="remove_simulated_vuln", node_id=node, scenario_name=name),
        command=note,
        verify="Факт имитации отозван, рабочие сервисы проходят проверку.",
        rollback="# Вручную: вернуть прежнюю версию службы и факт имитации",
        fact_ids=[fact.id],
    )


def _candidates(
    edges: Sequence[Edge],
    holders: Mapping[Token, Sequence[Holder]],
    facts: dict[str, Fact],
    listeners: dict[str, list[str]],
) -> dict[str, RemediationMeasureSpec]:
    found: dict[str, RemediationMeasureSpec] = {}

    def keep(measure: RemediationMeasureSpec | None) -> None:
        if measure is not None:
            found.setdefault(measure.id, measure)

    for edge in edges:
        # A secret may lie on several nodes: every copy needs its own measure.
        copies = holders.get(edge.token, ()) if edge.token is not None else ()
        premises = [*edge.premises, *(h.premise for h in copies)]
        used = [facts[fid] for p in premises for fid in p.fact_ids if fid in facts]
        for fact in used:
            if fact.fact_type == FactType.SSH_KEY_TRUST:
                keep(_revoke_key(fact))
            elif fact.fact_type == FactType.LOCAL_ACCOUNT:
                keep(_lock_account(fact))
            elif fact.fact_type == FactType.STORED_CREDENTIAL:
                keep(_forget_credential(fact))
            elif fact.fact_type == FactType.SIMULATED_VULN:
                keep(_fix_simulation(fact))
            elif fact.fact_type == FactType.PASSWORD_REUSE and edge.network is not None:
                node = edge.to_state[0]
                keep(_disable_password(node, listeners.get(node, [])))
    return found


def derive_measures(
    inventory: InventoryConfig, catalog: CatalogConfig, facts: Sequence[Fact]
) -> list[RemediationMeasureSpec]:
    """Propose measures for weaknesses that no admissible catalog measure removes."""
    index = build_index(inventory, facts)
    graph = build_attack_graph(index)
    listeners = {
        node: [
            fid
            for (n, _), s in index.services.items()
            if n == node and s.is_ssh
            for fid in s.fact_ids
        ]
        for node in index.nodes
    }
    all_edges = {e.key: e for e in graph.edges}

    # A weakness is covered when one admissible catalog measure removes every use of it.
    covered: set[str] = set()
    for measure in catalog.measures:
        if measure.breaks_operations or measure.breaks_observability:
            continue
        changed = apply_measures_to_facts(facts, [measure])
        if broken_operations(inventory, facts, changed):
            continue  # the catalog did not declare this damage, and the planner rejects it too
        after = build_attack_graph(build_index(inventory, changed))
        left = {e.mech for e in after.edges}
        covered |= {e.mech for e in graph.edges} - left

    open_edges = [e for e in all_edges.values() if e.mech not in covered]
    result = []
    for measure in _candidates(
        open_edges, graph.holders, {f.id: f for f in facts}, listeners
    ).values():
        if not _is_required_access(inventory, measure, facts) and not broken_operations(
            inventory, facts, apply_measures_to_facts(facts, [measure])
        ):
            result.append(measure)
    return sorted(result, key=lambda m: m.id)


def _is_required_access(
    inventory: InventoryConfig, measure: RemediationMeasureSpec, facts: Sequence[Fact]
) -> bool:
    """A stored credential used by a mandatory operation must not be proposed for removal."""
    flows = {
        (fl.from_node, fl.to_node, fl.port)
        for op in inventory.working_operations
        for fl in op.required_flows
    }
    return any(
        f.fact_type == FactType.STORED_CREDENTIAL
        and f.id in measure.addresses_fact_ids
        and (f.node_id, f.target_node_id, f.attributes.get("target_port")) in flows
        for f in facts
    )


__all__ = ["derive_measures"]
