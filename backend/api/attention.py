"""Observed oddities that need a human answer (never turned into paths automatically)."""

from __future__ import annotations

import hashlib
import re
from collections.abc import Iterable, Sequence
from urllib.parse import urlsplit

from backend.contracts import (
    AttentionItem,
    Fact,
    FactStatus,
    FactType,
    InventoryConfig,
    Snapshot,
    SnapshotCompleteness,
    SuggestedFact,
)

_MAX_LISTED_KEYS = 20


def _short(raw: str) -> str:
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:10]


def _label_part(raw: str) -> str:
    return re.sub(r"[^A-Za-z0-9_.-]+", "-", raw).strip("-")[:24] or "user"


def _ssh_password_state(ssh_facts: Sequence[Fact]) -> bool | None:
    """True: password login is on somewhere; False: surely off or no SSH; None: unknown."""
    values = [f.attributes.get("password_authentication") for f in ssh_facts]
    if True in values:
        return True
    return None if None in values else False


def _group_nodes(fact: Fact) -> list[str]:
    raw = fact.attributes.get("nodes")
    nodes = [str(n) for n in raw] if isinstance(raw, list) else []
    for extra in (fact.node_id, fact.target_node_id):
        if extra and extra not in nodes:
            nodes.append(extra)
    return nodes


def _password_suggestions(
    inventory: InventoryConfig, account: Fact, groups: Iterable[Fact], target_node: str
) -> list[SuggestedFact]:
    node_id = account.node_id
    user = str(account.attributes["user"])
    level = "admin" if account.attributes.get("is_admin") is True else "any"
    rationale = f"Владелец стенда подтвердил совпадение пароля {user}@{node_id}"

    def suggest(group_id: str, members: list[str], source: str, label: str) -> SuggestedFact:
        return SuggestedFact(
            fact_type=FactType.PASSWORD_REUSE,
            node_id=source,
            target_node_id=node_id,
            subject=f"Пароль {user}@{node_id} совпадает с паролем на {label}"[:240],
            rationale=rationale[:500],
            attributes={
                "group_id": group_id[:64],
                "nodes": members,
                "target_service": "ssh",
                "target_access_level": level,
                "target_user": user,
            },
            button_label=f"Пароль совпадает с {label}",
        )

    suggestions: list[SuggestedFact] = []
    covered: set[str] = {node_id, target_node}
    seen_groups: set[str] = set()
    for group in groups:
        group_id = str(group.attributes.get("group_id") or "")
        others = [n for n in _group_nodes(group) if n != node_id]
        if not group_id or not others or group_id in seen_groups:
            continue
        seen_groups.add(group_id)
        covered.update(others)
        suggestions.append(suggest(group_id, [*others, node_id], others[0], ", ".join(others)))
    for node in inventory.nodes:
        if node.id not in covered:
            group_id = f"grp-{_label_part(user)}-{node.id}-{node_id}"
            suggestions.append(suggest(group_id, [node.id, node_id], node.id, node.id))
    return suggestions


def _declared_password_logins(inventory: InventoryConfig) -> set[tuple[str, str]]:
    """(node, account) pairs whose shared password the lab owner declared from the start."""
    return {
        (node_id, str(spec.attributes.get("target_user")))
        for spec in inventory.baseline_declarative_facts
        if spec.fact_type == FactType.PASSWORD_REUSE
        for node_id in [spec.node_id, spec.target_node_id, *(spec.attributes.get("nodes") or [])]
        if node_id
    }


def _password_opens(account: Fact, ssh_facts: Sequence[Fact]) -> bool:
    """True when the account certainly may log in to SSH with a password now."""
    if account.attributes.get("pwd_login") == "locked":
        return False
    is_root = account.attributes.get("user") == "root"
    return any(
        f.attributes.get("password_authentication") is True
        and (not is_root or f.attributes.get("permit_root_login") == "yes")
        for f in ssh_facts
    )


def _new_account_items(
    inventory: InventoryConfig,
    snapshot: Snapshot,
    facts: Sequence[Fact],
    ssh_by_node: dict[str, list[Fact]],
) -> list[AttentionItem]:
    groups = [f for f in facts if f.fact_type == FactType.PASSWORD_REUSE]
    declared = _declared_password_logins(inventory)
    start = inventory.lab.start.node_id
    items: list[AttentionItem] = []
    for account in facts:
        attrs = account.attributes
        if account.fact_type != FactType.LOCAL_ACCOUNT or attrs.get("login_shell") is False:
            continue
        node_id, user = account.node_id, str(attrs["user"])
        expected = attrs.get("expected") is not False
        if expected and (
            node_id == start
            or (node_id, user) in declared
            or not _password_opens(account, ssh_by_node.get(node_id, []))
        ):
            continue  # a regular account asks only when its password login was not declared
        already_answered = any(
            g.attributes.get("target_user") == user and node_id in _group_nodes(g) for g in groups
        )
        if already_answered:
            continue

        admin = " с правами администратора" if attrs.get("is_admin") is True else ""
        password_login = _ssh_password_state(ssh_by_node.get(node_id, []))
        locked = attrs.get("pwd_login") == "locked"
        reason = (
            "Это штатная запись, но в исходном описании стенда вход по паролю для неё закрыт."
            if expected
            else "Её нет в списке штатных записей узла."
        )
        details = (
            f"{reason} Если её пароль совпадает с паролем на другом узле, может появиться новый "
            "путь. Приложение пароли не проверяет, совпадение подтверждает владелец стенда."
        )
        if locked:
            details += " Вход по паролю для этой записи сейчас закрыт."
        if password_login is False:
            details += (
                f" Вход по паролю через SSH на {node_id} сейчас выключен, поэтому сейчас это "
                "не путь."
            )
        elif password_login is None:
            details += f" Разрешён ли вход по паролю через SSH на {node_id}, узел не сообщил."
        items.append(
            AttentionItem(
                id=f"att-account-{node_id}-{_short(user)}",
                kind="new_account",
                node_id=node_id,
                title=(
                    f"На узле {node_id} открыт вход по паролю для записи {user}{admin}"
                    if expected
                    else f"На узле {node_id} новая учётная запись {user}{admin}"
                ),
                details=details,
                fact_ids=[account.id, *(f.id for f in ssh_by_node.get(node_id, []))],
                suggested_facts=_password_suggestions(
                    inventory, account, groups, snapshot.target_node
                ),
            )
        )
    return items


def _declared_ports(inventory: InventoryConfig) -> set[tuple[str, int]]:
    """Ports the working operations need; every other listener is news to a human."""
    declared: set[tuple[str, int]] = set()
    for operation in inventory.working_operations:
        declared.update((flow.to_node, flow.port) for flow in operation.required_flows)
        port = urlsplit(operation.endpoint).port if operation.endpoint else None
        if port is not None:
            declared.add((operation.node_id, port))
    return declared


def _new_service_items(inventory: InventoryConfig, facts: Sequence[Fact]) -> list[AttentionItem]:
    """A listener nobody declared: only a human knows whether it lets anyone in."""
    declared = _declared_ports(inventory)
    start = inventory.lab.start.node_id
    answered = {
        (f.node_id, f.attributes.get("target_port"))
        for f in facts
        if f.fact_type == FactType.SIMULATED_VULN
    }
    items: list[AttentionItem] = []
    for fact in facts:
        attrs, node_id = fact.attributes, fact.node_id
        port, zones = attrs.get("port"), attrs.get("zones") or []
        if (
            fact.fact_type != FactType.OPEN_PORT
            or not isinstance(port, int)
            or not zones
            or node_id == start
            or attrs.get("service") == "ssh"
            or (node_id, port) in declared
            or (node_id, port) in answered
        ):
            continue
        service = str(attrs.get("service") or "tcp")[:40]
        items.append(
            AttentionItem(
                id=f"att-service-{node_id}-{port}",
                kind="new_service",
                node_id=node_id,
                title=f"На узле {node_id} новая служба: порт {port} ({service})",
                details=(
                    f"Порт открыт в сети {', '.join(str(z) for z in zones)}, для работы стенда он "
                    "не нужен. Приложение не подключается к чужим службам и не знает, требуют ли "
                    "они пароль. Если служба пускает без пароля или уязвима, может появиться "
                    "новый путь. Подтверждает это владелец стенда."
                ),
                fact_ids=[fact.id],
                suggested_facts=[
                    SuggestedFact(
                        fact_type=FactType.SIMULATED_VULN,
                        node_id=node_id,
                        target_node_id=node_id,
                        subject=f"Служба без пароля {node_id}:{port}",
                        rationale=(
                            f"Владелец стенда подтвердил: служба {service} на {node_id}:{port} "
                            "пускает без пароля"
                        ),
                        attributes={
                            "target_service": service,
                            "target_port": port,
                            "grants_access_level": "any",
                        },
                        button_label="Да, она пускает без пароля",
                    )
                ],
            )
        )
    return items


def _unknown_key_items(snapshot: Snapshot, facts: Sequence[Fact]) -> list[AttentionItem]:
    owned = {f.attributes.get("key_id") for f in facts if f.fact_type == FactType.SSH_KEY_IDENTITY}
    by_target: dict[tuple[str, str], list[Fact]] = {}
    for trust in facts:
        if trust.fact_type == FactType.SSH_KEY_TRUST:
            key_id = str(trust.attributes.get("key_id"))
            if key_id not in owned:
                by_target.setdefault((trust.node_id, key_id), []).append(trust)

    incomplete = snapshot.completeness != SnapshotCompleteness.COMPLETE
    items: list[AttentionItem] = []
    for (node_id, key_id), trusts in sorted(by_target.items())[:_MAX_LISTED_KEYS]:
        users = ", ".join(sorted({str(t.attributes.get("target_user")) for t in trusts}))
        details = (
            f"Ключ {key_id} открывает вход как {users}, но закрытой части этого ключа нет ни на "
            "одном узле стенда. Пути по нему модель не строит. Проверьте, чей это ключ, и "
            "удалите строку, если владелец неизвестен."
        )
        if incomplete:
            details += " Снимок неполный: владелец может быть на узле, который не ответил."
        items.append(
            AttentionItem(
                id=f"att-key-{node_id}-{_short(key_id)}",
                kind="unknown_key_owner",
                node_id=node_id,
                title=f"Узел {node_id} доверяет ключу неизвестного владельца",
                details=details,
                fact_ids=[t.id for t in trusts],
            )
        )
    return items


def _unknown_sshd_items(ssh_by_node: dict[str, list[Fact]]) -> list[AttentionItem]:
    items: list[AttentionItem] = []
    for node_id, ssh_facts in sorted(ssh_by_node.items()):
        unknown = [
            f
            for f in ssh_facts
            if f.attributes.get("password_authentication") is None
            and f.attributes.get("sshd_running") is not False
        ]
        if not unknown:
            continue
        ports = ", ".join(str(p) for p in sorted({int(f.attributes["port"]) for f in unknown}))
        items.append(
            AttentionItem(
                id=f"att-sshd-{node_id}",
                kind="unknown_sshd_config",
                node_id=node_id,
                title=f"Настройки SSH на узле {node_id} неизвестны",
                details=(
                    f"SSH слушает порт {ports}, но действующие настройки узел не знает: их не "
                    "удалось прочитать или файл изменили, а sshd не перезагрузили. "
                    "Разрешён ли вход по паролю, неизвестно, поэтому такие пути показаны как "
                    "условные. Проверьте конфигурацию на узле командой sshd -t."
                ),
                fact_ids=[f.id for f in unknown],
            )
        )
    return items


def build_attention_items(inventory: InventoryConfig, snapshot: Snapshot) -> list[AttentionItem]:
    """List new accounts, new services, ownerless keys and unreadable SSH settings."""
    facts = [f for f in snapshot.facts if f.status == FactStatus.ACTIVE and f.fresh]
    ssh_by_node: dict[str, list[Fact]] = {}
    for fact in facts:
        if fact.fact_type == FactType.OPEN_PORT and fact.attributes.get("service") == "ssh":
            ssh_by_node.setdefault(fact.node_id, []).append(fact)
    return [
        *_new_account_items(inventory, snapshot, facts, ssh_by_node),
        *_new_service_items(inventory, facts),
        *_unknown_key_items(snapshot, facts),
        *_unknown_sshd_items(ssh_by_node),
    ]


def open_questions(inventory: InventoryConfig, snapshot: Snapshot) -> set[str]:
    """IDs of remarks whose answer can open a path right now; the rest are only for information."""
    facts = {f.id: f for f in snapshot.facts}
    waiting = set()
    for item in build_attention_items(inventory, snapshot):
        related = [facts[i] for i in item.fact_ids if i in facts]
        if item.kind == "new_service" or (
            item.kind == "new_account" and _password_opens(related[0], related[1:])
        ):
            waiting.add(item.id)
    return waiting


__all__ = ["build_attention_items", "open_questions"]
