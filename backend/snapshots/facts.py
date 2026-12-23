"""Manual and declarative scenario facts lifecycle, expiration, and conflict detection."""

from __future__ import annotations

import hashlib
import uuid
from collections.abc import Collection, Sequence
from datetime import UTC, datetime
from typing import Any

from backend.contracts import (
    AgentNodeReport,
    Fact,
    FactConflict,
    FactsListResponse,
    FactSource,
    FactStatus,
    FactType,
    InventoryConfig,
    ManualFactCreateRequest,
    ManualFactRevokeRequest,
    PublicKeyIdentityReport,
    utc_now,
)
from backend.snapshots.db import (
    Database,
    ImmutableRecordError,
    RecordNotFoundError,
    StoredAgentReport,
)

DEFAULT_EXPECTED_ACCOUNTS: tuple[str, ...] = ("root", "ops")

_DEFAULT_SERVICE_PORTS: dict[str, int] = {
    "ssh": 22,
    "http": 8080,
    "web": 8080,
    "app": 8000,
    "db": 5432,
}


def ensure_utc(dt: datetime) -> datetime:
    """Normalize a naive or offset datetime to timezone-aware UTC."""
    return dt.replace(tzinfo=UTC) if dt.tzinfo is None else dt.astimezone(UTC)


def _key_label(key_id: str, comment: str | None) -> str:
    """Readable key name; the full fingerprint stays in the fact attributes."""
    short = f"{key_id[:15]}…" if len(key_id) > 16 else key_id
    return f"«{comment}» ({short})" if comment else short


def _short_hash(raw: str) -> str:
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:10]


def _is_generic_service_name(name: str) -> bool:
    low = name.strip().lower()
    return low in ("", "unknown", "tcp") or low.startswith(("tcp-", "sshd"))


def _dedupe_by_id(facts: Sequence[Fact]) -> list[Fact]:
    """Keep one fact per ID: a key listed twice in a file is still one observation."""
    unique: dict[str, Fact] = {}
    for fact in facts:
        unique.setdefault(fact.id, fact)
    return list(unique.values())


def _merge_identities(
    identities: Sequence[PublicKeyIdentityReport],
) -> list[PublicKeyIdentityReport]:
    """Merge the same key seen as a lab label and in ~/.ssh; the easiest access to it wins."""
    merged: dict[tuple[str, str], PublicKeyIdentityReport] = {}
    for ident in sorted(
        identities, key=lambda p: (p.user, p.key_id, p.origin != "ssh_dir", p.key_comment or "")
    ):
        key = (ident.user, ident.key_id)
        known = merged.get(key)
        if known is None:
            merged[key] = ident
        else:
            merged[key] = known.model_copy(
                update={
                    "requires_admin": known.requires_admin and ident.requires_admin,
                    "key_comment": known.key_comment or ident.key_comment,
                }
            )
    return list(merged.values())


def agent_report_to_facts(
    report: AgentNodeReport,
    *,
    fresh: bool,
    expected_accounts: Collection[str] | None = None,
) -> list[Fact]:
    """Convert one anonymized AgentNodeReport into deterministic model-compatible Fact items.

    `expected_accounts` comes from the inventory node; None means the inventory default.
    """
    observed_at = ensure_utc(report.reported_at)
    status = FactStatus.ACTIVE if fresh else FactStatus.STALE
    facts: list[Fact] = []

    sshd = report.sshd_config
    sshd_ports = set(sshd.ports) if sshd is not None and sshd.running else set()
    sshd_known = sshd is not None and sshd.config_known

    sorted_services = sorted(
        report.listening_services,
        key=lambda s: (s.port, s.service, s.bind_address, tuple(sorted(s.zones))),
    )
    for svc in sorted_services:
        zones = sorted(set(svc.zones))
        service = svc.service
        if svc.port in sshd_ports and _is_generic_service_name(service):
            service = "ssh"  # sshd moved to a port the agent has no label for
        attrs: dict[str, Any] = {
            "port": svc.port,
            "protocol": svc.protocol,
            "service": service,
            "bind_address": svc.bind_address,
            "zones": zones,
        }
        if service.lower() == "ssh" or svc.port == 22 or svc.port in sshd_ports:
            # An explicit None tells the model "sshd settings are unknown", not "disabled".
            settings = sshd if sshd_known else None
            attrs["password_authentication"] = (
                settings.password_authentication if settings else None
            )
            attrs["permit_root_login"] = settings.permit_root_login if settings else None
            attrs["pubkey_authentication"] = settings.pubkey_authentication if settings else None
            attrs["sshd_running"] = sshd.running if sshd is not None else None

        sig = f"{service}|{svc.bind_address}|{','.join(zones)}"
        facts.append(
            Fact(
                id=f"auto-port-{report.node_id}-{svc.port}-{_short_hash(sig)}",
                fact_type=FactType.OPEN_PORT,
                node_id=report.node_id,
                subject=(
                    f"Открытый порт {svc.port}/{svc.protocol} "
                    f"({service}) на {report.node_id}"
                ),
                attributes=attrs,
                source=FactSource.AUTO,
                observed_at=observed_at,
                fresh=fresh,
                status=status,
                rationale=(
                    f"Автоматический отчёт агента {report.agent_id}: "
                    f"служба {service} слушает {svc.bind_address}:{svc.port} "
                    f"(зоны: {', '.join(zones) or 'нет'})"
                ),
            )
        )

    sorted_auth_keys = sorted(
        report.authorized_keys,
        key=lambda k: (k.target_user, k.key_id, tuple(k.from_restrictions), k.source_path),
    )
    for key in sorted_auth_keys:
        # OpenSSH matches from= patterns with `!` negations, so order and signs stay as written.
        restrictions = list(key.from_restrictions)
        key_attrs: dict[str, Any] = {
            "target_user": key.target_user,
            "target_is_admin": key.target_is_admin,
            "key_id": key.key_id,
            "from_restrictions": restrictions,
            "source_path": key.source_path,
        }
        if key.key_comment is not None:
            key_attrs["key_comment"] = key.key_comment
        sig = f"{key.target_user}|{key.key_id}|{','.join(restrictions)}|{key.source_path}"
        facts.append(
            Fact(
                id=f"auto-ssh-trust-{report.node_id}-{_short_hash(sig)}",
                fact_type=FactType.SSH_KEY_TRUST,
                node_id=report.node_id,
                subject=(
                    f"SSH-ключ {_key_label(key.key_id, key.key_comment)} "
                    f"открывает вход {key.target_user}@{report.node_id}"
                ),
                attributes=key_attrs,
                source=FactSource.AUTO,
                observed_at=observed_at,
                fresh=fresh,
                status=status,
                rationale=(
                    f"Автоматический отчёт агента {report.agent_id}: "
                    f"доверенный публичный ключ в {key.source_path}"
                ),
            )
        )

    for ident in _merge_identities(report.public_key_identities):
        ident_attrs: dict[str, Any] = {
            "user": ident.user,
            "key_id": ident.key_id,
            "requires_admin": ident.requires_admin,
            "origin": ident.origin,
        }
        if ident.key_comment is not None:
            ident_attrs["key_comment"] = ident.key_comment
        sig = f"{ident.user}|{ident.key_id}"
        facts.append(
            Fact(
                id=f"auto-ssh-id-{report.node_id}-{_short_hash(sig)}",
                fact_type=FactType.SSH_KEY_IDENTITY,
                node_id=report.node_id,
                subject=(
                    f"SSH-ключ {_key_label(ident.key_id, ident.key_comment)} "
                    f"лежит на {report.node_id} у {ident.user}"
                ),
                attributes=ident_attrs,
                source=FactSource.AUTO,
                observed_at=observed_at,
                fresh=fresh,
                status=status,
                rationale=(
                    f"Автоматический отчёт агента {report.agent_id}: "
                    "идентификатор публичного ключа из *.pub"
                ),
            )
        )

    expected = DEFAULT_EXPECTED_ACCOUNTS if expected_accounts is None else expected_accounts
    for account in sorted(report.local_accounts, key=lambda a: a.user):
        is_expected = account.user in expected
        facts.append(
            Fact(
                id=f"auto-account-{report.node_id}-{_short_hash(account.user)}",
                fact_type=FactType.LOCAL_ACCOUNT,
                node_id=report.node_id,
                subject=f"Учётная запись {account.user} на {report.node_id}",
                attributes={
                    "user": account.user,
                    "is_admin": account.is_admin,
                    "login_shell": account.login_shell,
                    "pwd_login": account.pwd_login,
                    "expected": is_expected,
                },
                source=FactSource.AUTO,
                observed_at=observed_at,
                fresh=fresh,
                status=status,
                rationale=(
                    f"Автоматический отчёт агента {report.agent_id}: учётная запись "
                    f"{'из штатного списка узла' if is_expected else 'вне штатного списка узла'}"
                ),
            )
        )

    sorted_reach = sorted(
        report.peer_reachability,
        key=lambda r: (r.network, r.target_node, r.port, r.service, r.reachable),
    )
    for probe in sorted_reach:
        reach_attrs: dict[str, Any] = {
            "network": probe.network,
            "target_node": probe.target_node,
            "port": probe.port,
            "service": probe.service,
            "reachable": probe.reachable,
        }
        facts.append(
            Fact(
                id=(
                    f"auto-reach-{report.node_id}-{probe.target_node}-"
                    f"{probe.network}-{probe.port}-{_short_hash(probe.service)}"
                ),
                fact_type=FactType.NETWORK_REACHABILITY,
                node_id=report.node_id,
                target_node_id=probe.target_node,
                subject=(
                    f"Сетевая доступность {report.node_id} -> {probe.target_node}:{probe.port} "
                    f"({probe.network}): {'доступно' if probe.reachable else 'недоступно'}"
                ),
                attributes=reach_attrs,
                source=FactSource.AUTO,
                observed_at=observed_at,
                fresh=fresh,
                status=status,
                rationale=(
                    f"Автоматический отчёт агента {report.agent_id}: "
                    f"проверка TCP {probe.network} -> {probe.target_node}:{probe.port} "
                    f"({probe.service}) = {probe.reachable}"
                ),
            )
        )

    facts.append(
        Fact(
            id=f"auto-mgmt-{report.node_id}",
            fact_type=FactType.MGMT_ISOLATION,
            node_id=report.node_id,
            subject=(
                f"Изоляция служебной сети mgmt на узле {report.node_id}: "
                f"{'соблюдена' if report.mgmt_isolation_ok else 'НАРУШЕНА'}"
            ),
            attributes={
                "mgmt_isolation_ok": report.mgmt_isolation_ok,
                "notes": report.mgmt_isolation_notes,
            },
            source=FactSource.AUTO,
            observed_at=observed_at,
            fresh=fresh,
            status=status,
            rationale=(
                report.mgmt_isolation_notes
                or f"Автоматический отчёт агента {report.agent_id}: проверка изоляции mgmt"
            ),
        )
    )

    return _dedupe_by_id(facts)


def collect_latest_auto_facts(
    latest_reports: dict[str, StoredAgentReport],
    *,
    stale_after_sec: int,
    now: datetime,
    inventory: InventoryConfig | None = None,
) -> list[Fact]:
    """Convert latest stored agent reports into auto facts with freshness evaluation."""
    node_map = inventory.node_map() if inventory is not None else {}
    ts_now = ensure_utc(now)
    auto_facts: list[Fact] = []
    for node_id in sorted(latest_reports):
        stored = latest_reports[node_id]
        age_seconds = max(0.0, (ts_now - stored.received_at).total_seconds())
        is_fresh = age_seconds <= stale_after_sec
        spec = node_map.get(node_id)
        auto_facts.extend(
            agent_report_to_facts(
                stored.report,
                fresh=is_fresh,
                expected_accounts=spec.expected_accounts if spec is not None else None,
            )
        )
    return auto_facts


def evaluate_manual_fact_status(fact: Fact, *, now: datetime) -> Fact:
    """Apply automatic expiration check (`expires_at <= now`) without mutating DB."""
    ts_now = ensure_utc(now)
    if (
        fact.status == FactStatus.ACTIVE
        and fact.expires_at is not None
        and ensure_utc(fact.expires_at) <= ts_now
    ):
        return fact.model_copy(update={"status": FactStatus.EXPIRED, "fresh": False})
    return fact.model_copy(update={"fresh": fact.status == FactStatus.ACTIVE})


def _ssh_ports_of(ssh_facts: Sequence[Fact]) -> set[int]:
    """Ports where the node really serves SSH; 22 when the node reports no SSH listener."""
    ports = {p for f in ssh_facts if isinstance(p := f.attributes.get("port"), int)}
    return ports or {_DEFAULT_SERVICE_PORTS["ssh"]}


def _find_refuted_reachability(
    reach_facts: Sequence[Fact],
    *,
    port: int | set[int] | None,
    required_network: str | None = None,
) -> Fact | None:
    """Return a refuting auto reachability fact only when all matching probes report False."""
    ports = {port} if isinstance(port, int) else port
    matching = [
        rf
        for rf in reach_facts
        if (ports is None or rf.attributes.get("port") in ports)
        and (required_network is None or rf.attributes.get("network") == required_network)
    ]
    if not matching:
        return None
    if any(rf.attributes.get("reachable") is True for rf in matching):
        return None
    for rf in matching:
        if rf.attributes.get("reachable") is False:
            return rf
    return None


def _find_conflict_for_manual_fact(
    mf: Fact,
    ssh_by_node: dict[str, list[Fact]],
    reach_by_pair: dict[tuple[str, str], list[Fact]],
    reach_by_target: dict[str, list[Fact]],
) -> tuple[Fact, str, str] | None:
    """Return (auto_fact, conflict_node_id, reason) if an active auto fact explicitly refutes mf."""
    if mf.fact_type == FactType.PASSWORD_REUSE:
        target_svc = str(mf.attributes.get("target_service", "ssh")).strip().lower()
        if target_svc == "ssh":
            check_nodes: list[str]
            if mf.target_node_id and mf.target_node_id != mf.node_id:
                check_nodes = [mf.target_node_id]
            else:
                raw_nodes = mf.attributes.get("nodes")
                if isinstance(raw_nodes, list) and raw_nodes:
                    check_nodes = [str(n) for n in raw_nodes]
                else:
                    check_nodes = [mf.node_id]

            for nid in check_nodes:
                for af in ssh_by_node.get(nid, ()):
                    if af.attributes.get("sshd_running") is False:
                        return (
                            af,
                            nid,
                            f"Ручной факт password_reuse ссылается на SSH узла {nid}, "
                            "но автоматический отчёт фиксирует остановку sshd",
                        )
                    if af.attributes.get("password_authentication") is False:
                        return (
                            af,
                            nid,
                            f"Ручной факт password_reuse предполагает парольный вход на {nid}, "
                            "но автоматический отчёт фиксирует password_authentication=False",
                        )

            if mf.target_node_id and mf.target_node_id != mf.node_id:
                refuted = _find_refuted_reachability(
                    reach_by_pair.get((mf.node_id, mf.target_node_id), ()),
                    port=_ssh_ports_of(ssh_by_node.get(mf.target_node_id, ())),
                )
                if refuted is not None:
                    return (
                        refuted,
                        mf.target_node_id,
                        f"Ручной факт password_reuse предполагает доступ "
                        f"{mf.node_id} -> {mf.target_node_id} по SSH, "
                        "но автоматический отчёт фиксирует reachable=False",
                    )

    elif mf.fact_type == FactType.STORED_CREDENTIAL:
        raw_target = mf.target_node_id or mf.attributes.get("target_node")
        target_node = str(raw_target).strip() if isinstance(raw_target, str) else ""
        target_svc = str(mf.attributes.get("target_service", "ssh")).strip().lower()
        raw_port = mf.attributes.get("target_port")
        port = raw_port if isinstance(raw_port, int) else _DEFAULT_SERVICE_PORTS.get(target_svc)

        if target_node and target_node != mf.node_id:
            refuted = _find_refuted_reachability(
                reach_by_pair.get((mf.node_id, target_node), ()),
                port=(
                    _ssh_ports_of(ssh_by_node.get(target_node, ()))
                    if target_svc == "ssh"
                    else port
                ),
            )
            if refuted is not None:
                return (
                    refuted,
                    target_node,
                    f"Ручной факт stored_credential ({mf.node_id} -> {target_node}:{port}) "
                    "опровергнут автоматическим отчётом (reachable=False)",
                )

        if target_node and (target_svc == "ssh" or port == 22):
            auth_method = str(
                mf.attributes.get("cred_kind") or mf.attributes.get("auth_method") or ""
            ).lower()
            for af in ssh_by_node.get(target_node, ()):
                if af.attributes.get("sshd_running") is False:
                    return (
                        af,
                        target_node,
                        f"Ручной факт stored_credential ссылается на SSH узла {target_node}, "
                        "но автоматический отчёт фиксирует sshd_running=False",
                    )
                pwd_auth = af.attributes.get("password_authentication")
                pub_auth = af.attributes.get("pubkey_authentication")
                if auth_method == "password" and pwd_auth is False:
                    return (
                        af,
                        target_node,
                        f"Ручной факт stored_credential (вход по паролю) на {target_node} "
                        "опровергнут отчётом password_authentication=False",
                    )
                if pwd_auth is False and pub_auth is False:
                    return (
                        af,
                        target_node,
                        f"Ручной факт stored_credential ссылается на SSH узла {target_node}, "
                        "но отключены и password_authentication, и pubkey_authentication",
                    )

    elif mf.fact_type == FactType.SIMULATED_VULN:
        target_svc = str(mf.attributes.get("target_service", "http")).strip().lower()
        raw_port = mf.attributes.get("target_port")
        port = raw_port if isinstance(raw_port, int) else _DEFAULT_SERVICE_PORTS.get(target_svc)
        req_net_raw = mf.attributes.get("requires_reachable_from")
        req_net = str(req_net_raw) if isinstance(req_net_raw, str) else None
        if port is not None:
            refuted = _find_refuted_reachability(
                reach_by_target.get(mf.node_id, ()),
                port=port,
                required_network=req_net,
            )
            if refuted is not None:
                return (
                    refuted,
                    mf.node_id,
                    f"Учебный сценарий на {mf.node_id}:{port} опровергнут "
                    "автоматическим отчётом сетевой недоступности (reachable=False)",
                )

    return None


def detect_fact_conflicts(
    auto_facts: Sequence[Fact],
    manual_facts: Sequence[Fact],
) -> tuple[list[Fact], list[Fact], list[FactConflict]]:
    """Detect conflicts between active manual and fresh auto facts without overwriting auto."""
    ssh_by_node: dict[str, list[Fact]] = {}
    reach_by_pair: dict[tuple[str, str], list[Fact]] = {}
    reach_by_target: dict[str, list[Fact]] = {}

    for af in auto_facts:
        if af.status != FactStatus.ACTIVE or not af.fresh:
            continue
        if af.fact_type in (FactType.OPEN_PORT, FactType.SERVICE):
            svc_name = str(af.attributes.get("service", "")).lower()
            if svc_name == "ssh" or af.attributes.get("port") == 22:
                ssh_by_node.setdefault(af.node_id, []).append(af)
        elif af.fact_type == FactType.NETWORK_REACHABILITY:
            target = af.target_node_id or af.attributes.get("target_node")
            if isinstance(target, str):
                reach_by_pair.setdefault((af.node_id, target), []).append(af)
                reach_by_target.setdefault(target, []).append(af)

    auto_conflict_links: dict[str, str] = {}
    updated_manual: list[Fact] = []
    conflicts: list[FactConflict] = []

    for mf in manual_facts:
        if mf.status != FactStatus.ACTIVE or not mf.fresh:
            updated_manual.append(mf.model_copy(update={"conflict_with_fact_id": None}))
            continue

        conflict = _find_conflict_for_manual_fact(mf, ssh_by_node, reach_by_pair, reach_by_target)
        if conflict is None:
            updated_manual.append(mf.model_copy(update={"conflict_with_fact_id": None}))
            continue

        af, conflict_node_id, reason = conflict
        updated_manual.append(mf.model_copy(update={"conflict_with_fact_id": af.id}))
        auto_conflict_links.setdefault(af.id, mf.id)
        conflicts.append(
            FactConflict(
                auto_fact_id=af.id,
                manual_fact_id=mf.id,
                node_id=conflict_node_id,
                reason=reason,
            )
        )

    updated_auto = [
        af.model_copy(update={"conflict_with_fact_id": auto_conflict_links.get(af.id)})
        for af in auto_facts
    ]
    return updated_auto, updated_manual, conflicts


def _require_active_manual_fact(db: Database, fact_id: str) -> Fact:
    """A revoked or replaced fact is history: a second change must not rewrite it."""
    existing = db.get_manual_fact(fact_id)
    if existing is None:
        raise RecordNotFoundError("Ручной факт не найден")
    if existing.status != FactStatus.ACTIVE:
        raise ImmutableRecordError("Ручной факт уже отозван или заменён")
    return existing


class ManualFactsService:
    """Service managing declarative baseline, manual, and simulated scenario facts."""

    @staticmethod
    def seed_baseline_facts(
        db: Database,
        inventory: InventoryConfig,
        *,
        now: datetime | None = None,
    ) -> list[Fact]:
        """Idempotently load inventory.baseline_declarative_facts when manual_facts is empty."""
        ts_now = ensure_utc(now) if now is not None else utc_now()
        node_map = inventory.node_map()

        with db.transaction():
            if db.list_manual_facts():
                return []

            inserted: list[Fact] = []
            for spec in inventory.baseline_declarative_facts:
                if spec.node_id not in node_map:
                    raise ValueError(
                        f"Стартовый факт '{spec.id}' ссылается на неизвестный узел '{spec.node_id}'"
                    )
                if spec.target_node_id is not None and spec.target_node_id not in node_map:
                    raise ValueError(
                        f"Стартовый факт '{spec.id}' ссылается на неизвестный целевой узел "
                        f"'{spec.target_node_id}'"
                    )
                fact = Fact(
                    id=spec.id,
                    fact_type=spec.fact_type,
                    node_id=spec.node_id,
                    target_node_id=spec.target_node_id,
                    subject=spec.subject,
                    attributes=dict(spec.attributes),
                    source=FactSource.MANUAL,
                    observed_at=ts_now,
                    fresh=True,
                    status=FactStatus.ACTIVE,
                    rationale=spec.rationale,
                    is_simulation=spec.is_simulation,
                    scenario_name=spec.scenario_name,
                    author=spec.author,
                )
                inserted.append(db.insert_manual_fact(fact))
            return inserted

    @staticmethod
    def create_manual_fact(
        db: Database,
        inventory: InventoryConfig,
        req: ManualFactCreateRequest,
        *,
        now: datetime | None = None,
    ) -> Fact:
        """Create a manual/simulation fact, optionally superseding an existing fact."""
        node_map = inventory.node_map()
        if req.node_id not in node_map:
            raise ValueError(f"Узел '{req.node_id}' отсутствует в инвентаре стенда")
        if req.target_node_id is not None and req.target_node_id not in node_map:
            raise ValueError(f"Целевой узел '{req.target_node_id}' отсутствует в инвентаре стенда")

        ts_now = ensure_utc(now) if now is not None else utc_now()
        expires_at = ensure_utc(req.expires_at) if req.expires_at is not None else None

        fact = Fact(
            id=f"mf-{uuid.uuid4().hex[:12]}",
            fact_type=req.fact_type,
            node_id=req.node_id,
            target_node_id=req.target_node_id,
            subject=req.subject,
            attributes=dict(req.attributes),
            source=FactSource.MANUAL,
            observed_at=ts_now,
            fresh=True,
            status=FactStatus.ACTIVE,
            rationale=req.rationale,
            is_simulation=req.is_simulation,
            scenario_name=req.scenario_name,
            author=req.author,
            expires_at=expires_at,
            supersedes_fact_id=req.supersedes_fact_id,
        )

        with db.transaction():
            if req.supersedes_fact_id is not None:
                _require_active_manual_fact(db, req.supersedes_fact_id)
                db.update_manual_fact_status(req.supersedes_fact_id, FactStatus.SUPERSEDED)
            created = db.insert_manual_fact(fact)

        return evaluate_manual_fact_status(created, now=ts_now)

    @staticmethod
    def revoke_manual_fact(
        db: Database,
        fact_id: str,
        req: ManualFactRevokeRequest,
        *,
        now: datetime | None = None,
    ) -> Fact:
        """Revoke an existing manual fact while preserving audit history in SQLite."""
        ts_now = ensure_utc(now) if now is not None else utc_now()
        with db.transaction():
            _require_active_manual_fact(db, fact_id)
            return db.update_manual_fact_status(
                fact_id,
                FactStatus.REVOKED,
                revoked_at=ts_now,
                revoked_by=req.author,
                revoke_reason=req.reason,
            )

    @staticmethod
    def list_facts(
        db: Database,
        inventory: InventoryConfig,
        *,
        node_id: str | None = None,
        source: FactSource | str | None = None,
        status: FactStatus | str | None = None,
        now: datetime | None = None,
    ) -> FactsListResponse:
        """Return merged auto + manual facts with freshness, expiration, and source conflicts."""
        ts_now = ensure_utc(now) if now is not None else utc_now()
        source_filter = FactSource(source) if source is not None else None
        status_filter = FactStatus(status) if status is not None else None

        with db.connect():
            version = db.get_manual_facts_version()
            latest_reports = db.get_latest_agent_reports()
            raw_manual = db.list_manual_facts()

        auto_facts = collect_latest_auto_facts(
            latest_reports,
            stale_after_sec=inventory.timing.stale_after_sec,
            now=ts_now,
            inventory=inventory,
        )
        manual_facts = [evaluate_manual_fact_status(mf, now=ts_now) for mf in raw_manual]

        updated_auto, updated_manual, _ = detect_fact_conflicts(auto_facts, manual_facts)
        combined = [*updated_auto, *updated_manual]

        filtered = [
            fact
            for fact in combined
            if (node_id is None or fact.node_id == node_id)
            and (source_filter is None or fact.source == source_filter)
            and (status_filter is None or fact.status == status_filter)
        ]

        return FactsListResponse(
            manual_facts_version=version,
            total_count=len(filtered),
            items=filtered,
        )


__all__ = [
    "ManualFactsService",
    "agent_report_to_facts",
    "collect_latest_auto_facts",
    "detect_fact_conflicts",
    "ensure_utc",
    "evaluate_manual_fact_status",
]
