"""Whitelist of attributes allowed in manual facts (SPEC 2.1, 4, T19)."""

from __future__ import annotations

import re
import unicodedata
from collections.abc import Callable, Mapping
from typing import Any

from backend.api.errors import bad_request, invalid_field
from backend.contracts import FactType, InventoryConfig, ManualFactCreateRequest, utc_now
from backend.snapshots.facts import ensure_utc

# Anything that hides or reorders text on the screen and in the journal.
_BIDI = frozenset("\u200e\u200f\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069")
_SECRET_RE = re.compile(
    r"\$(?:1|2[abxy]?|5|6|7|y|gy|apr1|sha1|argon2[a-z]*)\$"
    r"|(?<![0-9A-Za-z])[0-9a-f]{32,128}(?![0-9A-Za-z])"
    r"|(?:парол\w*|password|passwd|pwd)\s*[:=]\s*\S",
    re.IGNORECASE,
)

Check = Callable[[Any, InventoryConfig], bool]
_LABEL_RE = re.compile(r"[\w.:@/>\-]{1,64}")
_MAX_GROUP_NODES = 32


def _label(value: Any, _inv: InventoryConfig) -> bool:
    return isinstance(value, str) and _LABEL_RE.fullmatch(value) is not None


def _one_of(*allowed: str) -> Check:
    return lambda value, _inv: isinstance(value, str) and value in allowed


def _port(value: Any, _inv: InventoryConfig) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and 1 <= value <= 65535


def _node(value: Any, inv: InventoryConfig) -> bool:
    return isinstance(value, str) and value in inv.node_map()


def _nodes(value: Any, inv: InventoryConfig) -> bool:
    return (
        isinstance(value, list)
        and 1 <= len(value) <= _MAX_GROUP_NODES
        and all(_node(item, inv) for item in value)
    )


def _model_network(value: Any, inv: InventoryConfig) -> bool:
    return isinstance(value, str) and any(
        net.id == value and net.included_in_model for net in inv.networks
    )


def _scope(value: Any, _inv: InventoryConfig) -> bool:
    return isinstance(value, str) and len(value) <= 128


_ACCESS = _one_of("any", "admin")
_CREDENTIAL_KIND = _one_of("ssh_key", "password", "unspecified")

ALLOWED_ATTRIBUTES: dict[FactType, dict[str, Check]] = {
    FactType.PASSWORD_REUSE: {
        "group_id": _label,
        "nodes": _nodes,
        "target_service": _label,
        "target_access_level": _ACCESS,
        "target_user": _label,
        "scope": _scope,
    },
    FactType.STORED_CREDENTIAL: {
        "cred_id": _label,
        "cred_kind": _CREDENTIAL_KIND,
        "target_node": _node,
        "target_service": _label,
        "target_port": _port,
        "target_access_level": _ACCESS,
        "scope": _scope,
    },
    FactType.SIMULATED_VULN: {
        "target_service": _label,
        "target_port": _port,
        "grants_access_level": _ACCESS,
        "requires_reachable_from": _model_network,
        "scope": _scope,
    },
}


def check_texts(texts: Mapping[str, str | None]) -> None:
    """Refuse control characters and anything that looks like a password or its hash."""
    for field, text in texts.items():
        if text is None:
            continue
        if any(
            ch in _BIDI or (unicodedata.category(ch) == "Cc" and ch not in "\n\t") for ch in text
        ):
            raise invalid_field("Текст содержит недопустимые управляющие символы", field=field)
        if _SECRET_RE.search(text):
            raise invalid_field(
                "Похоже на пароль или его хеш. Опишите основание без самого пароля", field=field
            )


def check_manual_fact(body: ManualFactCreateRequest, inventory: InventoryConfig) -> None:
    """Refuse unknown nodes, attributes outside the whitelist and values of a wrong shape."""
    node_map = inventory.node_map()
    if body.node_id not in node_map:
        raise bad_request("Указанный узел отсутствует в инвентаре стенда", field="node_id")
    if body.target_node_id is not None and body.target_node_id not in node_map:
        raise bad_request(
            "Указанный целевой узел отсутствует в инвентаре стенда", field="target_node_id"
        )
    if body.expires_at is not None:
        try:
            expired = ensure_utc(body.expires_at) <= utc_now()
        except OverflowError as exc:
            raise invalid_field(
                "Срок действия вне допустимых пределов", field="expires_at"
            ) from exc
        if expired:
            raise invalid_field("Срок действия факта уже прошёл", field="expires_at")

    scope = body.attributes.get("scope")
    check_texts(
        {
            "subject": body.subject,
            "rationale": body.rationale,
            "author": body.author,
            "scenario_name": body.scenario_name,
            "attributes": scope if isinstance(scope, str) else None,
        }
    )

    allowed = ALLOWED_ATTRIBUTES.get(body.fact_type, {})
    if any(name not in allowed for name in body.attributes):
        raise invalid_field(
            f"Недопустимый атрибут. Разрешены: {', '.join(sorted(allowed))}", field="attributes"
        )
    for name, value in body.attributes.items():
        if not allowed[name](value, inventory):
            raise invalid_field("Недопустимое значение атрибута", field=f"attributes.{name}")


__all__ = ["ALLOWED_ATTRIBUTES", "check_manual_fact", "check_texts"]
