"""Shared enums, constants, and sanitization validators for /api/v1 contracts."""

from __future__ import annotations

from datetime import UTC, datetime
from enum import StrEnum
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

API_VERSION = "v1"
API_PREFIX = "/api/v1"
CONTRACT_SCHEMA_VERSION = "1.1.0"

# Forbidden field names in any manual fact or API payload (SPEC 2.1, 4, T19).
FORBIDDEN_SECRET_KEYS: frozenset[str] = frozenset(
    {
        "password",
        "passwd",
        "passphrase",
        "secret",
        "private_key",
        "privkey",
        "id_rsa",
        "id_ed25519",
        "shadow",
        "hash",
        "password_hash",
        "ntlm",
        "token_secret",
        "api_secret",
        "raw_body",
        "cookie",
        "bearer",
    }
)

# Non-secret boolean configuration flags reported by sshd -T (SPEC 2.1, ARCH).
SAFE_BOOLEAN_CONFIG_KEYS: frozenset[str] = frozenset(
    {
        "password_authentication",
        "password_auth",
        "password_auth_enabled",
    }
)

FORBIDDEN_SECRET_PATTERNS: tuple[str, ...] = (
    "BEGIN OPENSSH PRIVATE KEY",
    "BEGIN RSA PRIVATE KEY",
    "BEGIN PRIVATE KEY",
    "BEGIN EC PRIVATE KEY",
    "$6$",
    "$y$",
    "$2b$",
)


def utc_now() -> datetime:
    """Return current timezone-aware UTC timestamp."""
    return datetime.now(UTC)


def validate_no_secret_keys_or_values(payload: Any, *, field_path: str = "payload") -> None:
    """Recursively reject secret-like keys or private-key/hash values (SPEC 2.1, 4, T19).

    Raises ValueError with field path only — never includes the offending value in the error.
    """
    if isinstance(payload, dict):
        for raw_key, value in payload.items():
            key_norm = str(raw_key).strip().lower()
            nested_path = f"{field_path}.{raw_key}"
            if key_norm in SAFE_BOOLEAN_CONFIG_KEYS and (value is None or isinstance(value, bool)):
                continue
            if key_norm in FORBIDDEN_SECRET_KEYS or any(
                forbidden in key_norm
                for forbidden in ("password", "private_key", "secret", "shadow", "passphrase")
            ):
                raise ValueError(f"Поле '{nested_path}' запрещено политикой обезличенности данных")
            validate_no_secret_keys_or_values(value, field_path=nested_path)
    elif isinstance(payload, list):
        for idx, item in enumerate(payload):
            validate_no_secret_keys_or_values(item, field_path=f"{field_path}[{idx}]")
    elif isinstance(payload, str):
        for marker in FORBIDDEN_SECRET_PATTERNS:
            if marker in payload:
                raise ValueError(
                    f"Поле '{field_path}' содержит запрещённый формат секретных данных"
                )


class StrictModel(BaseModel):
    """Base contract model with strict extra-field rejection."""

    model_config = ConfigDict(extra="forbid", populate_by_name=True)


class OperatingMode(StrEnum):
    LAB = "lab"
    DEMO = "demo"


class NetworkLayer(StrEnum):
    APPLICATION = "application"
    MANAGEMENT = "management"


class AccessLevel(StrEnum):
    ANY = "any"
    ADMIN = "admin"


class Role(StrEnum):
    OBSERVER = "observer"
    OPERATOR = "operator"


class FactSource(StrEnum):
    AUTO = "auto"
    MANUAL = "manual"


class FactType(StrEnum):
    OPEN_PORT = "open_port"
    SERVICE = "service"
    NETWORK_REACHABILITY = "network_reachability"
    SSH_KEY_TRUST = "ssh_key_trust"
    SSH_KEY_IDENTITY = "ssh_key_identity"
    LOCAL_ACCOUNT = "local_account"
    PASSWORD_REUSE = "password_reuse"
    STORED_CREDENTIAL = "stored_credential"
    SIMULATED_VULN = "simulated_vuln"
    MGMT_ISOLATION = "mgmt_isolation"


MANUAL_FACT_TYPES: frozenset[FactType] = frozenset(
    {
        FactType.PASSWORD_REUSE,
        FactType.STORED_CREDENTIAL,
        FactType.SIMULATED_VULN,
    }
)

AUTO_ONLY_FACT_TYPES: frozenset[FactType] = frozenset(
    {
        FactType.OPEN_PORT,
        FactType.SERVICE,
        FactType.NETWORK_REACHABILITY,
        FactType.SSH_KEY_TRUST,
        FactType.SSH_KEY_IDENTITY,
        FactType.LOCAL_ACCOUNT,
        FactType.MGMT_ISOLATION,
    }
)


class FactStatus(StrEnum):
    ACTIVE = "active"
    STALE = "stale"
    REVOKED = "revoked"
    EXPIRED = "expired"
    SUPERSEDED = "superseded"


class NodeCoverageStatus(StrEnum):
    FRESH = "fresh"
    STALE = "stale"
    MISSING = "missing"


class SnapshotCompleteness(StrEnum):
    COMPLETE = "complete"
    INCOMPLETE = "incomplete"
    STALE = "stale"
    ABORTED = "aborted"


class PathStatus(StrEnum):
    CONFIRMED = "confirmed"
    CONDITIONAL = "conditional"
    INSUFFICIENT_DATA = "insufficient_data"


class OperationStatus(StrEnum):
    PASSED = "passed"
    FAILED = "failed"
    NOT_RUN = "not_run"
    BASELINE_FAILED = "baseline_failed"


class CheckStatus(StrEnum):
    PENDING = "pending"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"


class OverallVerdict(StrEnum):
    PATHS_FOUND = "paths_found"
    NO_PATHS_VERIFIED = "no_paths_verified"
    PLAN_REJECTED_OPS_FAILED = "plan_rejected_ops_failed"
    INCOMPLETE_CHECK = "incomplete_check"
    MGMT_ISOLATION_VIOLATED = "mgmt_isolation_violated"
    BASELINE_OPS_FAILED = "baseline_ops_failed"


class PlanOptimalityStatus(StrEnum):
    MINIMAL_PROVEN = "minimal_proven"
    FEASIBLE_UNPROVEN = "feasible_unproven"
    INFEASIBLE_CONFLICT = "infeasible_conflict"
    SEARCH_INCOMPLETE = "search_incomplete"
    DATA_INCOMPLETE = "data_incomplete"


class RoundStatus(StrEnum):
    RUNNING = "running"
    AWAITING_RENDER = "awaiting_render"
    COMPLETED_WITHIN_LIMIT = "completed_within_limit"
    COMPLETED_OVER_LIMIT = "completed_over_limit"
    COMPLETED_NO_PATH = "completed_no_path"
    CANCELLED = "cancelled"
    FAILED = "failed"


class ApiErrorDetail(StrictModel):
    """Sanitized validation error item: reports field and reason only, never raw input."""

    field: str | None = Field(default=None, description="Поле запроса, вызвавшее ошибку")
    reason: str = Field(..., description="Понятное описание причины отказа без сырых данных")


class ApiErrorResponse(StrictModel):
    """Standard error response envelope without echoing invalid raw payloads."""

    error_code: str
    message: str
    details: list[ApiErrorDetail] = Field(default_factory=list)
