"""Runtime settings of the API service, read once from the environment at startup."""

from __future__ import annotations

import logging
import os
from collections.abc import Mapping
from dataclasses import dataclass, field

logger = logging.getLogger("attack_paths.api")

_TRUE = frozenset({"1", "true", "yes", "on"})
_FALSE = frozenset({"0", "false", "no", "off"})


def _env_bool(env: Mapping[str, str], name: str, default: bool) -> bool:
    raw = env.get(name, "").strip().lower()
    if not raw:
        return default
    if raw in _TRUE:
        return True
    if raw in _FALSE:
        return False
    logger.warning("Setting %s is not a boolean, using default", name)
    return default


def _env_number(env: Mapping[str, str], name: str) -> float | None:
    raw = env.get(name, "").strip()
    if not raw:
        return None
    try:
        value = float(raw)
    except ValueError:
        value = -1.0
    if not 0 <= value <= 1_000_000_000:
        logger.warning("Setting %s is not a valid number, using default", name)
        return None
    return value


def _parse_agent_tokens(raw: str) -> dict[str, str] | None:
    """Parse `ws=...,web=...`; None means "not configured".

    A malformed value still counts as configured: broken protection must not become no protection.
    """
    if not raw.strip():
        return None
    tokens: dict[str, str] = {}
    for item in raw.split(","):
        node_id, sep, token = item.strip().partition("=")
        if sep and node_id.strip() and token.strip():
            tokens[node_id.strip()] = token.strip()
        elif item.strip():
            logger.warning("AGENT_TOKENS contains an entry without node=token, entry ignored")
    return tokens


@dataclass(frozen=True)
class ApiSettings:
    """Service settings; None in a timing field means "derive from the agent report interval"."""

    auto_check: bool = False
    auto_check_min_gap_sec: float = 2.0
    auto_check_retry_sec: float = 60.0
    auto_check_grace_sec: float | None = None
    monitor_tick_sec: float = 1.0
    ops_watch_sec: float = 0.0
    report_wait_sec: float | None = None
    agent_reports_keep: int = 60
    max_body_bytes: int = 256 * 1024
    max_report_bytes: int = 1024 * 1024
    agent_tokens: Mapping[str, str] | None = field(default=None, repr=False)
    operator_code: str | None = field(default=None, repr=False)
    cors_origins: tuple[str, ...] = ()
    ui_actions: bool = False
    # The owner of the lab chose to work without a code; a forgotten code is not the same thing.
    operator_open: bool = False
    settle_sec: float = 0.0
    trusted_proxies: tuple[str, ...] = ("frontend",)

    @classmethod
    def from_env(cls, env: Mapping[str, str] | None = None) -> ApiSettings:
        """Build settings from environment variables (see README for the list)."""
        src = os.environ if env is None else env
        ops_watch = _env_number(src, "OPS_WATCH_SEC")
        keep = _env_number(src, "AGENT_REPORTS_KEEP")
        max_body = _env_number(src, "MAX_BODY_BYTES")
        max_report = _env_number(src, "MAX_REPORT_BYTES")
        settle = _env_number(src, "SETTLE_SEC")
        is_open = _env_bool(src, "OPERATOR_OPEN", False)
        origins = tuple(o.strip() for o in src.get("CORS_ORIGINS", "").split(",") if o.strip())
        proxies = tuple(
            p.strip() for p in src.get("TRUSTED_PROXIES", "frontend").split(",") if p.strip()
        )
        return cls(
            auto_check=_env_bool(src, "AUTO_CHECK", True),
            ops_watch_sec=30.0 if ops_watch is None else ops_watch,
            report_wait_sec=_env_number(src, "REPORT_WAIT_SEC"),
            agent_reports_keep=60 if keep is None else max(2, int(keep)),
            max_body_bytes=256 * 1024 if max_body is None else max(1024, int(max_body)),
            max_report_bytes=1024 * 1024 if max_report is None else max(1024, int(max_report)),
            agent_tokens=_parse_agent_tokens(src.get("AGENT_TOKENS", "")),
            # OPERATOR_OPEN lets anyone who can open the page act as the operator (a live demo).
            operator_code=None if is_open else src.get("OPERATOR_CODE", "").strip() or None,
            operator_open=is_open,
            cors_origins=origins,
            ui_actions=_env_bool(src, "UI_ACTIONS", False),
            settle_sec=12.0 if settle is None else settle,
            trusted_proxies=proxies,
        )


__all__ = ["ApiSettings", "logger"]
