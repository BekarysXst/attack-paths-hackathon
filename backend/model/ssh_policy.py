"""OpenSSH source-address and login policy rules used by the model (pure functions)."""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Sequence


def _wildcard_match(value: str, pattern: str) -> bool:
    """OpenSSH `match_pattern`: only `*` and `?` are special."""
    regex = "".join(".*" if ch == "*" else "." if ch == "?" else re.escape(ch) for ch in pattern)
    return re.fullmatch(regex, value) is not None


def from_restriction_allows(restrictions: Sequence[str], source_ip: str | None) -> bool:
    """Evaluate `from="..."` of authorized_keys exactly like sshd with `UseDNS no`.

    - no restriction: any source is allowed;
    - a matching negated pattern (`!pattern`) always wins;
    - otherwise at least one positive pattern must match;
    - CIDR is compared by real mask; a malformed CIDR (for example with host bits set)
      makes sshd refuse the key, so it is refused here as well.
    """
    patterns = [raw.strip().lower() for raw in restrictions if raw.strip()]
    if not patterns:
        return True
    if not source_ip:
        return False
    address = ipaddress.ip_address(source_ip)

    allowed = False
    for raw in patterns:
        negated = raw.startswith("!")
        pattern = raw[1:] if negated else raw
        if "/" in pattern:
            try:
                matched = address in ipaddress.ip_network(pattern, strict=True)
            except ValueError:
                return False
        else:
            matched = _wildcard_match(source_ip.lower(), pattern)
        if not matched:
            continue
        if negated:
            return False
        allowed = True
    return allowed


def root_login_allowed(permit_root_login: str | None, *, by_password: bool) -> bool | None:
    """Tell whether PermitRootLogin lets root in; None when the setting is unknown."""
    if permit_root_login is None:
        return None
    value = permit_root_login.strip().lower()
    if value == "yes":
        return True
    if value in ("prohibit-password", "without-password"):
        return not by_password
    if value in ("no", "forced-commands-only"):
        return False
    return None
