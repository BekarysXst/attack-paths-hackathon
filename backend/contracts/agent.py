"""Sanitized push-report schema published by each registered lab node agent."""

from __future__ import annotations

from datetime import datetime
from typing import Literal

from pydantic import Field, model_validator

from backend.contracts.common import (
    CONTRACT_SCHEMA_VERSION,
    StrictModel,
    validate_no_secret_keys_or_values,
)


class ListeningServiceReport(StrictModel):
    """Observed open TCP port and service on a node."""

    port: int = Field(ge=1, le=65535)
    protocol: Literal["tcp"] = "tcp"
    service: str = Field(min_length=1, max_length=64)
    bind_address: str = Field(min_length=1, max_length=64)
    zones: list[str] = Field(
        default_factory=list,
        description="Прикладные сетевые зоны (user/core), в которых слушает порт",
    )


class SshdEffectiveConfigReport(StrictModel):
    """Effective non-secret sshd configuration collected via `sshd -T`."""

    running: bool
    ports: list[int] = Field(default_factory=list)
    password_authentication: bool = False
    permit_root_login: str = "no"
    pubkey_authentication: bool = True


class AuthorizedKeyReport(StrictModel):
    """Sanitized public key trust entry from authorized_keys (no private keys)."""

    target_user: str = Field(min_length=1, max_length=64)
    key_id: str = Field(
        min_length=1,
        max_length=128,
        description="Идентификатор публичного ключа (отпечаток SHA256 или учебная метка)",
    )
    key_comment: str | None = Field(default=None, max_length=128)
    from_restrictions: list[str] = Field(
        default_factory=list,
        description="Опции from= из authorized_keys, ограничивающие область доверия",
    )
    source_path: str = Field(
        default="/home/ops/.ssh/authorized_keys",
        max_length=256,
    )


class PublicKeyIdentityReport(StrictModel):
    """Public key identifier present on a node (read from *.pub only, never private keys)."""

    user: str = Field(min_length=1, max_length=64)
    key_id: str = Field(min_length=1, max_length=128)
    key_comment: str | None = Field(default=None, max_length=128)


class PeerReachabilityReport(StrictModel):
    """Verified reachability probe to a peer node in an application network zone."""

    network: str = Field(min_length=1, max_length=32)
    target_node: str = Field(min_length=1, max_length=64)
    port: int = Field(ge=1, le=65535)
    service: str = Field(min_length=1, max_length=64)
    reachable: bool


class AgentNodeReport(StrictModel):
    """Complete anonymized state report pushed by a lab node over mgmt network."""

    schema_version: str = CONTRACT_SCHEMA_VERSION
    node_id: str = Field(min_length=1, max_length=64)
    agent_id: str = Field(min_length=1, max_length=64)
    reported_at: datetime
    listening_services: list[ListeningServiceReport] = Field(default_factory=list)
    sshd_config: SshdEffectiveConfigReport | None = None
    authorized_keys: list[AuthorizedKeyReport] = Field(default_factory=list)
    public_key_identities: list[PublicKeyIdentityReport] = Field(default_factory=list)
    peer_reachability: list[PeerReachabilityReport] = Field(default_factory=list)
    mgmt_isolation_ok: bool = True
    mgmt_isolation_notes: str | None = Field(default=None, max_length=256)

    @model_validator(mode="after")
    def _validate_no_secrets(self) -> AgentNodeReport:
        for k in self.authorized_keys:
            validate_no_secret_keys_or_values(k.key_id, field_path="authorized_keys.key_id")
            if k.key_comment:
                validate_no_secret_keys_or_values(
                    k.key_comment, field_path="authorized_keys.key_comment"
                )
        for p in self.public_key_identities:
            validate_no_secret_keys_or_values(
                p.key_id, field_path="public_key_identities.key_id"
            )
        return self
