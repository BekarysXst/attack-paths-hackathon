"""Sanitized push-report schema published by each registered lab node agent."""

from __future__ import annotations

from datetime import UTC, datetime
from ipaddress import IPv4Address
from typing import Literal

from pydantic import Field, IPvAnyAddress, field_validator, model_validator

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
    config_known: bool = Field(
        default=True,
        description="False, если `sshd -T` не выполнился: значения ниже неизвестны (None)",
    )
    password_authentication: bool | None = None
    permit_root_login: str | None = None
    pubkey_authentication: bool | None = None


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
    target_is_admin: bool = Field(
        default=False,
        description="Учётная запись имеет права администратора (uid 0 либо группа sudo/wheel)",
    )
    source_path: str = Field(
        default="/home/ops/.ssh/authorized_keys",
        max_length=256,
    )


class PublicKeyIdentityReport(StrictModel):
    """Key pair present on a node, reported as a SHA256 fingerprint only.

    Файл закрытого ключа лежит в ~/.ssh учётной записи; его содержимое узел не покидает.
    `origin="lab_label"` — этот ключ выдан узлу стендом (отпечаток есть в /etc/lab-keys),
    `origin="ssh_dir"` — любой другой, например скопированный.
    """

    user: str = Field(min_length=1, max_length=64)
    key_id: str = Field(min_length=1, max_length=128)
    key_comment: str | None = Field(default=None, max_length=128)
    requires_admin: bool = Field(
        default=False,
        description="Ключ доступен только администратору узла (например, лежит в /root/.ssh)",
    )
    origin: Literal["lab_label", "ssh_dir", "decoy"] = "lab_label"


class LocalAccountReport(StrictModel):
    """Local login account observed on a node; never contains password data or hashes."""

    user: str = Field(min_length=1, max_length=64)
    is_admin: bool = False
    login_shell: bool = True
    pwd_login: Literal["enabled", "locked", "unknown"] = Field(
        default="unknown",
        description=(
            "Состояние из `passwd -S` (P/L/NP), без чтения /etc/shadow; "
            "locked также у записи, которой sshd запрещает вход (AllowUsers, DenyUsers и группы) "
            "или вход по паролю, разрешённый на этом узле другим записям (Match)"
        ),
    )


class RejectedKeyReport(StrictModel):
    """Key that sshd of this node refused, from its own journal; a fingerprint, never a key."""

    key_id: str = Field(pattern=r"^SHA256:[A-Za-z0-9+/]{43}$")
    user: str = Field(pattern=r"^(?:[A-Za-z0-9_.-]{1,64}|\?)$")
    source_ip: IPvAnyAddress
    count: int = Field(ge=1)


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
    app_addresses: dict[str, IPv4Address] = Field(
        default_factory=dict,
        max_length=16,
        description="Адрес узла в каждой прикладной сети, к которой он сейчас подключён",
    )
    listening_services: list[ListeningServiceReport] = Field(default_factory=list)
    sshd_config: SshdEffectiveConfigReport | None = None
    authorized_keys: list[AuthorizedKeyReport] = Field(default_factory=list)
    public_key_identities: list[PublicKeyIdentityReport] = Field(default_factory=list)
    local_accounts: list[LocalAccountReport] = Field(default_factory=list)
    peer_reachability: list[PeerReachabilityReport] = Field(default_factory=list)
    rejected_keys: list[RejectedKeyReport] = Field(default_factory=list, max_length=200)
    mgmt_isolation_ok: bool = True
    mgmt_isolation_notes: str | None = Field(default=None, max_length=256)

    @field_validator("reported_at")
    @classmethod
    def _validate_date(cls, value: datetime) -> datetime:
        try:
            value.astimezone(UTC)
        except (OverflowError, OSError) as exc:
            raise ValueError("Дата вне допустимых пределов") from exc
        return value

    @model_validator(mode="after")
    def _validate_no_secrets(self) -> AgentNodeReport:
        for k in self.authorized_keys:
            validate_no_secret_keys_or_values(k.key_id, field_path="authorized_keys.key_id")
            if k.key_comment:
                validate_no_secret_keys_or_values(
                    k.key_comment, field_path="authorized_keys.key_comment"
                )
        for p in self.public_key_identities:
            validate_no_secret_keys_or_values(p.key_id, field_path="public_key_identities.key_id")
        return self
