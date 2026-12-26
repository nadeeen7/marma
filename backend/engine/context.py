from __future__ import annotations

from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any
from uuid import UUID

from app.core.security import decrypt_secret
from app.db.models import AuthProfile, AuthType, Endpoint, EndpointSource, RoleHint, Target

if TYPE_CHECKING:
    from engine.http_client import LoggedHttpClient


@dataclass(slots=True)
class TargetSnapshot:
    """In-memory snapshot of a scan target."""

    id: UUID
    name: str
    base_url: str
    authorized_confirmed: bool
    allowed_hosts: list[str] = field(default_factory=list)
    spec_raw: dict[str, Any] | None = None

    @classmethod
    def from_orm(cls, target: Target) -> TargetSnapshot:
        return cls(
            id=target.id,
            name=target.name,
            base_url=target.base_url,
            authorized_confirmed=bool(target.authorized_confirmed),
            allowed_hosts=list(target.allowed_hosts or []),
            spec_raw=target.spec_raw,
        )


@dataclass(slots=True, repr=False)
class DecryptedAuthProfile:
    """Auth profile with its secret decrypted in memory only."""

    id: UUID
    label: str
    type: AuthType
    header_name: str | None = None
    secret: str | None = None
    refresh_token: str | None = None
    role_hint: RoleHint = RoleHint.NONE
    extra: dict[str, Any] = field(default_factory=dict)

    def __repr__(self) -> str:
        secret_state = "[REDACTED]" if self.secret else None
        return (
            f"DecryptedAuthProfile(id={self.id!r}, label={self.label!r}, "
            f"type={self.type!r}, header_name={self.header_name!r}, "
            f"secret={secret_state!r}, role_hint={self.role_hint!r})"
        )

    @classmethod
    def from_orm(cls, profile: AuthProfile) -> DecryptedAuthProfile:
        decrypted: str | None = None
        if profile.secret_encrypted:
            decrypted = decrypt_secret(profile.secret_encrypted)
        decrypted_refresh: str | None = None
        if getattr(profile, "refresh_token_encrypted", None):
            decrypted_refresh = decrypt_secret(profile.refresh_token_encrypted)
        return cls(
            id=profile.id,
            label=profile.label,
            type=profile.type,
            header_name=profile.header_name,
            secret=decrypted,
            refresh_token=decrypted_refresh,
            role_hint=profile.role_hint,
            extra=dict(profile.extra or {}),
        )


@dataclass(slots=True)
class EndpointSnapshot:
    """In-memory snapshot of a target endpoint."""

    id: UUID
    method: str
    path: str
    summary: str | None = None
    params: dict[str, Any] | list[Any] = field(default_factory=dict)
    request_schema: dict[str, Any] | None = None
    requires_auth: bool = True
    source: EndpointSource = EndpointSource.SPEC
    is_shadow: bool = False
    protocol: str = "rest"

    @classmethod
    def from_orm(cls, endpoint: Endpoint) -> EndpointSnapshot:
        return cls(
            id=endpoint.id,
            method=endpoint.method,
            path=endpoint.path,
            summary=endpoint.summary,
            params=endpoint.params if endpoint.params is not None else {},
            request_schema=endpoint.request_schema,
            requires_auth=bool(endpoint.requires_auth),
            source=endpoint.source,
            is_shadow=bool(endpoint.is_shadow),
            protocol=endpoint.protocol or "rest",
        )


@dataclass(slots=True)
class ScanContext:
    """Execution context passed to every check plugin."""

    scan_id: UUID
    target: TargetSnapshot
    auth_profiles: list[DecryptedAuthProfile]
    endpoints: list[EndpointSnapshot]
    config: dict[str, Any]
    http: LoggedHttpClient

    def get_auth_profile(self, identifier: UUID | str) -> DecryptedAuthProfile | None:
        """Look up an auth profile by UUID or case-insensitive label."""
        if isinstance(identifier, UUID):
            return next((p for p in self.auth_profiles if p.id == identifier), None)
        lowered = identifier.lower()
        return next((p for p in self.auth_profiles if p.label.lower() == lowered), None)

    def check_requirement(self, requirement: str) -> str | None:
        """Return ``None`` if ``requirement`` is met, or a clear skip reason otherwise."""
        req = requirement.strip()
        if req == "two_auth_profiles":
            if len(self.auth_profiles) < 2:
                return "needs 2 auth profiles"
            return None
        if req == "auth_profile":
            if len(self.auth_profiles) < 1:
                return "needs at least 1 auth profile"
            return None
        if req == "admin_profile":
            if not any(p.role_hint == RoleHint.ADMIN for p in self.auth_profiles):
                return "needs an admin auth profile"
            return None
        if req == "endpoints":
            if not self.endpoints:
                return "needs at least 1 endpoint"
            return None
        if req == "openapi_spec":
            if not self.target.spec_raw:
                return "needs an imported OpenAPI spec"
            return None
        return f"unmet requirement: {req}"

    def unmet_requirements(self, requirements: list[str] | tuple[str, ...]) -> list[str]:
        """Return human-readable reasons for any requirements not satisfied by this context."""
        reasons: list[str] = []
        for req in requirements:
            reason = self.check_requirement(req)
            if reason is not None:
                reasons.append(reason)
        return reasons
