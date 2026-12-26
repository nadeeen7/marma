import enum
import uuid
from datetime import datetime
from typing import Any

from sqlalchemy import (
    Boolean,
    DateTime,
    Enum,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    text,
)
from sqlalchemy.dialects.postgresql import ARRAY, JSONB, UUID
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db.base import Base, TimestampUUIDMixin


def _enum_values(enum_cls: type[enum.Enum]) -> list[str]:
    return [member.value for member in enum_cls]


def _pg_enum(enum_cls: type[enum.Enum], name: str) -> Enum:
    return Enum(
        enum_cls,
        name=name,
        native_enum=True,
        values_callable=_enum_values,
        validate_strings=True,
    )


class SpecSource(enum.StrEnum):
    FILE = "file"
    URL = "url"
    NONE = "none"


class AuthType(enum.StrEnum):
    BEARER = "bearer"
    JWT = "jwt"
    API_KEY = "api_key"
    BASIC = "basic"
    CUSTOM_HEADER = "custom_header"
    NONE = "none"


class RoleHint(enum.StrEnum):
    USER = "user"
    ADMIN = "admin"
    NONE = "none"


class EndpointSource(enum.StrEnum):
    SPEC = "spec"
    MANUAL = "manual"
    HAR = "har"
    POSTMAN = "postman"
    DISCOVERED = "discovered"


class ScanStatus(enum.StrEnum):
    QUEUED = "queued"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"
    CANCELLED = "cancelled"


class CheckResultStatus(enum.StrEnum):
    PASSED = "passed"
    FINDING = "finding"
    SKIPPED = "skipped"
    FAILED = "failed"


class Severity(enum.StrEnum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class Confidence(enum.StrEnum):
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


class FindingStatus(enum.StrEnum):
    OPEN = "open"
    FIXED = "fixed"
    ACCEPTED = "accepted"
    FALSE_POSITIVE = "false_positive"


class ReportFormat(enum.StrEnum):
    HTML = "html"
    PDF = "pdf"
    JSON = "json"
    SARIF = "sarif"


class Project(TimestampUUIDMixin, Base):
    __tablename__ = "projects"

    name: Mapped[str] = mapped_column(String(200), nullable=False)
    description: Mapped[str | None] = mapped_column(Text, nullable=True)

    targets: Mapped[list["Target"]] = relationship(
        back_populates="project",
        cascade="all, delete-orphan",
        passive_deletes=True,
    )


class Target(TimestampUUIDMixin, Base):
    __tablename__ = "targets"

    project_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("projects.id", ondelete="CASCADE"),
        nullable=False,
    )
    name: Mapped[str] = mapped_column(String(200), nullable=False)
    base_url: Mapped[str] = mapped_column(String(500), nullable=False)
    spec_source: Mapped[SpecSource] = mapped_column(
        _pg_enum(SpecSource, "spec_source"),
        nullable=False,
        default=SpecSource.NONE,
        server_default=text("'none'"),
    )
    spec_raw: Mapped[dict[str, Any] | None] = mapped_column(JSONB, nullable=True)
    authorized_confirmed: Mapped[bool] = mapped_column(
        Boolean,
        nullable=False,
        default=False,
        server_default=text("false"),
    )
    authorized_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )
    allowed_hosts: Mapped[list[str]] = mapped_column(
        ARRAY(Text),
        nullable=False,
        default=list,
        server_default=text("'{}'::text[]"),
    )
    tech_stack: Mapped[str | None] = mapped_column(String(200), nullable=True)

    project: Mapped["Project"] = relationship(back_populates="targets")
    auth_profiles: Mapped[list["AuthProfile"]] = relationship(
        back_populates="target",
        cascade="all, delete-orphan",
        passive_deletes=True,
    )
    endpoints: Mapped[list["Endpoint"]] = relationship(
        back_populates="target",
        cascade="all, delete-orphan",
        passive_deletes=True,
    )
    scans: Mapped[list["Scan"]] = relationship(
        back_populates="target",
        cascade="all, delete-orphan",
        passive_deletes=True,
    )


class AuthProfile(TimestampUUIDMixin, Base):
    __tablename__ = "auth_profiles"

    target_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("targets.id", ondelete="CASCADE"),
        nullable=False,
    )
    label: Mapped[str] = mapped_column(String(120), nullable=False)
    type: Mapped[AuthType] = mapped_column(
        _pg_enum(AuthType, "auth_type"),
        nullable=False,
        default=AuthType.NONE,
        server_default=text("'none'"),
    )
    header_name: Mapped[str | None] = mapped_column(String(120), nullable=True)
    secret_encrypted: Mapped[str | None] = mapped_column(Text, nullable=True)
    refresh_token_encrypted: Mapped[str | None] = mapped_column(Text, nullable=True)
    role_hint: Mapped[RoleHint] = mapped_column(
        _pg_enum(RoleHint, "role_hint"),
        nullable=False,
        default=RoleHint.NONE,
        server_default=text("'none'"),
    )
    extra: Mapped[dict[str, Any]] = mapped_column(
        JSONB,
        nullable=False,
        default=dict,
        server_default=text("'{}'::jsonb"),
    )

    target: Mapped["Target"] = relationship(back_populates="auth_profiles")


class Endpoint(TimestampUUIDMixin, Base):
    __tablename__ = "endpoints"

    target_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("targets.id", ondelete="CASCADE"),
        nullable=False,
    )
    method: Mapped[str] = mapped_column(String(16), nullable=False)
    path: Mapped[str] = mapped_column(String(1024), nullable=False)
    summary: Mapped[str | None] = mapped_column(Text, nullable=True)
    params: Mapped[dict[str, Any] | list[Any]] = mapped_column(
        JSONB,
        nullable=False,
        default=dict,
        server_default=text("'{}'::jsonb"),
    )
    request_schema: Mapped[dict[str, Any] | None] = mapped_column(JSONB, nullable=True)
    requires_auth: Mapped[bool] = mapped_column(
        Boolean,
        nullable=False,
        default=True,
        server_default=text("true"),
    )
    source: Mapped[EndpointSource] = mapped_column(
        _pg_enum(EndpointSource, "endpoint_source"),
        nullable=False,
        default=EndpointSource.SPEC,
        server_default=text("'spec'"),
    )
    is_shadow: Mapped[bool] = mapped_column(
        Boolean,
        nullable=False,
        default=False,
        server_default=text("false"),
    )
    safe_to_mutate: Mapped[bool] = mapped_column(
        Boolean,
        nullable=False,
        default=False,
        server_default=text("false"),
    )
    protocol: Mapped[str] = mapped_column(
        String(32),
        nullable=False,
        default="rest",
        server_default=text("'rest'"),
    )

    target: Mapped["Target"] = relationship(back_populates="endpoints")
    check_results: Mapped[list["CheckResult"]] = relationship(
        back_populates="endpoint",
        passive_deletes=True,
    )


class Scan(TimestampUUIDMixin, Base):
    __tablename__ = "scans"

    target_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("targets.id", ondelete="CASCADE"),
        nullable=False,
    )
    status: Mapped[ScanStatus] = mapped_column(
        _pg_enum(ScanStatus, "scan_status"),
        nullable=False,
        default=ScanStatus.QUEUED,
        server_default=text("'queued'"),
    )
    config: Mapped[dict[str, Any]] = mapped_column(
        JSONB,
        nullable=False,
        default=dict,
        server_default=text("'{}'::jsonb"),
    )
    started_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )
    finished_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )
    totals: Mapped[dict[str, int]] = mapped_column(
        JSONB,
        nullable=False,
        default=lambda: {"passed": 0, "finding": 0, "skipped": 0, "failed": 0},
        server_default=text('\'{"passed": 0, "finding": 0, "skipped": 0, "failed": 0}\'::jsonb'),
    )

    target: Mapped["Target"] = relationship(back_populates="scans")
    check_results: Mapped[list["CheckResult"]] = relationship(
        back_populates="scan",
        cascade="all, delete-orphan",
        passive_deletes=True,
    )
    findings: Mapped[list["Finding"]] = relationship(
        back_populates="scan",
        cascade="all, delete-orphan",
        passive_deletes=True,
    )
    http_logs: Mapped[list["HttpLog"]] = relationship(
        back_populates="scan",
        cascade="all, delete-orphan",
        passive_deletes=True,
    )
    reports: Mapped[list["Report"]] = relationship(
        back_populates="scan",
        cascade="all, delete-orphan",
        passive_deletes=True,
    )


class CheckResult(TimestampUUIDMixin, Base):
    __tablename__ = "check_results"

    scan_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("scans.id", ondelete="CASCADE"),
        nullable=False,
    )
    check_id: Mapped[str] = mapped_column(String(120), nullable=False)
    endpoint_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("endpoints.id", ondelete="SET NULL"),
        nullable=True,
    )
    status: Mapped[CheckResultStatus] = mapped_column(
        _pg_enum(CheckResultStatus, "check_result_status"),
        nullable=False,
    )
    skip_reason: Mapped[str | None] = mapped_column(Text, nullable=True)
    error_message: Mapped[str | None] = mapped_column(Text, nullable=True)
    duration_ms: Mapped[int | None] = mapped_column(Integer, nullable=True)

    scan: Mapped["Scan"] = relationship(back_populates="check_results")
    endpoint: Mapped["Endpoint | None"] = relationship(back_populates="check_results")
    findings: Mapped[list["Finding"]] = relationship(
        back_populates="check_result",
        passive_deletes=True,
    )


class Finding(TimestampUUIDMixin, Base):
    __tablename__ = "findings"
    __table_args__ = (
        Index("ix_findings_scan_id_severity", "scan_id", "severity"),
        Index("ix_findings_fingerprint", "fingerprint"),
    )

    scan_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("scans.id", ondelete="CASCADE"),
        nullable=False,
    )
    check_result_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("check_results.id", ondelete="SET NULL"),
        nullable=True,
    )
    check_id: Mapped[str] = mapped_column(String(120), nullable=False)
    title: Mapped[str] = mapped_column(String(300), nullable=False)
    severity: Mapped[Severity] = mapped_column(
        _pg_enum(Severity, "severity"),
        nullable=False,
    )
    confidence: Mapped[Confidence] = mapped_column(
        _pg_enum(Confidence, "confidence"),
        nullable=False,
    )
    owasp_category: Mapped[str | None] = mapped_column(String(64), nullable=True)
    cwe: Mapped[str | None] = mapped_column(String(64), nullable=True)
    description: Mapped[str] = mapped_column(Text, nullable=False)
    impact: Mapped[str | None] = mapped_column(Text, nullable=True)
    remediation: Mapped[str | None] = mapped_column(Text, nullable=True)
    status: Mapped[FindingStatus] = mapped_column(
        _pg_enum(FindingStatus, "finding_status"),
        nullable=False,
        default=FindingStatus.OPEN,
        server_default=text("'open'"),
    )
    fingerprint: Mapped[str] = mapped_column(String(128), nullable=False)
    ai_explanation: Mapped[dict[str, Any] | None] = mapped_column(JSONB, nullable=True)
    ai_explanation_helpful: Mapped[bool | None] = mapped_column(Boolean, nullable=True)
    ai_fix_patch: Mapped[dict[str, Any] | None] = mapped_column(JSONB, nullable=True)

    scan: Mapped["Scan"] = relationship(back_populates="findings")
    check_result: Mapped["CheckResult | None"] = relationship(back_populates="findings")
    evidence: Mapped[list["Evidence"]] = relationship(
        back_populates="finding",
        cascade="all, delete-orphan",
        passive_deletes=True,
    )


class Evidence(TimestampUUIDMixin, Base):
    __tablename__ = "evidence"

    finding_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("findings.id", ondelete="CASCADE"),
        nullable=False,
    )
    request_method: Mapped[str] = mapped_column(String(16), nullable=False)
    request_url: Mapped[str] = mapped_column(Text, nullable=False)
    request_headers: Mapped[dict[str, Any]] = mapped_column(
        JSONB,
        nullable=False,
        default=dict,
        server_default=text("'{}'::jsonb"),
    )
    request_body: Mapped[str | None] = mapped_column(Text, nullable=True)
    response_status: Mapped[int | None] = mapped_column(Integer, nullable=True)
    response_headers: Mapped[dict[str, Any]] = mapped_column(
        JSONB,
        nullable=False,
        default=dict,
        server_default=text("'{}'::jsonb"),
    )
    response_body: Mapped[str | None] = mapped_column(Text, nullable=True)
    response_time_ms: Mapped[int | None] = mapped_column(Integer, nullable=True)
    note: Mapped[str | None] = mapped_column(Text, nullable=True)

    finding: Mapped["Finding"] = relationship(back_populates="evidence")


class HttpLog(TimestampUUIDMixin, Base):
    __tablename__ = "http_log"
    __table_args__ = (Index("ix_http_log_scan_id", "scan_id"),)

    scan_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("scans.id", ondelete="CASCADE"),
        nullable=False,
    )
    auth_profile_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("auth_profiles.id", ondelete="SET NULL"),
        nullable=True,
    )
    request_method: Mapped[str] = mapped_column(String(16), nullable=False)
    request_url: Mapped[str] = mapped_column(Text, nullable=False)
    request_headers: Mapped[dict[str, Any]] = mapped_column(
        JSONB,
        nullable=False,
        default=dict,
        server_default=text("'{}'::jsonb"),
    )
    request_body: Mapped[str | None] = mapped_column(Text, nullable=True)
    response_status: Mapped[int | None] = mapped_column(Integer, nullable=True)
    response_headers: Mapped[dict[str, Any]] = mapped_column(
        JSONB,
        nullable=False,
        default=dict,
        server_default=text("'{}'::jsonb"),
    )
    response_body: Mapped[str | None] = mapped_column(Text, nullable=True)
    response_time_ms: Mapped[int | None] = mapped_column(Integer, nullable=True)
    error: Mapped[str | None] = mapped_column(Text, nullable=True)

    scan: Mapped["Scan"] = relationship(back_populates="http_logs")
    auth_profile: Mapped["AuthProfile | None"] = relationship()


class Report(TimestampUUIDMixin, Base):
    __tablename__ = "reports"

    scan_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("scans.id", ondelete="CASCADE"),
        nullable=False,
    )
    format: Mapped[ReportFormat] = mapped_column(
        _pg_enum(ReportFormat, "report_format"),
        nullable=False,
    )
    file_path: Mapped[str] = mapped_column(Text, nullable=False)

    scan: Mapped["Scan"] = relationship(back_populates="reports")
