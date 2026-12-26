from datetime import datetime
from typing import Any
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, field_validator

from app.db.models import CheckResultStatus, Confidence, FindingStatus, ScanStatus, Severity
from engine.registry import discover_checks


class ScanCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    target_id: UUID
    checks: list[str] | None = None
    auth_profile_ids: list[UUID] | None = None
    include_intrusive: bool = False
    rate_limit_rps: float = Field(default=5.0, gt=0, le=100.0)
    delay_ms: int = Field(default=0, ge=0, le=10000)
    timeout_s: float = Field(default=10.0, gt=0, le=120.0)
    max_requests: int | None = Field(default=None, ge=1, le=10000)
    rate_limit_burst: int | None = Field(default=None, ge=2, le=200)
    bola_sample_ids: dict[str, list[str]] | list[str] | None = None

    @field_validator("checks")
    @classmethod
    def validate_checks(cls, value: list[str] | None) -> list[str] | None:
        if value is None:
            return None
        cleaned = [item.strip() for item in value if isinstance(item, str) and item.strip()]
        if not cleaned:
            raise ValueError(
                "checks cannot be empty. Omit 'checks' to run all checks, "
                "or provide at least one valid check ID."
            )
        available = discover_checks()
        unknown = [cid for cid in cleaned if cid not in available]
        if unknown:
            raise ValueError(
                f"Unknown check ID(s): {', '.join(unknown)}. "
                "Call GET /api/v1/checks to list valid check IDs."
            )
        return list(dict.fromkeys(cleaned))


class ScanRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: UUID
    target_id: UUID
    status: ScanStatus
    config: dict[str, Any]
    started_at: datetime | None
    finished_at: datetime | None
    totals: dict[str, int]
    created_at: datetime
    updated_at: datetime


class CompareFindingItem(BaseModel):
    id: UUID
    check_id: str
    title: str
    severity: Severity
    confidence: Confidence
    status: FindingStatus
    fingerprint: str
    owasp_category: str | None


class ScanCompareResponse(BaseModel):
    scan_a_id: UUID
    scan_b_id: UUID
    target_id: UUID
    new: list[CompareFindingItem]
    fixed: list[CompareFindingItem]
    still_open: list[CompareFindingItem]
    counts: dict[str, int]


class CheckResultRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: UUID
    scan_id: UUID
    check_id: str
    endpoint_id: UUID | None
    status: CheckResultStatus
    skip_reason: str | None
    error_message: str | None
    duration_ms: int | None
    created_at: datetime


class AttackChainNodeRead(BaseModel):
    id: str
    finding_id: UUID
    check_id: str
    title: str
    severity: Severity
    status: FindingStatus
    method: str | None = None
    path: str | None = None
    owasp_category: str | None = None


class AttackChainEdgeRead(BaseModel):
    id: str
    source: str
    target: str
    rule_id: str
    reason: str


class AttackChainResponse(BaseModel):
    scan_id: UUID
    nodes: list[AttackChainNodeRead]
    edges: list[AttackChainEdgeRead]
