"""Pydantic response schemas for Security Intelligence & Posture APIs."""

from __future__ import annotations

from datetime import datetime
from typing import Literal
from uuid import UUID

from pydantic import BaseModel, Field


class OwaspCoverageItem(BaseModel):
    category: str
    name: str
    status: Literal["vulnerable", "passed", "skipped"]
    label: str
    open_findings: int = 0
    total_findings: int = 0
    passed_checks: int = 0
    skipped_checks: int = 0
    highest_severity: str | None = None


class CweDistributionItem(BaseModel):
    cwe: str
    count: int
    open_count: int
    severity_breakdown: dict[str, int] = Field(default_factory=dict)
    status_breakdown: dict[str, int] = Field(default_factory=dict)


class EndpointRiskItem(BaseModel):
    endpoint: str
    open_findings: int
    total_findings: int
    risk_score: int
    highest_severity: str | None = None
    severity_breakdown: dict[str, int] = Field(default_factory=dict)


class RemediationProgress(BaseModel):
    open: int = 0
    fixed: int = 0
    accepted: int = 0
    false_positive: int = 0
    total: int = 0
    remediation_pct: float = 0.0


class CheckCoverage(BaseModel):
    passed: int = 0
    finding: int = 0
    skipped: int = 0
    failed: int = 0


class IntelligenceOverviewResponse(BaseModel):
    scope: Literal["workspace", "project", "target"]
    project_id: UUID | None = None
    target_id: UUID | None = None
    latest_scan_id: UUID | None = None
    assessed_targets: int = 0
    assessed: bool = False
    score: int | None = None
    grade: str = "N/A"
    open_findings: int = 0
    severity_breakdown: dict[str, int] = Field(default_factory=dict)
    status_breakdown: dict[str, int] = Field(default_factory=dict)
    check_coverage: CheckCoverage = Field(default_factory=CheckCoverage)
    remediation_progress: RemediationProgress = Field(default_factory=RemediationProgress)
    owasp_coverage: list[OwaspCoverageItem] = Field(default_factory=list)
    cwe_distribution: list[CweDistributionItem] = Field(default_factory=list)
    endpoint_risk: list[EndpointRiskItem] = Field(default_factory=list)
    last_assessed_at: datetime | None = None
    calculated_at: datetime
