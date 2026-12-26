from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any
from uuid import UUID

from app.db.models import CheckResultStatus, Confidence, Severity

if TYPE_CHECKING:
    from engine.context import ScanContext

# Reuse the database enum directly so engine statuses stay aligned with Postgres.
Status = CheckResultStatus

__all__ = [
    "BaseCheck",
    "CheckResult",
    "Confidence",
    "EvidenceData",
    "FindingData",
    "Severity",
    "Status",
]


@dataclass(slots=True)
class EvidenceData:
    """Captured HTTP exchange attached to a finding."""

    request_method: str
    request_url: str
    request_headers: dict[str, Any] = field(default_factory=dict)
    request_body: str | None = None
    response_status: int | None = None
    response_headers: dict[str, Any] = field(default_factory=dict)
    response_body: str | None = None
    response_time_ms: int | None = None
    note: str | None = None


@dataclass(slots=True)
class FindingData:
    """Security finding produced by a check plugin."""

    title: str
    severity: Severity
    confidence: Confidence
    description: str
    check_id: str = ""
    owasp_category: str | None = None
    cwe: str | None = None
    impact: str | None = None
    remediation: str | None = None
    endpoint_id: UUID | None = None
    method: str | None = None
    path: str | None = None
    evidence: list[EvidenceData] = field(default_factory=list)


@dataclass(slots=True)
class CheckResult:
    """Outcome of running a check (or one check execution unit)."""

    status: Status
    check_id: str = ""
    endpoint_id: UUID | None = None
    skip_reason: str | None = None
    error_message: str | None = None
    duration_ms: int | None = None
    findings: list[FindingData] = field(default_factory=list)

    @classmethod
    def passed(
        cls,
        *,
        check_id: str = "",
        endpoint_id: UUID | None = None,
        duration_ms: int | None = None,
    ) -> CheckResult:
        return cls(
            status=Status.PASSED,
            check_id=check_id,
            endpoint_id=endpoint_id,
            duration_ms=duration_ms,
        )

    @classmethod
    def finding(
        cls,
        findings: list[FindingData] | FindingData,
        *,
        check_id: str = "",
        endpoint_id: UUID | None = None,
        duration_ms: int | None = None,
    ) -> CheckResult:
        finding_list = [findings] if isinstance(findings, FindingData) else list(findings)
        return cls(
            status=Status.FINDING,
            check_id=check_id,
            endpoint_id=endpoint_id,
            duration_ms=duration_ms,
            findings=finding_list,
        )

    @classmethod
    def skipped(
        cls,
        reason: str,
        *,
        check_id: str = "",
        endpoint_id: UUID | None = None,
    ) -> CheckResult:
        return cls(
            status=Status.SKIPPED,
            check_id=check_id,
            endpoint_id=endpoint_id,
            skip_reason=reason,
        )

    @classmethod
    def failed(
        cls,
        error: str,
        *,
        check_id: str = "",
        endpoint_id: UUID | None = None,
        duration_ms: int | None = None,
    ) -> CheckResult:
        return cls(
            status=Status.FAILED,
            check_id=check_id,
            endpoint_id=endpoint_id,
            error_message=error,
            duration_ms=duration_ms,
        )


class BaseCheck(ABC):
    """Plugin contract for every Marma security check."""

    id: str = ""
    name: str = ""
    owasp: str = ""
    description: str = ""
    intrusive: bool = False
    requires: list[str] = []

    @abstractmethod
    def run(self, ctx: ScanContext) -> list[CheckResult]:
        """Execute this check using ``ctx.http`` and return structured results."""
        raise NotImplementedError
