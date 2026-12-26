"""Deterministic Security Scorecard (A-F) and SVG badge generator.

Scoring formula:
    - Start at 100 points.
    - Subtract points for each finding with status == "open":
        * critical: -25
        * high:     -10
        * medium:   -4
        * low:      -1
        * info / unknown: 0
    - Clamp numeric score to [0, 100].

Grade thresholds:
    - 90..100 -> A
    - 80..89  -> B
    - 65..79  -> C
    - 50..64  -> D
    - 0..49   -> F

Mandatory grade caps (never improve the calculated grade):
    - Any open Critical finding -> maximum grade C.
    - Any open High finding     -> maximum grade B.
    - Critical cap takes precedence over High cap.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass
from html import escape
from typing import Any

from app.db.models import FindingStatus

SEVERITY_DEDUCTIONS: dict[str, int] = {
    "critical": 25,
    "high": 10,
    "medium": 4,
    "low": 1,
}

_GRADE_RANK: dict[str, int] = {"A": 0, "B": 1, "C": 2, "D": 3, "F": 4}

GRADE_BADGE_COLORS: dict[str, str] = {
    "A": "#16a34a",  # Green
    "B": "#65a30d",  # Light green
    "C": "#ca8a04",  # Yellow
    "D": "#ea580c",  # Orange
    "F": "#dc2626",  # Red
}


@dataclass(frozen=True, slots=True)
class GradeCapResult:
    applied: bool
    reason: str | None = None
    maximum_grade: str | None = None


@dataclass(frozen=True, slots=True)
class ScorecardResult:
    score: int
    grade: str
    open_findings: int
    severity_breakdown: dict[str, int]
    deductions: dict[str, int]
    grade_cap: GradeCapResult
    assessed: bool = True
    status_breakdown: dict[str, int] | None = None
    check_coverage: dict[str, int] | None = None


@dataclass(frozen=True, slots=True)
class UnassessedScorecardResult:
    assessed: bool
    score: int | None
    grade: str
    reason: str
    open_findings: int
    severity_breakdown: dict[str, int]
    status_breakdown: dict[str, int]
    check_coverage: dict[str, int]


def unassessed_scorecard(reason: str = "No completed scan found") -> UnassessedScorecardResult:
    """Return a structured unassessed state without fabricating a score or grade."""
    return UnassessedScorecardResult(
        assessed=False,
        score=None,
        grade="N/A",
        reason=reason,
        open_findings=0,
        severity_breakdown={"critical": 0, "high": 0, "medium": 0, "low": 0},
        status_breakdown={"open": 0, "fixed": 0, "accepted": 0, "false_positive": 0},
        check_coverage={"passed": 0, "finding": 0, "skipped": 0, "failed": 0},
    )


def _enum_str(value: Any) -> str:
    if value is None:
        return ""
    if hasattr(value, "value"):
        return str(value.value).strip().lower()
    return str(value).strip().lower()


def _score_to_grade(score: int) -> str:
    if score >= 90:
        return "A"
    if score >= 80:
        return "B"
    if score >= 65:
        return "C"
    if score >= 50:
        return "D"
    return "F"


def finding_identity(finding: Any, index: int) -> str:
    """Return a deterministic identity for deduplicating findings without merging unrelated ones."""
    fp = getattr(finding, "fingerprint", None)
    if isinstance(fp, str) and fp.strip():
        return f"fp:{fp.strip()}"
    fid = getattr(finding, "id", None)
    if fid is not None:
        return f"id:{fid}"
    return f"anon:{index}"


def deduplicate_findings(findings: Iterable[Any]) -> list[Any]:
    """Deduplicate findings by fingerprint (preferring open status if duplicates exist)."""
    by_key: dict[str, Any] = {}
    for idx, finding in enumerate(findings):
        key = finding_identity(finding, idx)
        existing = by_key.get(key)
        if existing is None:
            by_key[key] = finding
            continue
        existing_status = _enum_str(getattr(existing, "status", None))
        new_status = _enum_str(getattr(finding, "status", None))
        if existing_status != FindingStatus.OPEN.value and new_status == FindingStatus.OPEN.value:
            by_key[key] = finding
    return list(by_key.values())


def compute_check_coverage(check_results: Iterable[Any] | None) -> dict[str, int]:
    """Summarize check execution outcomes without counting skipped checks as passed."""
    coverage = {"passed": 0, "finding": 0, "skipped": 0, "failed": 0}
    if check_results is None:
        return coverage
    for row in check_results:
        st = _enum_str(getattr(row, "status", None))
        if st in coverage:
            coverage[st] += 1
    return coverage


def compute_grade_from_findings(
    findings: Iterable[Any],
    *,
    check_results: Iterable[Any] | None = None,
) -> ScorecardResult:
    """Compute a deterministic Security Scorecard from an iterable of findings."""
    counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    status_breakdown = {"open": 0, "fixed": 0, "accepted": 0, "false_positive": 0}
    open_findings = 0

    for finding in deduplicate_findings(findings):
        status = _enum_str(getattr(finding, "status", None))
        if status in status_breakdown:
            status_breakdown[status] += 1
        if status != FindingStatus.OPEN.value:
            continue

        open_findings += 1
        sev = _enum_str(getattr(finding, "severity", None))
        if sev in counts:
            counts[sev] += 1

    deductions_by_sev = {
        sev: counts[sev] * SEVERITY_DEDUCTIONS[sev] for sev in ("critical", "high", "medium", "low")
    }
    raw_total_deductions = sum(deductions_by_sev.values())
    score = max(0, min(100, 100 - raw_total_deductions))
    uncapped_grade = _score_to_grade(score)

    cap_max: str | None = None
    cap_reason: str | None = None
    if counts["critical"] > 0:
        cap_max = "C"
        cap_reason = "Open Critical finding"
    elif counts["high"] > 0:
        cap_max = "B"
        cap_reason = "Open High finding"

    final_grade = uncapped_grade
    cap_applied = False
    if cap_max is not None and _GRADE_RANK[cap_max] > _GRADE_RANK[uncapped_grade]:
        final_grade = cap_max
        cap_applied = True

    deductions = {
        **deductions_by_sev,
        "total": raw_total_deductions,
    }
    return ScorecardResult(
        score=score,
        grade=final_grade,
        open_findings=open_findings,
        severity_breakdown=counts,
        deductions=deductions,
        grade_cap=GradeCapResult(
            applied=cap_applied,
            reason=cap_reason if cap_applied else None,
            maximum_grade=cap_max if cap_applied else None,
        ),
        assessed=True,
        status_breakdown=status_breakdown,
        check_coverage=compute_check_coverage(check_results),
    )


def compute_grade(scan: Any) -> ScorecardResult:
    """Compute the Security Scorecard for a completed ``Scan`` (or scan-like object)."""
    findings = getattr(scan, "findings", None) or []
    check_results = getattr(scan, "check_results", None)
    return compute_grade_from_findings(findings, check_results=check_results)


def render_scorecard_badge_svg(grade: str) -> str:
    """Render a self-contained SVG badge displaying ``marma score`` and the letter grade."""
    normalized_grade = grade.strip().upper()
    if normalized_grade not in GRADE_BADGE_COLORS:
        normalized_grade = "F"

    color = GRADE_BADGE_COLORS[normalized_grade]
    safe_grade = escape(normalized_grade)
    label = "marma score"

    left_width = 86
    right_width = 34
    total_width = left_width + right_width
    height = 20

    return (
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{total_width}" height="{height}" '
        f'role="img" aria-label="{label}: {safe_grade}">\n'
        f"  <title>{label}: {safe_grade}</title>\n"
        '  <linearGradient id="s" x2="0" y2="100%">\n'
        '    <stop offset="0" stop-color="#bbb" stop-opacity=".1"/>\n'
        '    <stop offset="1" stop-opacity=".1"/>\n'
        "  </linearGradient>\n"
        f'  <clipPath id="r"><rect width="{total_width}" height="{height}" rx="3" fill="#fff"/>'
        "</clipPath>\n"
        '  <g clip-path="url(#r)">\n'
        f'    <rect width="{left_width}" height="{height}" fill="#1e293b"/>\n'
        f'    <rect x="{left_width}" width="{right_width}" height="{height}" fill="{color}"/>\n'
        f'    <rect width="{total_width}" height="{height}" fill="url(#s)"/>\n'
        "  </g>\n"
        '  <g fill="#fff" text-anchor="middle" '
        'font-family="Verdana,Geneva,DejaVu Sans,sans-serif" '
        'text-rendering="geometricPrecision" font-size="11">\n'
        f'    <text x="{left_width / 2}" y="15" fill="#010101" fill-opacity=".3">{label}</text>\n'
        f'    <text x="{left_width / 2}" y="14" fill="#fff">{label}</text>\n'
        f'    <text x="{left_width + right_width / 2}" y="15" fill="#010101" fill-opacity=".3">'
        f"{safe_grade}</text>\n"
        f'    <text x="{left_width + right_width / 2}" y="14" fill="#fff" font-weight="bold">'
        f"{safe_grade}</text>\n"
        "  </g>\n"
        "</svg>\n"
    )
