from __future__ import annotations

import uuid
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any

from app.db.models import CheckResultStatus, FindingStatus, ScanStatus, Severity
from engine.intelligence import (
    OWASP_API_TOP_10,
    compute_cwe_distribution,
    compute_endpoint_risk,
    compute_owasp_coverage,
    compute_remediation_progress,
    compute_workspace_intelligence,
    normalize_endpoint_path,
)
from engine.scorecard import compute_grade, compute_grade_from_findings, unassessed_scorecard


@dataclass
class _FakeEvidence:
    request_url: str


@dataclass
class _FakeFinding:
    severity: Severity | str
    status: FindingStatus | str = FindingStatus.OPEN
    fingerprint: str | None = None
    check_id: str = "bola"
    title: str = "Sample Finding"
    owasp_category: str | None = "API1:2023"
    cwe: str | None = "CWE-639"
    id: Any = None
    evidence: list[_FakeEvidence] = field(default_factory=list)


@dataclass
class _FakeCheckResult:
    check_id: str
    status: CheckResultStatus | str


@dataclass
class _FakeTarget:
    id: uuid.UUID
    project_id: uuid.UUID


@dataclass
class _FakeScan:
    target_id: uuid.UUID
    status: ScanStatus
    created_at: datetime
    finished_at: datetime | None = None
    target: _FakeTarget | None = None
    findings: list[_FakeFinding] = field(default_factory=list)
    check_results: list[_FakeCheckResult] = field(default_factory=list)


def test_scorecard_deduplicates_fingerprints_and_preserves_missing_fps() -> None:
    findings = [
        _FakeFinding(Severity.HIGH, FindingStatus.OPEN, fingerprint="fp-dup"),
        _FakeFinding(Severity.HIGH, FindingStatus.OPEN, fingerprint="fp-dup"),
        # Missing fingerprints must NOT be merged together
        _FakeFinding(Severity.LOW, FindingStatus.OPEN, fingerprint=None, title="Low 1"),
        _FakeFinding(Severity.LOW, FindingStatus.OPEN, fingerprint=None, title="Low 2"),
    ]
    res = compute_grade_from_findings(findings)
    # 1 High (-10) + 2 Low (-2) = 88, capped at B due to open High
    assert res.open_findings == 3
    assert res.score == 88
    assert res.grade == "B"


def test_scorecard_weights_caps_status_and_check_coverage() -> None:
    findings = [
        _FakeFinding(Severity.CRITICAL, FindingStatus.OPEN, fingerprint="fp-c"),
        _FakeFinding(Severity.HIGH, FindingStatus.FIXED, fingerprint="fp-h-fixed"),
        _FakeFinding(Severity.MEDIUM, FindingStatus.ACCEPTED, fingerprint="fp-m-acc"),
        _FakeFinding(Severity.LOW, FindingStatus.FALSE_POSITIVE, fingerprint="fp-l-fp"),
        _FakeFinding(Severity.INFO, FindingStatus.OPEN, fingerprint="fp-info"),
    ]
    checks = [
        _FakeCheckResult("cors", CheckResultStatus.PASSED),
        _FakeCheckResult("bola", CheckResultStatus.FINDING),
        _FakeCheckResult("rate_limit", CheckResultStatus.SKIPPED),
        _FakeCheckResult("injection", CheckResultStatus.SKIPPED),
        _FakeCheckResult("jwt_checks", CheckResultStatus.FAILED),
    ]
    res = compute_grade_from_findings(findings, check_results=checks)
    # 100 - 25 (Critical) - 0 (Info) = 75 -> C (also capped at C)
    assert res.score == 75
    assert res.grade == "C"
    assert res.status_breakdown == {"open": 2, "fixed": 1, "accepted": 1, "false_positive": 1}
    # Skipped checks must NEVER be counted as passed
    assert res.check_coverage == {"passed": 1, "finding": 1, "skipped": 2, "failed": 1}


def test_unassessed_scorecard_never_fabricates_a_grade() -> None:
    u = unassessed_scorecard()
    assert u.assessed is False
    assert u.score is None
    assert u.grade == "N/A"


def test_owasp_coverage_all_ten_categories_and_honest_states() -> None:
    checks = [
        _FakeCheckResult("bola", CheckResultStatus.FINDING),
        _FakeCheckResult("cors", CheckResultStatus.PASSED),
        _FakeCheckResult("rate_limit", CheckResultStatus.SKIPPED),
    ]
    findings = [
        _FakeFinding(
            Severity.HIGH, FindingStatus.OPEN, fingerprint="fp-1", owasp_category="API1:2023"
        )
    ]
    owasp_map = {"bola": "API1:2023", "cors": "API8:2023", "rate_limit": "API4:2023"}
    rows = compute_owasp_coverage(checks, findings, check_owasp_map=owasp_map)
    assert len(rows) == len(OWASP_API_TOP_10) == 10
    by_cat = {r["category"]: r for r in rows}

    assert by_cat["API1:2023"]["status"] == "vulnerable"
    assert by_cat["API8:2023"]["status"] == "passed"
    # Skipped/untested categories must NOT be marked passed
    assert by_cat["API4:2023"]["status"] == "skipped"
    assert by_cat["API7:2023"]["status"] == "skipped"


def test_cwe_endpoint_normalization_and_remediation_progress() -> None:
    assert (
        normalize_endpoint_path(
            "http://127.0.0.1:8888/identity/api/v2/vehicle/123/location/?token=secret"
        )
        == "/identity/api/v2/vehicle/123/location"
    )
    findings = [
        _FakeFinding(
            Severity.HIGH,
            FindingStatus.OPEN,
            fingerprint="fp-a",
            cwe="CWE-639",
            evidence=[_FakeEvidence("http://127.0.0.1:8888/api/v1/orders/1?api_key=leak")],
        ),
        _FakeFinding(
            Severity.HIGH,
            FindingStatus.OPEN,
            fingerprint="fp-a",  # duplicate fingerprint
            cwe="CWE-639",
            evidence=[_FakeEvidence("http://127.0.0.1:8888/api/v1/orders/1?api_key=leak")],
        ),
        _FakeFinding(
            Severity.MEDIUM,
            FindingStatus.FIXED,
            fingerprint="fp-b",
            cwe="CWE-942",
            evidence=[_FakeEvidence("http://127.0.0.1:8888/api/v1/orders/1")],
        ),
        _FakeFinding(Severity.LOW, FindingStatus.ACCEPTED, fingerprint="fp-c", cwe="CWE-942"),
        _FakeFinding(Severity.LOW, FindingStatus.FALSE_POSITIVE, fingerprint="fp-d", cwe="CWE-200"),
    ]

    cwes = {c["cwe"]: c for c in compute_cwe_distribution(findings)}
    assert cwes["CWE-639"]["count"] == 1
    assert cwes["CWE-639"]["open_count"] == 1
    assert cwes["CWE-942"]["status_breakdown"]["fixed"] == 1
    assert cwes["CWE-942"]["status_breakdown"]["accepted"] == 1

    ep_risk = compute_endpoint_risk(findings)
    assert len(ep_risk) == 1
    assert ep_risk[0]["endpoint"] == "/api/v1/orders/1"
    assert ep_risk[0]["risk_score"] == 10  # 1 open High

    rem = compute_remediation_progress(findings)
    assert rem == {
        "open": 1,
        "fixed": 1,
        "accepted": 1,
        "false_positive": 1,
        "total": 4,
        "remediation_pct": 25.0,  # 1/4; accepted and false_positive excluded from fixed
    }


def test_workspace_project_and_target_isolation() -> None:
    p1, p2 = uuid.uuid4(), uuid.uuid4()
    t1_id, t2_id = uuid.uuid4(), uuid.uuid4()
    t1, t2 = _FakeTarget(t1_id, p1), _FakeTarget(t2_id, p2)
    now = datetime.now(UTC)

    scans = [
        _FakeScan(
            target_id=t1_id,
            target=t1,
            status=ScanStatus.COMPLETED,
            created_at=now - timedelta(hours=1),
            findings=[_FakeFinding(Severity.CRITICAL, FindingStatus.OPEN, fingerprint="fp-t1")],
            check_results=[_FakeCheckResult("bola", CheckResultStatus.FINDING)],
        ),
        _FakeScan(
            target_id=t2_id,
            target=t2,
            status=ScanStatus.COMPLETED,
            created_at=now,
            findings=[_FakeFinding(Severity.LOW, FindingStatus.FIXED, fingerprint="fp-t2")],
            check_results=[_FakeCheckResult("cors", CheckResultStatus.PASSED)],
        ),
    ]

    empty = compute_workspace_intelligence([], scope="workspace")
    assert empty["assessed"] is False
    assert empty["score"] is None
    assert empty["grade"] == "N/A"

    ws = compute_workspace_intelligence(scans, scope="workspace")
    assert ws["assessed_targets"] == 2
    assert ws["open_findings"] == 1

    proj1 = compute_workspace_intelligence(scans, scope="project", project_id=p1)
    assert proj1["assessed_targets"] == 1
    assert proj1["grade"] == "C"

    targ2 = compute_workspace_intelligence(scans, scope="target", target_id=t2_id)
    assert targ2["assessed_targets"] == 1
    assert targ2["grade"] == "A"
    assert compute_grade(scans[1]).grade == "A"


def test_endpoint_risk_template_matching_and_grouping() -> None:
    templates = [
        ("GET", "/identity/api/v2/vehicle/{vehicleId}/location"),
        ("GET", "/identity/api/v2/user/dashboard"),
    ]
    findings = [
        _FakeFinding(
            Severity.HIGH,
            FindingStatus.OPEN,
            fingerprint="fp-veh-1",
            evidence=[
                _FakeEvidence(
                    "http://127.0.0.1:8888/identity/api/v2/vehicle/91051840-81fd-4ff3-8e93-bfb2279ef953/location?token=secret-jwt-123"
                )
            ],
        ),
        _FakeFinding(
            Severity.MEDIUM,
            FindingStatus.OPEN,
            fingerprint="fp-veh-2",
            evidence=[
                _FakeEvidence(
                    "http://127.0.0.1:8888/identity/api/v2/vehicle/aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee/location#frag"
                )
            ],
        ),
        _FakeFinding(
            Severity.LOW,
            FindingStatus.OPEN,
            fingerprint="fp-unmatched",
            evidence=[
                _FakeEvidence("http://127.0.0.1:8888/unlisted/12345/profile?api_key=super-secret")
            ],
        ),
    ]

    ep_risk = compute_endpoint_risk(findings, template_methods=templates)
    assert len(ep_risk) == 2

    # First item: both UUID findings grouped under {vehicleId}
    veh = ep_risk[0]
    assert veh["endpoint"] == "/identity/api/v2/vehicle/{vehicleId}/location"
    assert veh["open_findings"] == 2
    assert veh["total_findings"] == 2
    assert veh["highest_severity"] == "high"
    assert veh["risk_score"] == 14  # High (10) + Medium (4)

    # Second item: unmatched path keeps sanitized concrete path without inventing placeholders
    unmatched = ep_risk[1]
    assert unmatched["endpoint"] == "/unlisted/12345/profile"
    assert "super-secret" not in unmatched["endpoint"]
    assert "secret-jwt-123" not in str(ep_risk)
