from __future__ import annotations

import xml.etree.ElementTree as ET
from collections.abc import Generator
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

from app.db.models import (
    Confidence,
    Finding,
    FindingStatus,
    Project,
    Scan,
    ScanStatus,
    Severity,
    Target,
)
from app.db.session import get_db
from app.main import app
from engine.scorecard import GRADE_BADGE_COLORS, compute_grade, render_scorecard_badge_svg


@dataclass
class _MockFinding:
    severity: object
    status: object = FindingStatus.OPEN


@dataclass
class _MockScan:
    findings: list[_MockFinding]


@pytest.fixture()
def api_client(db_session: Session) -> Generator[TestClient, None, None]:
    def _override_get_db() -> Generator[Session, None, None]:
        yield db_session

    app.dependency_overrides[get_db] = _override_get_db
    try:
        yield TestClient(app)
    finally:
        app.dependency_overrides.clear()


def test_compute_grade_no_findings_and_individual_severities() -> None:
    empty = compute_grade(_MockScan([]))
    assert empty.score == 100
    assert empty.grade == "A"
    assert empty.open_findings == 0
    assert empty.deductions["total"] == 0
    assert empty.grade_cap.applied is False

    low_only = compute_grade(_MockScan([_MockFinding(Severity.LOW)]))
    assert low_only.score == 99
    assert low_only.grade == "A"

    med_only = compute_grade(_MockScan([_MockFinding(Severity.MEDIUM)]))
    assert med_only.score == 96
    assert med_only.grade == "A"

    high_only = compute_grade(_MockScan([_MockFinding(Severity.HIGH)]))
    assert high_only.score == 90
    assert high_only.grade == "B"
    assert high_only.grade_cap.applied is True
    assert high_only.grade_cap.maximum_grade == "B"
    assert high_only.grade_cap.reason == "Open High finding"

    crit_only = compute_grade(_MockScan([_MockFinding(Severity.CRITICAL)]))
    assert crit_only.score == 75
    assert crit_only.grade == "C"
    assert crit_only.grade_cap.applied is False


def test_compute_grade_boundaries_caps_and_clamping() -> None:
    # 90 -> A, 89 -> B, 80 -> B, 79 -> C, 65 -> C, 64 -> D, 50 -> D, 49 -> F
    assert compute_grade(_MockScan([_MockFinding(Severity.LOW)] * 10)).grade == "A"  # 90
    assert compute_grade(_MockScan([_MockFinding(Severity.LOW)] * 11)).grade == "B"  # 89
    assert compute_grade(_MockScan([_MockFinding(Severity.MEDIUM)] * 5)).grade == "B"  # 80
    assert (
        compute_grade(
            _MockScan([_MockFinding(Severity.MEDIUM)] * 5 + [_MockFinding(Severity.LOW)])
        ).grade
        == "C"
    )  # 79
    assert (
        compute_grade(
            _MockScan([_MockFinding(Severity.MEDIUM)] * 8 + [_MockFinding(Severity.LOW)] * 3)
        ).grade
        == "C"
    )  # 65
    assert compute_grade(_MockScan([_MockFinding(Severity.MEDIUM)] * 9)).grade == "D"  # 64
    assert (
        compute_grade(
            _MockScan([_MockFinding(Severity.MEDIUM)] * 12 + [_MockFinding(Severity.LOW)] * 2)
        ).grade
        == "D"
    )  # 50
    assert (
        compute_grade(
            _MockScan([_MockFinding(Severity.MEDIUM)] * 12 + [_MockFinding(Severity.LOW)] * 3)
        ).grade
        == "F"
    )  # 49

    # Clamped at 0 when deductions exceed 100
    over = compute_grade(_MockScan([_MockFinding(Severity.CRITICAL)] * 6))
    assert over.score == 0
    assert over.grade == "F"
    assert over.deductions["total"] == 150
    # Cap must never improve grade F -> C
    assert over.grade_cap.applied is False

    # Critical + High together -> Critical cap takes precedence
    both = compute_grade(_MockScan([_MockFinding(Severity.CRITICAL), _MockFinding(Severity.HIGH)]))
    assert both.score == 65
    assert both.grade == "C"

    # Unexpected / missing severity does not crash
    weird = compute_grade(_MockScan([_MockFinding("unknown_sev"), _MockFinding(None)]))
    assert weird.score == 100
    assert weird.grade == "A"
    assert weird.open_findings == 2


def test_compute_grade_status_filtering_and_determinism() -> None:
    findings = [
        _MockFinding(Severity.CRITICAL, FindingStatus.FIXED),
        _MockFinding(Severity.HIGH, FindingStatus.ACCEPTED),
        _MockFinding(Severity.MEDIUM, FindingStatus.FALSE_POSITIVE),
        _MockFinding(Severity.LOW, FindingStatus.OPEN),
    ]
    r1 = compute_grade(_MockScan(findings))
    r2 = compute_grade(_MockScan(findings))
    assert r1 == r2
    assert r1.score == 99
    assert r1.grade == "A"
    assert r1.open_findings == 1

    # Changing status from open -> fixed updates score
    findings[0] = _MockFinding(Severity.CRITICAL, FindingStatus.OPEN)
    r3 = compute_grade(_MockScan(findings))
    assert r3.score == 74
    assert r3.grade == "C"


def test_scorecard_api_and_svg_badge_endpoints(db_session: Session, api_client: TestClient) -> None:
    project = Project(name="Scorecard Project", description="scorecard tests")
    db_session.add(project)
    db_session.flush()

    target_empty = Target(
        project_id=project.id,
        name="No Completed Scan Target",
        base_url="http://127.0.0.1:9100",
        allowed_hosts=["127.0.0.1"],
    )
    target = Target(
        project_id=project.id,
        name="Scored Target",
        base_url="http://127.0.0.1:9101",
        allowed_hosts=["127.0.0.1"],
    )
    db_session.add_all([target_empty, target])
    db_session.flush()

    # Running scan on target_empty must be ignored (404)
    db_session.add(Scan(target_id=target_empty.id, status=ScanStatus.RUNNING))

    t0 = datetime(2026, 1, 1, 12, 0, tzinfo=UTC)
    s_old = Scan(
        target_id=target.id,
        status=ScanStatus.COMPLETED,
        created_at=t0,
        finished_at=t0 + timedelta(minutes=2),
    )
    s_latest = Scan(
        target_id=target.id,
        status=ScanStatus.COMPLETED,
        created_at=t0 + timedelta(hours=1),
        finished_at=t0 + timedelta(hours=1, minutes=2),
    )
    s_failed = Scan(
        target_id=target.id,
        status=ScanStatus.FAILED,
        created_at=t0 + timedelta(hours=2),
    )
    db_session.add_all([s_old, s_latest, s_failed])
    db_session.flush()

    # Findings on latest completed scan: 1 open High (10), 1 open Low (1), 1 fixed Critical
    db_session.add_all(
        [
            Finding(
                scan_id=s_latest.id,
                check_id="cors",
                title="CORS",
                severity=Severity.HIGH,
                confidence=Confidence.HIGH,
                owasp_category="API8:2023",
                status=FindingStatus.OPEN,
                description="d",
                fingerprint="fp-sc-1",
            ),
            Finding(
                scan_id=s_latest.id,
                check_id="security_headers:version_leak",
                title="Server header",
                severity=Severity.LOW,
                confidence=Confidence.HIGH,
                owasp_category="API8:2023",
                status=FindingStatus.OPEN,
                description="d",
                fingerprint="fp-sc-2",
            ),
            Finding(
                scan_id=s_latest.id,
                check_id="bola",
                title="BOLA fixed",
                severity=Severity.CRITICAL,
                confidence=Confidence.HIGH,
                owasp_category="API1:2023",
                status=FindingStatus.FIXED,
                description="d",
                fingerprint="fp-sc-3",
            ),
        ]
    )
    db_session.commit()

    # Missing target -> 404
    assert api_client.get(f"/api/v1/targets/{uuid4()}/scorecard").status_code == 404
    assert api_client.get(f"/api/v1/targets/{uuid4()}/scorecard/badge.svg").status_code == 404

    # Target without completed scan -> 404
    assert api_client.get(f"/api/v1/targets/{target_empty.id}/scorecard").status_code == 404
    assert (
        api_client.get(f"/api/v1/targets/{target_empty.id}/scorecard/badge.svg").status_code == 404
    )

    # Valid target -> uses s_latest, score 89 -> Grade B (and High cap)
    resp = api_client.get(f"/api/v1/targets/{target.id}/scorecard")
    assert resp.status_code == 200
    data = resp.json()
    assert data["target_id"] == str(target.id)
    assert data["scan_id"] == str(s_latest.id)
    assert data["score"] == 89
    assert data["grade"] == "B"
    assert data["open_findings"] == 2
    assert data["severity_breakdown"] == {"critical": 0, "high": 1, "medium": 0, "low": 1}
    assert data["deductions"] == {"critical": 0, "high": 10, "medium": 0, "low": 1, "total": 11}
    assert "calculated_at" in data

    # SVG badge endpoint
    svg_resp = api_client.get(f"/api/v1/targets/{target.id}/scorecard/badge.svg")
    assert svg_resp.status_code == 200
    assert svg_resp.headers["content-type"].startswith("image/svg+xml")
    svg_text = svg_resp.text
    assert "marma score" in svg_text
    assert ">B<" in svg_text
    assert GRADE_BADGE_COLORS["B"] in svg_text
    # Valid XML
    ET.fromstring(svg_text)


def test_render_scorecard_badge_svg_all_grade_colors() -> None:
    for grade, color in GRADE_BADGE_COLORS.items():
        svg = render_scorecard_badge_svg(grade)
        assert "marma score" in svg
        assert f">{grade}<" in svg
        assert color in svg
        ET.fromstring(svg)
