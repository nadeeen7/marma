from __future__ import annotations

import uuid
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta

import pytest
from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

from app.db.models import (
    CheckResult,
    CheckResultStatus,
    Confidence,
    Endpoint,
    EndpointSource,
    Evidence,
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


@pytest.fixture
def api_client(db_session: Session) -> Iterator[TestClient]:
    def _override_db() -> Iterator[Session]:
        yield db_session

    app.dependency_overrides[get_db] = _override_db
    with TestClient(app) as client:
        yield client
    app.dependency_overrides.clear()


def test_intelligence_endpoints_empty_and_404_states(
    api_client: TestClient,
    db_session: Session,
) -> None:
    # Empty workspace -> safe unassessed overview
    r_empty = api_client.get("/api/v1/intelligence/overview")
    assert r_empty.status_code == 200
    d_empty = r_empty.json()
    assert d_empty["scope"] == "workspace"
    assert d_empty["assessed"] is False
    assert d_empty["score"] is None
    assert d_empty["grade"] == "N/A"
    assert len(d_empty["owasp_coverage"]) == 10

    # Unknown project / target -> 404
    assert (
        api_client.get(f"/api/v1/intelligence/overview?project_id={uuid.uuid4()}").status_code
        == 404
    )
    assert api_client.get(f"/api/v1/targets/{uuid.uuid4()}/intelligence").status_code == 404

    # Empty project & unassessed target
    proj = Project(name="Empty Intel Proj")
    db_session.add(proj)
    db_session.flush()
    target = Target(
        project_id=proj.id,
        name="Unscanned Target",
        base_url="http://127.0.0.1:8888",
        allowed_hosts=["127.0.0.1"],
        authorized_confirmed=True,
    )
    db_session.add(target)
    db_session.commit()

    r_proj = api_client.get(f"/api/v1/intelligence/overview?project_id={proj.id}")
    assert r_proj.status_code == 200
    assert r_proj.json()["scope"] == "project"
    assert r_proj.json()["assessed"] is False

    r_targ = api_client.get(f"/api/v1/targets/{target.id}/intelligence")
    assert r_targ.status_code == 200
    assert r_targ.json()["scope"] == "target"
    assert r_targ.json()["assessed"] is False
    assert r_targ.json()["grade"] == "N/A"


def test_intelligence_project_isolation_owasp_remediation_and_trend_open_only(
    api_client: TestClient,
    db_session: Session,
) -> None:
    p1 = Project(name="Project Alpha")
    p2 = Project(name="Project Beta")
    db_session.add_all([p1, p2])
    db_session.flush()

    t1 = Target(
        project_id=p1.id,
        name="Target Alpha",
        base_url="http://127.0.0.1:8888",
        allowed_hosts=["127.0.0.1"],
        authorized_confirmed=True,
    )
    t2 = Target(
        project_id=p2.id,
        name="Target Beta",
        base_url="http://127.0.0.1:8889",
        allowed_hosts=["127.0.0.1"],
        authorized_confirmed=True,
    )
    db_session.add_all([t1, t2])
    db_session.flush()

    now = datetime.now(UTC)
    s1 = Scan(
        target_id=t1.id,
        status=ScanStatus.COMPLETED,
        created_at=now - timedelta(hours=1),
        finished_at=now - timedelta(minutes=50),
        config={"checks": ["bola", "cors", "rate_limit"]},
        totals={"passed": 1, "finding": 2, "skipped": 1, "failed": 0},
    )
    s2 = Scan(
        target_id=t2.id,
        status=ScanStatus.COMPLETED,
        created_at=now,
        finished_at=now,
        config={"checks": ["cors"]},
        totals={"passed": 1, "finding": 0, "skipped": 0, "failed": 0},
    )
    db_session.add_all([s1, s2])
    db_session.flush()

    db_session.add_all(
        [
            CheckResult(scan_id=s1.id, check_id="bola", status=CheckResultStatus.FINDING),
            CheckResult(scan_id=s1.id, check_id="cors", status=CheckResultStatus.PASSED),
            CheckResult(scan_id=s1.id, check_id="rate_limit", status=CheckResultStatus.SKIPPED),
            CheckResult(scan_id=s2.id, check_id="cors", status=CheckResultStatus.PASSED),
        ]
    )

    f1 = Finding(
        scan_id=s1.id,
        check_id="bola",
        title="BOLA on /api/v1/orders/{id}",
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
        owasp_category="API1:2023",
        cwe="CWE-639",
        description="desc",
        status=FindingStatus.OPEN,
        fingerprint="fp-alpha-1",
    )
    f2 = Finding(
        scan_id=s1.id,
        check_id="cors",
        title="CORS fixed",
        severity=Severity.MEDIUM,
        confidence=Confidence.HIGH,
        owasp_category="API8:2023",
        cwe="CWE-942",
        description="desc",
        status=FindingStatus.FIXED,
        fingerprint="fp-alpha-2",
    )
    db_session.add_all([f1, f2])
    db_session.flush()
    db_session.add(
        Evidence(
            finding_id=f1.id,
            request_method="GET",
            request_url="http://127.0.0.1:8888/api/v1/orders/42?token=raw-jwt-leak",
            request_headers={"Authorization": "Bearer secret"},
            response_status=200,
            response_headers={},
        )
    )
    db_session.commit()

    # Project 1 intelligence
    r_p1 = api_client.get(f"/api/v1/intelligence/overview?project_id={p1.id}")
    assert r_p1.status_code == 200
    d1 = r_p1.json()
    assert d1["scope"] == "project"
    assert d1["assessed_targets"] == 1
    assert d1["grade"] == "B"
    assert d1["open_findings"] == 1
    assert d1["remediation_progress"] == {
        "open": 1,
        "fixed": 1,
        "accepted": 0,
        "false_positive": 0,
        "total": 2,
        "remediation_pct": 50.0,
    }
    assert d1["check_coverage"] == {"passed": 1, "finding": 1, "skipped": 1, "failed": 0}
    owasp_map = {row["category"]: row for row in d1["owasp_coverage"]}
    assert owasp_map["API1:2023"]["status"] == "vulnerable"
    assert owasp_map["API8:2023"]["status"] == "passed"
    assert owasp_map["API4:2023"]["status"] == "skipped"
    assert d1["endpoint_risk"][0]["endpoint"] == "/api/v1/orders/42"
    assert "raw-jwt-leak" not in r_p1.text

    # Project 2 isolation (must be Grade A, 0 findings)
    r_p2 = api_client.get(f"/api/v1/intelligence/overview?project_id={p2.id}")
    assert r_p2.status_code == 200
    d2 = r_p2.json()
    assert d2["grade"] == "A"
    assert d2["open_findings"] == 0

    # Target 1 trend counts ONLY open findings in severity columns and reports fixed separately
    r_trend = api_client.get(f"/api/v1/targets/{t1.id}/trend")
    assert r_trend.status_code == 200
    pt = r_trend.json()[0]
    assert pt["high"] == 1
    assert pt["medium"] == 0  # f2 is FIXED, not OPEN
    assert pt["fixed"] == 1
    assert pt["check_coverage"] == {"passed": 1, "finding": 1, "skipped": 1, "failed": 0}

    # Scorecard backward compatibility + new fields
    r_sc = api_client.get(f"/api/v1/targets/{t1.id}/scorecard")
    assert r_sc.status_code == 200
    sc_data = r_sc.json()
    assert sc_data["grade"] == "B"
    assert sc_data["status_breakdown"]["fixed"] == 1
    assert sc_data["check_coverage"]["skipped"] == 1


def test_intelligence_api_endpoint_normalization_and_historical_vs_latest_kpis(
    db_session: Session,
    api_client: TestClient,
) -> None:
    now = datetime.now(UTC)
    proj = Project(name="Phase 8.5 Project")
    db_session.add(proj)
    db_session.flush()

    target = Target(
        project_id=proj.id,
        name="crAPI Inventory Target",
        base_url="http://127.0.0.1:8888",
        allowed_hosts=["127.0.0.1"],
        authorized_confirmed=True,
    )
    db_session.add(target)
    db_session.flush()

    db_session.add(
        Endpoint(
            target_id=target.id,
            method="GET",
            path="/identity/api/v2/vehicle/{vehicleId}/location",
            source=EndpointSource.SPEC,
        )
    )

    older_scan = Scan(
        target_id=target.id,
        status=ScanStatus.COMPLETED,
        created_at=now - timedelta(days=1),
        finished_at=now - timedelta(days=1),
    )
    latest_scan = Scan(
        target_id=target.id,
        status=ScanStatus.COMPLETED,
        created_at=now,
        finished_at=now,
    )
    db_session.add_all([older_scan, latest_scan])
    db_session.flush()

    # Older scan had 2 open findings; latest scan has 1 open finding on a UUID vehicle URL
    f_old_1 = Finding(
        scan_id=older_scan.id,
        check_id="cors",
        title="Old CORS",
        severity=Severity.MEDIUM,
        confidence=Confidence.HIGH,
        owasp_category="API8:2023",
        description="old",
        status=FindingStatus.OPEN,
        fingerprint="fp-old-1",
    )
    f_old_2 = Finding(
        scan_id=older_scan.id,
        check_id="security_headers",
        title="Old Header",
        severity=Severity.LOW,
        confidence=Confidence.HIGH,
        owasp_category="API8:2023",
        description="old",
        status=FindingStatus.OPEN,
        fingerprint="fp-old-2",
    )
    f_latest = Finding(
        scan_id=latest_scan.id,
        check_id="bola",
        title="BOLA on /identity/api/v2/vehicle/{vehicleId}/location",
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
        owasp_category="API1:2023",
        cwe="CWE-639",
        description="latest",
        status=FindingStatus.OPEN,
        fingerprint="fp-latest-bola",
    )
    db_session.add_all([f_old_1, f_old_2, f_latest])
    db_session.flush()
    db_session.add(
        Evidence(
            finding_id=f_latest.id,
            request_method="GET",
            request_url=(
                "http://127.0.0.1:8888/identity/api/v2/vehicle/"
                "91051840-81fd-4ff3-8e93-bfb2279ef953/location?token=secret-token"
            ),
            request_headers={"Authorization": "Bearer secret"},
            response_status=200,
            response_headers={},
        )
    )
    db_session.commit()

    # Historical Open Findings (all scans) = 3
    r_hist = api_client.get("/api/v1/findings?status=open&limit=500")
    assert r_hist.status_code == 200
    assert len(r_hist.json()) == 3

    # Latest Assessment Open Findings (latest completed scan per target) = 1
    r_intel = api_client.get(f"/api/v1/targets/{target.id}/intelligence")
    assert r_intel.status_code == 200
    intel = r_intel.json()
    assert intel["open_findings"] == 1
    assert intel["endpoint_risk"] == [
        {
            "endpoint": "/identity/api/v2/vehicle/{vehicleId}/location",
            "open_findings": 1,
            "total_findings": 1,
            "risk_score": 10,
            "highest_severity": "high",
            "severity_breakdown": {"critical": 0, "high": 1, "medium": 0, "low": 0, "info": 0},
        }
    ]
    assert "secret-token" not in r_intel.text
