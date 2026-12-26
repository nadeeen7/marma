from collections.abc import Generator
from datetime import UTC, datetime, timedelta
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

from app.db.models import Confidence, Finding, Project, Scan, ScanStatus, Severity, Target
from app.db.session import get_db
from app.main import app


@pytest.fixture()
def client(db_session: Session) -> Generator[TestClient, None, None]:
    def _override_get_db() -> Generator[Session, None, None]:
        yield db_session

    app.dependency_overrides[get_db] = _override_get_db
    try:
        yield TestClient(app)
    finally:
        app.dependency_overrides.clear()


def test_target_trend_zero_and_one_scan(db_session: Session, client: TestClient) -> None:
    project = Project(name="Trend Project", description="trend tests")
    db_session.add(project)
    db_session.flush()

    target = Target(
        project_id=project.id,
        name="Empty Trend Target",
        base_url="http://127.0.0.1:9000",
        allowed_hosts=["127.0.0.1"],
    )
    db_session.add(target)
    db_session.commit()

    # 0 scans -> empty list
    resp_empty = client.get(f"/api/v1/targets/{target.id}/trend")
    assert resp_empty.status_code == 200
    assert resp_empty.json() == []

    # 1 scan -> 1-element list
    scan = Scan(target_id=target.id, status=ScanStatus.COMPLETED)
    db_session.add(scan)
    db_session.flush()
    db_session.add(
        Finding(
            scan_id=scan.id,
            check_id="cors",
            title="CORS issue",
            severity=Severity.HIGH,
            confidence=Confidence.HIGH,
            owasp_category="API8:2023",
            description="desc",
            fingerprint="fp-1",
        )
    )
    db_session.commit()

    resp_one = client.get(f"/api/v1/targets/{target.id}/trend")
    assert resp_one.status_code == 200
    data = resp_one.json()
    assert len(data) == 1
    assert data[0]["scan_id"] == str(scan.id)
    assert data[0]["high"] == 1
    assert data[0]["critical"] == 0
    assert data[0]["total"] == 1

    # Unknown target -> 404
    assert client.get(f"/api/v1/targets/{uuid4()}/trend").status_code == 404


def test_target_trend_multiple_scans_ordered_chronologically(
    db_session: Session, client: TestClient
) -> None:
    project = Project(name="Multi Trend Project", description="trend tests")
    db_session.add(project)
    db_session.flush()

    target = Target(
        project_id=project.id,
        name="Multi Trend Target",
        base_url="http://127.0.0.1:9001",
        allowed_hosts=["127.0.0.1"],
    )
    db_session.add(target)
    db_session.flush()

    t0 = datetime(2026, 1, 1, 10, 0, tzinfo=UTC)
    s_old = Scan(target_id=target.id, status=ScanStatus.COMPLETED, created_at=t0)
    s_mid = Scan(
        target_id=target.id, status=ScanStatus.COMPLETED, created_at=t0 + timedelta(days=1)
    )
    s_new = Scan(
        target_id=target.id, status=ScanStatus.COMPLETED, created_at=t0 + timedelta(days=2)
    )
    # Add out of chronological order to verify ORDER BY created_at ASC.
    db_session.add_all([s_new, s_old, s_mid])
    db_session.flush()

    findings = [
        Finding(
            scan_id=s_old.id,
            check_id="bola",
            title="BOLA",
            severity=Severity.CRITICAL,
            confidence=Confidence.HIGH,
            owasp_category="API1:2023",
            description="d",
            fingerprint="fp-old-1",
        ),
        Finding(
            scan_id=s_old.id,
            check_id="cors",
            title="CORS",
            severity=Severity.HIGH,
            confidence=Confidence.HIGH,
            owasp_category="API8:2023",
            description="d",
            fingerprint="fp-old-2",
        ),
        Finding(
            scan_id=s_mid.id,
            check_id="security_headers:hsts",
            title="HSTS",
            severity=Severity.MEDIUM,
            confidence=Confidence.HIGH,
            owasp_category="API8:2023",
            description="d",
            fingerprint="fp-mid-1",
        ),
        Finding(
            scan_id=s_new.id,
            check_id="security_headers:version_leak",
            title="Server",
            severity=Severity.LOW,
            confidence=Confidence.HIGH,
            owasp_category="API8:2023",
            description="d",
            fingerprint="fp-new-1",
        ),
    ]
    db_session.add_all(findings)
    db_session.commit()

    resp = client.get(f"/api/v1/targets/{target.id}/trend")
    assert resp.status_code == 200
    body = resp.json()
    assert [row["scan_id"] for row in body] == [str(s_old.id), str(s_mid.id), str(s_new.id)]

    assert body[0]["critical"] == 1
    assert body[0]["high"] == 1
    assert body[0]["total"] == 2

    assert body[1]["medium"] == 1
    assert body[1]["critical"] == 0
    assert body[1]["total"] == 1

    assert body[2]["low"] == 1
    assert body[2]["total"] == 1
