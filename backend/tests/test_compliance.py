from __future__ import annotations

from collections.abc import Generator
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

from app.db.models import Confidence, Finding, Project, Scan, ScanStatus, Severity, Target
from app.db.session import get_db
from app.main import app
from engine.compliance import COMPLIANCE_DISCLAIMER, get_compliance_notes


@pytest.fixture()
def api_client(db_session: Session) -> Generator[TestClient, None, None]:
    def _override_get_db() -> Generator[Session, None, None]:
        yield db_session

    app.dependency_overrides[get_db] = _override_get_db
    try:
        yield TestClient(app)
    finally:
        app.dependency_overrides.clear()


def test_compliance_mapping_and_unmapped_check() -> None:
    assert any("GDPR Art. 32" in n for n in get_compliance_notes("excessive_data_exposure"))
    assert any("GDPR Art. 32" in n for n in get_compliance_notes("bola"))
    assert any("PCI-DSS 6.2.4" in n for n in get_compliance_notes("mass_assignment"))
    assert any("OWASP ASVS 14.x" in n for n in get_compliance_notes("security_headers:hsts"))
    assert any("OWASP ASVS 14.5" in n for n in get_compliance_notes("cors:reflected_credentials"))
    assert get_compliance_notes("dummy_server_header") == []
    assert get_compliance_notes("nonexistent_check_xyz") == []


def test_finding_api_includes_compliance_notes_and_report_appendix(
    db_session: Session, api_client: TestClient
) -> None:
    project = Project(name="Compliance Project", description="test")
    db_session.add(project)
    db_session.flush()
    target = Target(
        project_id=project.id,
        name="Compliance Target",
        base_url="http://127.0.0.1:9000",
        allowed_hosts=["127.0.0.1"],
        authorized_confirmed=True,
    )
    db_session.add(target)
    db_session.flush()
    scan = Scan(target_id=target.id, status=ScanStatus.COMPLETED)
    db_session.add(scan)
    db_session.flush()

    f_bola = Finding(
        scan_id=scan.id,
        check_id="bola",
        title="BOLA on /items/{id}",
        severity=Severity.CRITICAL,
        confidence=Confidence.HIGH,
        owasp_category="API1:2023",
        description="desc",
        fingerprint="fp-comp-1",
    )
    f_dummy = Finding(
        scan_id=scan.id,
        check_id="dummy_server_header",
        title="Demo Server header",
        severity=Severity.INFO,
        confidence=Confidence.HIGH,
        owasp_category="API8:2023",
        description="desc",
        fingerprint="fp-comp-2",
    )
    db_session.add_all([f_bola, f_dummy])
    db_session.commit()

    # FindingDetailRead includes compliance_notes for mapped check, empty list for unmapped.
    r_bola = api_client.get(f"/api/v1/findings/{f_bola.id}")
    assert r_bola.status_code == 200
    assert any("GDPR Art. 32" in n for n in r_bola.json()["compliance_notes"])

    r_dummy = api_client.get(f"/api/v1/findings/{f_dummy.id}")
    assert r_dummy.status_code == 200
    assert r_dummy.json()["compliance_notes"] == []

    # Report without compliance appendix omits section 6.
    rep_no = api_client.post(
        "/api/v1/reports/generate",
        json={"scan_id": str(scan.id), "format": "html", "include_compliance": False},
    )
    assert rep_no.status_code == 201
    html_no = Path(rep_no.json()["file_path"]).read_text(encoding="utf-8")
    assert "Compliance Relevance (Guidance Only)" not in html_no

    # Report with include_compliance=True includes appendix + disclaimer.
    rep_yes = api_client.post(
        "/api/v1/reports/generate",
        json={"scan_id": str(scan.id), "format": "html", "include_compliance": True},
    )
    assert rep_yes.status_code == 201
    html_yes = Path(rep_yes.json()["file_path"]).read_text(encoding="utf-8")
    assert "Compliance Relevance (Guidance Only)" in html_yes
    assert COMPLIANCE_DISCLAIMER in html_yes
    assert "GDPR Art. 32" in html_yes
