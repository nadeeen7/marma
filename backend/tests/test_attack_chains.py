from __future__ import annotations

import json
from collections.abc import Generator
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

from app.db.models import (
    CheckResult,
    CheckResultStatus,
    Confidence,
    Endpoint,
    Evidence,
    Finding,
    Project,
    Scan,
    ScanStatus,
    Severity,
    Target,
)
from app.db.session import get_db
from app.main import app


@pytest.fixture()
def api_client(db_session: Session) -> Generator[TestClient, None, None]:
    def _override_get_db() -> Generator[Session, None, None]:
        yield db_session

    app.dependency_overrides[get_db] = _override_get_db
    try:
        yield TestClient(app)
    finally:
        app.dependency_overrides.clear()


def test_attack_chains_correlates_all_rule_patterns(
    db_session: Session, api_client: TestClient
) -> None:
    project = Project(name="Chain Project", description="chain tests")
    db_session.add(project)
    db_session.flush()
    target = Target(
        project_id=project.id,
        name="Chain Target",
        base_url="http://127.0.0.1:9090",
        allowed_hosts=["127.0.0.1"],
        authorized_confirmed=True,
    )
    db_session.add(target)
    db_session.flush()

    ep_users = Endpoint(target_id=target.id, method="GET", path="/api/v1/users")
    ep_user_id = Endpoint(target_id=target.id, method="GET", path="/api/v1/users/{id}")
    ep_user_update = Endpoint(target_id=target.id, method="PUT", path="/api/v1/users/{id}")
    db_session.add_all([ep_users, ep_user_id, ep_user_update])
    db_session.flush()

    scan = Scan(target_id=target.id, status=ScanStatus.COMPLETED)
    db_session.add(scan)
    db_session.flush()

    cr_users = CheckResult(
        scan_id=scan.id,
        check_id="auth_missing",
        endpoint_id=ep_users.id,
        status=CheckResultStatus.FINDING,
    )
    cr_bola = CheckResult(
        scan_id=scan.id,
        check_id="bola",
        endpoint_id=ep_user_id.id,
        status=CheckResultStatus.FINDING,
    )
    cr_mass = CheckResult(
        scan_id=scan.id,
        check_id="mass_assignment",
        endpoint_id=ep_user_update.id,
        status=CheckResultStatus.FINDING,
    )
    db_session.add_all([cr_users, cr_bola, cr_mass])
    db_session.flush()

    # Chain A: auth_missing (/api/v1/users) -> bola (/api/v1/users/{id}) -> mass_assignment
    f_auth = Finding(
        scan_id=scan.id,
        check_result_id=cr_users.id,
        check_id="auth_missing",
        title="Missing auth on /api/v1/users",
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
        owasp_category="API2:2023",
        description="desc",
        fingerprint="fp-chain-1",
    )
    f_bola = Finding(
        scan_id=scan.id,
        check_result_id=cr_bola.id,
        check_id="bola",
        title="BOLA on /api/v1/users/{id}",
        severity=Severity.CRITICAL,
        confidence=Confidence.HIGH,
        owasp_category="API1:2023",
        description="desc",
        fingerprint="fp-chain-2",
    )
    f_mass = Finding(
        scan_id=scan.id,
        check_result_id=cr_mass.id,
        check_id="mass_assignment",
        title="Mass Assignment on /api/v1/users/{id}",
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
        owasp_category="API3:2023",
        description="desc",
        fingerprint="fp-chain-3",
    )

    # Chain B: jwt alg=none -> forged token reused in another finding
    forged_jwt = "eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJzdWIiOiJhZG1pbiJ9."
    f_jwt = Finding(
        scan_id=scan.id,
        check_id="jwt_checks:alg_none",
        title="JWT alg=none accepted",
        severity=Severity.CRITICAL,
        confidence=Confidence.HIGH,
        owasp_category="API2:2023",
        description="desc",
        fingerprint="fp-chain-4",
    )
    f_bfla = Finding(
        scan_id=scan.id,
        check_id="bfla",
        title="BFLA on /admin/promote",
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
        owasp_category="API5:2023",
        description="desc",
        fingerprint="fp-chain-5",
    )

    # Chain C: excessive_data_exposure leaks secret -> reused in request body of another finding
    f_leak = Finding(
        scan_id=scan.id,
        check_id="excessive_data_exposure",
        title="Excessive data exposure on /debug",
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
        owasp_category="API3:2023",
        description="desc",
        fingerprint="fp-chain-6",
    )
    f_reuse = Finding(
        scan_id=scan.id,
        check_id="injection",
        title="Authenticated probe using leaked api_key",
        severity=Severity.MEDIUM,
        confidence=Confidence.MEDIUM,
        owasp_category="API8:2023",
        description="desc",
        fingerprint="fp-chain-7",
    )

    db_session.add_all([f_auth, f_bola, f_mass, f_jwt, f_bfla, f_leak, f_reuse])
    db_session.flush()

    db_session.add_all(
        [
            Evidence(
                finding_id=f_jwt.id,
                request_method="GET",
                request_url="http://127.0.0.1:9090/me",
                request_body=json.dumps({"token": forged_jwt}),
                response_status=200,
            ),
            Evidence(
                finding_id=f_bfla.id,
                request_method="POST",
                request_url="http://127.0.0.1:9090/admin/promote",
                request_body=json.dumps({"token": forged_jwt}),
                response_status=200,
            ),
            Evidence(
                finding_id=f_leak.id,
                request_method="GET",
                request_url="http://127.0.0.1:9090/debug",
                response_status=200,
                response_body=json.dumps({"api_key": "marma-leaked-key-999"}),
            ),
            Evidence(
                finding_id=f_reuse.id,
                request_method="POST",
                request_url="http://127.0.0.1:9090/query",
                request_body=json.dumps({"api_key": "marma-leaked-key-999"}),
                response_status=200,
            ),
        ]
    )
    db_session.commit()

    resp = api_client.get(f"/api/v1/scans/{scan.id}/attack-chains")
    assert resp.status_code == 200
    data = resp.json()

    edge_pairs = {(e["source"], e["target"], e["rule_id"]) for e in data["edges"]}
    assert (str(f_auth.id), str(f_bola.id), "exposed_surface_to_bola") in edge_pairs
    assert (str(f_bola.id), str(f_mass.id), "bola_to_privilege_escalation") in edge_pairs
    assert (str(f_jwt.id), str(f_bfla.id), "forged_jwt_reused") in edge_pairs
    assert (str(f_leak.id), str(f_reuse.id), "leaked_credential_reused") in edge_pairs

    # 404 for unknown scan
    assert api_client.get(f"/api/v1/scans/{uuid4()}/attack-chains").status_code == 404


def test_attack_chains_no_edges_for_unrelated_findings(
    db_session: Session, api_client: TestClient
) -> None:
    project = Project(name="Unrelated Project", description="chain tests")
    db_session.add(project)
    db_session.flush()
    target = Target(
        project_id=project.id,
        name="Unrelated Target",
        base_url="http://127.0.0.1:9091",
        allowed_hosts=["127.0.0.1"],
        authorized_confirmed=True,
    )
    db_session.add(target)
    db_session.flush()

    scan = Scan(target_id=target.id, status=ScanStatus.COMPLETED)
    db_session.add(scan)
    db_session.flush()

    db_session.add_all(
        [
            Finding(
                scan_id=scan.id,
                check_id="security_headers:hsts",
                title="Missing HSTS on /",
                severity=Severity.MEDIUM,
                confidence=Confidence.HIGH,
                owasp_category="API8:2023",
                description="d",
                fingerprint="fp-unrel-1",
            ),
            Finding(
                scan_id=scan.id,
                check_id="cors:wildcard_no_credentials",
                title="CORS wildcard on /health",
                severity=Severity.LOW,
                confidence=Confidence.HIGH,
                owasp_category="API8:2023",
                description="d",
                fingerprint="fp-unrel-2",
            ),
        ]
    )
    db_session.commit()

    resp = api_client.get(f"/api/v1/scans/{scan.id}/attack-chains")
    assert resp.status_code == 200
    body = resp.json()
    assert body["nodes"] == []
    assert body["edges"] == []
