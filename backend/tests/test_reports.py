from __future__ import annotations

import json
from collections.abc import Generator
from datetime import UTC, datetime
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import Engine, select
from sqlalchemy.orm import Session, sessionmaker

from app.db.models import (
    CheckResult,
    CheckResultStatus,
    Confidence,
    Evidence,
    Finding,
    FindingStatus,
    Project,
    Report,
    ReportFormat,
    Scan,
    ScanStatus,
    Severity,
    Target,
)
from app.db.session import get_db
from app.main import app
from app.services import report_service


@pytest.fixture()
def api_client(migrated_engine: Engine, db_session: Session) -> Generator[TestClient, None, None]:
    testing_factory = sessionmaker(autocommit=False, autoflush=False, bind=migrated_engine)

    def _override_get_db() -> Generator[Session, None, None]:
        db = testing_factory()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = _override_get_db
    try:
        with TestClient(app) as client:
            yield client
    finally:
        app.dependency_overrides.clear()


def _seed_scan_with_mixed_severities(db_session: Session) -> tuple[Scan, Finding, list[Path]]:
    project = Project(name="Report Test Project")
    target = Target(
        project=project,
        name="Report Target API",
        base_url="http://localhost:8080",
        authorized_confirmed=True,
        authorized_at=datetime.now(UTC),
        allowed_hosts=["localhost"],
    )
    scan = Scan(
        target=target,
        status=ScanStatus.COMPLETED,
        config={
            "checks": ["jwt_checks", "bola", "security_headers", "rate_limit"],
            "include_intrusive": False,
            "rate_limit_rps": 5,
            "delay_ms": 0,
        },
        started_at=datetime.now(UTC),
        finished_at=datetime.now(UTC),
        totals={"passed": 1, "finding": 3, "skipped": 1, "failed": 0},
    )
    db_session.add_all([project, target, scan])
    db_session.flush()

    db_session.add(
        CheckResult(
            scan_id=scan.id,
            check_id="rate_limit",
            status=CheckResultStatus.SKIPPED,
            skip_reason="intrusive check disabled",
        )
    )

    f_crit = Finding(
        scan_id=scan.id,
        check_id="jwt_checks:alg_none",
        title="Critical JWT alg=none accepted",
        severity=Severity.CRITICAL,
        confidence=Confidence.HIGH,
        owasp_category="API2:2023",
        cwe="CWE-347",
        description="Server accepted unsigned JWT.",
        impact="Full authentication bypass.",
        remediation="Reject alg=none tokens.",
        status=FindingStatus.OPEN,
        fingerprint="fp-crit-jwt",
    )
    f_high = Finding(
        scan_id=scan.id,
        check_id="bola",
        title="High BOLA on /items/{id}",
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
        owasp_category="API1:2023",
        cwe="CWE-639",
        description="User B read User A item.",
        impact="Cross-tenant data exposure.",
        remediation="Verify object ownership.",
        status=FindingStatus.OPEN,
        fingerprint="fp-high-bola",
    )
    f_low = Finding(
        scan_id=scan.id,
        check_id="security_headers:x_content_type_options",
        title="Low Missing X-Content-Type-Options",
        severity=Severity.LOW,
        confidence=Confidence.HIGH,
        owasp_category="API8:2023",
        cwe="CWE-16",
        description="Missing nosniff header.",
        remediation="Add X-Content-Type-Options: nosniff.",
        status=FindingStatus.OPEN,
        fingerprint="fp-low-hdr",
    )
    db_session.add_all([f_crit, f_high, f_low])
    db_session.flush()

    # Include raw token/email/SSN in evidence to test aggressive export redaction.
    ev = Evidence(
        finding_id=f_crit.id,
        request_method="GET",
        request_url="http://localhost:8080/profile",
        request_headers={"Authorization": "Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.rawsig999"},
        response_status=200,
        response_headers={"Content-Type": "application/json"},
        response_body='{"email":"alice@example.test","ssn":"123-45-6789","token":"secret-abc-123"}',
        response_time_ms=19,
        note="JWT probe",
    )
    db_session.add(ev)
    db_session.commit()
    return scan, f_crit, []


def test_html_json_sarif_and_markdown_exports(
    api_client: TestClient,
    db_session: Session,
) -> None:
    scan, f_crit, created_files = _seed_scan_with_mixed_severities(db_session)

    try:
        # 1. HTML report via API
        r_html = api_client.post(
            "/api/v1/reports/generate",
            json={"scan_id": str(scan.id), "format": "html", "redact": True},
        )
        assert r_html.status_code == 201
        html_path = Path(r_html.json()["file_path"])
        created_files.append(html_path)
        assert html_path.is_file()
        html_text = html_path.read_text(encoding="utf-8")

        assert "Critical JWT alg=none accepted" in html_text
        assert "High BOLA on /items/{id}" in html_text
        assert "Low Missing X-Content-Type-Options" in html_text
        assert "rate_limit" in html_text
        assert "intrusive check disabled" in html_text
        assert "eyJhbGciOiJIUzI1NiJ9" not in html_text
        assert "alice@example.test" not in html_text
        assert "123-45-6789" not in html_text
        assert "secret-abc-123" not in html_text

        r_dl = api_client.get(f"/api/v1/reports/{r_html.json()['id']}/download")
        assert r_dl.status_code == 200
        assert "Critical JWT alg=none accepted" in r_dl.text

        # 2. JSON report via API
        r_json = api_client.post(
            "/api/v1/reports/generate",
            json={"scan_id": str(scan.id), "format": "json", "redact": True},
        )
        assert r_json.status_code == 201
        json_path = Path(r_json.json()["file_path"])
        created_files.append(json_path)
        parsed_json = json.loads(json_path.read_text(encoding="utf-8"))
        assert parsed_json["severity_counts"]["critical"] == 1
        assert parsed_json["severity_counts"]["high"] == 1
        assert parsed_json["severity_counts"]["low"] == 1
        assert len(parsed_json["skipped_checks"]) == 1
        for nested_key in (
            "cover",
            "scope",
            "methodology",
            "security_posture",
            "findings",
            "impact_analysis",
            "remediation_recommendations",
            "limitations",
        ):
            assert nested_key in parsed_json
        assert "wordmark_data_uri" not in parsed_json

        # 3. SARIF 2.1.0 report via API
        r_sarif = api_client.post(
            "/api/v1/reports/generate",
            json={"scan_id": str(scan.id), "format": "sarif", "redact": True},
        )
        assert r_sarif.status_code == 201
        sarif_path = Path(r_sarif.json()["file_path"])
        created_files.append(sarif_path)
        sarif = json.loads(sarif_path.read_text(encoding="utf-8"))

        assert sarif["version"] == "2.1.0"
        assert "sarif-2.1.0" in sarif["$schema"]
        assert len(sarif["runs"]) == 1
        run = sarif["runs"][0]
        assert run["tool"]["driver"]["name"] == "Marma"
        assert len(run["tool"]["driver"]["rules"]) == 3
        assert len(run["results"]) == 3
        levels = {res["ruleId"]: res["level"] for res in run["results"]}
        assert levels["jwt_checks:alg_none"] == "error"
        assert levels["security_headers:x_content_type_options"] == "note"
        assert all("marma/v1" in res["partialFingerprints"] for res in run["results"])
        assert all("owasp_category" in res["properties"] for res in run["results"])
        assert "Report Target API" in run["properties"]["summary"]

        # 4. Per-finding Markdown export
        r_md = api_client.get(f"/api/v1/findings/{f_crit.id}/markdown?redact=true")
        assert r_md.status_code == 200
        assert "# Critical JWT alg=none accepted" in r_md.text
        assert "## Steps to Reproduce" in r_md.text
        assert "## Remediation" in r_md.text
        assert "eyJhbGciOiJIUzI1NiJ9" not in r_md.text

        # Confirm DB rows were recorded in reports table
        stored = list(db_session.scalars(select(Report).where(Report.scan_id == scan.id)))
        assert len(stored) == 3
    finally:
        for p in created_files:
            if p.exists():
                p.unlink()


def test_pdf_report_generation(
    api_client: TestClient,
    db_session: Session,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    scan, _, _ = _seed_scan_with_mixed_severities(db_session)

    # Check whether native WeasyPrint GTK/Pango runtime is available on this host.
    native_ok = True
    try:
        pdf_bytes = report_service.render_pdf_bytes("<h1>probe</h1>")
        assert pdf_bytes.startswith(b"%PDF-")
    except RuntimeError:
        native_ok = False

    if not native_ok:
        # Exercise the PDF API + DB path with a deterministic PDF stub when GTK DLLs are absent.
        monkeypatch.setattr(
            report_service,
            "render_pdf_bytes",
            lambda html: b"%PDF-1.4\n% " + html[:40].encode("utf-8"),
        )

    r_pdf = api_client.post(
        "/api/v1/reports/generate",
        json={"scan_id": str(scan.id), "format": "pdf", "redact": True},
    )
    assert r_pdf.status_code == 201
    pdf_path = Path(r_pdf.json()["file_path"])
    try:
        assert pdf_path.is_file()
        raw = pdf_path.read_bytes()
        assert raw.startswith(b"%PDF-")
        row = db_session.get(Report, r_pdf.json()["id"])
        assert row is not None
        assert row.format == ReportFormat.PDF
    finally:
        if pdf_path.exists():
            pdf_path.unlink()


def test_compare_endpoint_returns_new_fixed_still_open(
    api_client: TestClient,
    db_session: Session,
) -> None:
    project = Project(name="Compare Phase 9")
    target = Target(
        project=project,
        name="Compare Target",
        base_url="http://localhost:8080",
        authorized_confirmed=True,
        allowed_hosts=["localhost"],
    )
    scan_a = Scan(target=target, status=ScanStatus.COMPLETED, config={})
    scan_b = Scan(target=target, status=ScanStatus.COMPLETED, config={})
    db_session.add_all([project, target, scan_a, scan_b])
    db_session.flush()

    db_session.add_all(
        [
            Finding(
                scan_id=scan_a.id,
                check_id="cors",
                title="CORS Fixed",
                severity=Severity.MEDIUM,
                confidence=Confidence.HIGH,
                description="d",
                status=FindingStatus.OPEN,
                fingerprint="fp-1",
            ),
            Finding(
                scan_id=scan_a.id,
                check_id="bola",
                title="BOLA Persistent",
                severity=Severity.HIGH,
                confidence=Confidence.HIGH,
                description="d",
                status=FindingStatus.OPEN,
                fingerprint="fp-2",
            ),
            Finding(
                scan_id=scan_b.id,
                check_id="bola",
                title="BOLA Persistent",
                severity=Severity.HIGH,
                confidence=Confidence.HIGH,
                description="d",
                status=FindingStatus.OPEN,
                fingerprint="fp-2",
            ),
            Finding(
                scan_id=scan_b.id,
                check_id="jwt_checks",
                title="JWT Regression",
                severity=Severity.CRITICAL,
                confidence=Confidence.HIGH,
                description="d",
                status=FindingStatus.OPEN,
                fingerprint="fp-3",
            ),
        ]
    )
    db_session.commit()

    r = api_client.get(f"/api/v1/scans/compare?a={scan_a.id}&b={scan_b.id}")
    assert r.status_code == 200
    data = r.json()
    assert data["counts"] == {"new": 1, "fixed": 1, "still_open": 1}
    assert [f["fingerprint"] for f in data["new"]] == ["fp-3"]
    assert [f["fingerprint"] for f in data["fixed"]] == ["fp-1"]
    assert [f["fingerprint"] for f in data["still_open"]] == ["fp-2"]


def test_vapt_report_structure_cvss_policy_and_retest(
    api_client: TestClient,
    db_session: Session,
) -> None:
    scan, _, _ = _seed_scan_with_mixed_severities(db_session)

    # Add a later completed scan on the same target to verify Section 12 Retest status.
    retest_scan = Scan(
        target_id=scan.target_id,
        status=ScanStatus.COMPLETED,
        config={"checks": ["bola"]},
        totals={"passed": 0, "finding": 1, "skipped": 0, "failed": 0},
    )
    db_session.add(retest_scan)
    db_session.flush()
    db_session.add(
        Finding(
            scan_id=retest_scan.id,
            check_id="bola",
            title="High BOLA on /items/{id}",
            severity=Severity.HIGH,
            confidence=Confidence.HIGH,
            description="Still vulnerable.",
            status=FindingStatus.OPEN,
            fingerprint="fp-high-bola",
        )
    )
    db_session.commit()

    resp = api_client.post(
        "/api/v1/reports/generate",
        json={
            "scan_id": str(scan.id),
            "format": "html",
            "redact": True,
            "include_compliance": True,
        },
    )
    assert resp.status_code == 201
    report_path = Path(resp.json()["file_path"])
    try:
        html = report_path.read_text(encoding="utf-8")
        for heading in (
            "Document Control and Version History",
            "Executive Summary",
            "Assessment Scope and Objectives",
            "Assessment Methodology",
            "Assessment Summary and Security Posture",
            "Risk Rating Methodology",
            "Detailed Vulnerability Findings",
            "Business and Technical Impact Analysis",
            "Remediation Recommendations",
            "Remediation Priority Matrix",
            "Retest and Validation Status",
            "Conclusion",
            "Assessment Limitations and Assumptions",
            "Technical Appendix and Evidence References",
        ):
            assert heading in html

        # Never fabricate CVSS scores; state explicitly that CVSS is not used.
        assert "Not assessed (Marma uses a custom severity/confidence model, not CVSS)" in html
        # Skipped checks appear in Section 14 Limitations.
        assert "rate_limit" in html
        assert "intrusive check disabled" in html
        # Finding card count in HTML matches actual DB finding count (3).
        assert html.count('class="finding-card"') == 3
        # Retest section reflects later scan comparison (2 fixed, 1 still open).
        assert "Still Open" in html
        assert "Fixed in retest" in html
        # Compliance appendix included when opted in.
        assert "Compliance Relevance (Guidance Only)" in html
    finally:
        if report_path.exists():
            report_path.unlink()


def test_vapt_report_zero_findings_minimal_scan(
    api_client: TestClient,
    db_session: Session,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    project = Project(name="Clean Project")
    target = Target(
        project=project,
        name="Clean Target API",
        base_url="http://localhost:8080",
        authorized_confirmed=True,
        allowed_hosts=["localhost"],
    )
    scan = Scan(
        target=target,
        status=ScanStatus.COMPLETED,
        config={"checks": ["security_headers"], "include_intrusive": False},
        totals={"passed": 1, "finding": 0, "skipped": 0, "failed": 0},
    )
    db_session.add_all([project, target, scan])
    db_session.commit()

    try:
        report_service.render_pdf_bytes("<h1>probe</h1>")
    except RuntimeError:
        monkeypatch.setattr(
            report_service,
            "render_pdf_bytes",
            lambda html: b"%PDF-1.4\n% " + html[:40].encode("utf-8"),
        )

    created: list[Path] = []
    try:
        # 1. HTML
        r_html = api_client.post(
            "/api/v1/reports/generate",
            json={"scan_id": str(scan.id), "format": "html", "redact": True},
        )
        assert r_html.status_code == 201
        p_html = Path(r_html.json()["file_path"])
        created.append(p_html)
        html = p_html.read_text(encoding="utf-8")
        assert "No vulnerabilities identified in this assessment." in html
        assert "No retest performed yet." in html
        assert html.count('class="finding-card"') == 0

        # 2. PDF
        r_pdf = api_client.post(
            "/api/v1/reports/generate",
            json={"scan_id": str(scan.id), "format": "pdf", "redact": True},
        )
        assert r_pdf.status_code == 201
        p_pdf = Path(r_pdf.json()["file_path"])
        created.append(p_pdf)
        assert p_pdf.read_bytes().startswith(b"%PDF-")

        # 3. JSON (nested sections + backward-compatible keys, no base64 logo)
        r_json = api_client.post(
            "/api/v1/reports/generate",
            json={"scan_id": str(scan.id), "format": "json", "redact": True},
        )
        assert r_json.status_code == 201
        p_json = Path(r_json.json()["file_path"])
        created.append(p_json)
        data = json.loads(p_json.read_text(encoding="utf-8"))
        for key in (
            "cover",
            "scope",
            "methodology",
            "security_posture",
            "findings",
            "impact_analysis",
            "remediation_recommendations",
            "limitations",
        ):
            assert key in data
        assert "wordmark_data_uri" not in data
        assert data["findings"] == []
        assert data["security_posture"]["scorecard"]["grade"] == "A"

        # 4. SARIF 2.1.0 (strict spec, short summary only)
        r_sarif = api_client.post(
            "/api/v1/reports/generate",
            json={"scan_id": str(scan.id), "format": "sarif", "redact": True},
        )
        assert r_sarif.status_code == 201
        p_sarif = Path(r_sarif.json()["file_path"])
        created.append(p_sarif)
        sarif = json.loads(p_sarif.read_text(encoding="utf-8"))
        assert sarif["version"] == "2.1.0"
        assert sarif["runs"][0]["results"] == []
        assert "Clean Target API" in sarif["runs"][0]["properties"]["summary"]
        assert "grade A" in sarif["runs"][0]["properties"]["summary"]
    finally:
        for p in created:
            if p.exists():
                p.unlink()


def test_csv_export_and_ai_patch_transparency_in_vapt_report(
    api_client: TestClient,
    db_session: Session,
) -> None:
    project = Project(name="CSV & AI Transparency Project")
    target = Target(
        project=project,
        name="crAPI Mock",
        base_url="http://127.0.0.1:8888",
        authorized_confirmed=True,
        allowed_hosts=["127.0.0.1"],
    )
    scan = Scan(
        target=target,
        status=ScanStatus.COMPLETED,
        config={"checks": ["bola"]},
        totals={"passed": 0, "finding": 1, "skipped": 0, "failed": 0},
    )
    finding = Finding(
        scan=scan,
        check_id="bola",
        title="Broken Object Level Authorization on /identity/api/v2/vehicle/{vehicleId}/location",
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
        owasp_category="API1:2023",
        cwe="CWE-639",
        description="Cross-account vehicle location access.",
        impact="Exposes GPS location.",
        remediation="Enforce server-side ownership checks.",
        status=FindingStatus.OPEN,
        fingerprint="fp-bola-csv",
        ai_fix_patch={
            "status": "ok",
            "diff": (
                "-proxy_set_header X-User-Id $remote_user;\n"
                "+proxy_set_header X-User-Id $http_authorization;\n"
            ),
            "verification": {"status": "verification_not_available_for_this_check_type"},
        },
    )
    ev1 = Evidence(
        finding=finding,
        request_method="GET",
        request_url="http://127.0.0.1:8888/identity/api/v2/vehicle/111/location",
        request_headers={"Authorization": "Bearer secret-a"},
        response_status=200,
        response_headers={},
        response_body='{"user":"A"}',
        note="Profile A baseline",
    )
    ev2 = Evidence(
        finding=finding,
        request_method="GET",
        request_url="http://127.0.0.1:8888/identity/api/v2/vehicle/111/location",
        request_headers={"Authorization": "Bearer secret-b"},
        response_status=200,
        response_headers={},
        response_body='{"user":"A"}',
        note="Profile B replay",
    )
    db_session.add_all([project, target, scan, finding, ev1, ev2])
    db_session.commit()

    # CSV export
    r_csv = api_client.get(f"/api/v1/reports/scan/{scan.id}/csv")
    assert r_csv.status_code == 200
    assert r_csv.headers["content-type"].startswith("text/csv")
    assert "Broken Object Level Authorization" in r_csv.text
    assert "API1:2023" in r_csv.text
    assert "secret-a" not in r_csv.text

    # HTML VAPT report shows both evidence notes + AI patch transparency without raw rejected diff
    r_html = api_client.post(
        "/api/v1/reports/generate",
        json={"scan_id": str(scan.id), "format": "html", "redact": True},
    )
    assert r_html.status_code == 201
    p_html = Path(r_html.json()["file_path"])
    try:
        html = p_html.read_text(encoding="utf-8")
        assert "Profile A baseline" in html
        assert "Profile B replay" in html
        assert "AI Patch Transparency Note:" in html
        assert "NOT included as an approved remediation" in html
        assert "proxy_set_header X-User-Id" not in html
        assert "secret-a" not in html
        assert "secret-b" not in html
    finally:
        if p_html.exists():
            p_html.unlink()


def test_report_truncates_oversized_evidence_bodies_without_mutating_db(
    api_client: TestClient,
    db_session: Session,
) -> None:
    project = Project(name="Oversized Evidence Project")
    target = Target(
        project=project,
        name="Payload Target",
        base_url="http://127.0.0.1:8888",
        authorized_confirmed=True,
        allowed_hosts=["127.0.0.1"],
    )
    scan = Scan(
        target=target,
        status=ScanStatus.COMPLETED,
        config={"checks": ["unrestricted_resource"]},
        totals={"passed": 0, "finding": 1, "skipped": 0, "failed": 0},
    )
    huge_req_body = "X" * (128 * 1024)
    huge_resp_body = "Y" * (64 * 1024)
    finding = Finding(
        scan=scan,
        check_id="unrestricted_resource:payload_size",
        title="Oversized payload accepted on POST /api/items",
        severity=Severity.LOW,
        confidence=Confidence.MEDIUM,
        owasp_category="API4:2023",
        cwe="CWE-400",
        description="Endpoint accepted ~128 KB JSON payload.",
        impact="Memory exhaustion risk.",
        remediation="Enforce max request body size.",
        status=FindingStatus.OPEN,
        fingerprint="fp-oversized-evidence",
    )
    ev = Evidence(
        finding=finding,
        request_method="POST",
        request_url="http://127.0.0.1:8888/api/items",
        request_headers={"Content-Type": "application/json"},
        request_body=huge_req_body,
        response_status=200,
        response_headers={},
        response_body=huge_resp_body,
        note="128 KB payload test",
    )
    db_session.add_all([project, target, scan, finding, ev])
    db_session.commit()

    created: list[Path] = []
    try:
        r_html = api_client.post(
            "/api/v1/reports/generate",
            json={"scan_id": str(scan.id), "format": "html", "redact": True},
        )
        assert r_html.status_code == 201
        p_html = Path(r_html.json()["file_path"])
        created.append(p_html)
        html = p_html.read_text(encoding="utf-8")

        expected_req_note = (
            f"[Body truncated for report — {len(huge_req_body)} bytes total; "
            f"view full evidence in the Marma app for finding {finding.id}]"
        )
        expected_resp_note = (
            f"[Body truncated for report — {len(huge_resp_body)} bytes total; "
            f"view full evidence in the Marma app for finding {finding.id}]"
        )
        assert expected_req_note in html
        assert expected_resp_note in html
        assert "X" * 5000 not in html
        assert "Y" * 5000 not in html
        assert "This endpoint accepted an oversized request" in html
        assert "Re-run Marma against this endpoint afterward" in html

        r_json = api_client.post(
            "/api/v1/reports/generate",
            json={"scan_id": str(scan.id), "format": "json", "redact": True},
        )
        assert r_json.status_code == 201
        p_json = Path(r_json.json()["file_path"])
        created.append(p_json)
        json_data = json.loads(p_json.read_text(encoding="utf-8"))
        ev_json = json_data["findings"][0]["evidence"][0]
        assert expected_req_note in ev_json["request_body"]
        assert expected_resp_note in ev_json["response_body"]
        assert len(ev_json["request_body"]) < 2500
        assert len(ev_json["response_body"]) < 2500

        # Underlying stored DB evidence must remain untouched.
        db_session.refresh(ev)
        assert len(ev.request_body or "") == 128 * 1024
        assert len(ev.response_body or "") == 64 * 1024
    finally:
        for p in created:
            if p.exists():
                p.unlink()
