from __future__ import annotations

import json
import time
import uuid
from collections.abc import Iterator
from typing import Any

import httpx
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
from app.services.report_service import render_pdf_bytes


@pytest.fixture
def api_client(db_session: Session) -> Iterator[TestClient]:
    def _override_db() -> Iterator[Session]:
        yield db_session

    app.dependency_overrides[get_db] = _override_db
    with TestClient(app) as client:
        yield client
    app.dependency_overrides.clear()


def _seed_scan_and_findings(
    db_session: Session,
    *,
    num_findings: int = 1,
    long_evidence: bool = False,
) -> tuple[Scan, list[Finding]]:
    proj = Project(name=f"AI/PDF Test {uuid.uuid4().hex[:6]}")
    db_session.add(proj)
    db_session.flush()
    target = Target(
        project_id=proj.id,
        name="Mock App",
        base_url="http://127.0.0.1:18888",
        allowed_hosts=["127.0.0.1"],
        authorized_confirmed=True,
    )
    db_session.add(target)
    db_session.flush()
    ep = Endpoint(
        target_id=target.id,
        method="GET",
        path="/api/v1/items",
        requires_auth=True,
        source=EndpointSource.SPEC,
    )
    db_session.add(ep)
    db_session.flush()

    scan = Scan(
        target_id=target.id,
        status=ScanStatus.COMPLETED,
        config={"checks": ["cors"]},
        totals={"passed": 1, "finding": num_findings, "skipped": 0, "failed": 0},
    )
    db_session.add(scan)
    db_session.flush()
    db_session.add(
        CheckResult(
            scan_id=scan.id,
            check_id="cors",
            endpoint_id=ep.id,
            status=CheckResultStatus.FINDING,
        )
    )

    findings: list[Finding] = []
    body_text = ("A" * 4000) if long_evidence else '{"ok": true}'
    for i in range(num_findings):
        f = Finding(
            scan_id=scan.id,
            check_id="cors",
            title=f"CORS Misconfiguration #{i + 1}",
            severity=Severity.HIGH if i % 2 == 0 else Severity.MEDIUM,
            confidence=Confidence.HIGH,
            owasp_category="API8:2023",
            cwe="CWE-942",
            description=f"Detailed CORS finding description #{i + 1}.",
            impact="Cross-origin data exposure.",
            remediation="Restrict Access-Control-Allow-Origin to trusted origins.",
            status=FindingStatus.OPEN,
            fingerprint=f"fp-{uuid.uuid4().hex[:8]}",
        )
        db_session.add(f)
        db_session.flush()
        db_session.add(
            Evidence(
                finding_id=f.id,
                request_method="GET",
                request_url="http://127.0.0.1:18888/api/v1/items",
                request_headers={"Origin": "https://evil.example.test"},
                response_status=200,
                response_headers={"Access-Control-Allow-Origin": "*"},
                response_body=body_text,
            )
        )
        findings.append(f)

    db_session.commit()
    return scan, findings


def _poll_job(client: TestClient, url: str, *, timeout_s: float = 10.0) -> dict[str, Any]:
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        r = client.get(url)
        assert r.status_code == 200
        data = r.json()
        if data["status"] in {"completed", "failed"}:
            return data
        time.sleep(0.05)
    raise AssertionError(f"Job polling timed out at {url}")


# ---------------------------------------------------------------------------
# 1. Async AI Explanation & Patching Jobs
# ---------------------------------------------------------------------------


def test_explain_job_handles_slow_provider_dedupes_and_retries(
    api_client: TestClient,
    db_session: Session,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _, findings = _seed_scan_and_findings(db_session, num_findings=1)
    finding = findings[0]

    calls = 0
    should_fail = True

    def _fake_post(url: str, *, json: dict[str, Any], timeout: Any) -> httpx.Response:
        nonlocal calls
        calls += 1
        time.sleep(0.15)
        if should_fail:
            raise httpx.ConnectError("Connection refused")
        payload = {
            "in_one_sentence": "This API trusts any website origin in cross-origin responses.",
            "why_it_matters": "A malicious site visited by a user could read their private data.",
            "how_it_works": (
                "The server echoes the Origin header with credentials enabled. "
                "Browsers then allow scripts on that untrusted site to read the response."
            ),
            "fix_steps": [
                "Restrict Access-Control-Allow-Origin to trusted domains.",
                "Re-run Marma's cors check to confirm it passes.",
            ],
            "after_fixing_check": "Confirm evil.example.test is no longer echoed in CORS headers.",
            "code_fix": None,
            "references": ["https://owasp.org/API-Security/"],
        }
        import json as _json

        return httpx.Response(
            200,
            json={"choices": [{"message": {"content": _json.dumps(payload)}}]},
        )

    monkeypatch.setenv("AI_PROVIDER", "ollama")
    monkeypatch.setattr("app.services.ai_service.httpx.post", _fake_post)

    # 1. Failed run when provider is unavailable (with duplicate click deduplication)
    r1 = api_client.post(f"/api/v1/findings/{finding.id}/explain/jobs")
    r2 = api_client.post(f"/api/v1/findings/{finding.id}/explain/jobs")
    assert r1.status_code == 202
    assert r2.status_code == 202
    assert r1.json()["job_id"] == r2.json()["job_id"]

    failed_job = _poll_job(
        api_client,
        f"/api/v1/findings/{finding.id}/explain/jobs/{r1.json()['job_id']}",
    )
    assert failed_job["status"] == "failed"
    assert "Ollama" in (failed_job["error"] or "")
    assert calls == 1

    # 2. Retry succeeds once provider recovers
    should_fail = False
    r3 = api_client.post(f"/api/v1/findings/{finding.id}/explain/jobs")
    assert r3.status_code == 202
    ok_job = _poll_job(
        api_client,
        f"/api/v1/findings/{finding.id}/explain/jobs/{r3.json()['job_id']}",
    )
    assert ok_job["status"] == "completed"
    assert (
        ok_job["result"]["explanation"]["in_one_sentence"]
        == "This API trusts any website origin in cross-origin responses."
    )


def test_fix_patch_job_success_and_failure_retry(
    api_client: TestClient,
    db_session: Session,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _, findings = _seed_scan_and_findings(db_session, num_findings=1)
    finding = findings[0]

    should_fail = True

    def _fake_post(url: str, *, json: dict[str, Any], timeout: Any) -> httpx.Response:
        if should_fail:
            raise httpx.ReadTimeout("timed out")
        patch_payload = {
            "diff": "--- a/app.py\n+++ b/app.py\n@@ -1 +1 @@\n-ACAO='*'\n+ACAO='https://app.example'\n",
            "framework_guess": "FastAPI",
            "explanation_note": "Restrict CORS origin to explicit allowlist.",
        }
        import json as _json

        return httpx.Response(
            200,
            json={"choices": [{"message": {"content": _json.dumps(patch_payload)}}]},
        )

    monkeypatch.setenv("AI_PROVIDER", "ollama")
    monkeypatch.setattr("app.services.ai_service.httpx.post", _fake_post)

    # 1. Timeout fails cleanly
    r1 = api_client.post(f"/api/v1/findings/{finding.id}/generate-fix/jobs")
    assert r1.status_code == 202
    failed = _poll_job(
        api_client,
        f"/api/v1/findings/{finding.id}/generate-fix/jobs/{r1.json()['job_id']}",
    )
    assert failed["status"] == "failed"
    assert "Ollama" in (failed["error"] or "")

    # 2. Retry succeeds and runs verification
    should_fail = False
    r2 = api_client.post(f"/api/v1/findings/{finding.id}/generate-fix/jobs")
    assert r2.status_code == 202
    ok = _poll_job(
        api_client,
        f"/api/v1/findings/{finding.id}/generate-fix/jobs/{r2.json()['job_id']}",
    )
    assert ok["status"] == "completed"
    assert "Restrict CORS origin" in ok["result"]["explanation_note"]
    assert ok["result"]["verification"] is not None


# ---------------------------------------------------------------------------
# 2. Windows-Compatible PDF Generation & Download
# ---------------------------------------------------------------------------


def test_pdf_render_and_download_small_and_large_reports(
    api_client: TestClient,
    db_session: Session,
) -> None:
    # Direct unit test of Chromium fallback
    small_pdf = render_pdf_bytes("<html><body><h1>Small VAPT Report</h1></body></html>")
    assert small_pdf.startswith(b"%PDF-")
    assert len(small_pdf) > 1000

    # Full multi-finding + long-evidence report generation and download via API
    scan, _ = _seed_scan_and_findings(db_session, num_findings=6, long_evidence=True)
    gen = api_client.post(
        "/api/v1/reports/generate",
        json={"scan_id": str(scan.id), "format": "pdf", "redact": True},
    )
    assert gen.status_code == 201, gen.text
    report_id = gen.json()["id"]

    dl = api_client.get(f"/api/v1/reports/{report_id}/download")
    assert dl.status_code == 200
    assert dl.headers["content-type"].startswith("application/pdf")
    assert dl.content.startswith(b"%PDF-")
    assert len(dl.content) > 5000
    # Ensure json import isn't flagged unused if needed
    assert json.dumps({"ok": True})


def test_fix_provider_uses_ollama_fix_model_and_300s_timeout(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from app.services.ai_service import OllamaProvider, get_ai_provider

    monkeypatch.setenv("AI_PROVIDER", "ollama")
    monkeypatch.setenv("OLLAMA_FIX_MODEL", "qwen2.5-coder:7b")
    monkeypatch.delenv("OLLAMA_FIX_TIMEOUT_S", raising=False)
    provider = get_ai_provider(task="fix")
    assert isinstance(provider, OllamaProvider)
    assert provider.model_name == "qwen2.5-coder:7b"
    assert provider.timeout_s == 300.0


def test_fix_patch_rejects_malformed_non_diff_and_preserves_finding(
    api_client: TestClient,
    db_session: Session,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _, findings = _seed_scan_and_findings(db_session, num_findings=1)
    finding = findings[0]
    orig_severity = finding.severity
    orig_status = finding.status
    orig_ev_count = len(finding.evidence)

    def _bad_diff_post(url: str, *, json: dict[str, Any], timeout: Any) -> httpx.Response:
        # Verify connect timeout is kept separate (10s) from long read timeout.
        time.sleep(0.1)
        assert isinstance(timeout, httpx.Timeout)
        assert timeout.connect == 10.0
        bad_payload = {
            "diff": "Just add a check in your code without unified diff markers.",
            "framework_guess": "FastAPI",
            "explanation_note": "Prose instead of diff.",
        }
        import json as _json

        return httpx.Response(
            200,
            json={"choices": [{"message": {"content": _json.dumps(bad_payload)}}]},
        )

    monkeypatch.setenv("AI_PROVIDER", "ollama")
    monkeypatch.setattr("app.services.ai_service.httpx.post", _bad_diff_post)

    # Deduplication check: two rapid POSTs return the same job_id
    r1 = api_client.post(f"/api/v1/findings/{finding.id}/generate-fix/jobs")
    r2 = api_client.post(f"/api/v1/findings/{finding.id}/generate-fix/jobs")
    assert r1.status_code == 202
    assert r2.status_code == 202
    assert r1.json()["job_id"] == r2.json()["job_id"]

    failed = _poll_job(
        api_client,
        f"/api/v1/findings/{finding.id}/generate-fix/jobs/{r1.json()['job_id']}",
    )
    assert failed["status"] == "failed"
    assert "invalid model output" in (failed["error"] or "").lower()

    db_session.expire_all()
    refreshed = db_session.get(Finding, finding.id)
    assert refreshed is not None
    assert refreshed.severity == orig_severity
    assert refreshed.status == orig_status
    assert len(refreshed.evidence) == orig_ev_count
    assert refreshed.ai_fix_patch is None
