from __future__ import annotations

import json
from types import SimpleNamespace
from typing import Any

import httpx
import pytest
from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

from app.db.models import (
    Confidence,
    Evidence,
    Finding,
    Project,
    Scan,
    ScanStatus,
    Severity,
    Target,
)
from app.main import app
from app.services.ai_service import (
    AIProviderUnavailableError,
    OllamaProvider,
    explain_finding,
    get_terminology_context,
)
from app.services.ollama_manager import ensure_ollama_running


def _seed_finding(
    db_session: Session,
    *,
    check_id: str,
    title: str,
    owasp_category: str,
    cwe: str | None = None,
    confidence: Confidence = Confidence.HIGH,
) -> Finding:
    project = Project(name=f"AI Quality {check_id}")
    db_session.add(project)
    db_session.flush()
    target = Target(
        project_id=project.id,
        name="Lab API",
        base_url="http://127.0.0.1:8888",
        allowed_hosts=["127.0.0.1"],
        authorized_confirmed=True,
    )
    db_session.add(target)
    db_session.flush()
    scan = Scan(target_id=target.id, status=ScanStatus.COMPLETED)
    db_session.add(scan)
    db_session.flush()
    finding = Finding(
        scan_id=scan.id,
        check_id=check_id,
        title=title,
        severity=Severity.HIGH,
        confidence=confidence,
        owasp_category=owasp_category,
        cwe=cwe,
        description="Cross-account access observed.",
        fingerprint=f"fp-quality-{check_id}-{confidence.value}",
    )
    db_session.add(finding)
    db_session.flush()
    db_session.add(
        Evidence(
            finding_id=finding.id,
            request_method="GET",
            request_url="http://127.0.0.1:8888/identity/api/v2/vehicle/123/location",
            request_headers={"Authorization": "Bearer secret-user-b"},
            response_status=200,
            response_body='{"latitude": 37.77, "longitude": -122.41}',
            note="User B accessed User A vehicle location",
        )
    )
    db_session.commit()
    return finding


def test_deterministic_terminology_context_for_bola_bfla_and_common_terms() -> None:
    bola_ctx = get_terminology_context("bola", "BOLA on /vehicle/{id}/location", "API1:2023")
    assert "Broken Object Level Authorization" in bola_ctx
    assert "Basic Origin Location Awareness" not in bola_ctx

    bfla_ctx = get_terminology_context("bfla", "BFLA on /admin/users", "API5:2023")
    assert "Broken Function Level Authorization" in bfla_ctx

    ssrf_ctx = get_terminology_context("ssrf_basic", "SSRF on /fetch", "API7:2023")
    assert "Server-Side Request Forgery" in ssrf_ctx

    sqli_ctx = get_terminology_context("injection", "SQL Injection on /search", "API8:2023")
    assert "SQL Injection" in sqli_ctx


def test_explain_prompt_injects_terminology_context_and_forbids_invention(
    db_session: Session,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    finding = _seed_finding(
        db_session,
        check_id="bola",
        title="Broken Object Level Authorization on /identity/api/v2/vehicle/{vehicleId}/location",
        owasp_category="API1:2023",
        cwe="CWE-639",
    )
    captured: list[dict[str, Any]] = []

    def _fake_post(url: str, *, json: dict[str, Any], timeout: Any) -> httpx.Response:
        captured.append(json)
        content = {
            "in_one_sentence": (
                "User B accessed User A's vehicle location by changing the vehicle ID."
            ),
            "why_it_matters": "Attackers can track any user's vehicle location without permission.",
            "how_it_works": (
                "The endpoint fetches the vehicle record by ID without verifying ownership. "
                "User B's token returned HTTP 200 with User A's coordinates."
            ),
            "fix_steps": [
                "Verify the authenticated user owns the requested vehicle ID.",
                "Return HTTP 403 or 404 when ownership fails.",
                "Re-run Marma's bola check to confirm it passes.",
            ],
            "after_fixing_check": "Confirm User B receives HTTP 403 for User A's vehicle ID.",
            "code_fix": None,
            "references": ["https://owasp.org/API-Security/"],
        }
        import json as _json

        return httpx.Response(
            200, json={"choices": [{"message": {"content": _json.dumps(content)}}]}
        )

    monkeypatch.setenv("AI_PROVIDER", "ollama")
    monkeypatch.setattr("app.services.ai_service.httpx.post", _fake_post)

    res = explain_finding(db_session, finding)
    assert res["status"] == "ok"
    sys_prompt = captured[0]["messages"][0]["content"]
    user_msg = json.loads(captured[0]["messages"][1]["content"])
    assert "Broken Object Level Authorization" in sys_prompt
    assert "NEVER invent technologies" in sys_prompt
    assert "Broken Object Level Authorization" in user_msg["terminology_context"]
    assert "secret-user-b" not in json.dumps(captured[0])


def test_ollama_error_distinction_missing_model_loading_and_timeout(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    provider = OllamaProvider(
        base_url="http://127.0.0.1:11434", model="llama3.1:8b", timeout_s=45.0
    )

    # 1. Missing model (404)
    monkeypatch.setattr(
        "app.services.ai_service.httpx.post",
        lambda *a, **kw: httpx.Response(404, json={"error": "model 'llama3.1:8b' not found"}),
    )
    with pytest.raises(AIProviderUnavailableError) as exc_missing:
        provider._call_chat([{"role": "user", "content": "hi"}])
    assert "not installed" in str(exc_missing.value)
    assert "ollama pull llama3.1:8b" in str(exc_missing.value)

    # 2. Model loading (503)
    monkeypatch.setattr(
        "app.services.ai_service.httpx.post",
        lambda *a, **kw: httpx.Response(503, json={"error": "model is loading"}),
    )
    with pytest.raises(AIProviderUnavailableError) as exc_loading:
        provider._call_chat([{"role": "user", "content": "hi"}])
    assert "loading model" in str(exc_loading.value)

    # 3. Generation timeout
    def _timeout(*a: Any, **kw: Any) -> httpx.Response:
        raise httpx.ReadTimeout("read timed out")

    monkeypatch.setattr("app.services.ai_service.httpx.post", _timeout)
    with pytest.raises(AIProviderUnavailableError) as exc_timeout:
        provider._call_chat([{"role": "user", "content": "hi"}])
    assert "timed out after 45s" in str(exc_timeout.value)


def test_ollama_manager_reuses_running_service_and_starts_without_duplicates(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    popen_calls: list[list[str]] = []

    # Case 1: Already reachable -> reuses existing service, never calls Popen
    monkeypatch.setattr(
        "app.services.ollama_manager.fetch_installed_models",
        lambda base_url, timeout=1.5: ["llama3.1:8b", "qwen2.5-coder:7b"],
    )
    monkeypatch.setattr(
        "app.services.ollama_manager.subprocess.Popen",
        lambda cmd, **kw: popen_calls.append(cmd) or SimpleNamespace(pid=123),
    )
    ready = ensure_ollama_running(
        "http://127.0.0.1:11434",
        required_models=["llama3.1:8b", "qwen2.5-coder:7b"],
    )
    assert ready.reachable is True
    assert ready.started_by_marma is False
    assert ready.missing_models == []
    assert popen_calls == []

    # Case 2: Initially unreachable, installed -> spawns once, becomes ready
    state = {"n": 0}

    def _fake_fetch(base_url: str, timeout: float = 1.5) -> list[str] | None:
        state["n"] += 1
        if state["n"] <= 2:
            return None
        return ["llama3.1:8b"]

    monkeypatch.setattr("app.services.ollama_manager.fetch_installed_models", _fake_fetch)
    monkeypatch.setattr("app.services.ollama_manager.find_ollama_executable", lambda: "ollama.exe")
    started = ensure_ollama_running(
        "http://127.0.0.1:11434",
        required_models=["llama3.1:8b", "qwen2.5-coder:7b"],
        wait_seconds=2.0,
    )
    assert started.reachable is True
    assert started.started_by_marma is True
    assert started.missing_models == ["qwen2.5-coder:7b"]
    assert len(popen_calls) == 1


def test_health_details_reports_gracefully_when_ai_unavailable(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        "app.main._check_database",
        lambda: {"status": "ok", "detail": None},
    )
    monkeypatch.setattr(
        "app.main.httpx.get",
        lambda *a, **kw: (_ for _ in ()).throw(httpx.ConnectError("Connection refused")),
    )
    client = TestClient(app)
    resp = client.get("/health/details")
    assert resp.status_code == 200
    body = resp.json()
    assert body["status"] == "degraded"
    assert body["backend"]["status"] == "ok"
    assert body["database"]["status"] == "ok"
    assert body["ai_service"]["status"] == "unavailable"
    assert body["ai_service"]["optional"] is True
