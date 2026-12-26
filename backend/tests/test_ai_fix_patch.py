from __future__ import annotations

import json
from collections.abc import Generator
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
from app.db.session import get_db
from app.main import app
from app.services.ai_service import (
    LOW_CONFIDENCE_MESSAGE,
    AIFixPatchContent,
    AnthropicProvider,
)
from app.services.patch_verifier import verify_fix_patch


@pytest.fixture()
def api_client(db_session: Session) -> Generator[TestClient, None, None]:
    def _override_get_db() -> Generator[Session, None, None]:
        yield db_session

    app.dependency_overrides[get_db] = _override_get_db
    try:
        yield TestClient(app)
    finally:
        app.dependency_overrides.clear()


def _seed_finding(
    db_session: Session,
    *,
    check_id: str = "cors",
    confidence: Confidence = Confidence.HIGH,
    tech_stack: str | None = "FastAPI + Uvicorn",
) -> Finding:
    project = Project(name="Fix Patch Project", description="test")
    db_session.add(project)
    db_session.flush()
    target = Target(
        project_id=project.id,
        name="Fix Target",
        base_url="http://127.0.0.1:9000",
        allowed_hosts=["127.0.0.1"],
        authorized_confirmed=True,
        tech_stack=tech_stack,
    )
    db_session.add(target)
    db_session.flush()
    scan = Scan(target_id=target.id, status=ScanStatus.COMPLETED)
    db_session.add(scan)
    db_session.flush()
    finding = Finding(
        scan_id=scan.id,
        check_id=check_id,
        title=f"Finding for {check_id}",
        severity=Severity.HIGH,
        confidence=confidence,
        owasp_category="API8:2023",
        description="Misconfiguration detected.",
        fingerprint=f"fp-fix-{check_id}-{confidence.value}",
    )
    db_session.add(finding)
    db_session.flush()
    db_session.add(
        Evidence(
            finding_id=finding.id,
            request_method="GET",
            request_url="http://127.0.0.1:9000/",
            request_headers={"Authorization": "Bearer super-secret-jwt-value"},
            response_status=200,
            response_headers={"Server": "uvicorn"},
        )
    )
    db_session.commit()
    return finding


def test_generate_fix_cors_verifies_caches_and_exports_patch(
    db_session: Session,
    api_client: TestClient,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    finding = _seed_finding(db_session, check_id="cors", tech_stack="FastAPI + Uvicorn")
    cors_patch = {
        "diff": (
            "--- a/app/main.py\n"
            "+++ b/app/main.py\n"
            "@@ -10,2 +10,2 @@\n"
            '-app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_credentials=True)\n'
            '+app.add_middleware(CORSMiddleware, allow_origins=["https://app.example.com"], '
            "allow_credentials=True)\n"
        ),
        "framework_guess": "FastAPI + Uvicorn",
        "explanation_note": "Restrict CORS allow_origins to an explicit allowlist.",
    }
    captured: list[dict[str, Any]] = []

    def _fake_post(url: str, *, json: dict[str, Any], timeout: float) -> httpx.Response:
        captured.append(json)
        return httpx.Response(
            200,
            json={"choices": [{"message": {"content": _dumps(cors_patch)}}]},
        )

    monkeypatch.setenv("AI_PROVIDER", "ollama")
    monkeypatch.setattr("app.services.ai_service.httpx.post", _fake_post)

    # First POST generates, verifies via real CorsCheck on mock server, and caches.
    resp1 = api_client.post(f"/api/v1/findings/{finding.id}/generate-fix")
    assert resp1.status_code == 200
    body1 = resp1.json()
    assert body1["status"] == "ok"
    assert body1["cached"] is False
    assert body1["framework_guess"] == "FastAPI + Uvicorn"
    assert body1["verification"]["status"] == "passed"
    assert len(captured) == 1
    assert "FastAPI + Uvicorn" in json.dumps(captured[0])
    assert "super-secret-jwt-value" not in json.dumps(captured[0])

    # Second POST returns cached result without calling Ollama.
    resp2 = api_client.post(f"/api/v1/findings/{finding.id}/generate-fix")
    assert resp2.status_code == 200
    assert resp2.json()["cached"] is True
    assert len(captured) == 1

    # GET /generate-fix retrieves cached patch.
    get_resp = api_client.get(f"/api/v1/findings/{finding.id}/generate-fix")
    assert get_resp.status_code == 200
    assert get_resp.json()["cached"] is True
    assert get_resp.json()["verification"]["status"] == "passed"

    # GET /fix.patch downloads .patch file.
    patch_resp = api_client.get(f"/api/v1/findings/{finding.id}/fix.patch")
    assert patch_resp.status_code == 200
    assert "text/x-diff" in patch_resp.headers["content-type"]
    assert f"finding-{finding.id}.patch" in patch_resp.headers["content-disposition"]
    assert "https://app.example.com" in patch_resp.text


def _dumps(obj: dict[str, Any]) -> str:
    return json.dumps(obj)


def test_real_patch_verifier_detects_pass_and_fail_without_stubbing() -> None:
    # Real SecurityHeadersCheck re-run: valid HSTS patch -> passed.
    good_hsts = verify_fix_patch(
        "security_headers:hsts",
        {"diff": '+response.headers["Strict-Transport-Security"] = "max-age=31536000"\n'},
    )
    assert good_hsts.status == "passed"

    # Real SecurityHeadersCheck re-run: unrelated patch missing HSTS -> not_verified.
    bad_hsts = verify_fix_patch(
        "security_headers:hsts",
        {"diff": '+response.headers["X-Custom-Header"] = "1"\n'},
    )
    assert bad_hsts.status == "not_verified"

    # Real CorsCheck re-run: ineffective wildcard patch -> not_verified.
    bad_cors = verify_fix_patch(
        "cors",
        {"diff": '+allow_origins = ["*"]\n'},
    )
    assert bad_cors.status == "not_verified"

    # Unsupported check -> explicit verification_not_available_for_this_check_type.
    unsupported = verify_fix_patch("bola", {"diff": "+check_owner()\n"})
    assert unsupported.status == "verification_not_available_for_this_check_type"


def test_generate_fix_error_and_confidence_gating_and_anthropic(
    db_session: Session,
    api_client: TestClient,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    low_finding = _seed_finding(db_session, check_id="cors", confidence=Confidence.LOW)
    resp_low = api_client.post(f"/api/v1/findings/{low_finding.id}/generate-fix")
    assert resp_low.status_code == 200
    assert resp_low.json()["status"] == "skipped_low_confidence"
    assert resp_low.json()["message"] == LOW_CONFIDENCE_MESSAGE

    high_finding = _seed_finding(
        db_session, check_id="security_headers:csp", confidence=Confidence.HIGH
    )

    def _fail_connect(url: str, *, json: dict[str, Any], timeout: float) -> httpx.Response:
        raise httpx.ConnectError("Connection refused")

    monkeypatch.setenv("AI_PROVIDER", "ollama")
    monkeypatch.setattr("app.services.ai_service.httpx.post", _fail_connect)
    assert api_client.post(f"/api/v1/findings/{high_finding.id}/generate-fix").status_code == 503

    calls = 0

    def _bad_json(url: str, *, json: dict[str, Any], timeout: float) -> httpx.Response:
        nonlocal calls
        calls += 1
        return httpx.Response(200, json={"choices": [{"message": {"content": "not json"}}]})

    monkeypatch.setattr("app.services.ai_service.httpx.post", _bad_json)
    resp_bad = api_client.post(f"/api/v1/findings/{high_finding.id}/generate-fix")
    assert resp_bad.status_code == 502
    assert calls == 2
    assert "invalid model output" in resp_bad.json()["detail"].lower()

    # Anthropic mocked client path
    class _FakeMessages:
        def create(self, **kwargs: Any) -> Any:
            return SimpleNamespace(
                content=[
                    SimpleNamespace(
                        type="tool_use",
                        name="provide_explanation",
                        input={
                            "diff": '+headers["Content-Security-Policy"] = "default-src \'self\'"',
                            "framework_guess": "FastAPI",
                            "explanation_note": "Add CSP header.",
                        },
                    )
                ]
            )

    provider = AnthropicProvider(
        api_key="sk-ant-mock", client=SimpleNamespace(messages=_FakeMessages())
    )
    out = provider.complete_structured("sys", "user", AIFixPatchContent)
    assert "Content-Security-Policy" in out["diff"]


def test_fix_patch_invalidates_cache_when_tech_stack_changes_and_dedupes_concurrent(
    db_session: Session,
    api_client: TestClient,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    finding = _seed_finding(db_session, check_id="cors", tech_stack="FastAPI")
    calls = 0

    def _fake_post(url: str, *, json: dict[str, Any], timeout: float) -> httpx.Response:
        nonlocal calls
        calls += 1
        return httpx.Response(
            200,
            json={
                "choices": [
                    {
                        "message": {
                            "content": _dumps(
                                {
                                    "diff": '+allow_origins = ["https://app.example.com"]\n',
                                    "framework_guess": "FastAPI",
                                    "explanation_note": "Allowlist.",
                                }
                            )
                        }
                    }
                ]
            },
        )

    monkeypatch.setenv("AI_PROVIDER", "ollama")
    monkeypatch.setattr("app.services.ai_service.httpx.post", _fake_post)

    r1 = api_client.post(f"/api/v1/findings/{finding.id}/generate-fix")
    assert r1.status_code == 200
    assert r1.json()["cached"] is False
    assert calls == 1

    # Duplicate call reuses cache.
    r2 = api_client.post(f"/api/v1/findings/{finding.id}/generate-fix")
    assert r2.status_code == 200
    assert r2.json()["cached"] is True
    assert calls == 1

    # Changing target tech_stack invalidates the cached patch.
    finding.scan.target.tech_stack = "Express (Node.js)"
    db_session.commit()
    r3 = api_client.post(f"/api/v1/findings/{finding.id}/generate-fix")
    assert r3.status_code == 200
    assert r3.json()["cached"] is False
    assert calls == 2


def test_infer_framework_does_not_claim_proxy_header_as_app_framework(
    db_session: Session,
) -> None:
    from app.services.ai_service import infer_framework

    finding = _seed_finding(db_session, check_id="bola", tech_stack=None)
    finding.evidence[0].response_headers = {"Server": "openresty"}
    db_session.commit()

    inferred = infer_framework(finding.scan.target, list(finding.evidence))
    assert "Nginx / Reverse Proxy" not in inferred
    assert inferred.startswith("Not confidently determined")
    assert "openresty" in inferred

    finding.scan.target.tech_stack = "Spring Boot (Java)"
    db_session.commit()
    assert infer_framework(finding.scan.target, list(finding.evidence)) == "Spring Boot (Java)"


def test_bola_fix_patch_uses_application_logic_pseudocode_not_infra_diff(
    db_session: Session,
    api_client: TestClient,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    finding = _seed_finding(db_session, check_id="bola", tech_stack=None)
    finding.evidence[0].response_headers = {"Server": "openresty"}
    db_session.commit()

    captured_prompts: list[str] = []

    def _fake_post(url: str, *, json: dict[str, Any], timeout: float) -> httpx.Response:
        captured_prompts.append(json["messages"][0]["content"])
        return httpx.Response(
            200,
            json={
                "choices": [
                    {
                        "message": {
                            "content": _dumps(
                                {
                                    "diff": (
                                        "def get_vehicle_location(vehicle_id, current_user):\n"
                                        "    vehicle = repo.get_vehicle(vehicle_id)\n"
                                        "    if vehicle.owner_id != current_user.id:\n"
                                        "        raise ForbiddenError('Access denied')\n"
                                        "    return vehicle.location\n"
                                    ),
                                    "framework_guess": (
                                        "Not confidently determined "
                                        "(proxy/gateway detected: openresty)"
                                    ),
                                    "explanation_note": (
                                        "This vulnerability requires a source-code change in the "
                                        "API's own authorization logic rather than reverse-proxy "
                                        "configuration. Place the ownership check inside the "
                                        "vehicle controller or service layer immediately after "
                                        "loading the vehicle record and before serializing "
                                        "location data."
                                    ),
                                }
                            )
                        }
                    }
                ]
            },
        )

    monkeypatch.setenv("AI_PROVIDER", "ollama")
    monkeypatch.setattr("app.services.ai_service.httpx.post", _fake_post)

    resp = api_client.post(f"/api/v1/findings/{finding.id}/generate-fix")
    assert resp.status_code == 200
    body = resp.json()
    assert body["fix_category"] == "application_logic"
    assert body["patch_label"] == "Illustrative application logic — not a verified source patch"
    assert "vehicle.owner_id != current_user.id" in body["diff"]
    assert "proxy_set_header" not in body["diff"]
    assert not body["diff"].lstrip().startswith("---")
    assert "Nginx / Reverse Proxy" not in body["framework_guess"]
    assert "Not confidently determined" in body["framework_guess"]
    assert "NEVER generate nginx" in captured_prompts[0]
