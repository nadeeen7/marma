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
    AIExplanationContent,
    AIProviderConfigError,
    AnthropicProvider,
)

_VALID_EXPLANATION = {
    "in_one_sentence": (
        "This API lets one user read another user's private record by changing an ID."
    ),
    "why_it_matters": (
        "An attacker with a normal account can view any customer's private data without permission."
    ),
    "how_it_works": (
        "The endpoint looks up the record using the ID in the URL without checking ownership. "
        "Because the server only checks that you are logged in, User B can fetch User A's item."
    ),
    "fix_steps": [
        "Verify the logged-in user owns the requested object ID.",
        "Return HTTP 403 or 404 when ownership fails.",
        "Re-run Marma against this endpoint afterward to confirm bola passes.",
    ],
    "after_fixing_check": "Confirm User B receives HTTP 403 or 404 when requesting User A's ID.",
    "code_fix": "if item.owner_id != current_user.id: raise HTTPException(403)",
    "references": [
        "https://owasp.org/API-Security/editions/2023/en/0xa1-broken-object-level-authorization/"
    ],
}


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
    confidence: Confidence = Confidence.HIGH,
    with_secret_evidence: bool = True,
) -> Finding:
    project = Project(name="AI Explain Project", description="test")
    db_session.add(project)
    db_session.flush()
    target = Target(
        project_id=project.id,
        name="AI Target",
        base_url="http://127.0.0.1:9000",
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
        check_id="bola",
        title="BOLA on GET /items/{id}",
        severity=Severity.CRITICAL,
        confidence=confidence,
        owasp_category="API1:2023",
        description="Cross-user read succeeded.",
        fingerprint=f"fp-ai-{confidence.value}-{with_secret_evidence}",
    )
    db_session.add(finding)
    db_session.flush()
    if with_secret_evidence:
        db_session.add(
            Evidence(
                finding_id=finding.id,
                request_method="GET",
                request_url="http://127.0.0.1:9000/items/2?token=raw-query-secret-123",
                request_headers={"Authorization": "Bearer raw-secret-jwt-token"},
                request_body="Authorization: Bearer inline-raw-secret-456",
                response_status=200,
                response_body='{"id": 2, "owner": "alice"}',
            )
        )
    db_session.commit()
    return finding


def test_ollama_explain_caches_and_redacts_secrets(
    db_session: Session,
    api_client: TestClient,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    finding = _seed_finding(db_session, confidence=Confidence.HIGH, with_secret_evidence=True)
    captured_payloads: list[dict[str, Any]] = []

    def _fake_post(url: str, *, json: dict[str, Any], timeout: float) -> httpx.Response:
        captured_payloads.append(json)
        return httpx.Response(
            200,
            json={"choices": [{"message": {"content": _json_dumps(_VALID_EXPLANATION)}}]},
        )

    monkeypatch.setenv("AI_PROVIDER", "ollama")
    monkeypatch.setattr("app.services.ai_service.httpx.post", _fake_post)

    resp1 = api_client.post(f"/api/v1/findings/{finding.id}/explain")
    assert resp1.status_code == 200
    body1 = resp1.json()
    assert body1["status"] == "ok"
    assert body1["cached"] is False
    assert body1["provider"] == "ollama"
    assert body1["model"] == "llama3.1:8b"
    assert body1["explanation"]["in_one_sentence"] == _VALID_EXPLANATION["in_one_sentence"]
    assert body1["explanation"]["why_it_matters"] == _VALID_EXPLANATION["why_it_matters"]
    assert body1["explanation"]["how_it_works"] == _VALID_EXPLANATION["how_it_works"]
    assert body1["explanation"]["fix_steps"] == _VALID_EXPLANATION["fix_steps"]
    assert body1["explanation"]["after_fixing_check"] == _VALID_EXPLANATION["after_fixing_check"]
    assert len(captured_payloads) == 1

    # Verify secrets were redacted before sending to Ollama.
    sent_text = json.dumps(captured_payloads[0])
    assert "raw-secret-jwt-token" not in sent_text
    assert "raw-query-secret-123" not in sent_text
    assert "inline-raw-secret-456" not in sent_text
    assert "[REDACTED]" in sent_text

    # Second call uses DB cache and does not call Ollama again.
    resp2 = api_client.post(f"/api/v1/findings/{finding.id}/explain")
    assert resp2.status_code == 200
    assert resp2.json()["cached"] is True
    assert len(captured_payloads) == 1

    # Feedback endpoint persists helpful flag.
    fb = api_client.post(
        f"/api/v1/findings/{finding.id}/explain/feedback",
        json={"helpful": True},
    )
    assert fb.status_code == 200
    assert fb.json()["helpful"] is True


def _json_dumps(obj: dict[str, Any]) -> str:
    return json.dumps(obj)


def test_ollama_unreachable_returns_503(
    db_session: Session,
    api_client: TestClient,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    finding = _seed_finding(db_session, confidence=Confidence.HIGH, with_secret_evidence=False)

    def _fail_connect(url: str, *, json: dict[str, Any], timeout: float) -> httpx.Response:
        raise httpx.ConnectError("Connection refused")

    monkeypatch.setenv("AI_PROVIDER", "ollama")
    monkeypatch.setattr("app.services.ai_service.httpx.post", _fail_connect)

    resp = api_client.post(f"/api/v1/findings/{finding.id}/explain")
    assert resp.status_code == 503
    assert "Local AI model not reachable" in resp.json()["detail"]


def test_ollama_invalid_json_retries_once_then_fails_gracefully(
    db_session: Session,
    api_client: TestClient,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    finding = _seed_finding(db_session, confidence=Confidence.HIGH, with_secret_evidence=False)
    calls = 0

    def _bad_json(url: str, *, json: dict[str, Any], timeout: float) -> httpx.Response:
        nonlocal calls
        calls += 1
        return httpx.Response(200, json={"choices": [{"message": {"content": "not valid json"}}]})

    monkeypatch.setenv("AI_PROVIDER", "ollama")
    monkeypatch.setattr("app.services.ai_service.httpx.post", _bad_json)

    resp = api_client.post(f"/api/v1/findings/{finding.id}/explain")
    assert resp.status_code == 502
    assert calls == 2  # initial attempt + 1 retry
    assert "invalid model output" in resp.json()["detail"]


def test_low_confidence_skips_ai_provider(
    db_session: Session,
    api_client: TestClient,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    finding = _seed_finding(db_session, confidence=Confidence.LOW, with_secret_evidence=False)

    def _should_not_be_called(*args: Any, **kwargs: Any) -> httpx.Response:
        pytest.fail("AI provider should not be called for low-confidence findings")

    monkeypatch.setattr("app.services.ai_service.httpx.post", _should_not_be_called)

    resp = api_client.post(f"/api/v1/findings/{finding.id}/explain")
    assert resp.status_code == 200
    data = resp.json()
    assert data["status"] == "skipped_low_confidence"
    assert data["explanation"] is None
    assert data["message"] == LOW_CONFIDENCE_MESSAGE


def test_anthropic_provider_mocked_and_missing_key_graceful(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    with pytest.raises(AIProviderConfigError):
        AnthropicProvider(api_key="")

    class _FakeMessages:
        def create(self, **kwargs: Any) -> Any:
            return SimpleNamespace(
                content=[
                    SimpleNamespace(
                        type="tool_use",
                        name="provide_explanation",
                        input=_VALID_EXPLANATION,
                    )
                ]
            )

    fake_client = SimpleNamespace(messages=_FakeMessages())
    provider = AnthropicProvider(api_key="sk-ant-mock-only", client=fake_client)
    result = provider.complete_structured("system", "user", AIExplanationContent)
    assert result["in_one_sentence"] == _VALID_EXPLANATION["in_one_sentence"]
    assert len(result["fix_steps"]) == 3


def test_explain_invalidates_stale_cache_and_handles_timeout(
    db_session: Session,
    api_client: TestClient,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    finding = _seed_finding(db_session, confidence=Confidence.HIGH, with_secret_evidence=True)
    calls = 0

    def _fake_post(url: str, *, json: dict[str, Any], timeout: float) -> httpx.Response:
        nonlocal calls
        calls += 1
        return httpx.Response(
            200,
            json={"choices": [{"message": {"content": _json_dumps(_VALID_EXPLANATION)}}]},
        )

    monkeypatch.setenv("AI_PROVIDER", "ollama")
    monkeypatch.setattr("app.services.ai_service.httpx.post", _fake_post)

    # First call populates cache with input_hash.
    r1 = api_client.post(f"/api/v1/findings/{finding.id}/explain")
    assert r1.status_code == 200
    assert r1.json()["cached"] is False
    assert calls == 1

    # Mutate finding description -> stale cache must NOT be returned.
    finding.description = "Updated description with new impact."
    db_session.commit()

    r2 = api_client.post(f"/api/v1/findings/{finding.id}/explain")
    assert r2.status_code == 200
    assert r2.json()["cached"] is False
    assert calls == 2

    # Timeout raises 503 gracefully on uncached finding.
    finding2 = _seed_finding(db_session, confidence=Confidence.MEDIUM, with_secret_evidence=False)

    def _timeout_post(url: str, *, json: dict[str, Any], timeout: float) -> httpx.Response:
        raise httpx.ReadTimeout("Timed out")

    monkeypatch.setattr("app.services.ai_service.httpx.post", _timeout_post)
    r3 = api_client.post(f"/api/v1/findings/{finding2.id}/explain")
    assert r3.status_code == 503
    assert "timed out" in r3.json()["detail"]


def test_ai_explain_reprompts_when_in_one_sentence_exceeds_one_sentence(
    db_session: Session,
    api_client: TestClient,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    finding = _seed_finding(db_session, confidence=Confidence.HIGH, with_secret_evidence=False)
    calls = 0

    def _fake_post(url: str, *, json: dict[str, Any], timeout: float) -> httpx.Response:
        nonlocal calls
        calls += 1
        if calls == 1:
            bad = dict(_VALID_EXPLANATION)
            bad["in_one_sentence"] = "First sentence here. Second sentence violates the rule."
            content = _json_dumps(bad)
        else:
            content = _json_dumps(_VALID_EXPLANATION)
        return httpx.Response(200, json={"choices": [{"message": {"content": content}}]})

    monkeypatch.setenv("AI_PROVIDER", "ollama")
    monkeypatch.setattr("app.services.ai_service.httpx.post", _fake_post)

    resp = api_client.post(f"/api/v1/findings/{finding.id}/explain")
    assert resp.status_code == 200
    assert calls == 2
    assert resp.json()["explanation"]["in_one_sentence"] == _VALID_EXPLANATION["in_one_sentence"]


def test_finding_narrative_structure_and_word_count_caps() -> None:
    from engine.narrative import enrich_finding_narrative

    desc, imp, rem = enrich_finding_narrative(
        check_id="bola",
        title="Broken Object Level Authorization on /items/{id}",
        owasp_category="API1:2023",
        description=(
            "Profile B accessed object '101' owned by Profile A at "
            "GET /items/101 and received HTTP 200 with matching private fields."
        ),
        impact="Cross-account read of private object records owned by another user.",
        remediation="Enforce server-side ownership validation against current_user.id.",
        severity="high",
        endpoint="GET /items/{id}",
    )

    # 1. Description: 2 parts (plain-language first line + technical detail), < 60 words
    desc_lines = [line for line in desc.splitlines() if line.strip()]
    assert len(desc_lines) == 2
    assert len(desc.split()) < 60

    # 2. Impact: 3 labeled parts, < 50 words total
    assert "In plain terms:" in imp
    assert "Technical impact:" in imp
    assert "Severity reason:" in imp
    assert len(imp.split()) < 50

    # 3. Remediation: max 4 numbered steps, <= 20 words per step, last step = verification
    rem_lines = [line for line in rem.splitlines() if line.strip()]
    step_lines = [line for line in rem_lines if line[0].isdigit() and line[1] == "."]
    assert 2 <= len(step_lines) <= 4
    for step in step_lines:
        step_body = step.split(".", 1)[1].strip()
        assert len(step_body.split()) <= 20
    assert "Re-run Marma against this endpoint afterward" in step_lines[-1]
    assert any(line.startswith("Why this works:") for line in rem_lines)
