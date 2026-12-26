from __future__ import annotations

import uuid
from unittest.mock import patch

import httpx
import pytest
from fastapi.testclient import TestClient
from sqlalchemy.exc import OperationalError

from app.core.upstream import classify_httpx_error
from app.db.models import Project, Target
from app.main import app

client = TestClient(app)


def test_health_details_ok_when_db_and_ai_ok() -> None:
    with (
        patch("app.main._check_database", return_value={"status": "ok", "detail": None}),
        patch(
            "app.main._check_ai_service",
            return_value={
                "status": "ok",
                "provider": "ollama",
                "optional": True,
                "detail": None,
            },
        ),
    ):
        resp = client.get("/health/details", headers={"X-Request-ID": "req-health-1"})
    assert resp.status_code == 200
    assert resp.headers.get("X-Request-ID") == "req-health-1"
    data = resp.json()
    assert data["status"] == "ok"
    assert data["database"]["status"] == "ok"
    assert data["ai_service"]["status"] == "ok"


def test_health_details_degraded_not_unavailable_when_optional_ai_down() -> None:
    with (
        patch("app.main._check_database", return_value={"status": "ok", "detail": None}),
        patch("app.main.httpx.get", side_effect=httpx.ConnectError("Connection refused")),
    ):
        resp = client.get("/health/details")
    assert resp.status_code == 200
    data = resp.json()
    assert data["status"] == "degraded"
    assert data["database"]["status"] == "ok"
    assert data["ai_service"]["status"] == "unavailable"
    assert data["ai_service"]["optional"] is True


def test_health_details_503_when_database_unavailable() -> None:
    with (
        patch(
            "app.main._check_database",
            return_value={"status": "unavailable", "detail": "Database connection failed."},
        ),
        patch(
            "app.main._check_ai_service",
            return_value={
                "status": "ok",
                "provider": "ollama",
                "optional": True,
                "detail": None,
            },
        ),
    ):
        resp = client.get("/health/details")
    assert resp.status_code == 503
    data = resp.json()
    assert data["status"] == "unhealthy"
    assert data["database"]["status"] == "unavailable"


def test_classify_httpx_error_scrubs_secrets_and_formats_refused() -> None:
    exc = httpx.ConnectError(
        "[WinError 10061] No connection could be made because the target machine "
        "actively refused it (secret=super-secret-token)"
    )
    status_code, category, message = classify_httpx_error(
        exc,
        url="http://127.0.0.1:19999/api/v1/items",
        service_name="target upstream",
        operation="GET request",
        secret_values=["super-secret-token"],
        request_id="req-123",
    )
    assert status_code == 502
    assert category == "upstream_connection_refused"
    assert "127.0.0.1:19999" in message
    assert "connection refused" in message.lower()
    assert "WinError 10061" not in message
    assert "super-secret-token" not in message


def test_classify_httpx_timeout_returns_504() -> None:
    exc = httpx.ReadTimeout("timed out")
    status_code, category, message = classify_httpx_error(
        exc,
        url="http://127.0.0.1:18080/slow",
        service_name="target upstream",
        operation="POST request",
    )
    assert status_code == 504
    assert category == "upstream_timeout"
    assert "timed out" in message.lower()


def test_repeater_connection_refused_and_recovery(db_session) -> None:  # type: ignore[no-untyped-def]
    proj = Project(name=f"Conn Test {uuid.uuid4().hex[:6]}")
    db_session.add(proj)
    db_session.flush()
    target = Target(
        project_id=proj.id,
        name="Ephemeral Target",
        base_url="http://127.0.0.1:19998",
        allowed_hosts=["127.0.0.1"],
        authorized_confirmed=True,
    )
    db_session.add(target)
    db_session.commit()

    from app.db.session import get_db

    def _override_db():  # type: ignore[no-untyped-def]
        yield db_session

    app.dependency_overrides[get_db] = _override_db
    try:
        # 1. Refused connection returns clean 502 without raw WinError 10061
        with patch(
            "engine.http_client.LoggedHttpClient.request",
            side_effect=httpx.ConnectError("[WinError 10061] target machine actively refused it"),
        ):
            resp = client.post(
                "/api/v1/repeater/send",
                json={
                    "target_id": str(target.id),
                    "method": "GET",
                    "url": "http://127.0.0.1:19998/health",
                },
                headers={"X-Request-ID": "req-repeater-refused"},
            )
        assert resp.status_code == 502
        assert resp.headers.get("X-Request-ID") == "req-repeater-refused"
        detail = resp.json()["detail"]
        assert "127.0.0.1:19998" in detail
        assert "WinError 10061" not in detail

        # 2. Recovery when upstream becomes available
        from engine.http_client import LoggedHttpClient

        real_client_cls = LoggedHttpClient
        transport = httpx.MockTransport(lambda req: httpx.Response(200, json={"ok": True}))

        def _client_with_mock(*args, **kwargs):  # type: ignore[no-untyped-def]
            kwargs["transport"] = transport
            return real_client_cls(*args, **kwargs)

        with patch("app.api.replay.LoggedHttpClient", side_effect=_client_with_mock):
            ok_resp = client.post(
                "/api/v1/repeater/send",
                json={
                    "target_id": str(target.id),
                    "method": "GET",
                    "url": "http://127.0.0.1:19998/health",
                },
            )
        assert ok_resp.status_code == 200
        assert ok_resp.json()["response_status"] == 200
    finally:
        app.dependency_overrides.clear()


def test_operational_error_handler_returns_503_without_credentials() -> None:
    from app.db.session import get_db

    def _failing_db():  # type: ignore[no-untyped-def]
        raise OperationalError("SELECT 1", {}, Exception("password=secret-db-pass"))
        yield  # pragma: no cover

    app.dependency_overrides[get_db] = _failing_db
    try:
        resp = client.get("/api/v1/projects")
        assert resp.status_code == 503
        assert "Database is unavailable" in resp.json()["detail"]
        assert "secret-db-pass" not in resp.text
    finally:
        app.dependency_overrides.clear()


@pytest.mark.parametrize("method,expected_attempts", [("GET", 2), ("POST", 1)])
def test_logged_http_client_retries_only_idempotent_in_replay(
    method: str, expected_attempts: int
) -> None:
    from engine.http_client import LoggedHttpClient

    attempts = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal attempts
        attempts += 1
        if attempts == 1:
            raise httpx.ConnectError("transient failure")
        return httpx.Response(200, json={"ok": True})

    transport = httpx.MockTransport(handler)
    retries = 1 if method in {"GET", "HEAD", "OPTIONS"} else 0
    with LoggedHttpClient(
        ["example.test"], max_rps=0, retries=retries, transport=transport
    ) as http:
        if expected_attempts == 2:
            r = http.request(method, "https://example.test/items")
            assert r.status_code == 200
        else:
            with pytest.raises(httpx.ConnectError):
                http.request(method, "https://example.test/items")
    assert attempts == expected_attempts
