from __future__ import annotations

import json
import queue
import threading
import time
from collections.abc import Generator
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.security import encrypt_secret
from app.db.models import (
    AuthProfile,
    AuthType,
    Evidence,
    Finding,
    HttpLog,
    Project,
    RoleHint,
    Scan,
    ScanStatus,
    Target,
)
from app.db.models import CheckResult as CheckResultModel
from engine.base import BaseCheck, CheckResult, Confidence, FindingData, Severity, Status
from engine.context import DecryptedAuthProfile, ScanContext
from engine.http_client import (
    DEFAULT_MAX_BODY_BYTES,
    REDACTED,
    LoggedHttpClient,
    ScopeViolationError,
)
from engine.registry import discover_checks
from engine.runner import (
    AuthorizationError,
    ProgressEvent,
    generate_fingerprint,
    run_scan,
)


class _MockApiHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, format: str, *args: object) -> None:  # noqa: A002
        return

    def _send_json(
        self,
        status: int,
        payload: dict[str, object],
        *,
        extra_headers: dict[str, str] | None = None,
    ) -> None:
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Server", "MockMarmaServer/1.0")
        if extra_headers:
            for k, v in extra_headers.items():
                self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:  # noqa: N802
        path = self.path.split("?", 1)[0]
        if path == "/":
            self._send_json(
                200,
                {
                    "ok": True,
                    "auth": self.headers.get("Authorization"),
                    "api_key": self.headers.get("X-API-Key"),
                    "custom": self.headers.get("X-Marma-Custom"),
                    "path": self.path,
                },
                extra_headers={"Set-Cookie": "sessionid=super-secret-cookie-value; HttpOnly"},
            )
            return

        if path == "/echo-secret":
            # Intentionally echoes Authorization token back to prove response scrubbing works.
            auth = self.headers.get("Authorization", "")
            self._send_json(200, {"echo": auth, "query": self.path})
            return

        if path == "/redirect-off-scope":
            body = b""
            self.send_response(302)
            self.send_header("Location", "http://evil.example/exfiltrate")
            self.send_header("Content-Length", "0")
            self.end_headers()
            self.wfile.write(body)
            return

        if path == "/redirect-in-scope":
            body = b""
            self.send_response(302)
            self.send_header("Location", "/final")
            self.send_header("Content-Length", "0")
            self.end_headers()
            self.wfile.write(body)
            return

        if path == "/final":
            self._send_json(200, {"reached": "final"})
            return

        if path == "/large":
            large_body = ("A" * (DEFAULT_MAX_BODY_BYTES + 4096)).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(large_body)))
            self.end_headers()
            self.wfile.write(large_body)
            return

        self._send_json(404, {"error": "not found"})


@pytest.fixture(scope="module")
def mock_server_url() -> Generator[str, None, None]:
    server = ThreadingHTTPServer(("127.0.0.1", 0), _MockApiHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{port}"
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


def _create_target_and_scan(
    db_session: Session,
    base_url: str,
    *,
    authorized: bool = True,
    allowed_hosts: list[str] | None = None,
    config: dict[str, object] | None = None,
) -> tuple[Target, Scan]:
    project = Project(name="Engine Test Project")
    target = Target(
        project=project,
        name="Mock Local API",
        base_url=base_url,
        authorized_confirmed=authorized,
        allowed_hosts=allowed_hosts if allowed_hosts is not None else ["127.0.0.1"],
    )
    scan = Scan(target=target, status=ScanStatus.QUEUED, config=config or {})
    db_session.add_all([project, target, scan])
    db_session.commit()
    return target, scan


def test_registry_discovers_dummy_check() -> None:
    checks = discover_checks()
    assert "dummy_server_header" in checks
    dummy = checks["dummy_server_header"]
    assert dummy.intrusive is False
    assert dummy.requires == []


def test_fingerprint_is_stable_and_normalized() -> None:
    fp1 = generate_fingerprint("bola", "get", "/api/v1/users/1/", "User  Data Exposed")
    fp2 = generate_fingerprint("BOLA", "GET", "/api/v1/users/1?debug=1", "user data exposed")
    fp3 = generate_fingerprint("bola", "POST", "/api/v1/users/1", "user data exposed")
    assert fp1 == fp2
    assert fp1 != fp3
    assert len(fp1) == 64


def test_dummy_check_stores_finding_evidence_and_http_log(
    db_session: Session,
    mock_server_url: str,
) -> None:
    target, scan = _create_target_and_scan(
        db_session,
        mock_server_url,
        config={"checks": ["dummy_server_header"], "rate_limit_rps": 20},
    )

    events: list[ProgressEvent] = []
    event_q: queue.Queue[ProgressEvent] = queue.Queue()
    result_scan = run_scan(db_session, scan.id, on_event=events.append, event_queue=event_q)

    assert result_scan.status == ScanStatus.COMPLETED
    assert result_scan.started_at is not None
    assert result_scan.finished_at is not None
    assert result_scan.totals == {"passed": 0, "finding": 1, "skipped": 0, "failed": 0}

    check_results = list(
        db_session.scalars(select(CheckResultModel).where(CheckResultModel.scan_id == scan.id))
    )
    assert len(check_results) == 1
    assert check_results[0].status == Status.FINDING
    assert check_results[0].check_id == "dummy_server_header"

    findings = list(db_session.scalars(select(Finding).where(Finding.scan_id == scan.id)))
    assert len(findings) == 1
    assert findings[0].title == "Demo: Server header exposed"
    assert findings[0].severity == Severity.INFO
    assert findings[0].confidence == Confidence.HIGH
    assert findings[0].fingerprint == generate_fingerprint(
        "dummy_server_header", "GET", "/", "Demo: Server header exposed"
    )

    evidence = list(
        db_session.scalars(select(Evidence).where(Evidence.finding_id == findings[0].id))
    )
    assert len(evidence) == 1
    assert evidence[0].response_status == 200
    assert evidence[0].request_method == "GET"
    assert evidence[0].request_url.startswith(target.base_url)

    http_logs = list(db_session.scalars(select(HttpLog).where(HttpLog.scan_id == scan.id)))
    assert len(http_logs) == 1
    assert http_logs[0].response_status == 200

    event_types = [e.event_type for e in events]
    assert "scan_started" in event_types
    assert "check_started" in event_types
    assert "finding_created" in event_types
    assert "check_completed" in event_types
    assert "scan_completed" in event_types
    assert not event_q.empty()


def test_scope_lock_blocks_off_scope_url_and_redirect(mock_server_url: str) -> None:
    with LoggedHttpClient(allowed_hosts=["127.0.0.1"], max_rps=0) as client:
        with pytest.raises(ScopeViolationError, match="off-scope request"):
            client.get("http://evil.example/api/secret")

        with pytest.raises(ScopeViolationError, match="off-scope redirect"):
            client.get(f"{mock_server_url}/redirect-off-scope")

        with pytest.raises(ScopeViolationError, match="off-scope redirect"):
            client.get(f"{mock_server_url}/redirect-off-scope", follow_redirects=True)

        # In-scope redirects must NOT be followed automatically by default.
        resp_no_follow = client.get(f"{mock_server_url}/redirect-in-scope")
        assert resp_no_follow.status_code == 302

        resp_follow = client.get(f"{mock_server_url}/redirect-in-scope", follow_redirects=True)
        assert resp_follow.status_code == 200
        assert resp_follow.json() == {"reached": "final"}

        assert any(ex.error and "off-scope request" in ex.error for ex in client.exchanges)
        assert any(ex.error and "off-scope redirect" in ex.error for ex in client.exchanges)


def test_secrets_are_redacted_in_evidence_and_http_log(
    db_session: Session,
    mock_server_url: str,
) -> None:
    bearer_secret = "super-secret-bearer-token-987654"
    api_key_secret = "super-secret-query-apikey-123456"
    custom_secret = "super-secret-custom-header-value"

    target, scan = _create_target_and_scan(
        db_session,
        mock_server_url,
        config={"rate_limit_rps": 50},
    )
    p_bearer = AuthProfile(
        target_id=target.id,
        label="User Bearer",
        type=AuthType.BEARER,
        header_name="Authorization",
        secret_encrypted=encrypt_secret(bearer_secret),
        role_hint=RoleHint.USER,
    )
    p_query = AuthProfile(
        target_id=target.id,
        label="User Query Key",
        type=AuthType.API_KEY,
        header_name="x_token_key",
        secret_encrypted=encrypt_secret(api_key_secret),
        role_hint=RoleHint.USER,
        extra={"in": "query"},
    )
    p_custom = AuthProfile(
        target_id=target.id,
        label="User Custom",
        type=AuthType.CUSTOM_HEADER,
        header_name="X-Marma-Custom",
        secret_encrypted=encrypt_secret(custom_secret),
        role_hint=RoleHint.USER,
    )
    db_session.add_all([p_bearer, p_query, p_custom])
    db_session.commit()

    class _EchoCheck(BaseCheck):
        id = "test_redaction_check"
        name = "Test Redaction"
        owasp = "INFO:TEST"
        description = "Sends auth profiles and stores evidence."

        def run(self, ctx: ScanContext) -> list[CheckResult]:
            bearer = ctx.get_auth_profile("User Bearer")
            query_key = ctx.get_auth_profile("User Query Key")
            custom = ctx.get_auth_profile("User Custom")
            assert bearer and query_key and custom

            resp1 = ctx.http.get(
                f"{ctx.target.base_url}/echo-secret",
                auth_profile=bearer,
                headers={"Cookie": "auth_cookie=cookie-secret-xyz"},
            )
            assert bearer_secret in resp1.text
            ev1 = ctx.http.last_exchange.to_evidence(note="bearer echo")  # type: ignore[union-attr]

            ctx.http.get(ctx.target.base_url, auth_profile=query_key)
            ev2 = ctx.http.last_exchange.to_evidence(note="query key")  # type: ignore[union-attr]

            ctx.http.get(ctx.target.base_url, auth_profile=custom)
            ev3 = ctx.http.last_exchange.to_evidence(note="custom header")  # type: ignore[union-attr]

            return [
                CheckResult.finding(
                    FindingData(
                        title="Redaction Verification Finding",
                        severity=Severity.INFO,
                        confidence=Confidence.HIGH,
                        description="Verifies secret redaction in evidence and http_log.",
                        evidence=[ev1, ev2, ev3],
                    ),
                    check_id=self.id,
                )
            ]

    result_scan = run_scan(db_session, scan.id, checks=[_EchoCheck()])
    assert result_scan.status == ScanStatus.COMPLETED

    stored_logs = list(db_session.scalars(select(HttpLog).where(HttpLog.scan_id == scan.id)))
    assert len(stored_logs) == 3

    stored_evidence = list(
        db_session.scalars(select(Evidence).join(Finding).where(Finding.scan_id == scan.id))
    )
    assert len(stored_evidence) == 3

    forbidden = [
        bearer_secret,
        api_key_secret,
        custom_secret,
        "cookie-secret-xyz",
        "super-secret-cookie-value",
    ]
    for row in stored_logs:
        blob = json.dumps(
            {
                "url": row.request_url,
                "req_headers": row.request_headers,
                "resp_headers": row.response_headers,
                "resp_body": row.response_body,
            }
        )
        for secret in forbidden:
            assert secret not in blob
        assert REDACTED in blob

    for ev in stored_evidence:
        blob = json.dumps(
            {
                "url": ev.request_url,
                "req_headers": ev.request_headers,
                "resp_headers": ev.response_headers,
                "resp_body": ev.response_body,
            }
        )
        for secret in forbidden:
            assert secret not in blob
        assert REDACTED in blob


def test_large_response_body_is_truncated(mock_server_url: str) -> None:
    with LoggedHttpClient(allowed_hosts=["127.0.0.1"], max_rps=0) as client:
        response = client.get(f"{mock_server_url}/large")
        assert response.status_code == 200
        assert len(response.text) > DEFAULT_MAX_BODY_BYTES

        exchange = client.last_exchange
        assert exchange is not None
        assert exchange.response_body is not None
        assert "[TRUNCATED]" in exchange.response_body
        assert len(exchange.response_body.encode("utf-8")) <= DEFAULT_MAX_BODY_BYTES + 32


def test_runner_refuses_unauthorized_target(db_session: Session, mock_server_url: str) -> None:
    _, scan = _create_target_and_scan(db_session, mock_server_url, authorized=False)

    with pytest.raises(AuthorizationError, match="not authorized"):
        run_scan(db_session, scan.id)

    db_session.refresh(scan)
    assert scan.status == ScanStatus.QUEUED
    http_logs = list(db_session.scalars(select(HttpLog).where(HttpLog.scan_id == scan.id)))
    assert http_logs == []


def test_intrusive_and_unmet_requirements_are_skipped(
    db_session: Session,
    mock_server_url: str,
) -> None:
    class _IntrusiveCheck(BaseCheck):
        id = "test_intrusive"
        name = "Test Intrusive"
        owasp = "API8:2023"
        description = "Should be skipped unless opted in."
        intrusive = True

        def run(self, ctx: ScanContext) -> list[CheckResult]:
            return [CheckResult.passed(check_id=self.id)]

    class _TwoAuthCheck(BaseCheck):
        id = "test_two_auth"
        name = "Test Two Auth"
        owasp = "API1:2023"
        description = "Requires two auth profiles."
        requires = ["two_auth_profiles"]

        def run(self, ctx: ScanContext) -> list[CheckResult]:
            return [CheckResult.passed(check_id=self.id)]

    _, scan_default = _create_target_and_scan(db_session, mock_server_url, config={})
    run_scan(db_session, scan_default.id, checks=[_IntrusiveCheck(), _TwoAuthCheck()])

    results = {
        r.check_id: r
        for r in db_session.scalars(
            select(CheckResultModel).where(CheckResultModel.scan_id == scan_default.id)
        )
    }
    assert results["test_intrusive"].status == Status.SKIPPED
    assert results["test_intrusive"].skip_reason is not None
    assert "intrusive" in results["test_intrusive"].skip_reason.lower()

    assert results["test_two_auth"].status == Status.SKIPPED
    assert results["test_two_auth"].skip_reason == "needs 2 auth profiles"

    # Enabling intrusive checks allows _IntrusiveCheck to run and pass.
    _, scan_opted_in = _create_target_and_scan(
        db_session,
        mock_server_url,
        config={"include_intrusive": True},
    )
    run_scan(db_session, scan_opted_in.id, checks=[_IntrusiveCheck()])
    opted_results = list(
        db_session.scalars(
            select(CheckResultModel).where(CheckResultModel.scan_id == scan_opted_in.id)
        )
    )
    assert len(opted_results) == 1
    assert opted_results[0].status == Status.PASSED


def test_failing_check_is_recorded_and_scan_completes(
    db_session: Session,
    mock_server_url: str,
) -> None:
    class _ExplodingCheck(BaseCheck):
        id = "test_exploding"
        name = "Test Exploding"
        owasp = "INFO:TEST"
        description = "Raises a runtime error."

        def run(self, ctx: ScanContext) -> list[CheckResult]:
            raise RuntimeError("boom during check")

    class _HealthyCheck(BaseCheck):
        id = "test_healthy"
        name = "Test Healthy"
        owasp = "INFO:TEST"
        description = "Succeeds after another check fails."

        def run(self, ctx: ScanContext) -> list[CheckResult]:
            return [CheckResult.passed(check_id=self.id)]

    _, scan = _create_target_and_scan(db_session, mock_server_url)
    result_scan = run_scan(db_session, scan.id, checks=[_ExplodingCheck(), _HealthyCheck()])

    assert result_scan.status == ScanStatus.COMPLETED
    assert result_scan.totals == {"passed": 1, "finding": 0, "skipped": 0, "failed": 1}

    by_id = {
        r.check_id: r
        for r in db_session.scalars(
            select(CheckResultModel).where(CheckResultModel.scan_id == scan.id)
        )
    }
    assert by_id["test_exploding"].status == Status.FAILED
    assert by_id["test_exploding"].error_message == "boom during check"
    assert by_id["test_healthy"].status == Status.PASSED


def test_scan_cancellation_stops_remaining_checks(
    db_session: Session,
    mock_server_url: str,
) -> None:
    cancel_event = threading.Event()
    executed: list[str] = []

    class _FirstCheck(BaseCheck):
        id = "test_first"
        name = "First"
        owasp = "INFO:TEST"
        description = "Triggers cancellation."

        def run(self, ctx: ScanContext) -> list[CheckResult]:
            executed.append(self.id)
            cancel_event.set()
            return [CheckResult.passed(check_id=self.id)]

    class _SecondCheck(BaseCheck):
        id = "test_second"
        name = "Second"
        owasp = "INFO:TEST"
        description = "Should not run after cancellation."

        def run(self, ctx: ScanContext) -> list[CheckResult]:
            executed.append(self.id)
            return [CheckResult.passed(check_id=self.id)]

    _, scan = _create_target_and_scan(db_session, mock_server_url)
    result_scan = run_scan(
        db_session,
        scan.id,
        checks=[_FirstCheck(), _SecondCheck()],
        cancel_event=cancel_event,
    )

    assert result_scan.status == ScanStatus.CANCELLED
    assert executed == ["test_first"]


def test_rate_cap_limits_request_speed(mock_server_url: str) -> None:
    # 4 requests at 5 req/s require 3 intervals of 0.2s => >= 0.6s total.
    with LoggedHttpClient(allowed_hosts=["127.0.0.1"], max_rps=5.0) as client:
        start = time.monotonic()
        for _ in range(4):
            resp = client.get(mock_server_url)
            assert resp.status_code == 200
        elapsed = time.monotonic() - start

    assert elapsed >= 0.55
    assert client.request_count == 4


def test_auth_profile_repr_masks_secret() -> None:
    from uuid import uuid4

    profile = DecryptedAuthProfile(
        id=uuid4(),
        label="Admin",
        type=AuthType.BEARER,
        header_name="Authorization",
        secret="top-secret-jwt-value",
        role_hint=RoleHint.ADMIN,
    )
    rendered = repr(profile)
    assert "top-secret-jwt-value" not in rendered
    assert REDACTED in rendered
