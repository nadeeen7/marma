from __future__ import annotations

import json
import threading
from collections.abc import Generator
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.security import encrypt_secret
from app.db.models import (
    AuthProfile,
    AuthType,
    Endpoint,
    EndpointSource,
    Finding,
    Project,
    RoleHint,
    Scan,
    ScanStatus,
    Target,
)
from app.db.models import CheckResult as CheckResultModel
from engine.base import Severity, Status
from engine.checks.cors import CorsCheck
from engine.checks.rate_limit import RateLimitCheck
from engine.checks.security_headers import SecurityHeadersCheck
from engine.registry import discover_checks
from engine.runner import run_scan


def _start_server(handler_cls: type[BaseHTTPRequestHandler]) -> Generator[str, None, None]:
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler_cls)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{port}"
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


class _QuietHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = ""
    sys_version = ""

    def log_message(self, format: str, *args: object) -> None:  # noqa: A002
        return

    def send_response(self, code: int, message: str | None = None) -> None:
        self.send_response_only(code, message)
        self.send_header("Date", self.date_time_string())

    def _send_json(
        self,
        status: int,
        payload: object,
        *,
        headers: dict[str, str] | None = None,
    ) -> None:
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        if headers:
            for k, v in headers.items():
                self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)


# --- CORS mock handlers ---


class _CorsInsecureCredsHandler(_QuietHandler):
    def _cors_headers(self) -> dict[str, str]:
        origin = self.headers.get("Origin")
        if origin:
            return {
                "Access-Control-Allow-Origin": origin,
                "Access-Control-Allow-Credentials": "true",
            }
        return {}

    def do_GET(self) -> None:  # noqa: N802
        self._send_json(200, {"ok": True}, headers=self._cors_headers())

    def do_OPTIONS(self) -> None:  # noqa: N802
        self._send_json(204, {}, headers=self._cors_headers())


class _CorsInsecureNoCredsHandler(_QuietHandler):
    def _cors_headers(self) -> dict[str, str]:
        origin = self.headers.get("Origin")
        if origin:
            return {"Access-Control-Allow-Origin": origin}
        return {}

    def do_GET(self) -> None:  # noqa: N802
        self._send_json(200, {"ok": True}, headers=self._cors_headers())

    def do_OPTIONS(self) -> None:  # noqa: N802
        self._send_json(204, {}, headers=self._cors_headers())


class _CorsSecureHandler(_QuietHandler):
    ALLOWED = frozenset({"https://app.trusted.example"})

    def _cors_headers(self) -> dict[str, str]:
        origin = self.headers.get("Origin", "")
        if origin in self.ALLOWED:
            return {
                "Access-Control-Allow-Origin": origin,
                "Access-Control-Allow-Credentials": "true",
                "Vary": "Origin",
            }
        return {"Vary": "Origin"}

    def do_GET(self) -> None:  # noqa: N802
        self._send_json(200, {"ok": True}, headers=self._cors_headers())

    def do_OPTIONS(self) -> None:  # noqa: N802
        self._send_json(204, {}, headers=self._cors_headers())


# --- Security headers mock handlers ---


class _HeadersInsecureHandler(_QuietHandler):
    def do_GET(self) -> None:  # noqa: N802
        self._send_json(
            200,
            {"ok": True, "path": self.path},
            headers={"Server": "FakeServer/2.4.1", "X-Powered-By": "FakeFramework/3.0"},
        )


class _HeadersSecureHandler(_QuietHandler):
    def do_GET(self) -> None:  # noqa: N802
        headers = {
            "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
            "X-Content-Type-Options": "nosniff",
            "Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'",
            "X-Frame-Options": "DENY",
            "Referrer-Policy": "no-referrer",
        }
        if "/auth" in self.path or "/login" in self.path or "/token" in self.path:
            headers["Cache-Control"] = "no-store"
        self._send_json(200, {"ok": True}, headers=headers)


# --- Rate limit mock handlers ---


class _RateLimitNoneHandler(_QuietHandler):
    def do_POST(self) -> None:  # noqa: N802
        length = int(self.headers.get("Content-Length", "0"))
        if length:
            self.rfile.read(length)
        self._send_json(401, {"error": "invalid credentials"})


class _RateLimitSecureHandler(_QuietHandler):
    LOCK = threading.Lock()
    COUNT = 0

    def do_POST(self) -> None:  # noqa: N802
        length = int(self.headers.get("Content-Length", "0"))
        if length:
            self.rfile.read(length)
        # Ignores X-Forwarded-For / X-Real-IP completely; strictly counts total hits.
        with self.LOCK:
            type(self).COUNT += 1
            count = type(self).COUNT
        if count > 4:
            self._send_json(
                429,
                {"error": "too many requests"},
                headers={"Retry-After": "0.05"},
            )
            return
        self._send_json(401, {"error": "invalid credentials"})


class _RateLimitBypassableHandler(_QuietHandler):
    LOCK = threading.Lock()
    COUNTS: dict[str, int] = {}

    def do_POST(self) -> None:  # noqa: N802
        length = int(self.headers.get("Content-Length", "0"))
        if length:
            self.rfile.read(length)
        # Vulnerable: trusts client-supplied X-Forwarded-For for rate-limit bucketing.
        key = self.headers.get("X-Forwarded-For") or self.client_address[0]
        with self.LOCK:
            type(self).COUNTS[key] = type(self).COUNTS.get(key, 0) + 1
            count = type(self).COUNTS[key]
        if count > 4:
            self._send_json(
                429,
                {"error": "too many requests"},
                headers={"Retry-After": "0.05"},
            )
            return
        self._send_json(401, {"error": "invalid credentials"})


def _create_scan(
    db_session: Session,
    base_url: str,
    *,
    endpoints: list[tuple[str, str]] | None = None,
    config: dict[str, object] | None = None,
    with_auth: bool = False,
) -> Scan:
    project = Project(name="Phase 3B Test Project")
    target = Target(
        project=project,
        name="Phase 3B Mock",
        base_url=base_url,
        authorized_confirmed=True,
        allowed_hosts=["127.0.0.1"],
    )
    db_session.add_all([project, target])
    db_session.flush()

    if with_auth:
        db_session.add(
            AuthProfile(
                target_id=target.id,
                label="User A",
                type=AuthType.BEARER,
                header_name="Authorization",
                secret_encrypted=encrypt_secret("phase3b-secret-token"),
                role_hint=RoleHint.USER,
            )
        )

    for method, path in endpoints or []:
        db_session.add(
            Endpoint(
                target_id=target.id,
                method=method,
                path=path,
                requires_auth=False,
                source=EndpointSource.SPEC,
            )
        )

    cfg = {"rate_limit_rps": 100, **(config or {})}
    scan = Scan(target_id=target.id, status=ScanStatus.QUEUED, config=cfg)
    db_session.add(scan)
    db_session.commit()
    return scan


@pytest.fixture()
def cors_creds_url() -> Generator[str, None, None]:
    yield from _start_server(_CorsInsecureCredsHandler)


@pytest.fixture()
def cors_no_creds_url() -> Generator[str, None, None]:
    yield from _start_server(_CorsInsecureNoCredsHandler)


@pytest.fixture()
def cors_secure_url() -> Generator[str, None, None]:
    yield from _start_server(_CorsSecureHandler)


@pytest.fixture()
def headers_insecure_url() -> Generator[str, None, None]:
    yield from _start_server(_HeadersInsecureHandler)


@pytest.fixture()
def headers_secure_url() -> Generator[str, None, None]:
    yield from _start_server(_HeadersSecureHandler)


@pytest.fixture()
def rl_none_url() -> Generator[str, None, None]:
    yield from _start_server(_RateLimitNoneHandler)


@pytest.fixture()
def rl_secure_url() -> Generator[str, None, None]:
    _RateLimitSecureHandler.COUNT = 0
    yield from _start_server(_RateLimitSecureHandler)


@pytest.fixture()
def rl_bypass_url() -> Generator[str, None, None]:
    _RateLimitBypassableHandler.COUNTS = {}
    yield from _start_server(_RateLimitBypassableHandler)


def test_registry_discovers_phase3b_checks() -> None:
    checks = discover_checks()
    assert "cors" in checks
    assert "security_headers" in checks
    assert "rate_limit" in checks
    assert checks["rate_limit"].intrusive is True


def test_cors_detects_reflected_origin_with_credentials_as_high(
    db_session: Session,
    cors_creds_url: str,
) -> None:
    scan = _create_scan(db_session, cors_creds_url, endpoints=[("GET", "/api/data")])
    run_scan(db_session, scan.id, checks=[CorsCheck()])

    findings = list(db_session.scalars(select(Finding).where(Finding.scan_id == scan.id)))
    assert len(findings) == 3  # arbitrary, null, subdomain_trick
    assert all(f.severity == Severity.HIGH for f in findings)
    # Each finding should include both actual GET and preflight OPTIONS evidence.
    assert all(len(f.evidence) == 2 for f in findings)


def test_cors_reflected_origin_without_credentials_is_lower_severity(
    db_session: Session,
    cors_no_creds_url: str,
) -> None:
    scan = _create_scan(db_session, cors_no_creds_url, endpoints=[("GET", "/api/data")])
    run_scan(db_session, scan.id, checks=[CorsCheck()])

    by_id = {
        f.check_id: f for f in db_session.scalars(select(Finding).where(Finding.scan_id == scan.id))
    }
    assert by_id["cors:reflected_arbitrary_no_credentials"].severity == Severity.MEDIUM
    assert by_id["cors:reflected_subdomain_trick_no_credentials"].severity == Severity.MEDIUM
    assert by_id["cors:null_origin_no_credentials"].severity == Severity.LOW


def test_cors_passes_with_explicit_allowlist(
    db_session: Session,
    cors_secure_url: str,
) -> None:
    scan = _create_scan(db_session, cors_secure_url, endpoints=[("GET", "/api/data")])
    run_scan(db_session, scan.id, checks=[CorsCheck()])

    assert db_session.scalars(select(Finding).where(Finding.scan_id == scan.id)).all() == []
    res = db_session.scalar(select(CheckResultModel).where(CheckResultModel.scan_id == scan.id))
    assert res is not None
    assert res.status == Status.PASSED


def test_security_headers_reports_each_missing_header_separately(
    db_session: Session,
    headers_insecure_url: str,
) -> None:
    scan = _create_scan(
        db_session,
        headers_insecure_url,
        endpoints=[("GET", "/api/items"), ("GET", "/auth/token")],
    )
    run_scan(db_session, scan.id, checks=[SecurityHeadersCheck()])

    by_id = {
        f.check_id: f for f in db_session.scalars(select(Finding).where(Finding.scan_id == scan.id))
    }
    expected_ids = {
        "security_headers:hsts",
        "security_headers:x_content_type_options",
        "security_headers:csp",
        "security_headers:clickjacking",
        "security_headers:referrer_policy",
        "security_headers:cache_control",
        "security_headers:version_leak",
    }
    assert set(by_id.keys()) == expected_ids
    assert by_id["security_headers:version_leak"].severity == Severity.LOW
    assert all(f.remediation for f in by_id.values())


def test_security_headers_passes_on_secure_server(
    db_session: Session,
    headers_secure_url: str,
) -> None:
    scan = _create_scan(
        db_session,
        headers_secure_url,
        endpoints=[("GET", "/api/items"), ("GET", "/auth/token")],
    )
    run_scan(db_session, scan.id, checks=[SecurityHeadersCheck()])

    assert db_session.scalars(select(Finding).where(Finding.scan_id == scan.id)).all() == []
    res = db_session.scalar(select(CheckResultModel).where(CheckResultModel.scan_id == scan.id))
    assert res is not None
    assert res.status == Status.PASSED


def test_rate_limit_skipped_when_intrusive_disabled(
    db_session: Session,
    rl_none_url: str,
) -> None:
    scan = _create_scan(
        db_session,
        rl_none_url,
        endpoints=[("POST", "/auth/login")],
        config={},  # include_intrusive defaults to False
    )
    run_scan(db_session, scan.id, checks=[RateLimitCheck()])

    res = db_session.scalar(select(CheckResultModel).where(CheckResultModel.scan_id == scan.id))
    assert res is not None
    assert res.status == Status.SKIPPED
    assert res.skip_reason is not None
    assert "intrusive" in res.skip_reason.lower()


def test_rate_limit_detects_missing_throttling(
    db_session: Session,
    rl_none_url: str,
) -> None:
    scan = _create_scan(
        db_session,
        rl_none_url,
        endpoints=[("POST", "/auth/login")],
        config={"include_intrusive": True, "rate_limit_burst": 8},
    )
    run_scan(db_session, scan.id, checks=[RateLimitCheck()])

    findings = list(db_session.scalars(select(Finding).where(Finding.scan_id == scan.id)))
    assert len(findings) == 1
    assert findings[0].check_id == "rate_limit"
    assert len(findings[0].evidence) == 2


def test_rate_limit_passes_and_blocks_header_rotation_on_secure_server(
    db_session: Session,
    rl_secure_url: str,
) -> None:
    scan = _create_scan(
        db_session,
        rl_secure_url,
        endpoints=[("POST", "/auth/login")],
        config={"include_intrusive": True, "rate_limit_burst": 12},
    )
    run_scan(db_session, scan.id, checks=[RateLimitCheck()])

    by_id = {
        r.check_id: r
        for r in db_session.scalars(
            select(CheckResultModel).where(CheckResultModel.scan_id == scan.id)
        )
    }
    assert by_id["rate_limit"].status == Status.PASSED
    assert by_id["rate_limit:header_bypass"].status == Status.PASSED
    assert db_session.scalars(select(Finding).where(Finding.scan_id == scan.id)).all() == []


def test_rate_limit_detects_forwarded_ip_header_bypass(
    db_session: Session,
    rl_bypass_url: str,
) -> None:
    scan = _create_scan(
        db_session,
        rl_bypass_url,
        endpoints=[("POST", "/auth/login")],
        config={"include_intrusive": True, "rate_limit_burst": 12},
    )
    run_scan(db_session, scan.id, checks=[RateLimitCheck()])

    by_id = {
        r.check_id: r
        for r in db_session.scalars(
            select(CheckResultModel).where(CheckResultModel.scan_id == scan.id)
        )
    }
    assert by_id["rate_limit"].status == Status.PASSED
    assert by_id["rate_limit:header_bypass"].status == Status.FINDING

    findings = list(db_session.scalars(select(Finding).where(Finding.scan_id == scan.id)))
    assert len(findings) == 1
    assert findings[0].severity == Severity.HIGH
    assert "X-Forwarded-For" in findings[0].title
