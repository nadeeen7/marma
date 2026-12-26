from __future__ import annotations

import base64
import hashlib
import hmac
import json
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
    Endpoint,
    EndpointSource,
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
from engine.base import Confidence, Status
from engine.checks.bola import BolaCheck
from engine.checks.jwt_checks import JwtChecks
from engine.registry import discover_checks
from engine.runner import run_scan

_TEST_SIGNING_KEY = b"local-mock-jwt-test-key-only"


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_decode(segment: str) -> bytes:
    return base64.urlsafe_b64decode(segment + "=" * (-len(segment) % 4))


def _make_jwt(payload: dict[str, object], *, alg: str = "HS256") -> str:
    header = {"alg": alg, "typ": "JWT"}
    h_b64 = _b64url(json.dumps(header, separators=(",", ":")).encode("utf-8"))
    p_b64 = _b64url(json.dumps(payload, separators=(",", ":")).encode("utf-8"))
    signing_input = f"{h_b64}.{p_b64}".encode("ascii")
    sig = hmac.new(_TEST_SIGNING_KEY, signing_input, hashlib.sha256).digest()
    return f"{h_b64}.{p_b64}.{_b64url(sig)}"


def _verify_hs256_jwt(token: str) -> dict[str, object] | None:
    parts = token.split(".")
    if len(parts) != 3:
        return None
    h_b64, p_b64, sig_b64 = parts
    try:
        header = json.loads(_b64url_decode(h_b64).decode("utf-8"))
        payload = json.loads(_b64url_decode(p_b64).decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        return None
    if not isinstance(header, dict) or header.get("alg") != "HS256":
        return None
    if not isinstance(payload, dict):
        return None
    expected = _b64url(
        hmac.new(_TEST_SIGNING_KEY, f"{h_b64}.{p_b64}".encode("ascii"), hashlib.sha256).digest()
    )
    if not hmac.compare_digest(sig_b64, expected):
        return None
    exp = payload.get("exp")
    if isinstance(exp, (int, float)) and exp < time.time():
        return None
    return payload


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


class _JsonHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, format: str, *args: object) -> None:  # noqa: A002
        return

    def _send_json(self, status: int, payload: object) -> None:
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _bearer_token(self) -> str | None:
        auth = self.headers.get("Authorization", "")
        if auth.lower().startswith("bearer "):
            return auth[7:].strip()
        return None


class _BolaVulnerableHandler(_JsonHandler):
    ITEMS = {
        "101": {"id": 101, "owner": "alice", "title": "Alice private invoice", "amount": 450},
        "202": {"id": 202, "owner": "bob", "title": "Bob private invoice", "amount": 120},
    }

    def do_GET(self) -> None:  # noqa: N802
        token = self._bearer_token()
        if token not in {"alice-token-secret", "bob-token-secret"}:
            self._send_json(401, {"error": "unauthorized"})
            return
        if self.path == "/items":
            owner = "alice" if token == "alice-token-secret" else "bob"
            self._send_json(200, [item for item in self.ITEMS.values() if item["owner"] == owner])
            return
        if self.path.startswith("/items/"):
            item_id = self.path.rsplit("/", 1)[-1]
            # Vulnerable: no ownership check!
            item = self.ITEMS.get(item_id)
            if item is None:
                self._send_json(404, {"error": "not found"})
                return
            self._send_json(200, item)
            return
        self._send_json(404, {"error": "not found"})


class _BolaFixedHandler(_JsonHandler):
    ITEMS = {
        "101": {"id": 101, "owner": "alice", "title": "Alice private invoice", "amount": 450},
        "202": {"id": 202, "owner": "bob", "title": "Bob private invoice", "amount": 120},
    }

    def do_GET(self) -> None:  # noqa: N802
        token = self._bearer_token()
        if token == "alice-token-secret":
            caller = "alice"
        elif token == "bob-token-secret":
            caller = "bob"
        else:
            self._send_json(401, {"error": "unauthorized"})
            return
        if self.path == "/items":
            self._send_json(200, [item for item in self.ITEMS.values() if item["owner"] == caller])
            return
        if self.path.startswith("/items/"):
            item_id = self.path.rsplit("/", 1)[-1]
            item = self.ITEMS.get(item_id)
            if item is None:
                self._send_json(404, {"error": "not found"})
                return
            if item["owner"] != caller:
                self._send_json(403, {"error": "forbidden"})
                return
            self._send_json(200, item)
            return
        self._send_json(404, {"error": "not found"})


class _BolaDistinctObjectHandler(_JsonHandler):
    def do_GET(self) -> None:  # noqa: N802
        token = self._bearer_token()
        if token not in {"alice-token-secret", "bob-token-secret"}:
            self._send_json(401, {"error": "unauthorized"})
            return
        if self.path == "/items":
            self._send_json(200, [{"id": 101, "owner": "alice"}])
            return
        if self.path == "/items/101":
            if token == "alice-token-secret":
                self._send_json(200, {"id": 101, "owner": "alice", "note": "alice-only"})
            else:
                self._send_json(200, {"id": 202, "owner": "bob", "note": "bob-own-record"})
            return
        self._send_json(404, {"error": "not found"})


class _JwtVulnerableHandler(_JsonHandler):
    def do_GET(self) -> None:  # noqa: N802
        if self.path == "/profile":
            # Intentionally vulnerable: accepts missing, invalid, alg=none, and tampered tokens.
            self._send_json(200, {"sub": "alice", "role": "user"})
            return
        self._send_json(404, {"error": "not found"})


class _JwtAlgNoneOnlyHandler(_JsonHandler):
    def do_GET(self) -> None:  # noqa: N802
        if self.path != "/profile":
            self._send_json(404, {"error": "not found"})
            return
        token = self._bearer_token()
        if not token:
            self._send_json(401, {"error": "missing token"})
            return
        parts = token.split(".")
        if len(parts) == 3:
            try:
                header = json.loads(_b64url_decode(parts[0]).decode("utf-8"))
                if header.get("alg") == "none":
                    self._send_json(200, {"sub": "alice", "role": "user"})
                    return
            except (ValueError, UnicodeDecodeError):
                pass
        payload = _verify_hs256_jwt(token)
        if payload is None:
            self._send_json(401, {"error": "invalid token"})
            return
        self._send_json(200, {"sub": payload.get("sub"), "role": payload.get("role")})


class _JwtFixedHandler(_JsonHandler):
    def do_GET(self) -> None:  # noqa: N802
        if self.path != "/profile":
            self._send_json(404, {"error": "not found"})
            return
        token = self._bearer_token()
        if not token:
            self._send_json(401, {"error": "missing token"})
            return
        payload = _verify_hs256_jwt(token)
        if payload is None:
            self._send_json(401, {"error": "invalid token"})
            return
        self._send_json(200, {"sub": payload.get("sub"), "role": payload.get("role")})


@pytest.fixture(scope="module")
def bola_vuln_url() -> Generator[str, None, None]:
    yield from _start_server(_BolaVulnerableHandler)


@pytest.fixture(scope="module")
def bola_fixed_url() -> Generator[str, None, None]:
    yield from _start_server(_BolaFixedHandler)


@pytest.fixture(scope="module")
def bola_distinct_url() -> Generator[str, None, None]:
    yield from _start_server(_BolaDistinctObjectHandler)


@pytest.fixture(scope="module")
def jwt_vuln_url() -> Generator[str, None, None]:
    yield from _start_server(_JwtVulnerableHandler)


@pytest.fixture(scope="module")
def jwt_alg_none_url() -> Generator[str, None, None]:
    yield from _start_server(_JwtAlgNoneOnlyHandler)


@pytest.fixture(scope="module")
def jwt_fixed_url() -> Generator[str, None, None]:
    yield from _start_server(_JwtFixedHandler)


def _setup_bola_scan(
    db_session: Session,
    base_url: str,
    *,
    include_second_profile: bool = True,
    include_id_endpoint: bool = True,
) -> Scan:
    project = Project(name="BOLA Test Project")
    target = Target(
        project=project,
        name="BOLA Mock API",
        base_url=base_url,
        authorized_confirmed=True,
        allowed_hosts=["127.0.0.1"],
    )
    db_session.add_all([project, target])
    db_session.flush()

    db_session.add(
        AuthProfile(
            target_id=target.id,
            label="Alice",
            type=AuthType.BEARER,
            header_name="Authorization",
            secret_encrypted=encrypt_secret("alice-token-secret"),
            role_hint=RoleHint.USER,
        )
    )
    if include_second_profile:
        db_session.add(
            AuthProfile(
                target_id=target.id,
                label="Bob",
                type=AuthType.BEARER,
                header_name="Authorization",
                secret_encrypted=encrypt_secret("bob-token-secret"),
                role_hint=RoleHint.USER,
            )
        )

    db_session.add(
        Endpoint(
            target_id=target.id,
            method="GET",
            path="/items",
            requires_auth=True,
            source=EndpointSource.SPEC,
        )
    )
    if include_id_endpoint:
        db_session.add(
            Endpoint(
                target_id=target.id,
                method="GET",
                path="/items/{id}",
                requires_auth=True,
                source=EndpointSource.SPEC,
            )
        )

    scan = Scan(target_id=target.id, status=ScanStatus.QUEUED, config={"rate_limit_rps": 50})
    db_session.add(scan)
    db_session.commit()
    return scan


def _setup_jwt_scan(
    db_session: Session,
    base_url: str,
    *,
    auth_type: AuthType | None = AuthType.JWT,
    token: str | None = None,
) -> Scan:
    project = Project(name="JWT Test Project")
    target = Target(
        project=project,
        name="JWT Mock API",
        base_url=base_url,
        authorized_confirmed=True,
        allowed_hosts=["127.0.0.1"],
    )
    db_session.add_all([project, target])
    db_session.flush()

    if auth_type is not None and token is not None:
        db_session.add(
            AuthProfile(
                target_id=target.id,
                label="Alice JWT",
                type=auth_type,
                header_name="Authorization",
                secret_encrypted=encrypt_secret(token),
                role_hint=RoleHint.USER,
            )
        )

    db_session.add(
        Endpoint(
            target_id=target.id,
            method="GET",
            path="/profile",
            requires_auth=True,
            source=EndpointSource.SPEC,
        )
    )
    scan = Scan(target_id=target.id, status=ScanStatus.QUEUED, config={"rate_limit_rps": 50})
    db_session.add(scan)
    db_session.commit()
    return scan


def test_registry_discovers_bola_and_jwt_checks() -> None:
    checks = discover_checks()
    assert "bola" in checks
    assert "jwt_checks" in checks
    assert checks["bola"].owasp == "API1:2023"
    assert checks["jwt_checks"].owasp == "API2:2023"


def test_bola_detects_cross_user_leak_with_both_evidence_exchanges(
    db_session: Session,
    bola_vuln_url: str,
) -> None:
    scan = _setup_bola_scan(db_session, bola_vuln_url)
    result_scan = run_scan(db_session, scan.id, checks=[BolaCheck()])

    assert result_scan.status == ScanStatus.COMPLETED
    assert result_scan.totals["finding"] == 1

    findings = list(db_session.scalars(select(Finding).where(Finding.scan_id == scan.id)))
    assert len(findings) == 1
    assert findings[0].check_id == "bola"
    assert findings[0].confidence == Confidence.HIGH
    assert findings[0].owasp_category == "API1:2023"

    evidence = list(
        db_session.scalars(select(Evidence).where(Evidence.finding_id == findings[0].id))
    )
    assert len(evidence) == 2
    notes = " ".join(e.note or "" for e in evidence)
    assert "Alice" in notes
    assert "Bob" in notes

    # Confirm secrets were redacted in both evidence and http_log.
    for ev in evidence:
        assert "alice-token-secret" not in json.dumps(ev.request_headers)
        assert "bob-token-secret" not in json.dumps(ev.request_headers)
    logs = list(db_session.scalars(select(HttpLog).where(HttpLog.scan_id == scan.id)))
    for log_row in logs:
        assert "alice-token-secret" not in json.dumps(log_row.request_headers)
        assert "bob-token-secret" not in json.dumps(log_row.request_headers)


def test_bola_passes_when_ownership_enforced(
    db_session: Session,
    bola_fixed_url: str,
) -> None:
    scan = _setup_bola_scan(db_session, bola_fixed_url)
    result_scan = run_scan(db_session, scan.id, checks=[BolaCheck()])

    assert result_scan.status == ScanStatus.COMPLETED
    assert result_scan.totals["finding"] == 0
    assert result_scan.totals["passed"] == 1


def test_bola_no_false_positive_when_profiles_get_different_objects(
    db_session: Session,
    bola_distinct_url: str,
) -> None:
    scan = _setup_bola_scan(db_session, bola_distinct_url)
    result_scan = run_scan(db_session, scan.id, checks=[BolaCheck()])

    assert result_scan.status == ScanStatus.COMPLETED
    assert result_scan.totals["finding"] == 0
    assert result_scan.totals["passed"] == 1


def test_bola_skips_when_requirements_unmet(
    db_session: Session,
    bola_vuln_url: str,
) -> None:
    scan_one_profile = _setup_bola_scan(db_session, bola_vuln_url, include_second_profile=False)
    run_scan(db_session, scan_one_profile.id, checks=[BolaCheck()])
    res1 = db_session.scalar(
        select(CheckResultModel).where(CheckResultModel.scan_id == scan_one_profile.id)
    )
    assert res1 is not None
    assert res1.status == Status.SKIPPED
    assert res1.skip_reason == "needs 2 auth profiles"

    scan_no_id_ep = _setup_bola_scan(db_session, bola_vuln_url, include_id_endpoint=False)
    run_scan(db_session, scan_no_id_ep.id, checks=[BolaCheck()])
    res2 = db_session.scalar(
        select(CheckResultModel).where(CheckResultModel.scan_id == scan_no_id_ep.id)
    )
    assert res2 is not None
    assert res2.status == Status.SKIPPED
    assert res2.skip_reason is not None
    assert "ID-like" in res2.skip_reason


def test_jwt_detects_alg_none_acceptance(
    db_session: Session,
    jwt_alg_none_url: str,
) -> None:
    token = _make_jwt({"sub": "alice", "role": "user", "exp": int(time.time()) + 3600})
    scan = _setup_jwt_scan(db_session, jwt_alg_none_url, token=token)
    run_scan(db_session, scan.id, checks=[JwtChecks()])

    by_id = {
        r.check_id: r
        for r in db_session.scalars(
            select(CheckResultModel).where(CheckResultModel.scan_id == scan.id)
        )
    }
    assert by_id["jwt_checks:alg_none"].status == Status.FINDING
    assert by_id["jwt_checks:signature_not_verified"].status == Status.PASSED
    assert by_id["jwt_checks:expiry"].status == Status.PASSED
    assert by_id["jwt_checks:missing_vs_invalid"].status == Status.PASSED

    findings = list(db_session.scalars(select(Finding).where(Finding.scan_id == scan.id)))
    assert len(findings) == 1
    assert "[Active]" in findings[0].title
    assert "alg=none" in findings[0].title
    assert token not in json.dumps([ev.request_headers for ev in findings[0].evidence])


def test_jwt_detects_all_weaknesses_independently(
    db_session: Session,
    jwt_vuln_url: str,
) -> None:
    # Missing exp claim triggers passive finding too.
    token = _make_jwt({"sub": "alice", "role": "user"})
    scan = _setup_jwt_scan(db_session, jwt_vuln_url, token=token)
    run_scan(db_session, scan.id, checks=[JwtChecks()])

    by_id = {
        r.check_id: r
        for r in db_session.scalars(
            select(CheckResultModel).where(CheckResultModel.scan_id == scan.id)
        )
    }
    assert by_id["jwt_checks:alg_none"].status == Status.FINDING
    assert by_id["jwt_checks:signature_not_verified"].status == Status.FINDING
    assert by_id["jwt_checks:expiry"].status == Status.FINDING
    assert by_id["jwt_checks:missing_vs_invalid"].status == Status.FINDING

    findings = {
        f.check_id: f for f in db_session.scalars(select(Finding).where(Finding.scan_id == scan.id))
    }
    assert "[Passive]" in findings["jwt_checks:expiry"].title
    assert "[Active]" in findings["jwt_checks:alg_none"].title
    assert "[Active]" in findings["jwt_checks:signature_not_verified"].title
    assert "[Active]" in findings["jwt_checks:missing_vs_invalid"].title


def test_jwt_passes_on_properly_secured_server(
    db_session: Session,
    jwt_fixed_url: str,
) -> None:
    token = _make_jwt({"sub": "alice", "role": "user", "exp": int(time.time()) + 3600})
    scan = _setup_jwt_scan(db_session, jwt_fixed_url, token=token)
    run_scan(db_session, scan.id, checks=[JwtChecks()])

    by_id = {
        r.check_id: r
        for r in db_session.scalars(
            select(CheckResultModel).where(CheckResultModel.scan_id == scan.id)
        )
    }
    assert by_id["jwt_checks:alg_none"].status == Status.PASSED
    assert by_id["jwt_checks:signature_not_verified"].status == Status.PASSED
    assert by_id["jwt_checks:expiry"].status == Status.PASSED
    assert by_id["jwt_checks:missing_vs_invalid"].status == Status.PASSED
    assert db_session.scalars(select(Finding).where(Finding.scan_id == scan.id)).all() == []


def test_jwt_flags_excessively_long_expiry_passively(
    db_session: Session,
    jwt_fixed_url: str,
) -> None:
    two_years_out = int(time.time()) + 2 * 365 * 24 * 60 * 60
    token = _make_jwt({"sub": "alice", "role": "user", "exp": two_years_out})
    scan = _setup_jwt_scan(db_session, jwt_fixed_url, token=token)
    run_scan(db_session, scan.id, checks=[JwtChecks()])

    by_id = {
        r.check_id: r
        for r in db_session.scalars(
            select(CheckResultModel).where(CheckResultModel.scan_id == scan.id)
        )
    }
    assert by_id["jwt_checks:expiry"].status == Status.FINDING
    assert by_id["jwt_checks:alg_none"].status == Status.PASSED
    assert by_id["jwt_checks:signature_not_verified"].status == Status.PASSED
    assert by_id["jwt_checks:missing_vs_invalid"].status == Status.PASSED


def test_jwt_skips_when_requirements_unmet(
    db_session: Session,
    jwt_fixed_url: str,
) -> None:
    scan_no_profile = _setup_jwt_scan(db_session, jwt_fixed_url, auth_type=None, token=None)
    run_scan(db_session, scan_no_profile.id, checks=[JwtChecks()])
    res1 = db_session.scalar(
        select(CheckResultModel).where(CheckResultModel.scan_id == scan_no_profile.id)
    )
    assert res1 is not None
    assert res1.status == Status.SKIPPED
    assert res1.skip_reason == "needs at least 1 auth profile"

    scan_api_key = _setup_jwt_scan(
        db_session,
        jwt_fixed_url,
        auth_type=AuthType.API_KEY,
        token="opaque-api-key-not-a-jwt",
    )
    run_scan(db_session, scan_api_key.id, checks=[JwtChecks()])
    res2 = db_session.scalar(
        select(CheckResultModel).where(CheckResultModel.scan_id == scan_api_key.id)
    )
    assert res2 is not None
    assert res2.status == Status.SKIPPED
    assert res2.skip_reason is not None
    assert "JWT" in res2.skip_reason
