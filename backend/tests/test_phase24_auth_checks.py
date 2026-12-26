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
    CheckResult,
    CheckResultStatus,
    Endpoint,
    Finding,
    Project,
    RoleHint,
    Scan,
    ScanStatus,
    Target,
)
from engine.registry import discover_checks
from engine.runner import run_scan

_JWT_SECRET = b"phase24-mock-signing-key"


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _make_jwt(payload: dict[str, object]) -> str:
    h = _b64url(json.dumps({"alg": "HS256", "typ": "JWT"}, separators=(",", ":")).encode())
    p = _b64url(json.dumps(payload, separators=(",", ":")).encode())
    sig = _b64url(hmac.new(_JWT_SECRET, f"{h}.{p}".encode(), hashlib.sha256).digest())
    return f"{h}.{p}.{sig}"


def _start_auth_mock(*, vulnerable: bool) -> tuple[ThreadingHTTPServer, str]:
    state = {
        "used_refresh_tokens": set(),
        "revoked_refresh_tokens": set(),
        "demoted_users": set(),
    }

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: object) -> None:
            return

        def _read_json(self) -> dict[str, object]:
            length = int(self.headers.get("Content-Length") or 0)
            raw = self.rfile.read(length).decode("utf-8", errors="replace")
            try:
                parsed = json.loads(raw)
                return parsed if isinstance(parsed, dict) else {}
            except ValueError:
                return {}

        def _send(self, code: int, payload: object) -> None:
            encoded = json.dumps(payload).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(encoded)))
            self.end_headers()
            self.wfile.write(encoded)

        def do_GET(self) -> None:
            auth = self.headers.get("Authorization", "")
            token = auth.removeprefix("Bearer ").strip() if auth.startswith("Bearer ") else ""

            if self.path == "/me":
                # Check JWT exp if it looks like a 3-part JWT.
                if token.count(".") == 2:
                    try:
                        p_b64 = token.split(".")[1]
                        p_b64 += "=" * (-len(p_b64) % 4)
                        claims = json.loads(base64.urlsafe_b64decode(p_b64).decode())
                        exp = claims.get("exp")
                        if not vulnerable and isinstance(exp, (int, float)) and exp < time.time():
                            self._send(401, {"error": "token expired"})
                            return
                    except Exception:
                        pass
                if token:
                    self._send(200, {"user": "ok"})
                else:
                    self._send(401, {"error": "unauthorized"})
                return

            if self.path == "/admin/panel":
                if token == "admin-token":
                    self._send(200, {"panel": "admin"})
                elif vulnerable:
                    self._send(200, {"panel": "leaked-to-low-priv"})
                else:
                    self._send(403, {"error": "forbidden"})
                return

            if self.path == "/admin/audit":
                if token == "admin-token":
                    self._send(200, {"audit": []})
                elif vulnerable and "user-token" not in state["demoted_users"]:
                    # Insecure: user-token works even when denied on /admin/settings.
                    self._send(200, {"audit": ["sensitive"]})
                elif "user-token" in state["demoted_users"] and vulnerable:
                    self._send(200, {"audit": ["stale-access"]})
                else:
                    self._send(403, {"error": "forbidden"})
                return

            if self.path == "/admin/settings":
                if token == "admin-token":
                    self._send(200, {"settings": {}})
                else:
                    self._send(403, {"error": "forbidden"})
                return

            self._send(404, {"error": "not found"})

        def do_POST(self) -> None:
            body = self._read_json()
            auth = self.headers.get("Authorization", "")
            token = auth.removeprefix("Bearer ").strip() if auth.startswith("Bearer ") else ""

            if self.path == "/auth/refresh":
                rt = str(body.get("refresh_token") or "")
                if not vulnerable and (
                    rt in state["used_refresh_tokens"] or rt in state["revoked_refresh_tokens"]
                ):
                    self._send(401, {"error": "refresh token invalid or reused"})
                    return
                state["used_refresh_tokens"].add(rt)
                new_rt = f"{rt}-rot" if not vulnerable else rt
                self._send(200, {"access_token": "new-access-tok", "refresh_token": new_rt})
                return

            if self.path == "/auth/logout":
                rt = str(body.get("refresh_token") or "")
                state["revoked_refresh_tokens"].add(rt)
                self._send(200, {"logged_out": True})
                return

            if self.path == "/auth/login":
                if vulnerable and token:
                    # Session fixation: reuses the exact same token presented on login.
                    self._send(200, {"access_token": token})
                else:
                    self._send(200, {"access_token": f"fresh-token-{time.time_ns()}"})
                return

            if self.path == "/admin/role":
                state["demoted_users"].add("user-token")
                self._send(200, {"demoted": True})
                return

            self._send(404, {"error": "not found"})

    srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    host, port = srv.server_address
    return srv, f"http://{host}:{port}"


@pytest.fixture()
def vuln_auth_url() -> Generator[str, None, None]:
    srv, url = _start_auth_mock(vulnerable=True)
    try:
        yield url
    finally:
        srv.shutdown()
        srv.server_close()


@pytest.fixture()
def secure_auth_url() -> Generator[str, None, None]:
    srv, url = _start_auth_mock(vulnerable=False)
    try:
        yield url
    finally:
        srv.shutdown()
        srv.server_close()


def _seed_target_and_run(
    db_session: Session,
    *,
    base_url: str,
    checks: list[str],
    user_secret: str,
    refresh_token: str | None,
    include_endpoints: bool = True,
) -> tuple[Scan, list[CheckResult], list[Finding]]:
    project = Project(name="Phase24 Project", description="auth checks")
    db_session.add(project)
    db_session.flush()

    target = Target(
        project_id=project.id,
        name="Phase24 Target",
        base_url=base_url,
        allowed_hosts=["127.0.0.1"],
        authorized_confirmed=True,
    )
    db_session.add(target)
    db_session.flush()

    p_admin = AuthProfile(
        target_id=target.id,
        label="admin",
        type=AuthType.BEARER,
        secret_encrypted=encrypt_secret("admin-token"),
        role_hint=RoleHint.ADMIN,
    )
    p_user = AuthProfile(
        target_id=target.id,
        label="user",
        type=AuthType.BEARER,
        secret_encrypted=encrypt_secret(user_secret),
        refresh_token_encrypted=encrypt_secret(refresh_token) if refresh_token else None,
        role_hint=RoleHint.USER,
    )
    db_session.add_all([p_admin, p_user])

    if include_endpoints:
        for method, path in (
            ("GET", "/me"),
            ("GET", "/admin/panel"),
            ("GET", "/admin/audit"),
            ("GET", "/admin/settings"),
            ("POST", "/auth/refresh"),
            ("POST", "/auth/logout"),
            ("POST", "/auth/login"),
            ("POST", "/admin/role"),
        ):
            db_session.add(Endpoint(target_id=target.id, method=method, path=path))

    scan = Scan(
        target_id=target.id,
        status=ScanStatus.QUEUED,
        config={"checks": checks, "rate_limit_rps": 100.0},
    )
    db_session.add(scan)
    db_session.commit()

    run_scan(db_session, scan.id)
    crs = list(db_session.scalars(select(CheckResult).where(CheckResult.scan_id == scan.id)).all())
    fs = list(db_session.scalars(select(Finding).where(Finding.scan_id == scan.id)).all())
    return scan, crs, fs


def test_registry_discovers_phase24_checks() -> None:
    checks = discover_checks()
    for cid in (
        "token_expiration",
        "refresh_token_security",
        "session_authorization",
        "rbac_matrix",
    ):
        assert cid in checks


def test_token_expiration_active_and_no_duplicate_with_jwt_checks(
    db_session: Session, vuln_auth_url: str, secure_auth_url: str
) -> None:
    expired_jwt = _make_jwt({"sub": "alice", "exp": int(time.time()) - 120})

    # Vulnerable server accepts expired JWT -> token_expiration emits 1 finding; jwt_checks:expiry
    # does NOT duplicate it.
    _, crs_v, fs_v = _seed_target_and_run(
        db_session,
        base_url=vuln_auth_url,
        checks=["token_expiration", "jwt_checks"],
        user_secret=expired_jwt,
        refresh_token=None,
    )
    expired_findings = [f for f in fs_v if "Expired JWT accepted" in f.title]
    assert len(expired_findings) == 1
    assert expired_findings[0].check_id == "token_expiration"

    # Secure server rejects expired JWT -> token_expiration passes.
    _, crs_s, fs_s = _seed_target_and_run(
        db_session,
        base_url=secure_auth_url,
        checks=["token_expiration"],
        user_secret=expired_jwt,
        refresh_token=None,
    )
    assert any(
        cr.check_id == "token_expiration" and cr.status == CheckResultStatus.PASSED for cr in crs_s
    )
    assert fs_s == []


def test_refresh_token_security_vulnerable_secure_and_skip(
    db_session: Session, vuln_auth_url: str, secure_auth_url: str
) -> None:
    # Skips cleanly when no refresh_token configured.
    _, crs_skip, _ = _seed_target_and_run(
        db_session,
        base_url=vuln_auth_url,
        checks=["refresh_token_security"],
        user_secret="user-token",
        refresh_token=None,
    )
    assert crs_skip[0].status == CheckResultStatus.SKIPPED

    # Vulnerable server allows reuse and post-logout refresh.
    _, _, fs_v = _seed_target_and_run(
        db_session,
        base_url=vuln_auth_url,
        checks=["refresh_token_security"],
        user_secret="user-token",
        refresh_token="rt-12345",
    )
    assert {f.check_id for f in fs_v} == {
        "refresh_token_security:reuse",
        "refresh_token_security:after_logout",
    }

    # Secure server rotates refresh tokens and revokes on logout.
    _, crs_s, fs_s = _seed_target_and_run(
        db_session,
        base_url=secure_auth_url,
        checks=["refresh_token_security"],
        user_secret="user-token",
        refresh_token="rt-12345",
    )
    assert fs_s == []
    assert all(cr.status == CheckResultStatus.PASSED for cr in crs_s)


def test_session_authorization_and_rbac_matrix_vulnerable_and_secure(
    db_session: Session, vuln_auth_url: str, secure_auth_url: str
) -> None:
    # Vulnerable server: fixation + stale role + RBAC inconsistency with structured JSON matrix.
    _, _, fs_v = _seed_target_and_run(
        db_session,
        base_url=vuln_auth_url,
        checks=["session_authorization", "rbac_matrix"],
        user_secret="user-token",
        refresh_token=None,
    )
    cids = {f.check_id for f in fs_v}
    assert "session_authorization:fixation" in cids
    assert "session_authorization:stale_role" in cids
    assert "rbac_matrix" in cids

    rbac_finding = next(f for f in fs_v if f.check_id == "rbac_matrix")
    matrix_payload = json.loads(rbac_finding.evidence[0].response_body or "{}")
    assert "matrix" in matrix_payload
    assert len(matrix_payload["flagged_cells"]) >= 1

    # Secure server: passes both checks cleanly.
    _, crs_s, fs_s = _seed_target_and_run(
        db_session,
        base_url=secure_auth_url,
        checks=["session_authorization", "rbac_matrix"],
        user_secret="user-token",
        refresh_token=None,
    )
    assert fs_s == []
    assert all(cr.status == CheckResultStatus.PASSED for cr in crs_s)
