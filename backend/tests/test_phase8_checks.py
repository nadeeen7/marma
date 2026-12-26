from __future__ import annotations

import json
import threading
from collections.abc import Generator
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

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
from engine.base import Status
from engine.checks.auth_missing import AuthMissingCheck
from engine.checks.bfla import BflaCheck
from engine.checks.excessive_data_exposure import ExcessiveDataExposureCheck
from engine.checks.http_methods import HttpMethodsCheck
from engine.checks.injection import InjectionCheck
from engine.checks.mass_assignment import MassAssignmentCheck
from engine.checks.shadow_endpoints import ShadowEndpointsCheck
from engine.checks.unrestricted_resource import UnrestrictedResourceCheck
from engine.checks.verbose_errors import VerboseErrorsCheck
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


class _BaseMock(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, format: str, *args: object) -> None:  # noqa: A002
        return

    def _read_body(self) -> str:
        length = int(self.headers.get("Content-Length", "0"))
        if length:
            return self.rfile.read(length).decode("utf-8", errors="replace")
        return ""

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


class _VulnerableApiHandler(_BaseMock):
    STORED_PROFILE: dict[str, object] = {"name": "alice", "role": "user"}

    def do_GET(self) -> None:  # noqa: N802
        parsed = urlsplit(self.path)
        path = parsed.path
        qs = parse_qs(parsed.query)

        if path == "/admin/stats":
            # BFLA vulnerable: allows both admin and regular user tokens.
            auth = self.headers.get("Authorization", "")
            if auth in {"Bearer admin-tok", "Bearer user-tok"}:
                self._send_json(200, {"users": 42, "revenue": 10000})
                return
            self._send_json(401, {"error": "unauthorized"})
            return

        if path == "/profile":
            # Excessive data exposure + auth_missing vulnerable.
            self._send_json(
                200,
                {
                    "id": 1,
                    "email": "alice@example.test",
                    "password_hash": "pbkdf2$secret",
                    "ssn": "123-45-6789",
                    "internal_flag": True,
                },
            )
            return

        if path == "/users":
            self._send_json(200, self.STORED_PROFILE)
            return

        if path == "/search":
            q = (qs.get("q") or [""])[0]
            if "'" in q:
                self._send_json(500, {"error": "sqlite3.OperationalError: near syntax error"})
                return
            self._send_json(200, {"results": []})
            return

        if path == "/items":
            limit = int((qs.get("limit") or ["10"])[0])
            self._send_json(200, {"limit": limit, "items": [{"id": i} for i in range(10)]})
            return

        if path == "/debug":
            self._send_json(200, {"debug": True, "env": "dev"})
            return

        if path == "/.env":
            self._send_json(200, {"DB_HOST": "localhost"})
            return

        if path == "/readonly":
            self._send_json(200, {"ok": True})
            return

        self._send_json(404, {"error": "not found"})

    def do_POST(self) -> None:  # noqa: N802
        raw = self._read_body()
        if self.path == "/users":
            try:
                data = json.loads(raw)
            except ValueError:
                self._send_json(
                    500,
                    {"error": "Traceback (most recent call last): File 'app.py', line 42"},
                )
                return
            type(self).STORED_PROFILE = dict(data)
            self._send_json(201, type(self).STORED_PROFILE)
            return

        if self.path == "/upload":
            self._send_json(200, {"accepted": len(raw)})
            return

        self._send_json(404, {"error": "not found"})

    def do_PUT(self) -> None:  # noqa: N802
        self._read_body()
        if self.path == "/readonly":
            self._send_json(200, {"mutated": True})
            return
        self._send_json(405, {"error": "method not allowed"})

    def do_DELETE(self) -> None:  # noqa: N802
        if self.path == "/readonly":
            self._send_json(200, {"deleted": True})
            return
        self._send_json(405, {"error": "method not allowed"})

    def do_TRACE(self) -> None:  # noqa: N802
        self._send_json(200, {"traced": True})

    def do_OPTIONS(self) -> None:  # noqa: N802
        self._send_json(204, {}, headers={"Allow": "GET, PUT, DELETE, TRACE, OPTIONS"})


class _SecureApiHandler(_BaseMock):
    def do_GET(self) -> None:  # noqa: N802
        parsed = urlsplit(self.path)
        path = parsed.path
        qs = parse_qs(parsed.query)
        auth = self.headers.get("Authorization", "")

        if path == "/admin/stats":
            if auth != "Bearer admin-tok":
                self._send_json(403, {"error": "forbidden"})
                return
            self._send_json(200, {"users": 42, "revenue": 10000})
            return

        if path == "/profile":
            if auth not in {"Bearer admin-tok", "Bearer user-tok"}:
                self._send_json(401, {"error": "unauthorized"})
                return
            self._send_json(200, {"id": 1, "email": "alice@example.test"})
            return

        if path == "/users":
            self._send_json(200, {"name": "alice", "role": "user"})
            return

        if path == "/search":
            self._send_json(200, {"results": []})
            return

        if path == "/items":
            requested = int((qs.get("limit") or ["10"])[0])
            self._send_json(200, {"limit": min(requested, 100), "items": []})
            return

        if path == "/readonly":
            self._send_json(200, {"ok": True})
            return

        self._send_json(404, {"error": "not found"})

    def do_POST(self) -> None:  # noqa: N802
        raw = self._read_body()
        if len(raw) > 65536:
            self._send_json(413, {"error": "payload too large"})
            return

        if self.path == "/users":
            try:
                data = json.loads(raw)
            except ValueError:
                self._send_json(400, {"error": "invalid json"})
                return
            # Strictly allow-list only 'name'.
            safe = {"name": data.get("name", ""), "role": "user"}
            self._send_json(201, safe)
            return

        if self.path == "/upload":
            self._send_json(200, {"accepted": len(raw)})
            return

        self._send_json(404, {"error": "not found"})

    def do_PUT(self) -> None:  # noqa: N802
        self._read_body()
        self._send_json(405, {"error": "method not allowed"})

    def do_DELETE(self) -> None:  # noqa: N802
        self._send_json(405, {"error": "method not allowed"})

    def do_TRACE(self) -> None:  # noqa: N802
        self._send_json(405, {"error": "method not allowed"})

    def do_OPTIONS(self) -> None:  # noqa: N802
        self._send_json(204, {}, headers={"Allow": "GET, OPTIONS"})


def _create_scan(
    db_session: Session,
    base_url: str,
    *,
    endpoints: list[tuple[str, str, bool]],
    include_intrusive: bool = False,
    with_profiles: bool = True,
    spec_raw: dict[str, object] | None = None,
) -> Scan:
    project = Project(name="Phase 8 Test Project")
    target = Target(
        project=project,
        name="Phase 8 Mock",
        base_url=base_url,
        authorized_confirmed=True,
        allowed_hosts=["127.0.0.1"],
        spec_raw=spec_raw,
    )
    db_session.add_all([project, target])
    db_session.flush()

    if with_profiles:
        db_session.add_all(
            [
                AuthProfile(
                    target_id=target.id,
                    label="Admin",
                    type=AuthType.BEARER,
                    header_name="Authorization",
                    secret_encrypted=encrypt_secret("admin-tok"),
                    role_hint=RoleHint.ADMIN,
                ),
                AuthProfile(
                    target_id=target.id,
                    label="User",
                    type=AuthType.BEARER,
                    header_name="Authorization",
                    secret_encrypted=encrypt_secret("user-tok"),
                    role_hint=RoleHint.USER,
                ),
            ]
        )

    for method, path, req_auth in endpoints:
        db_session.add(
            Endpoint(
                target_id=target.id,
                method=method,
                path=path,
                requires_auth=req_auth,
                source=EndpointSource.SPEC,
            )
        )

    scan = Scan(
        target_id=target.id,
        status=ScanStatus.QUEUED,
        config={"rate_limit_rps": 100, "include_intrusive": include_intrusive},
    )
    db_session.add(scan)
    db_session.commit()
    return scan


def test_registry_discovers_all_phase8_checks_and_intrusive_flags() -> None:
    checks = discover_checks()
    expected = {
        "bfla": False,
        "mass_assignment": True,
        "excessive_data_exposure": False,
        "injection": True,
        "verbose_errors": False,
        "http_methods": False,
        "shadow_endpoints": False,
        "auth_missing": False,
        "unrestricted_resource": False,
    }
    for check_id, is_intrusive in expected.items():
        assert check_id in checks
        assert checks[check_id].intrusive is is_intrusive


def test_phase8_intrusive_checks_skipped_by_default(db_session: Session) -> None:
    for url in _start_server(_VulnerableApiHandler):
        scan = _create_scan(
            db_session,
            url,
            endpoints=[("POST", "/users", False), ("GET", "/search", False)],
            include_intrusive=False,
        )
        run_scan(db_session, scan.id, checks=[MassAssignmentCheck(), InjectionCheck()])
        results = list(
            db_session.scalars(select(CheckResultModel).where(CheckResultModel.scan_id == scan.id))
        )
        assert len(results) == 2
        assert all(r.status == Status.SKIPPED for r in results)


def test_phase8_all_nine_checks_detect_on_vulnerable_mock(db_session: Session) -> None:
    spec_raw = {
        "openapi": "3.0.3",
        "paths": {
            "/profile": {
                "get": {
                    "responses": {
                        "200": {
                            "content": {
                                "application/json": {
                                    "schema": {
                                        "type": "object",
                                        "properties": {
                                            "id": {"type": "integer"},
                                            "email": {"type": "string"},
                                        },
                                    }
                                }
                            }
                        }
                    }
                }
            }
        },
    }
    endpoints = [
        ("GET", "/admin/stats", True),
        ("GET", "/profile", True),
        ("GET", "/users", False),
        ("POST", "/users", False),
        ("GET", "/search", False),
        ("GET", "/items", False),
        ("POST", "/upload", False),
        ("GET", "/readonly", False),
    ]
    checks = [
        BflaCheck(),
        MassAssignmentCheck(),
        ExcessiveDataExposureCheck(),
        InjectionCheck(),
        VerboseErrorsCheck(),
        HttpMethodsCheck(),
        ShadowEndpointsCheck(),
        AuthMissingCheck(),
        UnrestrictedResourceCheck(),
    ]

    for url in _start_server(_VulnerableApiHandler):
        _VulnerableApiHandler.STORED_PROFILE = {"name": "alice", "role": "user"}
        scan = _create_scan(
            db_session,
            url,
            endpoints=endpoints,
            include_intrusive=True,
            spec_raw=spec_raw,
        )
        run_scan(db_session, scan.id, checks=checks)

        findings = list(db_session.scalars(select(Finding).where(Finding.scan_id == scan.id)))
        finding_ids = {f.check_id for f in findings}

        assert "bfla" in finding_ids
        assert "mass_assignment" in finding_ids
        assert "excessive_data_exposure" in finding_ids
        assert "injection" in finding_ids
        assert "verbose_errors" in finding_ids
        assert "http_methods" in finding_ids
        assert any(cid.startswith("shadow_endpoints:") for cid in finding_ids)
        assert "auth_missing" in finding_ids
        assert "unrestricted_resource:pagination" in finding_ids
        assert "unrestricted_resource:payload_size" in finding_ids


def test_phase8_all_nine_checks_clean_on_secure_mock(db_session: Session) -> None:
    spec_raw = {
        "openapi": "3.0.3",
        "paths": {
            "/profile": {
                "get": {
                    "responses": {
                        "200": {
                            "content": {
                                "application/json": {
                                    "schema": {
                                        "type": "object",
                                        "properties": {
                                            "id": {"type": "integer"},
                                            "email": {"type": "string"},
                                        },
                                    }
                                }
                            }
                        }
                    }
                }
            }
        },
    }
    endpoints = [
        ("GET", "/admin/stats", True),
        ("GET", "/profile", True),
        ("GET", "/users", False),
        ("POST", "/users", False),
        ("GET", "/search", False),
        ("GET", "/items", False),
        ("POST", "/upload", False),
        ("GET", "/readonly", False),
    ]
    checks = [
        BflaCheck(),
        MassAssignmentCheck(),
        ExcessiveDataExposureCheck(),
        InjectionCheck(),
        VerboseErrorsCheck(),
        HttpMethodsCheck(),
        ShadowEndpointsCheck(),
        AuthMissingCheck(),
        UnrestrictedResourceCheck(),
    ]

    for url in _start_server(_SecureApiHandler):
        scan = _create_scan(
            db_session,
            url,
            endpoints=endpoints,
            include_intrusive=True,
            spec_raw=spec_raw,
        )
        run_scan(db_session, scan.id, checks=checks)

        findings = list(db_session.scalars(select(Finding).where(Finding.scan_id == scan.id)))
        assert findings == [], f"Unexpected findings on secure mock: {[f.title for f in findings]}"
