from __future__ import annotations

import base64
import hashlib
import hmac
import json
import threading
import time
from collections.abc import Generator
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import Engine, select
from sqlalchemy.orm import Session, sessionmaker

from app.api.scans import get_session_factory
from app.db.models import (
    Confidence,
    Finding,
    FindingStatus,
    HttpLog,
    Project,
    Scan,
    ScanStatus,
    Severity,
    Target,
)
from app.db.session import get_db
from app.main import app
from engine.parsers import MAX_PARSE_BYTES

_JWT_SECRET = b"api-v1-local-mock-signing-key"


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _make_jwt(sub: str, role: str = "user") -> str:
    h = _b64url(json.dumps({"alg": "HS256", "typ": "JWT"}, separators=(",", ":")).encode())
    p = _b64url(
        json.dumps(
            {"sub": sub, "role": role, "exp": int(time.time()) + 3600},
            separators=(",", ":"),
        ).encode()
    )
    sig = _b64url(hmac.new(_JWT_SECRET, f"{h}.{p}".encode("ascii"), hashlib.sha256).digest())
    return f"{h}.{p}.{sig}"


class _MockTargetHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    ITEMS = {
        "1": {"id": 1, "owner": "alice", "secret_note": "alice-data"},
    }

    def log_message(self, format: str, *args: object) -> None:  # noqa: A002
        return

    def _send_json(self, status: int, payload: object) -> None:
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Server", "ApiV1Mock/1.0")
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:  # noqa: N802
        auth = self.headers.get("Authorization", "")
        if self.path == "/health":
            self._send_json(200, {"status": "ok"})
            return
        if not auth.lower().startswith("bearer "):
            self._send_json(401, {"error": "unauthorized"})
            return
        if self.path == "/items":
            self._send_json(200, [self.ITEMS["1"]])
            return
        if self.path == "/items/1":
            # Intentionally leaks Alice's item to any authenticated user for BOLA detection.
            self._send_json(200, self.ITEMS["1"])
            return
        if self.path == "/profile":
            self._send_json(200, {"sub": "alice", "role": "user"})
            return
        self._send_json(200, {"ok": True, "path": self.path})


@pytest.fixture(scope="module")
def mock_api_url() -> Generator[str, None, None]:
    server = ThreadingHTTPServer(("127.0.0.1", 0), _MockTargetHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{port}"
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


@pytest.fixture()
def api_client(migrated_engine: Engine, db_session: Session) -> Generator[TestClient, None, None]:
    testing_factory = sessionmaker(autocommit=False, autoflush=False, bind=migrated_engine)

    def _override_get_db() -> Generator[Session, None, None]:
        db = testing_factory()
        try:
            yield db
        finally:
            db.close()

    def _override_session_factory() -> sessionmaker[Session]:
        return testing_factory

    app.dependency_overrides[get_db] = _override_get_db
    app.dependency_overrides[get_session_factory] = _override_session_factory
    try:
        with TestClient(app) as client:
            yield client
    finally:
        app.dependency_overrides.clear()


def _mini_openapi(base_url: str) -> str:
    return json.dumps(
        {
            "openapi": "3.0.3",
            "info": {"title": "API v1 Test Mock", "version": "1.0.0"},
            "servers": [{"url": base_url}],
            "security": [{"bearerAuth": []}],
            "paths": {
                "/profile": {
                    "get": {
                        "summary": "User profile",
                        "responses": {"200": {"description": "OK"}},
                    }
                },
                "/items": {
                    "get": {
                        "summary": "List items",
                        "responses": {"200": {"description": "OK"}},
                    }
                },
                "/items/{id}": {
                    "parameters": [
                        {
                            "name": "id",
                            "in": "path",
                            "required": True,
                            "schema": {"type": "integer"},
                            "example": 1,
                        }
                    ],
                    "get": {
                        "summary": "Get item",
                        "responses": {"200": {"description": "OK"}},
                    },
                },
            },
            "components": {"securitySchemes": {"bearerAuth": {"type": "http", "scheme": "bearer"}}},
        }
    )


def test_full_api_happy_path_and_no_secret_leaks(
    api_client: TestClient,
    db_session: Session,
    mock_api_url: str,
) -> None:
    alice_jwt = _make_jwt("alice")
    bob_jwt = _make_jwt("bob")
    secrets = (alice_jwt, bob_jwt)

    def _assert_no_secrets(text: str) -> None:
        for secret in secrets:
            assert secret not in text

    # 1. Create project
    r = api_client.post(
        "/api/v1/projects",
        json={"name": "API Happy Path", "description": "End-to-end Phase 4 test"},
    )
    assert r.status_code == 201
    project_id = r.json()["id"]

    # 2. Create target
    r = api_client.post(
        "/api/v1/targets",
        json={
            "project_id": project_id,
            "name": "Local Mock Target",
            "base_url": mock_api_url,
            "allowed_hosts": ["127.0.0.1"],
        },
    )
    assert r.status_code == 201
    target_id = r.json()["id"]
    assert r.json()["authorized_confirmed"] is False

    # 3. Authorize requires explicit confirm=true
    assert api_client.post(f"/api/v1/targets/{target_id}/authorize", json={}).status_code == 422
    assert (
        api_client.post(
            f"/api/v1/targets/{target_id}/authorize", json={"confirm": False}
        ).status_code
        == 400
    )
    r = api_client.post(f"/api/v1/targets/{target_id}/authorize", json={"confirm": True})
    assert r.status_code == 200
    assert r.json()["authorized_confirmed"] is True
    assert r.json()["authorized_at"] is not None

    # 4. Import OpenAPI fixture via JSON body
    spec_text = _mini_openapi(mock_api_url)
    r = api_client.post(
        f"/api/v1/targets/{target_id}/import",
        json={"content": spec_text, "filename_hint": "openapi.json"},
    )
    assert r.status_code == 200
    assert r.json()["endpoints_created"] == 3
    assert r.json()["format"] == "openapi-3.0.3"

    # Also verify endpoint list and safe-to-mutate toggle
    r = api_client.get(f"/api/v1/endpoints?target_id={target_id}")
    assert r.status_code == 200
    ep_id = r.json()[0]["id"]
    r = api_client.patch(
        f"/api/v1/endpoints/{ep_id}/safe-to-mutate",
        json={"safe_to_mutate": True},
    )
    assert r.status_code == 200
    assert r.json()["safe_to_mutate"] is True

    # 5. Add 2 auth profiles and verify secrets never appear in responses
    r_a = api_client.post(
        f"/api/v1/targets/{target_id}/auth-profiles",
        json={
            "label": "Alice",
            "type": "jwt",
            "header_name": "Authorization",
            "secret": alice_jwt,
            "role_hint": "user",
        },
    )
    assert r_a.status_code == 201
    _assert_no_secrets(r_a.text)
    assert r_a.json()["has_secret"] is True
    assert r_a.json()["secret_hint"].startswith("••••")
    alice_id = r_a.json()["id"]

    r_b = api_client.post(
        f"/api/v1/targets/{target_id}/auth-profiles",
        json={
            "label": "Bob",
            "type": "jwt",
            "header_name": "Authorization",
            "secret": bob_jwt,
            "role_hint": "user",
        },
    )
    assert r_b.status_code == 201
    _assert_no_secrets(r_b.text)
    bob_id = r_b.json()["id"]

    r_list_profiles = api_client.get(f"/api/v1/targets/{target_id}/auth-profiles")
    assert r_list_profiles.status_code == 200
    _assert_no_secrets(r_list_profiles.text)

    # Test lightweight auth probe without creating a scan
    r_probe = api_client.post(
        f"/api/v1/auth-profiles/{alice_id}/test",
        json={"url": f"{mock_api_url}/profile"},
    )
    assert r_probe.status_code == 200
    assert r_probe.json()["authenticated_likely"] is True
    _assert_no_secrets(r_probe.text)

    # 6. List available checks (read-only)
    r_checks = api_client.get("/api/v1/checks")
    assert r_checks.status_code == 200
    check_ids = {c["id"] for c in r_checks.json()}
    assert {"dummy_server_header", "bola", "jwt_checks"}.issubset(check_ids)

    # 7. Start a scan with dummy, BOLA, and JWT checks
    r_scan = api_client.post(
        "/api/v1/scans",
        json={
            "target_id": target_id,
            "checks": ["dummy_server_header", "bola", "jwt_checks"],
            "auth_profile_ids": [alice_id, bob_id],
            "include_intrusive": False,
            "rate_limit_rps": 50.0,
        },
    )
    assert r_scan.status_code == 201
    _assert_no_secrets(r_scan.text)
    scan_id = r_scan.json()["id"]

    # 8. Poll until scan finishes
    final_scan = None
    deadline = time.monotonic() + 15.0
    while time.monotonic() < deadline:
        poll = api_client.get(f"/api/v1/scans/{scan_id}")
        assert poll.status_code == 200
        _assert_no_secrets(poll.text)
        data = poll.json()
        if data["status"] in {"completed", "failed", "cancelled"}:
            final_scan = data
            break
        time.sleep(0.1)

    assert final_scan is not None
    assert final_scan["status"] == "completed"
    assert final_scan["totals"]["finding"] >= 2  # dummy + bola

    # 9. SSE events stream contains completion event
    r_sse = api_client.get(f"/api/v1/scans/{scan_id}/events")
    assert r_sse.status_code == 200
    assert "text/event-stream" in r_sse.headers["content-type"]
    assert "scan_completed" in r_sse.text
    _assert_no_secrets(r_sse.text)

    # 10. List findings, inspect evidence, mark one false_positive
    r_findings = api_client.get(f"/api/v1/findings?scan_id={scan_id}")
    assert r_findings.status_code == 200
    _assert_no_secrets(r_findings.text)
    findings = r_findings.json()
    assert len(findings) >= 2
    finding_id = findings[0]["id"]

    r_detail = api_client.get(f"/api/v1/findings/{finding_id}")
    assert r_detail.status_code == 200
    _assert_no_secrets(r_detail.text)
    assert len(r_detail.json()["evidence"]) >= 1

    r_patch = api_client.patch(
        f"/api/v1/findings/{finding_id}",
        json={"status": "false_positive"},
    )
    assert r_patch.status_code == 200
    assert r_patch.json()["status"] == "false_positive"

    # 11. Repeater + http-log replay (scope locked!)
    r_rep = api_client.post(
        "/api/v1/repeater/send",
        json={
            "target_id": target_id,
            "scan_id": scan_id,
            "method": "GET",
            "url": f"{mock_api_url}/profile",
            "auth_profile_id": alice_id,
        },
    )
    assert r_rep.status_code == 200
    assert r_rep.json()["response_status"] == 200
    _assert_no_secrets(r_rep.text)

    r_off_scope = api_client.post(
        "/api/v1/repeater/send",
        json={
            "target_id": target_id,
            "method": "GET",
            "url": "http://evil.example.test/steal",
        },
    )
    assert r_off_scope.status_code == 400

    first_log = db_session.scalar(select(HttpLog).where(HttpLog.scan_id == scan_id))
    assert first_log is not None
    r_replay = api_client.post(
        f"/api/v1/http-log/{first_log.id}/replay",
        json={"auth_profile_id": alice_id},
    )
    assert r_replay.status_code == 200
    _assert_no_secrets(r_replay.text)


def test_start_scan_on_unauthorized_target_returns_403(
    api_client: TestClient,
    mock_api_url: str,
) -> None:
    proj = api_client.post("/api/v1/projects", json={"name": "Unauth Proj"}).json()
    target = api_client.post(
        "/api/v1/targets",
        json={
            "project_id": proj["id"],
            "name": "Unauth Target",
            "base_url": mock_api_url,
            "allowed_hosts": ["127.0.0.1"],
        },
    ).json()

    r = api_client.post("/api/v1/scans", json={"target_id": target["id"]})
    assert r.status_code == 403
    assert "not authorized" in r.json()["detail"].lower()


def test_compare_scans_returns_new_fixed_still_open(
    api_client: TestClient,
    db_session: Session,
) -> None:
    project = Project(name="Compare Project")
    target = Target(
        project=project,
        name="Compare Target",
        base_url="http://127.0.0.1:9999",
        authorized_confirmed=True,
        allowed_hosts=["127.0.0.1"],
    )
    scan_a = Scan(target=target, status=ScanStatus.COMPLETED, config={})
    scan_b = Scan(target=target, status=ScanStatus.COMPLETED, config={})
    db_session.add_all([project, target, scan_a, scan_b])
    db_session.flush()

    def _mk_finding(scan: Scan, title: str, fp: str) -> Finding:
        return Finding(
            scan_id=scan.id,
            check_id="test_check",
            title=title,
            severity=Severity.MEDIUM,
            confidence=Confidence.HIGH,
            description="desc",
            status=FindingStatus.OPEN,
            fingerprint=fp,
        )

    db_session.add_all(
        [
            _mk_finding(scan_a, "Fixed Issue", "fp-fixed"),
            _mk_finding(scan_a, "Persistent Issue", "fp-same"),
            _mk_finding(scan_b, "Persistent Issue", "fp-same"),
            _mk_finding(scan_b, "New Issue", "fp-new"),
        ]
    )
    db_session.commit()

    r = api_client.get(f"/api/v1/scans/compare?a={scan_a.id}&b={scan_b.id}")
    assert r.status_code == 200
    body = r.json()
    assert body["counts"] == {"new": 1, "fixed": 1, "still_open": 1}
    assert [f["fingerprint"] for f in body["new"]] == ["fp-new"]
    assert [f["fingerprint"] for f in body["fixed"]] == ["fp-fixed"]
    assert [f["fingerprint"] for f in body["still_open"]] == ["fp-same"]


def test_import_file_upload_and_validation_errors(
    api_client: TestClient,
    mock_api_url: str,
) -> None:
    proj = api_client.post("/api/v1/projects", json={"name": "Upload Proj"}).json()
    target = api_client.post(
        "/api/v1/targets",
        json={"project_id": proj["id"], "name": "Upload Target", "base_url": mock_api_url},
    ).json()

    # Multipart upload works
    spec_bytes = _mini_openapi(mock_api_url).encode("utf-8")
    r_up = api_client.post(
        f"/api/v1/targets/{target['id']}/import",
        files={"file": ("openapi.json", spec_bytes, "application/json")},
    )
    assert r_up.status_code == 200
    assert r_up.json()["endpoints_created"] == 3

    # Oversized upload rejected with 413
    oversized = b"{" + (b" " * (MAX_PARSE_BYTES + 10)) + b"}"
    r_big = api_client.post(
        f"/api/v1/targets/{target['id']}/import",
        files={"file": ("big.json", oversized, "application/json")},
    )
    assert r_big.status_code == 413

    # Invalid UUID returns 422, missing UUID returns 404 (never 500)
    assert api_client.get("/api/v1/targets/not-a-uuid").status_code == 422
    assert api_client.get(f"/api/v1/targets/{uuid4()}").status_code == 404
    assert api_client.get("/api/v1/findings/not-a-uuid").status_code == 422
