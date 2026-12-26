from __future__ import annotations

import json
import threading
import uuid
from collections.abc import Iterator
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

import pytest
from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

from app.core.security import encrypt_secret
from app.db.models import (
    AuthProfile,
    AuthType,
    CheckResult,
    CheckResultStatus,
    Endpoint,
    EndpointSource,
    Finding,
    Project,
    RoleHint,
    Scan,
    ScanStatus,
    Target,
)
from app.db.session import get_db
from app.main import app
from engine.checks.bola import BolaCheck
from engine.context import DecryptedAuthProfile, EndpointSnapshot, ScanContext, TargetSnapshot
from engine.http_client import LoggedHttpClient, ScopeViolationError
from engine.runner import run_scan


@pytest.fixture
def api_client(db_session: Session) -> Iterator[TestClient]:
    def _override_db() -> Iterator[Session]:
        yield db_session

    app.dependency_overrides[get_db] = _override_db
    with TestClient(app) as client:
        yield client
    app.dependency_overrides.clear()


def _create_authorized_target(db_session: Session) -> Target:
    proj = Project(name=f"Validation Proj {uuid.uuid4().hex[:6]}")
    db_session.add(proj)
    db_session.flush()
    target = Target(
        project_id=proj.id,
        name="Validation Target",
        base_url="http://127.0.0.1:18888",
        allowed_hosts=["127.0.0.1"],
        authorized_confirmed=True,
    )
    db_session.add(target)
    db_session.commit()
    return target


# ---------------------------------------------------------------------------
# 1. Strict Scan Selection Validation Tests
# ---------------------------------------------------------------------------


def test_scan_create_valid_single_and_multiple_checks(
    api_client: TestClient,
    db_session: Session,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr("app.api.scans.scan_manager.start_scan", lambda *a, **kw: None)
    target = _create_authorized_target(db_session)

    r1 = api_client.post(
        "/api/v1/scans",
        json={"target_id": str(target.id), "checks": ["bola"]},
    )
    assert r1.status_code == 201
    assert r1.json()["config"]["checks"] == ["bola"]

    r2 = api_client.post(
        "/api/v1/scans",
        json={"target_id": str(target.id), "checks": ["bola", "cors", "bola"]},
    )
    assert r2.status_code == 201
    assert r2.json()["config"]["checks"] == ["bola", "cors"]


def test_scan_create_rejects_unknown_check_id(
    api_client: TestClient,
    db_session: Session,
) -> None:
    target = _create_authorized_target(db_session)
    r = api_client.post(
        "/api/v1/scans",
        json={"target_id": str(target.id), "checks": ["definitely_not_a_real_check"]},
    )
    assert r.status_code == 422
    assert "Unknown check ID" in r.text


@pytest.mark.parametrize("bad_field", ["check_ids", "selected_checks"])
def test_scan_create_rejects_wrong_field_names(
    api_client: TestClient,
    db_session: Session,
    bad_field: str,
) -> None:
    target = _create_authorized_target(db_session)
    r = api_client.post(
        "/api/v1/scans",
        json={"target_id": str(target.id), bad_field: ["bola"]},
    )
    assert r.status_code == 422
    assert bad_field in r.text


def test_scan_create_rejects_explicit_empty_checks(
    api_client: TestClient,
    db_session: Session,
) -> None:
    target = _create_authorized_target(db_session)
    r = api_client.post(
        "/api/v1/scans",
        json={"target_id": str(target.id), "checks": []},
    )
    assert r.status_code == 422
    assert "checks cannot be empty" in r.text


def test_scan_create_omitted_checks_preserves_default_full_suite(
    api_client: TestClient,
    db_session: Session,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr("app.api.scans.scan_manager.start_scan", lambda *a, **kw: None)
    target = _create_authorized_target(db_session)
    r = api_client.post(
        "/api/v1/scans",
        json={"target_id": str(target.id)},
    )
    assert r.status_code == 201
    assert "checks" not in r.json()["config"]


# ---------------------------------------------------------------------------
# 2. Improved BOLA Object Discovery (Sub-resource & Sibling Collection) Tests
# ---------------------------------------------------------------------------

_UUID_A = "91051840-81fd-4ff3-8e93-bfb2279ef953"
_UUID_B = "e0e11381-11b3-4dc0-b2d1-e4d58f205cc5"
_SHARED_ID = "00000000-0000-0000-0000-000000000001"


def _start_crapi_style_server(mode: str) -> Iterator[str]:
    """Spin up an isolated mock server mimicking crAPI's /vehicles + /{vehicleId}/location."""

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

        def _send_json(self, code: int, payload: Any) -> None:
            raw = json.dumps(payload).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def do_GET(self) -> None:  # noqa: N802
            auth = self.headers.get("Authorization", "")
            user = "A" if auth == "Bearer token-a" else "B" if auth == "Bearer token-b" else None
            if user is None:
                self._send_json(401, {"error": "unauthorized"})
                return

            if self.path == "/identity/api/v2/vehicle/vehicles":
                if mode == "empty_collection":
                    self._send_json(200, [])
                elif mode == "invalid_uuid":
                    bad_id = "not-a-valid-uuid-a" if user == "A" else "not-a-valid-uuid-b"
                    self._send_json(200, [{"uuid": bad_id}])
                elif mode == "multi_ids":
                    if user == "A":
                        self._send_json(200, [{"carId": _SHARED_ID}, {"vehicleId": _UUID_A}])
                    else:
                        self._send_json(200, [{"carId": _SHARED_ID}, {"vehicleId": _UUID_B}])
                else:
                    self._send_json(
                        200,
                        [{"uuid": _UUID_A if user == "A" else _UUID_B}],
                    )
                return

            if self.path == f"/identity/api/v2/vehicle/{_SHARED_ID}/location":
                self._send_json(200, {"carId": _SHARED_ID, "shared": True})
                return

            if self.path == f"/identity/api/v2/vehicle/{_UUID_A}/location":
                if mode in {"vulnerable", "multi_ids"} or user == "A":
                    self._send_json(
                        200,
                        {
                            "carId": _UUID_A,
                            "vehicleLocation": {"latitude": "38.2063", "longitude": "-84.2701"},
                            "email": "usera@example.com",
                        },
                    )
                else:
                    self._send_json(403, {"message": "Forbidden"})
                return

            if self.path == f"/identity/api/v2/vehicle/{_UUID_B}/location":
                if user == "B":
                    self._send_json(
                        200,
                        {
                            "carId": _UUID_B,
                            "vehicleLocation": {"latitude": "37.4067", "longitude": "-94.7055"},
                            "email": "userb@example.com",
                        },
                    )
                else:
                    self._send_json(403, {"message": "Forbidden"})
                return

            self._send_json(404, {"message": "Vehicle not found"})

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{server.server_port}"
    finally:
        server.shutdown()
        server.server_close()


def _setup_crapi_bola_scan(
    db_session: Session,
    base_url: str,
    *,
    include_collection: bool = True,
    include_second_profile: bool = True,
) -> Scan:
    proj = Project(name=f"BOLA Sibling {uuid.uuid4().hex[:6]}")
    db_session.add(proj)
    db_session.flush()

    target = Target(
        project_id=proj.id,
        name="crAPI Mock",
        base_url=base_url,
        allowed_hosts=["127.0.0.1"],
        authorized_confirmed=True,
    )
    db_session.add(target)
    db_session.flush()

    prof_a = AuthProfile(
        target_id=target.id,
        label="User A",
        type=AuthType.BEARER,
        secret_encrypted=encrypt_secret("token-a"),
        role_hint=RoleHint.USER,
    )
    db_session.add(prof_a)
    if include_second_profile:
        prof_b = AuthProfile(
            target_id=target.id,
            label="User B",
            type=AuthType.BEARER,
            secret_encrypted=encrypt_secret("token-b"),
            role_hint=RoleHint.USER,
        )
        db_session.add(prof_b)

    if include_collection:
        db_session.add(
            Endpoint(
                target_id=target.id,
                method="GET",
                path="/identity/api/v2/vehicle/vehicles",
                requires_auth=True,
                source=EndpointSource.SPEC,
            )
        )
    db_session.add(
        Endpoint(
            target_id=target.id,
            method="GET",
            path="/identity/api/v2/vehicle/{vehicleId}/location",
            requires_auth=True,
            source=EndpointSource.SPEC,
        )
    )
    db_session.flush()

    scan = Scan(target_id=target.id, status=ScanStatus.QUEUED, config={"checks": ["bola"]})
    db_session.add(scan)
    db_session.commit()
    return scan


def test_bola_discovers_sibling_collection_and_detects_vulnerable_subresource(
    db_session: Session,
) -> None:
    for base_url in _start_crapi_style_server("vulnerable"):
        scan = _setup_crapi_bola_scan(db_session, base_url)
        result = run_scan(db_session, scan.id, checks=[BolaCheck()])
        assert result.status == ScanStatus.COMPLETED

        findings = db_session.query(Finding).filter(Finding.scan_id == scan.id).all()
        assert len(findings) == 1
        assert findings[0].check_id == "bola"
        assert "/identity/api/v2/vehicle/{vehicleId}/location" in findings[0].title
        assert len(findings[0].evidence) == 2


def test_bola_passes_when_sibling_subresource_enforces_ownership(
    db_session: Session,
) -> None:
    for base_url in _start_crapi_style_server("secure"):
        scan = _setup_crapi_bola_scan(db_session, base_url)
        result = run_scan(db_session, scan.id, checks=[BolaCheck()])
        assert result.status == ScanStatus.COMPLETED
        assert db_session.query(Finding).filter(Finding.scan_id == scan.id).count() == 0
        cr = db_session.query(CheckResult).filter(CheckResult.scan_id == scan.id).one()
        assert cr.status == CheckResultStatus.PASSED


def test_bola_skips_shared_ids_and_detects_private_car_id(db_session: Session) -> None:
    for base_url in _start_crapi_style_server("multi_ids"):
        scan = _setup_crapi_bola_scan(db_session, base_url)
        run_scan(db_session, scan.id, checks=[BolaCheck()])
        findings = db_session.query(Finding).filter(Finding.scan_id == scan.id).all()
        assert len(findings) == 1
        assert _UUID_A in findings[0].description


@pytest.mark.parametrize(
    "mode,include_collection,include_second_profile,expected_reason_substr",
    [
        ("vulnerable", False, True, "could not discover sample object IDs"),
        ("empty_collection", True, True, "could not discover sample object IDs"),
        ("invalid_uuid", True, True, "did not receive HTTP 2xx"),
        ("vulnerable", True, False, "needs 2 auth profiles"),
    ],
)
def test_bola_edge_cases_skip_gracefully(
    db_session: Session,
    mode: str,
    include_collection: bool,
    include_second_profile: bool,
    expected_reason_substr: str,
) -> None:
    for base_url in _start_crapi_style_server(mode):
        scan = _setup_crapi_bola_scan(
            db_session,
            base_url,
            include_collection=include_collection,
            include_second_profile=include_second_profile,
        )
        run_scan(db_session, scan.id, checks=[BolaCheck()])
        assert db_session.query(Finding).filter(Finding.scan_id == scan.id).count() == 0
        cr = db_session.query(CheckResult).filter(CheckResult.scan_id == scan.id).one()
        assert cr.status == CheckResultStatus.SKIPPED
        assert expected_reason_substr in (cr.skip_reason or "")


def test_bola_respects_scope_lock() -> None:
    with LoggedHttpClient(["127.0.0.1"], max_rps=0) as http:
        ctx = ScanContext(
            scan_id=uuid.uuid4(),
            target=TargetSnapshot(
                id=uuid.uuid4(),
                name="Off-scope",
                base_url="http://offscope.example.test",
                allowed_hosts=["127.0.0.1"],
                authorized_confirmed=True,
            ),
            auth_profiles=[
                DecryptedAuthProfile(
                    id=uuid.uuid4(),
                    label="A",
                    type=AuthType.BEARER,
                    secret="tok-a",
                    role_hint=RoleHint.USER,
                ),
                DecryptedAuthProfile(
                    id=uuid.uuid4(),
                    label="B",
                    type=AuthType.BEARER,
                    secret="tok-b",
                    role_hint=RoleHint.USER,
                ),
            ],
            endpoints=[
                EndpointSnapshot(
                    id=uuid.uuid4(),
                    method="GET",
                    path="/identity/api/v2/vehicle/vehicles",
                    requires_auth=True,
                    params={},
                ),
                EndpointSnapshot(
                    id=uuid.uuid4(),
                    method="GET",
                    path="/identity/api/v2/vehicle/{vehicleId}/location",
                    requires_auth=True,
                    params={},
                ),
            ],
            config={},
            http=http,
        )
        with pytest.raises(ScopeViolationError):
            BolaCheck().run(ctx)
