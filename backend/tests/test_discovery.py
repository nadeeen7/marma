from __future__ import annotations

import json
import threading
from collections.abc import Generator
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db.models import Endpoint, EndpointSource, Project, Target
from app.db.session import get_db
from app.main import app
from engine.discovery import DiscoveryAuthorizationError, run_discovery

_OPENAPI_SPEC = {
    "openapi": "3.0.0",
    "info": {"title": "Mock API", "version": "1.0.0"},
    "paths": {
        "/items": {"get": {"summary": "List items", "responses": {"200": {"description": "OK"}}}},
        "/items/{id}": {
            "get": {"summary": "Get item", "responses": {"200": {"description": "OK"}}}
        },
    },
}


class _MockDiscoveryState:
    def __init__(self) -> None:
        self.paths_requested: list[str] = []


def _start_mock_server() -> tuple[ThreadingHTTPServer, str, _MockDiscoveryState]:
    state = _MockDiscoveryState()

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: object) -> None:
            return

        def do_GET(self) -> None:
            state.paths_requested.append(self.path)
            if self.path == "/openapi.json":
                self._send(200, "application/json", json.dumps(_OPENAPI_SPEC))
            elif self.path == "/admin":
                self._send(200, "application/json", json.dumps({"admin": True}))
            elif self.path == "/":
                html = """
                <html>
                  <body>
                    <a href="mailto:sec@example.test">Mail</a>
                    <a href="javascript:void(0)">JS</a>
                    <a href="http://off-scope.example.test/evil">Off-scope</a>
                    <a href="/depth1">Depth 1</a>
                    <form action="/submit-form" method="POST"></form>
                    <script>
                      fetch('/api/v1/profile');
                      axios.post('/api/v1/orders');
                    </script>
                  </body>
                </html>
                """
                self._send(200, "text/html", html)
            elif self.path == "/depth1":
                html = '<a href="/depth2">Depth 2</a>'
                self._send(200, "text/html", html)
            elif self.path == "/depth2":
                html = '<a href="/depth3-too-deep">Depth 3</a>'
                self._send(200, "text/html", html)
            elif self.path == "/depth3-too-deep":
                self._send(200, "text/html", "<p>Too deep</p>")
            else:
                self._send(404, "text/plain", "Not found")

        def _send(self, code: int, ctype: str, body: str) -> None:
            encoded = body.encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(encoded)))
            self.end_headers()
            self.wfile.write(encoded)

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    host, port = server.server_address
    return server, f"http://{host}:{port}", state


@pytest.fixture()
def mock_discovery_server() -> Generator[tuple[str, _MockDiscoveryState], None, None]:
    srv, url, state = _start_mock_server()
    try:
        yield url, state
    finally:
        srv.shutdown()
        srv.server_close()


@pytest.fixture()
def api_client(db_session: Session) -> Generator[TestClient, None, None]:
    def _override_get_db() -> Generator[Session, None, None]:
        yield db_session

    app.dependency_overrides[get_db] = _override_get_db
    try:
        yield TestClient(app)
    finally:
        app.dependency_overrides.clear()


def test_discovery_refuses_unauthorized_target_without_any_requests(
    db_session: Session,
    mock_discovery_server: tuple[str, _MockDiscoveryState],
    api_client: TestClient,
) -> None:
    base_url, state = mock_discovery_server
    project = Project(name="Unauth Discovery", description="test")
    db_session.add(project)
    db_session.flush()
    target = Target(
        project_id=project.id,
        name="Unauth Target",
        base_url=base_url,
        allowed_hosts=["127.0.0.1"],
        authorized_confirmed=False,
    )
    db_session.add(target)
    db_session.commit()

    with pytest.raises(DiscoveryAuthorizationError):
        run_discovery(db_session, target, active=True)

    resp = api_client.post(f"/api/v1/targets/{target.id}/discover", json={"active": False})
    assert resp.status_code == 403
    assert state.paths_requested == []


def test_passive_discovery_auto_parses_openapi_and_skips_active_modules(
    db_session: Session,
    mock_discovery_server: tuple[str, _MockDiscoveryState],
) -> None:
    base_url, state = mock_discovery_server
    project = Project(name="Passive Discovery", description="test")
    db_session.add(project)
    db_session.flush()
    target = Target(
        project_id=project.id,
        name="Authorized Target",
        base_url=base_url,
        allowed_hosts=["127.0.0.1"],
        authorized_confirmed=True,
    )
    db_session.add(target)
    db_session.flush()
    # Pre-existing manual endpoint to verify deduplication.
    db_session.add(
        Endpoint(
            target_id=target.id,
            method="GET",
            path="/items",
            source=EndpointSource.SPEC,
        )
    )
    db_session.commit()

    summary = run_discovery(db_session, target, active=False, max_rps=100.0)
    assert summary.skipped_modules == ["wordlist", "crawl"]
    assert "/admin" not in state.paths_requested
    assert "/depth1" not in state.paths_requested

    # /items was pre-existing so only /items/{id} should be newly created.
    assert summary.endpoints_discovered >= 2
    assert summary.endpoints_created == 1

    all_eps = list(
        db_session.scalars(select(Endpoint).where(Endpoint.target_id == target.id)).all()
    )
    by_path = {ep.path: ep for ep in all_eps}
    assert by_path["/items"].source == EndpointSource.SPEC
    assert by_path["/items/{id}"].source == EndpointSource.DISCOVERED


def test_active_discovery_crawl_depth_scope_lock_and_api_confirmation(
    db_session: Session,
    mock_discovery_server: tuple[str, _MockDiscoveryState],
    api_client: TestClient,
) -> None:
    base_url, state = mock_discovery_server
    project = Project(name="Active Discovery", description="test")
    db_session.add(project)
    db_session.flush()
    target = Target(
        project_id=project.id,
        name="Active Target",
        base_url=base_url,
        allowed_hosts=["127.0.0.1"],
        authorized_confirmed=True,
    )
    db_session.add(target)
    db_session.commit()

    # Active=True without confirm_active=True must return 400.
    bad_resp = api_client.post(
        f"/api/v1/targets/{target.id}/discover",
        json={"active": True, "confirm_active": False},
    )
    assert bad_resp.status_code == 400

    ok_resp = api_client.post(
        f"/api/v1/targets/{target.id}/discover",
        json={"active": True, "confirm_active": True, "max_depth": 1, "max_pages": 20},
    )
    assert ok_resp.status_code == 200
    body = ok_resp.json()
    assert body["active"] is True
    assert body["skipped_modules"] == []

    # Verify depth=1 visited /depth1 and stopped before /depth3-too-deep.
    assert "/depth1" in state.paths_requested
    assert "/depth3-too-deep" not in state.paths_requested
    # Verify off-scope warning was recorded and off-scope path was not saved.
    assert any("off-scope" in w.lower() for w in body["warnings"])

    eps = list(db_session.scalars(select(Endpoint).where(Endpoint.target_id == target.id)).all())
    paths = {ep.path for ep in eps}
    assert "/admin" in paths
    assert "/api/v1/profile" in paths
    assert "/api/v1/orders" in paths
    assert "/submit-form" in paths
    assert "/evil" not in paths
    assert all(ep.source == EndpointSource.DISCOVERED for ep in eps)
