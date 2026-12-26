from __future__ import annotations

import json
import threading
from collections.abc import Generator
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db.models import Endpoint, Finding, Project, Scan, ScanStatus, Target
from engine.parsers.common import save_parsed_endpoints
from engine.parsers.graphql_introspection import introspect_graphql
from engine.runner import run_scan

_MOCK_SCHEMA = {
    "__schema": {
        "queryType": {"name": "Query"},
        "mutationType": {"name": "Mutation"},
        "subscriptionType": None,
        "types": [
            {
                "kind": "OBJECT",
                "name": "Query",
                "fields": [
                    {
                        "name": "pastes",
                        "description": "List pastes",
                        "isDeprecated": False,
                        "args": [
                            {
                                "name": "limit",
                                "description": None,
                                "type": {"kind": "SCALAR", "name": "Int", "ofType": None},
                            }
                        ],
                        "type": {
                            "kind": "LIST",
                            "name": None,
                            "ofType": {"kind": "OBJECT", "name": "Paste", "ofType": None},
                        },
                    }
                ],
            },
            {
                "kind": "OBJECT",
                "name": "Mutation",
                "fields": [
                    {
                        "name": "createPaste",
                        "description": "Create paste",
                        "isDeprecated": False,
                        "args": [],
                        "type": {"kind": "OBJECT", "name": "Paste", "ofType": None},
                    }
                ],
            },
        ],
    }
}


def _start_mock_graphql(*, vulnerable: bool) -> tuple[ThreadingHTTPServer, str]:
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: object) -> None:
            return

        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length") or 0)
            raw = self.rfile.read(length).decode("utf-8", errors="replace")
            try:
                body = json.loads(raw)
            except ValueError:
                self._send_json(400, {"errors": [{"message": "Invalid JSON"}]})
                return

            if isinstance(body, list):
                if vulnerable:
                    self._send_json(200, [{"data": {"__typename": "Query"}} for _ in body])
                else:
                    self._send_json(400, {"errors": [{"message": "Batching is disabled"}]})
                return

            query = str(body.get("query") or "")
            if "__schema" in query and "MarmaDepthProbe" not in query:
                if vulnerable:
                    self._send_json(200, {"data": _MOCK_SCHEMA})
                else:
                    self._send_json(403, {"errors": [{"message": "Introspection is disabled"}]})
                return

            if "MarmaDepthProbe" in query:
                if vulnerable:
                    self._send_json(200, {"data": {"__schema": {"types": []}}})
                else:
                    self._send_json(
                        400, {"errors": [{"message": "Query depth exceeds maximum allowed"}]}
                    )
                return

            if any(typo in query for typo in ("paste", "quey", "__typenam", "usr")):
                if vulnerable:
                    self._send_json(
                        400,
                        {
                            "errors": [
                                {
                                    "message": (
                                        'Cannot query field "quey" on type "Query". '
                                        'Did you mean "pastes"?'
                                    )
                                }
                            ]
                        },
                    )
                else:
                    self._send_json(400, {"errors": [{"message": "Invalid query field"}]})
                return

            self._send_json(200, {"data": {"__typename": "Query"}})

        def _send_json(self, code: int, payload: object) -> None:
            encoded = json.dumps(payload).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(encoded)))
            self.end_headers()
            self.wfile.write(encoded)

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    host, port = server.server_address
    return server, f"http://{host}:{port}"


@pytest.fixture()
def vuln_graphql_url() -> Generator[str, None, None]:
    srv, url = _start_mock_graphql(vulnerable=True)
    try:
        yield url
    finally:
        srv.shutdown()
        srv.server_close()


@pytest.fixture()
def secure_graphql_url() -> Generator[str, None, None]:
    srv, url = _start_mock_graphql(vulnerable=False)
    try:
        yield url
    finally:
        srv.shutdown()
        srv.server_close()


def test_graphql_introspection_parser_and_save(
    db_session: Session, vuln_graphql_url: str, secure_graphql_url: str
) -> None:
    parsed_vuln = introspect_graphql(f"{vuln_graphql_url}/graphql", allowed_hosts=["127.0.0.1"])
    assert parsed_vuln.format == "graphql"
    assert len(parsed_vuln.endpoints) == 2
    assert all(ep.protocol == "graphql" for ep in parsed_vuln.endpoints)
    assert {ep.path for ep in parsed_vuln.endpoints} == {
        "/graphql#query.pastes",
        "/graphql#mutation.createPaste",
    }

    parsed_disabled = introspect_graphql(
        f"{secure_graphql_url}/graphql", allowed_hosts=["127.0.0.1"]
    )
    assert len(parsed_disabled.endpoints) == 1
    assert parsed_disabled.endpoints[0].protocol == "graphql"
    assert parsed_disabled.warnings

    project = Project(name="GraphQL Project", description="graphql tests")
    db_session.add(project)
    db_session.flush()
    target = Target(
        project_id=project.id,
        name="GraphQL Target",
        base_url=vuln_graphql_url,
        allowed_hosts=["127.0.0.1"],
        authorized_confirmed=True,
    )
    db_session.add(target)
    db_session.commit()

    created = save_parsed_endpoints(db_session, target.id, parsed_vuln)
    assert len(created) == 2
    assert all(ep.protocol == "graphql" for ep in created)


def test_graphql_checks_vulnerable_and_secure(
    db_session: Session, vuln_graphql_url: str, secure_graphql_url: str
) -> None:
    project = Project(name="GraphQL Checks", description="checks")
    db_session.add(project)
    db_session.flush()

    vuln_target = Target(
        project_id=project.id,
        name="Acme Prod GraphQL",
        base_url=vuln_graphql_url,
        allowed_hosts=["127.0.0.1"],
        authorized_confirmed=True,
    )
    secure_target = Target(
        project_id=project.id,
        name="Acme Prod Secure GraphQL",
        base_url=secure_graphql_url,
        allowed_hosts=["127.0.0.1"],
        authorized_confirmed=True,
    )
    db_session.add_all([vuln_target, secure_target])
    db_session.flush()

    db_session.add_all(
        [
            Endpoint(
                target_id=vuln_target.id,
                method="POST",
                path="/graphql#query.pastes",
                request_schema={"protocol": "graphql", "field": "pastes"},
                protocol="graphql",
            ),
            Endpoint(
                target_id=secure_target.id,
                method="POST",
                path="/graphql",
                request_schema={"protocol": "graphql"},
                protocol="graphql",
            ),
        ]
    )
    db_session.commit()

    gql_checks = [
        "graphql_introspection_exposed",
        "graphql_batching_dos",
        "graphql_field_suggestion_leak",
        "graphql_depth_limit",
    ]

    vuln_scan = Scan(
        target_id=vuln_target.id,
        status=ScanStatus.QUEUED,
        config={"checks": gql_checks, "include_intrusive": True, "rate_limit_rps": 50.0},
    )
    secure_scan = Scan(
        target_id=secure_target.id,
        status=ScanStatus.QUEUED,
        config={"checks": gql_checks, "include_intrusive": True, "rate_limit_rps": 50.0},
    )
    db_session.add_all([vuln_scan, secure_scan])
    db_session.commit()

    run_scan(db_session, vuln_scan.id)
    run_scan(db_session, secure_scan.id)

    vuln_findings = list(
        db_session.scalars(select(Finding).where(Finding.scan_id == vuln_scan.id)).all()
    )
    secure_findings = list(
        db_session.scalars(select(Finding).where(Finding.scan_id == secure_scan.id)).all()
    )

    assert {f.check_id for f in vuln_findings} == set(gql_checks)
    assert secure_findings == []
