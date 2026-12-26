from __future__ import annotations

import json
import threading
from collections.abc import Generator
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import Engine, func, select, text
from sqlalchemy.orm import Session, sessionmaker

import engine.cli as cli_module
from app.api import settings as settings_api
from app.db.models import (
    AuthProfile,
    AuthType,
    CheckResult,
    CheckResultStatus,
    Confidence,
    Endpoint,
    Evidence,
    Finding,
    FindingStatus,
    HttpLog,
    Project,
    Report,
    ReportFormat,
    Scan,
    ScanStatus,
    Severity,
    Target,
)
from app.db.session import get_db
from app.main import app


class _CliMockHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, format: str, *args: object) -> None:  # noqa: A002
        return

    def do_GET(self) -> None:  # noqa: N802
        body = json.dumps({"ok": True}).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Server", "MarmaCliMock/1.0")
        self.end_headers()
        self.wfile.write(body)


@pytest.fixture()
def api_client(
    migrated_engine: Engine,
    db_session: Session,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> Generator[TestClient, None, None]:
    testing_factory = sessionmaker(autocommit=False, autoflush=False, bind=migrated_engine)

    def _override_get_db() -> Generator[Session, None, None]:
        db = testing_factory()
        try:
            yield db
        finally:
            db.close()

    monkeypatch.setattr(settings_api, "PREFS_PATH", tmp_path / "prefs.json")
    app.dependency_overrides[get_db] = _override_get_db
    try:
        with TestClient(app) as client:
            yield client
    finally:
        app.dependency_overrides.clear()


def test_cli_scan_generates_report_and_refuses_unauthorized_target(
    migrated_engine: Engine,
    db_session: Session,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    testing_factory = sessionmaker(autocommit=False, autoflush=False, bind=migrated_engine)
    monkeypatch.setattr(cli_module, "SessionLocal", testing_factory)

    server = ThreadingHTTPServer(("127.0.0.1", 0), _CliMockHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    try:
        base_url = f"http://127.0.0.1:{port}"
        project = Project(name="CLI Project")
        auth_target = Target(
            project=project,
            name="CLI Auth Target",
            base_url=base_url,
            authorized_confirmed=True,
            allowed_hosts=["127.0.0.1"],
        )
        unauth_target = Target(
            project=project,
            name="CLI Unauth Target",
            base_url=base_url,
            authorized_confirmed=False,
            allowed_hosts=["127.0.0.1"],
        )
        db_session.add_all([project, auth_target, unauth_target])
        db_session.commit()

        # Unauthorized target must be refused with non-zero exit code.
        rc_unauth = cli_module.main(["scan", "--target", str(unauth_target.id), "--checks", "all"])
        assert rc_unauth == 3

        # Authorized target runs dummy check and writes HTML report.
        out_html = tmp_path / "cli-report.html"
        rc_ok = cli_module.main(
            [
                "scan",
                "--target",
                str(auth_target.id),
                "--checks",
                "dummy_server_header",
                "--rps",
                "20",
                "--out",
                str(out_html),
            ]
        )
        assert rc_ok == 0
        assert out_html.is_file()
        assert "Demo: Server header exposed" in out_html.read_text(encoding="utf-8")
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


def test_settings_and_purge_scans_cascade(
    api_client: TestClient,
    db_session: Session,
) -> None:
    # Settings read & update
    r0 = api_client.get("/api/v1/settings")
    assert r0.status_code == 200
    assert r0.json()["theme"] == "dark"

    r1 = api_client.patch(
        "/api/v1/settings",
        json={"default_rate_limit_rps": 12.5, "theme": "light"},
    )
    assert r1.status_code == 200
    assert r1.json() == {"default_rate_limit_rps": 12.5, "theme": "light"}

    # Seed target + scan + finding + evidence
    project = Project(name="Purge Project")
    target = Target(
        project=project,
        name="Purge Target",
        base_url="http://127.0.0.1:8080",
        authorized_confirmed=True,
        allowed_hosts=["127.0.0.1"],
    )
    scan = Scan(target=target, status=ScanStatus.COMPLETED, config={})
    finding = Finding(
        scan=scan,
        check_id="cors",
        title="Purge Finding",
        severity=Severity.MEDIUM,
        confidence=Confidence.HIGH,
        description="desc",
        status=FindingStatus.OPEN,
        fingerprint="fp-purge",
    )
    ev = Evidence(
        finding=finding,
        request_method="GET",
        request_url="http://127.0.0.1:8080/",
        request_headers={},
        response_status=200,
        response_headers={},
    )
    db_session.add_all([project, target, scan, finding, ev])
    db_session.commit()

    # Wrong confirmation name must fail with 400
    r_bad = api_client.post(
        "/api/v1/settings/purge-scans",
        json={"target_id": str(target.id), "confirm_target_name": "Wrong Name"},
    )
    assert r_bad.status_code == 400

    # Exact target name purges scans + cascades findings/evidence while keeping target
    r_ok = api_client.post(
        "/api/v1/settings/purge-scans",
        json={"target_id": str(target.id), "confirm_target_name": "Purge Target"},
    )
    assert r_ok.status_code == 200
    assert r_ok.json()["scans_deleted"] == 1

    db_session.expire_all()
    assert db_session.get(Target, target.id) is not None
    assert db_session.scalars(select(Scan).where(Scan.target_id == target.id)).all() == []
    assert db_session.scalars(select(Finding)).all() == []
    assert db_session.scalars(select(Evidence)).all() == []


def test_cli_reset_workspace_requires_confirm_and_clears_all_data(
    migrated_engine: Engine,
    db_session: Session,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    testing_factory = sessionmaker(autocommit=False, autoflush=False, bind=migrated_engine)
    monkeypatch.setattr(cli_module, "SessionLocal", testing_factory)

    tmp_reports = tmp_path / "reports"
    tmp_reports.mkdir()
    sample_report = tmp_reports / "sample-report.html"
    sample_report.write_text("<html>report</html>", encoding="utf-8")
    monkeypatch.setattr(cli_module, "REPORTS_DIR", tmp_reports)

    # Seed every application table
    project = Project(name="Reset Project")
    target = Target(
        project=project,
        name="Reset Target",
        base_url="http://127.0.0.1:8080",
        authorized_confirmed=True,
        allowed_hosts=["127.0.0.1"],
    )
    auth = AuthProfile(
        target=target,
        label="User A",
        type=AuthType.BEARER,
        secret_encrypted="encrypted-secret",
    )
    endpoint = Endpoint(target=target, method="GET", path="/api/v1/items", source="spec")
    scan = Scan(target=target, status=ScanStatus.COMPLETED, config={})
    check_res = CheckResult(scan=scan, check_id="cors", status=CheckResultStatus.FINDING)
    finding = Finding(
        scan=scan,
        check_id="cors",
        title="CORS Misconfiguration",
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
        description="desc",
        status=FindingStatus.OPEN,
        fingerprint="fp-reset",
    )
    ev = Evidence(
        finding=finding,
        request_method="GET",
        request_url="http://127.0.0.1:8080/api/v1/items",
        request_headers={},
        response_status=200,
        response_headers={},
    )
    log = HttpLog(
        scan=scan,
        request_method="GET",
        request_url="http://127.0.0.1:8080/api/v1/items",
        request_headers={},
        response_status=200,
        response_headers={},
    )
    report = Report(scan=scan, format=ReportFormat.HTML, file_path=str(sample_report))
    db_session.add_all([project, target, auth, endpoint, scan, check_res, finding, ev, log, report])
    db_session.commit()

    # Without --confirm, refuse and preserve data/files
    rc_no_confirm = cli_module.main(["reset-workspace"])
    captured = capsys.readouterr()
    assert rc_no_confirm == 2
    assert "--confirm" in captured.err
    assert "projects" in captured.err
    assert sample_report.exists()
    assert (db_session.scalar(select(func.count()).select_from(Project)) or 0) == 1

    # Release the read transaction lock before TRUNCATE runs on a separate session.
    db_session.commit()

    # With --confirm, truncate all 10 tables and delete report files
    rc_confirm = cli_module.main(["reset-workspace", "--confirm"])
    captured = capsys.readouterr()
    assert rc_confirm == 0
    assert "Workspace reset. 0 projects, 0 targets, 0 scans remaining." in captured.out
    assert not sample_report.exists()

    db_session.expire_all()
    for model in (
        Project,
        Target,
        AuthProfile,
        Endpoint,
        Scan,
        CheckResult,
        Finding,
        Evidence,
        HttpLog,
        Report,
    ):
        assert (db_session.scalar(select(func.count()).select_from(model)) or 0) == 0

    # alembic_version must remain untouched
    alembic_count = db_session.scalar(text("SELECT COUNT(*) FROM alembic_version"))
    assert alembic_count is not None and alembic_count >= 1
