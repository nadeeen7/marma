import pytest
from sqlalchemy import Engine, inspect, select, text
from sqlalchemy.engine import make_url
from sqlalchemy.orm import Session

from app.core.security import decrypt_secret, encrypt_secret
from app.db.models import (
    AuthProfile,
    AuthType,
    CheckResult,
    CheckResultStatus,
    Confidence,
    Evidence,
    Finding,
    FindingStatus,
    Project,
    RoleHint,
    Scan,
    ScanStatus,
    Severity,
    SpecSource,
    Target,
)
from app.db.seed import seed_demo_data
from tests.conftest import assert_test_database_name

EXPECTED_TABLES = {
    "projects",
    "targets",
    "auth_profiles",
    "endpoints",
    "scans",
    "check_results",
    "findings",
    "evidence",
    "http_log",
    "reports",
}


def test_safety_check_refuses_non_test_database() -> None:
    unsafe_url = make_url("postgresql+psycopg://user:pass@localhost:5432/marma")
    with pytest.raises(RuntimeError, match="_test"):
        assert_test_database_name(unsafe_url)


def test_migrations_create_expected_tables_and_indexes(migrated_engine: Engine) -> None:
    inspector = inspect(migrated_engine)
    tables = set(inspector.get_table_names())
    assert EXPECTED_TABLES.issubset(tables)

    finding_indexes = {
        idx["name"]: idx["column_names"] for idx in inspector.get_indexes("findings")
    }
    assert finding_indexes["ix_findings_scan_id_severity"] == ["scan_id", "severity"]
    assert finding_indexes["ix_findings_fingerprint"] == ["fingerprint"]

    http_log_indexes = {
        idx["name"]: idx["column_names"] for idx in inspector.get_indexes("http_log")
    }
    assert http_log_indexes["ix_http_log_scan_id"] == ["scan_id"]

    with migrated_engine.connect() as conn:
        current_db = conn.execute(text("SELECT current_database()")).scalar_one()
        assert current_db.endswith("_test")


def test_auth_profile_secret_stored_encrypted(db_session: Session) -> None:
    project = Project(name="Auth Test Project", description="Testing secret encryption")
    db_session.add(project)
    db_session.flush()

    target = Target(
        project_id=project.id,
        name="Example API",
        base_url="http://localhost:9000",
        spec_source=SpecSource.NONE,
        authorized_confirmed=True,
        allowed_hosts=["localhost"],
    )
    db_session.add(target)
    db_session.flush()

    plaintext_token = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.super-secret-token"
    profile = AuthProfile(
        target_id=target.id,
        label="User A",
        type=AuthType.BEARER,
        header_name="Authorization",
        secret_encrypted=encrypt_secret(plaintext_token),
        role_hint=RoleHint.USER,
        extra={"scheme": "Bearer"},
    )
    db_session.add(profile)
    db_session.commit()

    raw_db_value = db_session.execute(
        text("SELECT secret_encrypted FROM auth_profiles WHERE id = :id"),
        {"id": profile.id},
    ).scalar_one()

    assert raw_db_value is not None
    assert raw_db_value != plaintext_token
    assert plaintext_token not in raw_db_value
    assert decrypt_secret(raw_db_value) == plaintext_token


def test_deleting_project_cascades_to_targets(db_session: Session) -> None:
    project = Project(name="Cascade Project")
    target = Target(
        project=project,
        name="Cascade Target",
        base_url="http://localhost:9001",
        allowed_hosts=["localhost"],
    )
    db_session.add(project)
    db_session.commit()

    target_id = target.id
    project_id = project.id
    assert db_session.get(Target, target_id) is not None

    # Execute a DB-level delete to verify ON DELETE CASCADE on the foreign key.
    db_session.expire_all()
    db_session.execute(text("DELETE FROM projects WHERE id = :id"), {"id": project_id})
    db_session.commit()

    assert db_session.get(Project, project_id) is None
    assert db_session.get(Target, target_id) is None


def test_findings_and_evidence_relationship(db_session: Session) -> None:
    project = Project(name="Findings Project")
    target = Target(
        project=project,
        name="Findings Target",
        base_url="http://localhost:9002",
        allowed_hosts=["localhost"],
    )
    scan = Scan(
        target=target,
        status=ScanStatus.RUNNING,
        config={"checks": ["bola"], "intensity": "normal"},
    )
    check_result = CheckResult(
        scan=scan,
        check_id="bola",
        status=CheckResultStatus.FINDING,
        duration_ms=120,
    )
    finding = Finding(
        scan=scan,
        check_result=check_result,
        check_id="bola",
        title="Broken Object Level Authorization on /users/{id}",
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
        owasp_category="API1:2023",
        cwe="CWE-639",
        description="User B accessed User A's profile record.",
        impact="Unauthorized disclosure of user data.",
        remediation="Enforce server-side object ownership checks.",
        status=FindingStatus.OPEN,
        fingerprint="bola:/users/{id}:get:high",
    )
    ev1 = Evidence(
        finding=finding,
        request_method="GET",
        request_url="http://localhost:9002/users/101",
        request_headers={"Authorization": "Bearer [REDACTED]"},
        request_body=None,
        response_status=200,
        response_headers={"Content-Type": "application/json"},
        response_body='{"id": 101, "owner": "user_a"}',
        response_time_ms=45,
        note="User B request returned User A object",
    )
    ev2 = Evidence(
        finding=finding,
        request_method="GET",
        request_url="http://localhost:9002/users/101",
        request_headers={"Authorization": "Bearer [REDACTED]"},
        response_status=200,
        response_headers={"Content-Type": "application/json"},
        response_body='{"id": 101, "owner": "user_a"}',
        response_time_ms=41,
        note="Baseline User A response",
    )
    db_session.add_all([project, ev1, ev2])
    db_session.commit()

    finding_id = finding.id
    db_session.expire_all()

    loaded_finding = db_session.get(Finding, finding_id)
    assert loaded_finding is not None
    assert len(loaded_finding.evidence) == 2
    assert {e.note for e in loaded_finding.evidence} == {
        "User B request returned User A object",
        "Baseline User A response",
    }
    assert all(e.finding_id == finding_id for e in loaded_finding.evidence)

    # Deleting the finding should cascade to its evidence rows.
    db_session.execute(text("DELETE FROM findings WHERE id = :id"), {"id": finding_id})
    db_session.commit()
    remaining = db_session.scalars(select(Evidence).where(Evidence.finding_id == finding_id)).all()
    assert remaining == []


def test_seed_demo_data_is_idempotent(db_session: Session) -> None:
    project_1, target_1, created_1 = seed_demo_data(db_session)
    assert created_1 is True
    assert target_1.project_id == project_1.id
    assert target_1.authorized_confirmed is False

    project_2, target_2, created_2 = seed_demo_data(db_session)
    assert created_2 is False
    assert project_2.id == project_1.id
    assert target_2.id == target_1.id
