from __future__ import annotations

import hashlib
import struct
import zipfile
import zlib
from collections.abc import Generator
from io import BytesIO

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db.models import Endpoint, EndpointSource, Finding, Project, Severity, Target
from app.db.session import get_db
from app.main import app
from engine.discovery.apk import MAX_APK_BYTES, ApkAnalysisError, analyze_apk_bytes


def _build_minimal_dex(strings: list[str]) -> bytes:
    """Build a minimal valid Dalvik DEX 035 binary containing ``strings``."""
    ordered = sorted(set(strings))
    n = len(ordered)
    str_ids_off = 0x70
    str_data_off = str_ids_off + n * 4
    data_buf = bytearray()
    offsets: list[int] = []
    for s in ordered:
        offsets.append(str_data_off + len(data_buf))
        encoded = s.encode("utf-8")
        data_buf.append(len(s))
        data_buf.extend(encoded)
        data_buf.append(0)
    while (str_data_off + len(data_buf)) % 4 != 0:
        data_buf.append(0)
    map_off = str_data_off + len(data_buf)
    map_items = [
        (0x0001, 0, n, str_ids_off),  # TYPE_STRING_ID_ITEM
        (0x2002, 0, n, str_data_off),  # TYPE_STRING_DATA_ITEM
        (0x1000, 0, 1, map_off),  # TYPE_MAP_LIST
    ]
    map_buf = bytearray(struct.pack("<I", len(map_items)))
    for item_type, unused, size, off in map_items:
        map_buf.extend(struct.pack("<HHII", item_type, unused, size, off))
    total_len = map_off + len(map_buf)
    hdr = bytearray(0x70)
    hdr[0:8] = b"dex\n035\x00"
    struct.pack_into("<I", hdr, 0x20, total_len)
    struct.pack_into("<I", hdr, 0x24, 0x70)
    struct.pack_into("<I", hdr, 0x28, 0x12345678)
    struct.pack_into("<I", hdr, 0x34, map_off)
    struct.pack_into("<II", hdr, 0x38, n, str_ids_off)
    struct.pack_into("<II", hdr, 0x68, len(data_buf) + len(map_buf), str_data_off)
    ids_buf = b"".join(struct.pack("<I", o) for o in offsets)
    dex = bytearray(hdr + ids_buf + data_buf + map_buf)
    dex[12:32] = hashlib.sha1(dex[32:]).digest()
    struct.pack_into("<I", dex, 8, zlib.adler32(dex[12:]) & 0xFFFFFFFF)
    return bytes(dex)


def _build_minimal_apk(strings: list[str]) -> bytes:
    """Build a minimal ZIP archive with classes.dex + network_security_config.xml."""
    buf = BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("classes.dex", _build_minimal_dex(strings))
        zf.writestr(
            "res/xml/network_security_config.xml",
            '<network-security-config><base-config cleartextTrafficPermitted="true" />'
            "</network-security-config>",
        )
    return buf.getvalue()


@pytest.fixture()
def api_client(db_session: Session) -> Generator[TestClient, None, None]:
    def _override_get_db() -> Generator[Session, None, None]:
        yield db_session

    app.dependency_overrides[get_db] = _override_get_db
    try:
        yield TestClient(app)
    finally:
        app.dependency_overrides.clear()


def test_apk_static_analysis_extracts_urls_paths_and_secrets(
    db_session: Session, api_client: TestClient
) -> None:
    apk_bytes = _build_minimal_apk(
        [
            "https://mobile-api.example.test/api/v1/orders/12345",
            "/api/v1/profile",
            "AKIAIOSFODNN7EXAMPLE",
        ]
    )

    project = Project(name="Mobile Project", description="apk test")
    db_session.add(project)
    db_session.flush()
    # Intentionally NOT authorized — static APK analysis must still work (zero network calls).
    target = Target(
        project_id=project.id,
        name="Mobile Target",
        base_url="https://mobile-api.example.test",
        allowed_hosts=["mobile-api.example.test"],
        authorized_confirmed=False,
    )
    db_session.add(target)
    db_session.commit()

    resp = api_client.post(
        f"/api/v1/targets/{target.id}/discover/apk",
        files={"file": ("demo.apk", apk_bytes, "application/vnd.android.package-archive")},
    )
    assert resp.status_code == 200
    body = resp.json()
    assert body["cleartext_traffic_permitted"] is True
    assert "https://mobile-api.example.test" in body["candidate_base_urls"]
    paths = {ep["path"] for ep in body["candidate_endpoints"]}
    assert "/api/v1/orders/{id}" in paths
    assert "/api/v1/profile" in paths
    assert all(ep["source"] == "apk_static_analysis" for ep in body["candidate_endpoints"])

    # Hardcoded AWS key flagged as informational secret finding, NOT auto-added as endpoint.
    assert len(body["secret_findings"]) == 1
    assert body["secret_findings"][0]["kind"] == "AWS Access Key ID"
    assert "AKIA" in body["secret_findings"][0]["masked_preview"]

    # Endpoints are NOT auto-saved yet.
    saved_before = list(
        db_session.scalars(select(Endpoint).where(Endpoint.target_id == target.id)).all()
    )
    assert saved_before == []

    # Informational Finding row was persisted on the target.
    stored_findings = list(db_session.scalars(select(Finding)).all())
    assert any(
        f.check_id == "apk_static_analysis" and f.severity == Severity.INFO for f in stored_findings
    )

    # Confirm selected candidate endpoints into real Endpoint rows.
    confirm_resp = api_client.post(
        f"/api/v1/targets/{target.id}/discover/apk/confirm",
        json={"endpoints": [{"method": "GET", "path": "/api/v1/orders/{id}"}]},
    )
    assert confirm_resp.status_code == 200
    assert confirm_resp.json()["endpoints_created"] == 1

    saved_after = list(
        db_session.scalars(select(Endpoint).where(Endpoint.target_id == target.id)).all()
    )
    assert len(saved_after) == 1
    assert saved_after[0].path == "/api/v1/orders/{id}"
    assert saved_after[0].source == EndpointSource.DISCOVERED


def test_apk_rejects_oversized_and_malformed_files(monkeypatch: pytest.MonkeyPatch) -> None:
    with pytest.raises(ApkAnalysisError, match="empty"):
        analyze_apk_bytes(b"")

    with pytest.raises(ApkAnalysisError, match="Failed to parse"):
        analyze_apk_bytes(b"not-a-valid-zip-apk")

    monkeypatch.setattr("engine.discovery.apk.MAX_APK_BYTES", 10)
    assert MAX_APK_BYTES > 10 * 1024 * 1024
    with pytest.raises(ApkAnalysisError, match="exceeds maximum"):
        analyze_apk_bytes(b"0123456789ABCDEF")
