"""In-memory mock-server verification for AI-generated fix patches.

IMPORTANT:
    Verification here spins up an isolated in-memory Python HTTP server on
    127.0.0.1 (never touching any real target and never writing files to disk).
    It translates the patch's intent into a handler wrapper on that mock server
    and re-runs the real Marma check plugin to confirm whether a fix matching
    this shape resolves the detected behavior — NOT that the exact diff applies
    cleanly to the real target's source code.
"""

from __future__ import annotations

import json
import re
import threading
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from uuid import uuid4

from app.db.models import AuthType, EndpointSource
from engine.base import Status
from engine.checks.cors import CorsCheck
from engine.checks.security_headers import SecurityHeadersCheck
from engine.context import (
    DecryptedAuthProfile,
    EndpointSnapshot,
    ScanContext,
    TargetSnapshot,
)
from engine.http_client import LoggedHttpClient

_ADDED_LINES_RE = re.compile(r"^\+(?!\+\+)(.*)$", re.MULTILINE)


@dataclass(frozen=True, slots=True)
class VerificationResult:
    status: str  # "passed" | "not_verified" | "verification_not_available_for_this_check_type"
    check_id: str
    detail: str


def _extract_added_code(diff_text: str) -> str:
    added = _ADDED_LINES_RE.findall(diff_text or "")
    return "\n".join(added) if added else (diff_text or "")


def _verify_cors_patch(check_id: str, diff_text: str) -> VerificationResult:
    added = _extract_added_code(diff_text).lower()
    # Patch intent: introduces an explicit origin allowlist or disables wildcard/credentials.
    restricts_origin = any(
        hint in added
        for hint in (
            "allowlist",
            "allowed_origins",
            "origin in",
            "https://",
            "allow_credentials=false",
            "credentials: false",
        )
    ) and ("*" not in added or "allow_credentials=false" in added or "https://" in added)

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: object) -> None:
            return

        def _handle(self) -> None:
            origin = self.headers.get("Origin")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            if restricts_origin:
                if origin == "https://app.example.com":
                    self.send_header("Access-Control-Allow-Origin", origin)
                    self.send_header("Access-Control-Allow-Credentials", "true")
            elif origin:
                self.send_header("Access-Control-Allow-Origin", origin)
                self.send_header("Access-Control-Allow-Credentials", "true")
            body = json.dumps({"ok": True}).encode("utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self) -> None:
            self._handle()

        def do_OPTIONS(self) -> None:
            self._handle()

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(
        target=server.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True
    )
    thread.start()
    try:
        host, port = server.server_address
        base_url = f"http://{host}:{port}"
        with LoggedHttpClient(allowed_hosts=["127.0.0.1"], max_rps=1000.0) as http:
            ctx = ScanContext(
                scan_id=uuid4(),
                target=TargetSnapshot(
                    id=uuid4(),
                    name="CORS Mock Verifier",
                    base_url=base_url,
                    authorized_confirmed=True,
                    allowed_hosts=["127.0.0.1"],
                ),
                auth_profiles=[],
                endpoints=[
                    EndpointSnapshot(
                        id=uuid4(),
                        method="GET",
                        path="/",
                        requires_auth=False,
                        source=EndpointSource.SPEC,
                    )
                ],
                config={},
                http=http,
            )
            results = CorsCheck().run(ctx)
    finally:
        server.shutdown()
        server.server_close()

    findings = [r for r in results if r.status == Status.FINDING]
    if not findings:
        return VerificationResult(
            status="passed",
            check_id=check_id,
            detail="CorsCheck passed against the in-memory mock server with patch logic applied.",
        )
    return VerificationResult(
        status="not_verified",
        check_id=check_id,
        detail="CorsCheck still detected permissive CORS behavior after applying patch logic.",
    )


def _verify_security_headers_patch(check_id: str, diff_text: str) -> VerificationResult:
    added = _extract_added_code(diff_text).lower()
    header_map: dict[str, str] = {}
    if "strict-transport-security" in added:
        header_map["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    if "x-content-type-options" in added:
        header_map["X-Content-Type-Options"] = "nosniff"
    if "content-security-policy" in added:
        header_map["Content-Security-Policy"] = "default-src 'self'; frame-ancestors 'none'"
    if "x-frame-options" in added:
        header_map["X-Frame-Options"] = "DENY"
    if "referrer-policy" in added:
        header_map["Referrer-Policy"] = "strict-origin-when-cross-origin"
    hides_server = any(
        tok in added for tok in ("server", "x-powered-by", "server_tokens off")
    ) and any(op in diff_text.lower() for op in ("- ", "del ", "pop(", "remove", "off", '""'))

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: object) -> None:
            return

        def do_GET(self) -> None:
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            for k, v in header_map.items():
                self.send_header(k, v)
            if not hides_server:
                self.send_header("X-Powered-By", "Express/4.18.0")
            body = json.dumps({"ok": True}).encode("utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(
        target=server.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True
    )
    thread.start()
    try:
        host, port = server.server_address
        base_url = f"http://{host}:{port}"
        with LoggedHttpClient(allowed_hosts=["127.0.0.1"], max_rps=1000.0) as http:
            ctx = ScanContext(
                scan_id=uuid4(),
                target=TargetSnapshot(
                    id=uuid4(),
                    name="Headers Mock Verifier",
                    base_url=base_url,
                    authorized_confirmed=True,
                    allowed_hosts=["127.0.0.1"],
                ),
                auth_profiles=[DecryptedAuthProfile(id=uuid4(), label="anon", type=AuthType.NONE)],
                endpoints=[
                    EndpointSnapshot(
                        id=uuid4(),
                        method="GET",
                        path="/",
                        requires_auth=False,
                        source=EndpointSource.SPEC,
                    )
                ],
                config={},
                http=http,
            )
            results = SecurityHeadersCheck().run(ctx)
    finally:
        server.shutdown()
        server.server_close()

    # Check if the specific sub-check (e.g. security_headers:hsts) or all security_headers passed.
    matching_findings = [
        r
        for r in results
        if r.status == Status.FINDING and (check_id == "security_headers" or r.check_id == check_id)
    ]
    if not matching_findings:
        return VerificationResult(
            status="passed",
            check_id=check_id,
            detail=(
                f"SecurityHeadersCheck ({check_id}) passed against the in-memory mock server "
                "with patch headers applied."
            ),
        )
    return VerificationResult(
        status="not_verified",
        check_id=check_id,
        detail=(
            f"SecurityHeadersCheck ({check_id}) still reported a finding against the mock server."
        ),
    )


def verify_fix_patch(check_id: str, patch_data: dict[str, Any]) -> VerificationResult:
    """Verify a generated fix patch against an isolated in-memory mock server if supported."""
    diff_text = str(patch_data.get("diff") or "")
    if check_id == "cors" or check_id.startswith("cors:"):
        return _verify_cors_patch(check_id, diff_text)
    if check_id == "security_headers" or check_id.startswith("security_headers:"):
        return _verify_security_headers_patch(check_id, diff_text)

    return VerificationResult(
        status="verification_not_available_for_this_check_type",
        check_id=check_id,
        detail=(
            f"No in-memory mock-server verification fixture is registered for '{check_id}'; "
            "marked as AI-generated, unverified."
        ),
    )
