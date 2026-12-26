"""DEMO check used in Phase 2A to verify the engine pipeline end to end.

This is NOT a real vulnerability scanner check — it only checks whether the
target base URL returns a ``Server`` HTTP response header.
"""

from __future__ import annotations

from urllib.parse import urlsplit

from engine.base import BaseCheck, CheckResult, Confidence, FindingData, Severity
from engine.context import ScanContext


class DummyServerHeaderCheck(BaseCheck):
    """Demo check that flags the presence of a ``Server`` response header."""

    id = "dummy_server_header"
    name = "[DEMO] Server Header Presence"
    owasp = "INFO:DEMO"
    description = (
        "Demo pipeline check only: sends GET to the target base URL and records "
        "a finding with evidence if a Server header is present."
    )
    intrusive = False
    requires: list[str] = []

    def run(self, ctx: ScanContext) -> list[CheckResult]:
        auth_profile = ctx.auth_profiles[0] if ctx.auth_profiles else None
        response = ctx.http.get(ctx.target.base_url, auth_profile=auth_profile)
        exchange = ctx.http.last_exchange

        server_header = response.headers.get("server")
        if not server_header:
            return [CheckResult.passed(check_id=self.id)]

        parsed = urlsplit(ctx.target.base_url)
        normalized_path = parsed.path or "/"

        evidence_list = (
            [exchange.to_evidence(note=f"Demo check observed Server header: {server_header}")]
            if exchange is not None
            else []
        )

        finding = FindingData(
            check_id=self.id,
            title="Demo: Server header exposed",
            severity=Severity.INFO,
            confidence=Confidence.HIGH,
            owasp_category=self.owasp,
            cwe="CWE-200",
            description=(
                f"Demo check observed a Server response header ('{server_header}') "
                f"on {ctx.target.base_url}."
            ),
            impact="Exposing server software details may assist reconnaissance (demo finding).",
            remediation="Consider removing or generalizing the Server response header.",
            method="GET",
            path=normalized_path,
            evidence=evidence_list,
        )
        return [CheckResult.finding(finding, check_id=self.id)]
