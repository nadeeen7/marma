"""Shadow / Undocumented Endpoints (OWASP API9:2023) check plugin."""

from __future__ import annotations

from urllib.parse import urlsplit

from engine.base import BaseCheck, CheckResult, Confidence, FindingData, Severity
from engine.context import ScanContext
from engine.discovery.common import SHARED_API_WORDLIST


def _join_url(base_url: str, path: str) -> str:
    parsed_base = urlsplit(base_url)
    clean_path = path if path.startswith("/") else f"/{path}"
    return f"{parsed_base.scheme}://{parsed_base.netloc}{clean_path}"


class ShadowEndpointsCheck(BaseCheck):
    """Probes common undocumented/debug paths within scope and compares against known endpoints."""

    id = "shadow_endpoints"
    name = "Shadow & Undocumented Endpoints"
    owasp = "API9:2023"
    description = (
        "Probes a small fixed wordlist (/v1, /v2, /admin, /debug, /swagger.json, /actuator, "
        "/.env, etc.) within allowed_hosts and flags routes not present in the imported spec."
    )
    intrusive = False
    requires: list[str] = []

    def run(self, ctx: ScanContext) -> list[CheckResult]:
        known_paths = {ep.path.rstrip("/") or "/" for ep in ctx.endpoints}
        auth_profile = ctx.auth_profiles[0] if ctx.auth_profiles else None
        results: list[CheckResult] = []

        for probe_path in SHARED_API_WORDLIST:
            if probe_path in known_paths:
                continue

            url = _join_url(ctx.target.base_url, probe_path)
            resp = ctx.http.get(url, auth_profile=auth_profile)
            ex = ctx.http.last_exchange

            if resp.status_code in {200, 201, 204}:
                high_risk = probe_path in {"/.env", "/debug", "/actuator/env", "/admin"}
                results.append(
                    CheckResult.finding(
                        FindingData(
                            check_id=f"{self.id}:{probe_path.strip('/').replace('/', '_')}",
                            title=f"Undocumented endpoint discovered: {probe_path}",
                            severity=Severity.HIGH if high_risk else Severity.MEDIUM,
                            confidence=Confidence.HIGH,
                            owasp_category=self.owasp,
                            cwe="CWE-912",
                            description=(
                                f"Probing {probe_path} returned HTTP {resp.status_code}, but "
                                "this path is not documented in the imported endpoint inventory."
                            ),
                            impact=(
                                "Shadow or debug endpoints often bypass standard authentication, "
                                "monitoring, and security controls."
                            ),
                            remediation=(
                                "Remove unused/debug endpoints in production, restrict access "
                                "to internal routes, and keep API inventory up to date."
                            ),
                            method="GET",
                            path=probe_path,
                            evidence=(
                                [
                                    ex.to_evidence(
                                        note=f"Undocumented route responded {resp.status_code}"
                                    )
                                ]
                                if ex
                                else []
                            ),
                        ),
                        check_id=self.id,
                    )
                )

        if not results:
            return [CheckResult.passed(check_id=self.id)]
        return results
