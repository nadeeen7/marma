"""Missing Authentication (OWASP API2:2023) check plugin."""

from __future__ import annotations

from urllib.parse import urlsplit

from engine.base import BaseCheck, CheckResult, Confidence, FindingData, Severity
from engine.context import ScanContext

_INVALID_TOKEN = "marma-invalid-token.invalid.sig"
_PUBLIC_PATH_HINTS = ("/health", "/ping", "/status", "/ready", "/live", "/docs", "/openapi.json")


def _join_url(base_url: str, path: str) -> str:
    parsed_base = urlsplit(base_url)
    base_path = parsed_base.path.rstrip("/")
    clean_path = path if path.startswith("/") else f"/{path}"
    if base_path and (clean_path == base_path or clean_path.startswith(f"{base_path}/")):
        return f"{parsed_base.scheme}://{parsed_base.netloc}{clean_path}"
    return f"{base_url.rstrip('/')}{clean_path}"


def _looks_like_public_health_route(path: str) -> bool:
    lowered = path.lower().rstrip("/") or "/"
    return any(lowered == hint or lowered.endswith(hint) for hint in _PUBLIC_PATH_HINTS)


class AuthMissingCheck(BaseCheck):
    """Calls known endpoints with no credentials and with an invalid token."""

    id = "auth_missing"
    name = "Missing Authentication"
    owasp = "API2:2023"
    description = (
        "Calls known non-public endpoints with no credentials and with an obviously invalid "
        "token; flags endpoints that still return 2xx data."
    )
    intrusive = False
    requires: list[str] = ["endpoints"]

    def run(self, ctx: ScanContext) -> list[CheckResult]:
        targets = [
            ep
            for ep in ctx.endpoints
            if ep.method.upper() == "GET"
            and "{" not in ep.path
            and ep.requires_auth
            and not _looks_like_public_health_route(ep.path)
        ]
        if not targets:
            return [
                CheckResult.skipped(
                    "no non-parameterized GET endpoints marked as requiring auth",
                    check_id=self.id,
                )
            ]

        results: list[CheckResult] = []
        for ep in targets:
            url = _join_url(ctx.target.base_url, ep.path)

            no_auth_resp = ctx.http.get(url, auth_profile=None)
            no_auth_ex = ctx.http.last_exchange

            bad_auth_resp = ctx.http.get(
                url,
                auth_profile=None,
                headers={"Authorization": f"Bearer {_INVALID_TOKEN}"},
            )
            bad_auth_ex = ctx.http.last_exchange

            no_auth_open = 200 <= no_auth_resp.status_code < 300 and bool(no_auth_resp.text.strip())
            bad_auth_open = 200 <= bad_auth_resp.status_code < 300 and bool(
                bad_auth_resp.text.strip()
            )

            if no_auth_open or bad_auth_open:
                evidence = []
                if no_auth_ex is not None:
                    evidence.append(no_auth_ex.to_evidence(note="Request with no credentials"))
                if bad_auth_ex is not None:
                    evidence.append(
                        bad_auth_ex.to_evidence(note="Request with invalid Bearer token")
                    )

                causes: list[str] = []
                if no_auth_open:
                    causes.append(f"no credentials (HTTP {no_auth_resp.status_code})")
                if bad_auth_open:
                    causes.append(f"invalid token (HTTP {bad_auth_resp.status_code})")

                results.append(
                    CheckResult.finding(
                        FindingData(
                            check_id=self.id,
                            title=f"Missing authentication on GET {ep.path}",
                            severity=Severity.HIGH,
                            confidence=Confidence.HIGH,
                            owasp_category=self.owasp,
                            cwe="CWE-306",
                            description=(
                                f"Endpoint GET {ep.path} is marked as requiring auth, yet "
                                "returned data for: " + " and ".join(causes) + "."
                            ),
                            impact="Unauthenticated users can access protected API data.",
                            remediation=(
                                "Enforce authentication middleware on this route and return "
                                "HTTP 401 when credentials are missing or invalid."
                            ),
                            endpoint_id=ep.id,
                            method="GET",
                            path=ep.path,
                            evidence=evidence,
                        ),
                        check_id=self.id,
                        endpoint_id=ep.id,
                    )
                )
            else:
                results.append(CheckResult.passed(check_id=self.id, endpoint_id=ep.id))

        return results
