"""HTTP Methods Misconfiguration (OWASP API8:2023) check plugin."""

from __future__ import annotations

from urllib.parse import urlsplit

from engine.base import BaseCheck, CheckResult, Confidence, FindingData, Severity
from engine.context import ScanContext

_UNEXPECTED_METHODS = ("PUT", "DELETE", "TRACE")


def _join_url(base_url: str, path: str) -> str:
    parsed_base = urlsplit(base_url)
    base_path = parsed_base.path.rstrip("/")
    clean_path = path if path.startswith("/") else f"/{path}"
    if base_path and (clean_path == base_path or clean_path.startswith(f"{base_path}/")):
        return f"{parsed_base.scheme}://{parsed_base.netloc}{clean_path}"
    return f"{base_url.rstrip('/')}{clean_path}"


class HttpMethodsCheck(BaseCheck):
    """Checks read-only endpoints for unexpectedly allowed HTTP methods."""

    id = "http_methods"
    name = "Unexpected HTTP Methods"
    owasp = "API8:2023"
    description = (
        "Sends OPTIONS and tests PUT/DELETE/TRACE on read-only GET endpoints to detect "
        "overly permissive HTTP method handling."
    )
    intrusive = False
    requires: list[str] = ["endpoints"]

    def run(self, ctx: ScanContext) -> list[CheckResult]:
        # Only test endpoints where only GET is documented (read-only).
        methods_by_path: dict[str, set[str]] = {}
        get_endpoints = []
        for ep in ctx.endpoints:
            methods_by_path.setdefault(ep.path, set()).add(ep.method.upper())
            if ep.method.upper() == "GET" and "{" not in ep.path:
                get_endpoints.append(ep)

        read_only = [
            ep
            for ep in get_endpoints
            if methods_by_path.get(ep.path, set()).issubset({"GET", "HEAD", "OPTIONS"})
        ]
        if not read_only:
            return [
                CheckResult.skipped(
                    "no non-parameterized read-only GET endpoints found",
                    check_id=self.id,
                )
            ]

        auth_profile = ctx.auth_profiles[0] if ctx.auth_profiles else None
        results: list[CheckResult] = []

        for ep in read_only:
            url = _join_url(ctx.target.base_url, ep.path)
            accepted: list[str] = []
            evidence = []

            opt_resp = ctx.http.options(url, auth_profile=auth_profile)
            allow_hdr = opt_resp.headers.get("allow", "")
            advertised = {m.strip().upper() for m in allow_hdr.split(",") if m.strip()}

            for method in _UNEXPECTED_METHODS:
                resp = ctx.http.request(method, url, auth_profile=auth_profile)
                ex = ctx.http.last_exchange
                # 405/501/403/401/404 are expected rejections.
                if 200 <= resp.status_code < 300:
                    accepted.append(f"{method} (HTTP {resp.status_code})")
                    if ex is not None:
                        evidence.append(
                            ex.to_evidence(note=f"Unexpected {method} accepted on read-only route")
                        )
                elif method in advertised and method == "TRACE":
                    accepted.append("TRACE (advertised in Allow)")
                    if ex is not None:
                        evidence.append(ex.to_evidence(note="TRACE advertised in Allow header"))

            if accepted:
                results.append(
                    CheckResult.finding(
                        FindingData(
                            check_id=self.id,
                            title=f"Unexpected HTTP method(s) accepted on {ep.path}",
                            severity=Severity.MEDIUM,
                            confidence=Confidence.HIGH,
                            owasp_category=self.owasp,
                            cwe="CWE-749",
                            description=(
                                f"Read-only endpoint {ep.path} accepted unexpected method(s): "
                                + ", ".join(accepted)
                                + "."
                            ),
                            impact=(
                                "Unintended write or diagnostic methods (like TRACE) expand the "
                                "attack surface and may enable cross-site tracing or mutations."
                            ),
                            remediation=(
                                "Explicitly allow only required HTTP methods per route and "
                                "return HTTP 405 Method Not Allowed for all others."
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
