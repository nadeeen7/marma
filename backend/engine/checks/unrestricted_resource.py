"""Unrestricted Resource Consumption (OWASP API4:2023) check plugin."""

from __future__ import annotations

import json
from urllib.parse import urlsplit

from engine.base import BaseCheck, CheckResult, Confidence, FindingData, Severity
from engine.context import ScanContext

_HUGE_LIMIT = 100000
_OVERSIZED_PAYLOAD_BYTES = 128 * 1024  # 128 KB


def _join_url(base_url: str, path: str) -> str:
    parsed_base = urlsplit(base_url)
    base_path = parsed_base.path.rstrip("/")
    clean_path = path if path.startswith("/") else f"/{path}"
    if base_path and (clean_path == base_path or clean_path.startswith(f"{base_path}/")):
        return f"{parsed_base.scheme}://{parsed_base.netloc}{clean_path}"
    return f"{base_url.rstrip('/')}{clean_path}"


class UnrestrictedResourceCheck(BaseCheck):
    """Tests pagination caps (limit=100000) and large request payload acceptance."""

    id = "unrestricted_resource"
    name = "Unrestricted Resource Consumption"
    owasp = "API4:2023"
    description = (
        "Tests whether list endpoints accept extreme pagination limits (limit=100000) "
        "and whether POST endpoints accept oversized payloads (128 KB) without rejection."
    )
    intrusive = False
    requires: list[str] = ["endpoints"]

    def run(self, ctx: ScanContext) -> list[CheckResult]:
        get_eps = [ep for ep in ctx.endpoints if ep.method.upper() == "GET" and "{" not in ep.path]
        post_eps = [
            ep for ep in ctx.endpoints if ep.method.upper() == "POST" and "{" not in ep.path
        ]
        if not get_eps and not post_eps:
            return [
                CheckResult.skipped(
                    "no non-parameterized GET or POST endpoints found",
                    check_id=self.id,
                )
            ]

        auth_profile = ctx.auth_profiles[0] if ctx.auth_profiles else None
        results: list[CheckResult] = []

        # 1. Pagination limit probe across non-parameterized GET endpoints (up to 10).
        for ep in get_eps[:10]:
            url = _join_url(ctx.target.base_url, ep.path)
            resp = ctx.http.get(url, auth_profile=auth_profile, params={"limit": _HUGE_LIMIT})
            ex = ctx.http.last_exchange

            accepted_unbounded = False
            if 200 <= resp.status_code < 300:
                try:
                    data = json.loads(resp.text)
                except ValueError:
                    data = None
                if isinstance(data, list) and len(data) >= 100:
                    accepted_unbounded = True
                elif isinstance(data, dict):
                    applied_limit = data.get("limit") or data.get("page_size")
                    items = data.get("items") or data.get("data")
                    if (isinstance(applied_limit, int) and applied_limit >= _HUGE_LIMIT) or (
                        isinstance(items, list) and len(items) >= 100
                    ):
                        accepted_unbounded = True

            if accepted_unbounded:
                results.append(
                    CheckResult.finding(
                        FindingData(
                            check_id=f"{self.id}:pagination",
                            title=f"Unrestricted pagination limit on GET {ep.path}",
                            severity=Severity.MEDIUM,
                            confidence=Confidence.HIGH,
                            owasp_category=self.owasp,
                            cwe="CWE-770",
                            description=(
                                f"GET {ep.path}?limit={_HUGE_LIMIT} returned HTTP "
                                f"{resp.status_code} without capping the requested page size."
                            ),
                            impact=(
                                "Clients can request huge result sets, causing excessive memory, "
                                "CPU, and database load (DoS)."
                            ),
                            remediation=(
                                "Enforce a strict maximum page size server-side (e.g. max 100) "
                                "or return HTTP 400/422 for oversized limits."
                            ),
                            endpoint_id=ep.id,
                            method="GET",
                            path=ep.path,
                            evidence=(
                                [ex.to_evidence(note=f"Pagination probe limit={_HUGE_LIMIT}")]
                                if ex
                                else []
                            ),
                        ),
                        check_id=f"{self.id}:pagination",
                        endpoint_id=ep.id,
                    )
                )
            else:
                results.append(
                    CheckResult.passed(check_id=f"{self.id}:pagination", endpoint_id=ep.id)
                )

        # 2. Oversized payload probe across non-parameterized POST endpoints (up to 10).
        for ep in post_eps[:10]:
            url = _join_url(ctx.target.base_url, ep.path)
            big_payload = {"data": "X" * _OVERSIZED_PAYLOAD_BYTES}
            resp = ctx.http.post(url, auth_profile=auth_profile, json=big_payload)
            ex = ctx.http.last_exchange

            if 200 <= resp.status_code < 300:
                results.append(
                    CheckResult.finding(
                        FindingData(
                            check_id=f"{self.id}:payload_size",
                            title=f"Oversized payload accepted on POST {ep.path}",
                            severity=Severity.LOW,
                            confidence=Confidence.MEDIUM,
                            owasp_category=self.owasp,
                            cwe="CWE-400",
                            description=(
                                f"POST {ep.path} accepted a ~128 KB JSON payload and returned "
                                f"HTTP {resp.status_code} instead of rejecting it (e.g. HTTP 413)."
                            ),
                            impact=(
                                "Missing request-size limits increase exposure to memory "
                                "exhaustion and denial-of-service attacks."
                            ),
                            remediation=(
                                "Configure maximum request body sizes at the gateway and "
                                "application layers (returning HTTP 413)."
                            ),
                            endpoint_id=ep.id,
                            method="POST",
                            path=ep.path,
                            evidence=(
                                [ex.to_evidence(note="Oversized 128 KB JSON payload probe")]
                                if ex
                                else []
                            ),
                        ),
                        check_id=f"{self.id}:payload_size",
                        endpoint_id=ep.id,
                    )
                )
            else:
                results.append(
                    CheckResult.passed(check_id=f"{self.id}:payload_size", endpoint_id=ep.id)
                )

        return results
