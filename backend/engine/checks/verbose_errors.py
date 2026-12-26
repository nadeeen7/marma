"""Verbose Errors / Debug Leakage (OWASP API8:2023) check plugin."""

from __future__ import annotations

import re
from urllib.parse import urlsplit

from engine.base import BaseCheck, CheckResult, Confidence, FindingData, Severity
from engine.context import ScanContext

_ERROR_LEAK_RE = re.compile(
    r"(traceback \(most recent call last\)|file \"[^\"]+\", line \d+|"
    r"at [A-Za-z0-9_.$]+\([A-Za-z0-9_]+:\d+:\d+\)|"
    r"werkzeug debugger|django debug|fastapi.*traceback|"
    r"sqlite3\.operationalerror|psycopg\.errors|sqlstate\[|"
    r"syntax error at or near|nullpointerexception|"
    r"undefined method|warning: .* on line \d+)",
    re.IGNORECASE,
)


def _join_url(base_url: str, path: str) -> str:
    parsed_base = urlsplit(base_url)
    base_path = parsed_base.path.rstrip("/")
    clean_path = path if path.startswith("/") else f"/{path}"
    if base_path and (clean_path == base_path or clean_path.startswith(f"{base_path}/")):
        return f"{parsed_base.scheme}://{parsed_base.netloc}{clean_path}"
    return f"{base_url.rstrip('/')}{clean_path}"


class VerboseErrorsCheck(BaseCheck):
    """Probes with malformed JSON, wrong types, and oversized values to detect leaks."""

    id = "verbose_errors"
    name = "Verbose Errors & Stack Traces"
    owasp = "API8:2023"
    description = (
        "Sends malformed JSON, wrong parameter types, and oversized values to detect "
        "exposed stack traces, SQL errors, or framework debug pages."
    )
    intrusive = False
    requires: list[str] = ["endpoints"]

    def run(self, ctx: ScanContext) -> list[CheckResult]:
        targets = [ep for ep in ctx.endpoints if "{" not in ep.path]
        if not targets:
            return [
                CheckResult.skipped(
                    "no non-parameterized endpoints found",
                    check_id=self.id,
                )
            ]

        auth_profile = ctx.auth_profiles[0] if ctx.auth_profiles else None
        results: list[CheckResult] = []

        for ep in targets:
            method = ep.method.upper()
            url = _join_url(ctx.target.base_url, ep.path)
            leaked_match = None
            leaked_ex = None
            probe_note = ""

            if method in {"POST", "PUT", "PATCH"}:
                probes = (
                    (
                        "Malformed JSON body",
                        lambda u=url, m=method: ctx.http.request(
                            m,
                            u,
                            auth_profile=auth_profile,
                            headers={"Content-Type": "application/json"},
                            content="{malformed-json",
                        ),
                    ),
                    (
                        "Wrong-type / oversized JSON value",
                        lambda u=url, m=method: ctx.http.request(
                            m,
                            u,
                            auth_profile=auth_profile,
                            json={"id": "A" * 1024, "count": ["wrong-type"]},
                        ),
                    ),
                )
            else:
                probes = (
                    (
                        "Oversized/invalid query parameter",
                        lambda u=url: ctx.http.get(
                            u,
                            auth_profile=auth_profile,
                            params={"id": "not-an-int", "q": "A" * 512},
                        ),
                    ),
                )

            for note, call in probes:
                resp = call()
                match = _ERROR_LEAK_RE.search(resp.text)
                if match:
                    leaked_match = match.group(0)
                    leaked_ex = ctx.http.last_exchange
                    probe_note = note
                    break

            if leaked_match:
                results.append(
                    CheckResult.finding(
                        FindingData(
                            check_id=self.id,
                            title=f"Verbose error/stack trace exposed on {method} {ep.path}",
                            severity=Severity.MEDIUM,
                            confidence=Confidence.HIGH,
                            owasp_category=self.owasp,
                            cwe="CWE-209",
                            description=(
                                f"{probe_note} against {method} {ep.path} returned an internal "
                                f"error indicator: '{leaked_match}'."
                            ),
                            impact=(
                                "Detailed stack traces or database errors reveal internal paths, "
                                "libraries, and query structures to attackers."
                            ),
                            remediation=(
                                "Disable debug mode in production and return generic JSON error "
                                "messages while logging full tracebacks server-side."
                            ),
                            endpoint_id=ep.id,
                            method=method,
                            path=ep.path,
                            evidence=[leaked_ex.to_evidence(note=probe_note)] if leaked_ex else [],
                        ),
                        check_id=self.id,
                        endpoint_id=ep.id,
                    )
                )
            else:
                results.append(CheckResult.passed(check_id=self.id, endpoint_id=ep.id))

        return results
