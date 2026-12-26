"""Safe Non-Destructive Injection Probes (OWASP API8:2023) intrusive check plugin."""

from __future__ import annotations

import re
from urllib.parse import urlsplit

from engine.base import BaseCheck, CheckResult, Confidence, FindingData, Severity
from engine.context import ScanContext

_DB_ERROR_PATTERNS = re.compile(
    r"(sqlite3\.operationalerror|sqlite error|syntax error at or near|"
    r"you have an error in your sql syntax|mysql_fetch|pg_query|"
    r"postgresql.*error|psycopg\.errors|ora-\d{5}|sqlstate\[|"
    r"unclosed quotation mark|microsoft ole db provider for sql|"
    r"mongoerror|cast to objectid failed)",
    re.IGNORECASE,
)


def _join_url(base_url: str, path: str) -> str:
    parsed_base = urlsplit(base_url)
    base_path = parsed_base.path.rstrip("/")
    clean_path = path if path.startswith("/") else f"/{path}"
    if base_path and (clean_path == base_path or clean_path.startswith(f"{base_path}/")):
        return f"{parsed_base.scheme}://{parsed_base.netloc}{clean_path}"
    return f"{base_url.rstrip('/')}{clean_path}"


def _extract_query_param(params: object) -> str:
    if isinstance(params, list):
        for item in params:
            if isinstance(item, dict) and item.get("location") == "query" and item.get("name"):
                return str(item["name"])
    return "q"


class InjectionCheck(BaseCheck):
    """Non-destructive error-based and boolean-based SQLi/NoSQLi probes."""

    id = "injection"
    name = "SQL / NoSQL Injection (Safe Probes)"
    owasp = "API8:2023"
    description = (
        "Sends safe, non-destructive error-based and boolean-difference probes for SQLi "
        "and NoSQLi in query/body parameters. Never sends DROP/DELETE/destructive payloads."
    )
    intrusive = True
    requires: list[str] = ["endpoints"]

    def run(self, ctx: ScanContext) -> list[CheckResult]:
        targets = [ep for ep in ctx.endpoints if "{" not in ep.path]
        if not targets:
            return [
                CheckResult.skipped(
                    "no non-parameterized endpoints available for injection probes",
                    check_id=self.id,
                )
            ]

        auth_profile = ctx.auth_profiles[0] if ctx.auth_profiles else None
        results: list[CheckResult] = []

        for ep in targets:
            method = ep.method.upper()
            url = _join_url(ctx.target.base_url, ep.path)
            found = False

            if method == "GET":
                param_name = _extract_query_param(ep.params)
                base_resp = ctx.http.get(
                    url, auth_profile=auth_profile, params={param_name: "test"}
                )
                err_resp = ctx.http.get(
                    url, auth_profile=auth_profile, params={param_name: "test'"}
                )
                err_ex = ctx.http.last_exchange

                db_match = _DB_ERROR_PATTERNS.search(err_resp.text)
                if db_match and not _DB_ERROR_PATTERNS.search(base_resp.text):
                    found = True
                    results.append(
                        CheckResult.finding(
                            FindingData(
                                check_id=self.id,
                                title=f"Error-based SQL/NoSQL injection indicator on GET {ep.path}",
                                severity=Severity.CRITICAL,
                                confidence=Confidence.HIGH,
                                owasp_category=self.owasp,
                                cwe="CWE-89",
                                description=(
                                    f"Query parameter '{param_name}' on GET {ep.path} triggered a "
                                    f"database error pattern ('{db_match.group(0)}') when probed "
                                    "with a single quote."
                                ),
                                impact=(
                                    "Attackers may read or manipulate backend database records."
                                ),
                                remediation=(
                                    "Use parameterized queries / prepared statements and validate "
                                    "all user input strictly."
                                ),
                                endpoint_id=ep.id,
                                method="GET",
                                path=ep.path,
                                evidence=(
                                    [err_ex.to_evidence(note="Error-based quote probe")]
                                    if err_ex
                                    else []
                                ),
                            ),
                            check_id=self.id,
                            endpoint_id=ep.id,
                        )
                    )
                    continue

                # Non-destructive boolean comparison probe.
                true_resp = ctx.http.get(
                    url, auth_profile=auth_profile, params={param_name: "test' OR '1'='1"}
                )
                true_ex = ctx.http.last_exchange
                false_resp = ctx.http.get(
                    url, auth_profile=auth_profile, params={param_name: "test' AND '1'='2"}
                )
                false_ex = ctx.http.last_exchange

                if (
                    true_resp.status_code == 200
                    and false_resp.status_code == 200
                    and true_resp.text != false_resp.text
                    and len(true_resp.text) > len(false_resp.text) + 10
                    and len(base_resp.text) < len(true_resp.text)
                ):
                    found = True
                    evidence = []
                    if true_ex is not None:
                        evidence.append(true_ex.to_evidence(note="Boolean TRUE probe"))
                    if false_ex is not None:
                        evidence.append(false_ex.to_evidence(note="Boolean FALSE probe"))
                    results.append(
                        CheckResult.finding(
                            FindingData(
                                check_id=f"{self.id}:boolean",
                                title=(f"Boolean-based SQL injection indicator on GET {ep.path}"),
                                severity=Severity.HIGH,
                                confidence=Confidence.MEDIUM,
                                owasp_category=self.owasp,
                                cwe="CWE-89",
                                description=(
                                    f"Query parameter '{param_name}' on GET {ep.path} produced "
                                    "significantly larger output for a tautology probe than for "
                                    "a contradiction probe."
                                ),
                                impact="Database queries may be altered via unsanitized input.",
                                remediation="Use parameterized queries for all query filters.",
                                endpoint_id=ep.id,
                                method="GET",
                                path=ep.path,
                                evidence=evidence,
                            ),
                            check_id=f"{self.id}:boolean",
                            endpoint_id=ep.id,
                        )
                    )

            elif method in {"POST", "PUT", "PATCH"}:
                # Safe NoSQL operator probe.
                nosql_resp = ctx.http.request(
                    method,
                    url,
                    auth_profile=auth_profile,
                    json={"username": {"$ne": None}, "password": {"$ne": None}},
                )
                nosql_ex = ctx.http.last_exchange
                db_match = _DB_ERROR_PATTERNS.search(nosql_resp.text)
                if db_match:
                    found = True
                    results.append(
                        CheckResult.finding(
                            FindingData(
                                check_id=f"{self.id}:nosql",
                                title=f"Injection error indicator on {method} {ep.path}",
                                severity=Severity.HIGH,
                                confidence=Confidence.MEDIUM,
                                owasp_category=self.owasp,
                                cwe="CWE-943",
                                description=(
                                    f"Sending a safe NoSQL operator object to {method} {ep.path} "
                                    f"returned database error pattern '{db_match.group(0)}'."
                                ),
                                impact="Backend query parsing may be vulnerable to injection.",
                                remediation="Enforce strict scalar types on request body fields.",
                                endpoint_id=ep.id,
                                method=method,
                                path=ep.path,
                                evidence=(
                                    [nosql_ex.to_evidence(note="NoSQL operator probe")]
                                    if nosql_ex
                                    else []
                                ),
                            ),
                            check_id=f"{self.id}:nosql",
                            endpoint_id=ep.id,
                        )
                    )

            if not found:
                results.append(CheckResult.passed(check_id=self.id, endpoint_id=ep.id))

        return results
