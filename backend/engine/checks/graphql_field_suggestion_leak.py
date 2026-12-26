"""GraphQL Field Suggestion Leak (OWASP API8:2023) check plugin."""

from __future__ import annotations

import re
from urllib.parse import urlsplit

from engine.base import BaseCheck, CheckResult, Confidence, FindingData, Severity
from engine.context import EndpointSnapshot, ScanContext

_SUGGESTION_RE = re.compile(r"did you mean", re.IGNORECASE)


def _join_graphql_url(base_url: str, path: str) -> str:
    clean_path = path.split("#", 1)[0] or "/graphql"
    parsed_base = urlsplit(base_url)
    base_path = parsed_base.path.rstrip("/")
    if not clean_path.startswith("/"):
        clean_path = f"/{clean_path}"
    if base_path and (clean_path == base_path or clean_path.startswith(f"{base_path}/")):
        return f"{parsed_base.scheme}://{parsed_base.netloc}{clean_path}"
    return f"{base_url.rstrip('/')}{clean_path}"


def _build_typo_probes(ep: EndpointSnapshot) -> list[str]:
    probes: list[str] = []
    if isinstance(ep.request_schema, dict):
        field_name = ep.request_schema.get("field")
        if isinstance(field_name, str) and len(field_name) >= 3:
            probes.append(f"{{ {field_name[:-1]} }}")
    probes.extend(["{ quey }", "{ __typenam }", "{ usr }"])
    return probes


class GraphQLFieldSuggestionLeakCheck(BaseCheck):
    """Detects GraphQL 'Did you mean ...' schema leakage on typo'd fields."""

    id = "graphql_field_suggestion_leak"
    name = "GraphQL Field Suggestion Leak"
    owasp = "API8:2023"
    description = (
        "Sends intentionally misspelled GraphQL field names to detect 'Did you mean' "
        "suggestions that leak schema details even when introspection is disabled."
    )
    intrusive = False
    requires: list[str] = ["endpoints"]

    def run(self, ctx: ScanContext) -> list[CheckResult]:
        graphql_eps = [ep for ep in ctx.endpoints if ep.protocol == "graphql"]
        if not graphql_eps:
            return [
                CheckResult.skipped(
                    "no GraphQL endpoints found (protocol == 'graphql')",
                    check_id=self.id,
                )
            ]

        seen_paths: set[str] = set()
        auth_profile = ctx.auth_profiles[0] if ctx.auth_profiles else None
        results: list[CheckResult] = []

        for ep in graphql_eps:
            base_path = ep.path.split("#", 1)[0] or "/graphql"
            if base_path in seen_paths:
                continue
            seen_paths.add(base_path)

            url = _join_graphql_url(ctx.target.base_url, base_path)
            leaked_ex = None
            leaked_query = ""

            for query in _build_typo_probes(ep):
                resp = ctx.http.post(url, json={"query": query}, auth_profile=auth_profile)
                if _SUGGESTION_RE.search(resp.text):
                    leaked_ex = ctx.http.last_exchange
                    leaked_query = query
                    break

            if leaked_ex is not None:
                results.append(
                    CheckResult.finding(
                        FindingData(
                            check_id=self.id,
                            title=f"GraphQL field suggestion leak on {base_path}",
                            severity=Severity.LOW,
                            confidence=Confidence.HIGH,
                            owasp_category=self.owasp,
                            cwe="CWE-200",
                            description=(
                                f"GraphQL endpoint {base_path} returned 'Did you mean ...' "
                                f"suggestions for typo probe '{leaked_query}', allowing schema "
                                "enumeration even if introspection is disabled."
                            ),
                            impact=(
                                "Attackers can reconstruct hidden query/mutation field names "
                                "using automated dictionary probes."
                            ),
                            remediation=(
                                "Disable GraphQL field suggestions in production validation rules "
                                "and return generic syntax/validation errors."
                            ),
                            endpoint_id=ep.id,
                            method="POST",
                            path=base_path,
                            evidence=[
                                leaked_ex.to_evidence(
                                    note=f"Field suggestion leaked for {leaked_query}"
                                )
                            ],
                        ),
                        check_id=self.id,
                        endpoint_id=ep.id,
                    )
                )
            else:
                results.append(CheckResult.passed(check_id=self.id, endpoint_id=ep.id))

        return results
