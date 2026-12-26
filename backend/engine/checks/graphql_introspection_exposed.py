"""GraphQL Introspection Exposed (OWASP API8:2023) check plugin."""

from __future__ import annotations

import json
import re
from urllib.parse import urlsplit

from engine.base import BaseCheck, CheckResult, Confidence, FindingData, Severity
from engine.context import EndpointSnapshot, ScanContext
from engine.parsers.graphql_introspection import INTROSPECTION_QUERY

_NON_PROD_HINT_RE = re.compile(
    r"(?:^|[-._/:])(dev|staging|stage|sandbox)(?:$|[-._/:])",
    re.IGNORECASE,
)


def _join_graphql_url(base_url: str, path: str) -> str:
    clean_path = path.split("#", 1)[0] or "/graphql"
    parsed_base = urlsplit(base_url)
    base_path = parsed_base.path.rstrip("/")
    if not clean_path.startswith("/"):
        clean_path = f"/{clean_path}"
    if base_path and (clean_path == base_path or clean_path.startswith(f"{base_path}/")):
        return f"{parsed_base.scheme}://{parsed_base.netloc}{clean_path}"
    return f"{base_url.rstrip('/')}{clean_path}"


def _unique_graphql_targets(ctx: ScanContext) -> list[tuple[str, EndpointSnapshot]]:
    seen: set[str] = set()
    targets: list[tuple[str, EndpointSnapshot]] = []
    for ep in ctx.endpoints:
        if ep.protocol != "graphql":
            continue
        base_path = ep.path.split("#", 1)[0] or "/graphql"
        if base_path not in seen:
            seen.add(base_path)
            targets.append((base_path, ep))
    return targets


class GraphQLIntrospectionExposedCheck(BaseCheck):
    """Detects enabled GraphQL introspection on production-style targets."""

    id = "graphql_introspection_exposed"
    name = "GraphQL Introspection Exposed"
    owasp = "API8:2023"
    description = (
        "Probes GraphQL endpoints with an introspection query and flags enabled "
        "introspection on production-style targets."
    )
    intrusive = False
    requires: list[str] = ["endpoints"]

    def run(self, ctx: ScanContext) -> list[CheckResult]:
        targets = _unique_graphql_targets(ctx)
        if not targets:
            return [
                CheckResult.skipped(
                    "no GraphQL endpoints found (protocol == 'graphql')",
                    check_id=self.id,
                )
            ]

        auth_profile = ctx.auth_profiles[0] if ctx.auth_profiles else None
        is_non_prod = bool(
            _NON_PROD_HINT_RE.search(ctx.target.base_url)
            or _NON_PROD_HINT_RE.search(ctx.target.name)
        )
        results: list[CheckResult] = []

        for base_path, ep in targets:
            url = _join_graphql_url(ctx.target.base_url, base_path)
            resp = ctx.http.post(
                url,
                json={"query": INTROSPECTION_QUERY},
                auth_profile=auth_profile,
            )
            exchange = ctx.http.last_exchange

            try:
                payload = json.loads(resp.text)
            except ValueError:
                payload = None

            introspection_enabled = (
                200 <= resp.status_code < 300
                and isinstance(payload, dict)
                and isinstance(payload.get("data"), dict)
                and isinstance(payload["data"].get("__schema"), dict)
            )

            if introspection_enabled and not is_non_prod:
                evidence = (
                    [exchange.to_evidence(note="GraphQL introspection returned __schema")]
                    if exchange is not None
                    else []
                )
                results.append(
                    CheckResult.finding(
                        FindingData(
                            check_id=self.id,
                            title=f"GraphQL introspection enabled on {base_path}",
                            severity=Severity.LOW,
                            confidence=Confidence.HIGH,
                            owasp_category=self.owasp,
                            cwe="CWE-200",
                            description=(
                                f"GraphQL endpoint {base_path} returned the full __schema "
                                "introspection payload on a production-style target."
                            ),
                            impact=(
                                "Attackers can enumerate all queries, mutations, types, and "
                                "deprecated fields to map the API attack surface."
                            ),
                            remediation=(
                                "Disable GraphQL introspection in production environments or "
                                "restrict it to authenticated developer roles."
                            ),
                            endpoint_id=ep.id,
                            method="POST",
                            path=base_path,
                            evidence=evidence,
                        ),
                        check_id=self.id,
                        endpoint_id=ep.id,
                    )
                )
            else:
                results.append(CheckResult.passed(check_id=self.id, endpoint_id=ep.id))

        return results
