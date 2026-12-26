"""GraphQL Depth Limit (OWASP API4:2023) intrusive check plugin."""

from __future__ import annotations

import json
import re
from urllib.parse import urlsplit

from engine.base import BaseCheck, CheckResult, Confidence, FindingData, Severity
from engine.context import EndpointSnapshot, ScanContext

DEFAULT_MAX_DEPTH = 10
_MIN_DEPTH = 5
_MAX_DEPTH = 30
_DEPTH_REJECTION_RE = re.compile(
    r"(depth|too deep|exceeds maximum|complexity|nested|recursion)",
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


def _build_deep_query(depth: int) -> str:
    # Uses standard __schema/__type nesting so it works on any GraphQL schema.
    inner = "name"
    for _ in range(depth - 2):
        inner = f"ofType {{ {inner} }}"
    return f"query MarmaDepthProbe {{ __schema {{ types {{ fields {{ type {{ {inner} }} }} }} }} }}"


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


class GraphQLDepthLimitCheck(BaseCheck):
    """Probes GraphQL endpoints with a deeply nested query to verify depth limits."""

    id = "graphql_depth_limit"
    name = "GraphQL Missing Depth Limit"
    owasp = "API4:2023"
    description = (
        "Sends a deeply nested GraphQL query (default depth 10) and flags endpoints that "
        "resolve it without enforcing a query depth limit."
    )
    intrusive = True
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

        raw_depth = ctx.config.get("graphql_max_depth", DEFAULT_MAX_DEPTH)
        try:
            depth = int(raw_depth)
        except (TypeError, ValueError):
            depth = DEFAULT_MAX_DEPTH
        depth = max(_MIN_DEPTH, min(depth, _MAX_DEPTH))

        query = _build_deep_query(depth)
        auth_profile = ctx.auth_profiles[0] if ctx.auth_profiles else None
        results: list[CheckResult] = []

        for base_path, ep in targets:
            url = _join_graphql_url(ctx.target.base_url, base_path)
            resp = ctx.http.post(url, json={"query": query}, auth_profile=auth_profile)
            exchange = ctx.http.last_exchange

            try:
                body = json.loads(resp.text)
            except ValueError:
                body = None

            rejected_for_depth = bool(_DEPTH_REJECTION_RE.search(resp.text))
            resolved_without_limit = (
                200 <= resp.status_code < 300
                and isinstance(body, dict)
                and body.get("data") is not None
                and not rejected_for_depth
            )

            if resolved_without_limit:
                evidence = (
                    [
                        exchange.to_evidence(
                            note=f"GraphQL query at depth {depth} resolved without depth limit"
                        )
                    ]
                    if exchange is not None
                    else []
                )
                results.append(
                    CheckResult.finding(
                        FindingData(
                            check_id=self.id,
                            title=f"Missing GraphQL query depth limit on {base_path}",
                            severity=Severity.MEDIUM,
                            confidence=Confidence.MEDIUM,
                            owasp_category=self.owasp,
                            cwe="CWE-400",
                            description=(
                                f"GraphQL endpoint {base_path} resolved a nested query of depth "
                                f"{depth} without enforcing a maximum depth limit."
                            ),
                            impact=(
                                "Deeply nested cyclic queries can cause exponential resolver "
                                "fan-out and denial of service."
                            ),
                            remediation=(
                                "Enforce a strict query depth limit (e.g. max depth 5-8) and "
                                "query complexity analysis before execution."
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
