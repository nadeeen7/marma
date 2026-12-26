"""GraphQL Batching DoS (OWASP API4:2023) intrusive check plugin."""

from __future__ import annotations

import json
from urllib.parse import urlsplit

from engine.base import BaseCheck, CheckResult, Confidence, FindingData, Severity
from engine.context import EndpointSnapshot, ScanContext

DEFAULT_BATCH_SIZE = 50
_MIN_BATCH_SIZE = 10
_MAX_BATCH_SIZE = 200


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


class GraphQLBatchingDosCheck(BaseCheck):
    """Tests whether GraphQL endpoints accept unbounded batched query arrays."""

    id = "graphql_batching_dos"
    name = "GraphQL Query Batching DoS"
    owasp = "API4:2023"
    description = (
        "Sends a batched JSON array of GraphQL queries in a single HTTP request to check "
        "whether excessive batch sizes are rejected or throttled."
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

        raw_size = ctx.config.get("graphql_batch_size", DEFAULT_BATCH_SIZE)
        try:
            batch_size = int(raw_size)
        except (TypeError, ValueError):
            batch_size = DEFAULT_BATCH_SIZE
        batch_size = max(_MIN_BATCH_SIZE, min(batch_size, _MAX_BATCH_SIZE))

        auth_profile = ctx.auth_profiles[0] if ctx.auth_profiles else None
        payload = [{"query": "{ __typename }"} for _ in range(batch_size)]
        results: list[CheckResult] = []

        for base_path, ep in targets:
            url = _join_graphql_url(ctx.target.base_url, base_path)
            resp = ctx.http.post(url, json=payload, auth_profile=auth_profile)
            exchange = ctx.http.last_exchange

            try:
                body = json.loads(resp.text)
            except ValueError:
                body = None

            unbounded_batch = (
                200 <= resp.status_code < 300 and isinstance(body, list) and len(body) >= batch_size
            )

            if unbounded_batch:
                evidence = (
                    [
                        exchange.to_evidence(
                            note=f"Server processed {len(body)} batched queries in one request"
                        )
                    ]
                    if exchange is not None
                    else []
                )
                results.append(
                    CheckResult.finding(
                        FindingData(
                            check_id=self.id,
                            title=f"Unbounded GraphQL query batching on {base_path}",
                            severity=Severity.MEDIUM,
                            confidence=Confidence.HIGH,
                            owasp_category=self.owasp,
                            cwe="CWE-770",
                            description=(
                                f"GraphQL endpoint {base_path} processed a batch of "
                                f"{batch_size} queries in a single request without rejection "
                                "or throttling."
                            ),
                            impact=(
                                "Attackers can bypass HTTP-level rate limits and amplify CPU/DB "
                                "load by packing hundreds of operations into one request."
                            ),
                            remediation=(
                                "Disable query batching or enforce a strict maximum batch size "
                                "(<= 5-10 operations) and per-operation cost limits."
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
