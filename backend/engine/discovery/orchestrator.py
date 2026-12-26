"""Discovery orchestrator coordinating passive and active discovery modules."""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field
from urllib.parse import urlsplit

from sqlalchemy.orm import Session

from app.db.models import Endpoint, Target
from engine.discovery.common import DiscoveryAuthorizationError, DiscoveryResult
from engine.discovery.crawl import DEFAULT_CRAWL_DEPTH, DEFAULT_MAX_PAGES, run_crawl_discovery
from engine.discovery.well_known import run_well_known_discovery
from engine.discovery.wordlist import run_wordlist_discovery
from engine.http_client import LoggedHttpClient
from engine.parsers.common import ParseResult, save_parsed_endpoints


@dataclass(slots=True)
class DiscoveryRunSummary:
    """Summary returned by ``run_discovery``."""

    active: bool
    endpoints_discovered: int
    endpoints_created: int
    sources: dict[str, int] = field(default_factory=dict)
    skipped_modules: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    created_endpoints: list[Endpoint] = field(default_factory=list)


def run_discovery(
    db: Session,
    target: Target,
    *,
    active: bool = False,
    max_depth: int = DEFAULT_CRAWL_DEPTH,
    max_pages: int = DEFAULT_MAX_PAGES,
    max_rps: float = 20.0,
) -> DiscoveryRunSummary:
    """Run passive (and optionally active) endpoint discovery for an authorized target."""
    if not target.authorized_confirmed:
        raise DiscoveryAuthorizationError(
            f"Target '{target.name}' ({target.id}) is not authorized for discovery "
            "(authorized_confirmed is False)."
        )

    allowed_hosts = list(target.allowed_hosts or [])
    if not allowed_hosts:
        parsed_host = urlsplit(target.base_url).hostname
        if parsed_host:
            allowed_hosts = [parsed_host]

    combined = DiscoveryResult()
    skipped_modules: list[str] = []

    with LoggedHttpClient(
        allowed_hosts=allowed_hosts,
        max_rps=max_rps,
        timeout=3.0,
        retries=0,
        max_requests=max(40, max_pages * 3),
    ) as http:
        combined.merge(run_well_known_discovery(http, target.base_url))

        if active:
            combined.merge(run_wordlist_discovery(http, target.base_url))
            combined.merge(
                run_crawl_discovery(
                    http,
                    target.base_url,
                    max_depth=max_depth,
                    max_pages=max_pages,
                )
            )
        else:
            skipped_modules.extend(["wordlist", "crawl"])

    parse_result = ParseResult(
        endpoints=combined.endpoints,
        warnings=combined.warnings,
        format="discovery",
    )
    created = save_parsed_endpoints(db, target.id, parse_result)
    source_counts = dict(Counter(combined.endpoint_sources.values()))

    return DiscoveryRunSummary(
        active=active,
        endpoints_discovered=len(combined.endpoints),
        endpoints_created=len(created),
        sources=source_counts,
        skipped_modules=skipped_modules,
        warnings=combined.warnings,
        created_endpoints=created,
    )
