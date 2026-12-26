"""Active wordlist-based API path probing."""

from __future__ import annotations

from collections.abc import Sequence

import httpx

from app.db.models import EndpointSource
from engine.discovery.common import (
    SHARED_API_WORDLIST,
    DiscoveryResult,
    join_target_url,
    normalize_discovered_path,
)
from engine.http_client import LoggedHttpClient, RequestCapExceededError, ScopeViolationError
from engine.parsers.common import ParsedEndpoint

_EXISTENCE_STATUS_CODES = frozenset({200, 201, 204, 401, 403, 405})


def run_wordlist_discovery(
    http: LoggedHttpClient,
    base_url: str,
    *,
    wordlist: Sequence[str] = SHARED_API_WORDLIST,
) -> DiscoveryResult:
    """Actively probe common API paths and versioned prefixes within scope."""
    result = DiscoveryResult()

    for raw_path in wordlist:
        url = join_target_url(base_url, raw_path)
        try:
            resp = http.get(url)
        except httpx.ConnectError as exc:
            result.warnings.append(
                f"Target unreachable at {base_url}; stopped wordlist probing: {exc}"
            )
            break
        except RequestCapExceededError as exc:
            result.warnings.append(f"Wordlist probing stopped at request cap: {exc}")
            break
        except ScopeViolationError as exc:
            result.warnings.append(f"Wordlist probe blocked by scope lock: {exc}")
            continue
        except Exception as exc:
            result.warnings.append(f"Wordlist probe failed for {raw_path}: {exc}")
            continue

        if resp.status_code in _EXISTENCE_STATUS_CODES:
            norm = normalize_discovered_path(raw_path)
            is_graphql = norm.rstrip("/").endswith("/graphql")
            result.add_endpoint(
                ParsedEndpoint(
                    method="POST" if is_graphql else "GET",
                    path=norm,
                    summary=f"Discovered via wordlist probe (HTTP {resp.status_code})",
                    requires_auth=resp.status_code in {401, 403},
                    source=EndpointSource.DISCOVERED,
                    tags=["discovery:wordlist"],
                    protocol="graphql" if is_graphql else "rest",
                ),
                "wordlist",
            )

    return result
