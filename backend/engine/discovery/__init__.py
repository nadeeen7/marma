"""Automatic API discovery package (passive well-known + active wordlist/crawl)."""

from engine.discovery.common import (
    SHARED_API_WORDLIST,
    DiscoveryAuthorizationError,
    DiscoveryResult,
)
from engine.discovery.orchestrator import DiscoveryRunSummary, run_discovery

__all__ = [
    "DiscoveryAuthorizationError",
    "DiscoveryResult",
    "DiscoveryRunSummary",
    "SHARED_API_WORDLIST",
    "run_discovery",
]
