"""Shared discovery models, path normalization, and unified API wordlist."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from urllib.parse import urlsplit

from engine.parsers.common import ParsedEndpoint, normalize_path

SHARED_API_WORDLIST: tuple[str, ...] = (
    "/v1",
    "/v2",
    "/v3",
    "/api",
    "/api/v1",
    "/api/v2",
    "/api/v3",
    "/admin",
    "/internal",
    "/debug",
    "/swagger.json",
    "/openapi.json",
    "/graphql",
    "/actuator",
    "/actuator/env",
    "/health",
    "/healthz",
    "/status",
    "/metrics",
    "/users",
    "/auth",
    "/login",
    "/docs",
    "/redoc",
    "/.env",
)

_UUID_SEG_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)
_NUMERIC_SEG_RE = re.compile(r"^\d+$")
_OBJECT_ID_SEG_RE = re.compile(r"^[0-9a-fA-F]{24}$")


class DiscoveryAuthorizationError(RuntimeError):
    """Raised when discovery is attempted on an unauthorized target."""


@dataclass(slots=True)
class DiscoveryResult:
    """Normalized output produced by discovery modules."""

    endpoints: list[ParsedEndpoint] = field(default_factory=list)
    endpoint_sources: dict[tuple[str, str], str] = field(default_factory=dict)
    warnings: list[str] = field(default_factory=list)

    def add_endpoint(self, endpoint: ParsedEndpoint, discovery_source: str) -> None:
        key = (endpoint.method.strip().upper(), endpoint.path)
        if key not in self.endpoint_sources:
            self.endpoints.append(endpoint)
            self.endpoint_sources[key] = discovery_source

    def merge(self, other: DiscoveryResult) -> None:
        for ep in other.endpoints:
            key = (ep.method.strip().upper(), ep.path)
            src = other.endpoint_sources.get(key, "well_known")
            self.add_endpoint(ep, src)
        self.warnings.extend(other.warnings)


def join_target_url(base_url: str, path: str) -> str:
    parsed_base = urlsplit(base_url)
    clean_path = path if path.startswith("/") else f"/{path}"
    return f"{parsed_base.scheme}://{parsed_base.netloc}{clean_path}"


def normalize_discovered_path(raw_path: str) -> str:
    """Normalize a discovered path and collapse numeric/UUID/ObjectID segments to ``{id}``."""
    cleaned = normalize_path(raw_path.split("?", 1)[0].split("#", 1)[0])
    parts = [p for p in cleaned.split("/") if p]
    normalized: list[str] = []
    for part in parts:
        if _NUMERIC_SEG_RE.match(part) or _UUID_SEG_RE.match(part) or _OBJECT_ID_SEG_RE.match(part):
            normalized.append("{id}")
        else:
            normalized.append(part)
    return "/" + "/".join(normalized) if normalized else "/"
