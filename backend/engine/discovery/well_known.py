"""Passive well-known endpoint and OpenAPI/Swagger auto-discovery."""

from __future__ import annotations

import re
from urllib.parse import urlsplit

import httpx
import yaml

from app.db.models import EndpointSource
from engine.discovery.common import DiscoveryResult, join_target_url, normalize_discovered_path
from engine.http_client import LoggedHttpClient, RequestCapExceededError, ScopeViolationError
from engine.parsers.common import ParsedEndpoint, ParserError
from engine.parsers.openapi import parse_openapi

WELL_KNOWN_PATHS: tuple[str, ...] = (
    "/.well-known/",
    "/.well-known/openapi.json",
    "/openapi.json",
    "/swagger.json",
    "/swagger-ui/",
    "/api-docs",
    "/robots.txt",
    "/sitemap.xml",
)

_ROBOTS_PATH_RE = re.compile(r"^(?:Allow|Disallow):\s*(/\S+)", re.IGNORECASE | re.MULTILINE)
_SITEMAP_LOC_RE = re.compile(r"<loc>\s*([^<\s]+)\s*</loc>", re.IGNORECASE)
_STATIC_EXT_RE = re.compile(
    r"\.(?:css|js|png|jpe?g|gif|svg|ico|woff2?|ttf|eot|map|webp)$", re.IGNORECASE
)


def _looks_like_openapi(text: str) -> bool:
    stripped = (text or "").lstrip()
    if not stripped or stripped.startswith("<"):
        return False
    try:
        doc = yaml.safe_load(text)
    except yaml.YAMLError:
        return False
    return (
        isinstance(doc, dict)
        and ("openapi" in doc or "swagger" in doc)
        and isinstance(doc.get("paths"), dict)
    )


def run_well_known_discovery(http: LoggedHttpClient, base_url: str) -> DiscoveryResult:
    """Passively check standard discovery paths and auto-parse exposed OpenAPI/Swagger specs."""
    result = DiscoveryResult()
    base_host = (urlsplit(base_url).hostname or "").lower()

    for wk_path in WELL_KNOWN_PATHS:
        url = join_target_url(base_url, wk_path)
        try:
            resp = http.get(url)
        except httpx.ConnectError as exc:
            result.warnings.append(
                f"Target unreachable at {base_url}; stopped passive discovery: {exc}"
            )
            break
        except (ScopeViolationError, RequestCapExceededError) as exc:
            result.warnings.append(f"Well-known probe stopped for {wk_path}: {exc}")
            continue
        except Exception as exc:
            result.warnings.append(f"Well-known probe failed for {wk_path}: {exc}")
            continue

        if resp.status_code != 200:
            continue

        body_text = resp.text or ""
        if wk_path in {"/openapi.json", "/swagger.json", "/.well-known/openapi.json", "/api-docs"}:
            if _looks_like_openapi(body_text):
                try:
                    parsed = parse_openapi(body_text)
                    for ep in parsed.endpoints:
                        ep.source = EndpointSource.DISCOVERED
                        ep.tags = ["discovery:well_known", *ep.tags]
                        result.add_endpoint(ep, "well_known")
                    continue
                except ParserError as exc:
                    result.warnings.append(f"Found spec at {wk_path} but failed to parse: {exc}")

        if wk_path == "/robots.txt":
            for match in _ROBOTS_PATH_RE.finditer(body_text):
                raw = match.group(1).strip()
                if "*" in raw or _STATIC_EXT_RE.search(raw):
                    continue
                norm = normalize_discovered_path(raw)
                result.add_endpoint(
                    ParsedEndpoint(
                        method="GET",
                        path=norm,
                        summary="Discovered via robots.txt",
                        source=EndpointSource.DISCOVERED,
                        tags=["discovery:well_known"],
                    ),
                    "well_known",
                )
            continue

        if wk_path == "/sitemap.xml":
            for match in _SITEMAP_LOC_RE.finditer(body_text):
                loc = match.group(1).strip()
                parsed_loc = urlsplit(loc)
                if parsed_loc.hostname and parsed_loc.hostname.lower() != base_host:
                    continue
                if _STATIC_EXT_RE.search(parsed_loc.path):
                    continue
                norm = normalize_discovered_path(parsed_loc.path or "/")
                result.add_endpoint(
                    ParsedEndpoint(
                        method="GET",
                        path=norm,
                        summary="Discovered via sitemap.xml",
                        source=EndpointSource.DISCOVERED,
                        tags=["discovery:well_known"],
                    ),
                    "well_known",
                )
            continue

        result.add_endpoint(
            ParsedEndpoint(
                method="GET",
                path=normalize_discovered_path(wk_path),
                summary=f"Well-known endpoint ({wk_path})",
                source=EndpointSource.DISCOVERED,
                tags=["discovery:well_known"],
            ),
            "well_known",
        )

    return result
