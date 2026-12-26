"""Active same-origin HTML crawl and heuristic JavaScript API path extraction.

Limitation: JavaScript analysis here uses heuristic regex patterns (matching
``fetch(...)``, ``axios(...)``, ``XMLHttpRequest.open(...)``, and relative API
path string literals) rather than full JavaScript AST parsing. Dynamically
constructed URLs or obfuscated bundles may not be extracted.
"""

from __future__ import annotations

import re
from collections import deque
from urllib.parse import urljoin, urlsplit

import httpx

from app.db.models import EndpointSource
from engine.discovery.common import DiscoveryResult, normalize_discovered_path
from engine.http_client import LoggedHttpClient, RequestCapExceededError, ScopeViolationError
from engine.parsers.common import ParsedEndpoint

DEFAULT_CRAWL_DEPTH = 2
DEFAULT_MAX_PAGES = 25

_IGNORED_SCHEMES = ("mailto:", "javascript:", "tel:", "data:", "blob:")
_STATIC_EXT_RE = re.compile(
    r"\.(?:css|png|jpe?g|gif|svg|ico|woff2?|ttf|eot|map|webp|pdf|zip)$",
    re.IGNORECASE,
)

_HREF_RE = re.compile(r"""<a\b[^>]*\bhref\s*=\s*["']([^"']+)["']""", re.IGNORECASE)
_FORM_ACTION_RE = re.compile(
    r"""<form\b[^>]*\baction\s*=\s*["']([^"']+)["']([^>]*)>""",
    re.IGNORECASE,
)
_FORM_METHOD_RE = re.compile(r"""\bmethod\s*=\s*["']([a-zA-Z]+)["']""", re.IGNORECASE)
_SCRIPT_SRC_RE = re.compile(
    r"""<script\b[^>]*\bsrc\s*=\s*["']([^"']+)["'][^>]*>""",
    re.IGNORECASE,
)
_INLINE_SCRIPT_RE = re.compile(
    r"""<script(?![^>]*\bsrc\s*=)[^>]*>(.*?)</script>""",
    re.IGNORECASE | re.DOTALL,
)

# Heuristic JS patterns (not full AST parsing).
_JS_FETCH_RE = re.compile(r"""\bfetch\s*\(\s*["'`]([^"'`\s]+)["'`]""")
_JS_AXIOS_METHOD_RE = re.compile(
    r"""\baxios\.(get|post|put|patch|delete|head|options)\s*\(\s*["'`]([^"'`\s]+)["'`]""",
    re.IGNORECASE,
)
_JS_XHR_OPEN_RE = re.compile(
    r"""\.open\s*\(\s*["'](GET|POST|PUT|PATCH|DELETE)["']\s*,\s*["'`]([^"'`\s]+)["'`]""",
    re.IGNORECASE,
)
_JS_API_LITERAL_RE = re.compile(
    r"""["'`](/(?:api|v\d+|graphql|auth|users|admin|internal)(?:/[A-Za-z0-9_.\-{}:]+)*)["'`]"""
)


def _is_ignored_href(raw: str) -> bool:
    stripped = raw.strip()
    if not stripped or stripped.startswith("#"):
        return True
    lowered = stripped.lower()
    return lowered.startswith(_IGNORED_SCHEMES)


def _extract_js_endpoints(js_text: str, result: DiscoveryResult) -> None:
    sample = js_text[:256_000]
    for match in _JS_FETCH_RE.finditer(sample):
        _record_js_candidate("GET", match.group(1), result)

    for match in _JS_AXIOS_METHOD_RE.finditer(sample):
        _record_js_candidate(match.group(1).upper(), match.group(2), result)

    for match in _JS_XHR_OPEN_RE.finditer(sample):
        _record_js_candidate(match.group(1).upper(), match.group(2), result)

    for match in _JS_API_LITERAL_RE.finditer(sample):
        _record_js_candidate("GET", match.group(1), result)


def _record_js_candidate(method: str, raw_url: str, result: DiscoveryResult) -> None:
    cleaned = raw_url.strip()
    if not cleaned or _is_ignored_href(cleaned):
        return
    if cleaned.startswith(("http://", "https://")):
        path = urlsplit(cleaned).path or "/"
    elif cleaned.startswith("/"):
        path = cleaned
    else:
        return
    if _STATIC_EXT_RE.search(path):
        return
    norm = normalize_discovered_path(path)
    is_graphql = norm.rstrip("/").endswith("/graphql")
    result.add_endpoint(
        ParsedEndpoint(
            method="POST" if is_graphql else method,
            path=norm,
            summary="Extracted via heuristic JavaScript scan",
            source=EndpointSource.DISCOVERED,
            tags=["discovery:js_analysis"],
            protocol="graphql" if is_graphql else "rest",
        ),
        "js_analysis",
    )


def run_crawl_discovery(
    http: LoggedHttpClient,
    base_url: str,
    *,
    max_depth: int = DEFAULT_CRAWL_DEPTH,
    max_pages: int = DEFAULT_MAX_PAGES,
) -> DiscoveryResult:
    """Crawl HTML pages and same-origin scripts up to ``max_depth`` and ``max_pages``."""
    result = DiscoveryResult()
    visited_urls: set[str] = set()
    visited_scripts: set[str] = set()
    queue: deque[tuple[str, int]] = deque([(base_url, 0)])
    pages_fetched = 0

    while queue and pages_fetched < max_pages:
        current_url, depth = queue.popleft()
        canonical = current_url.split("#", 1)[0]
        if canonical in visited_urls:
            continue
        visited_urls.add(canonical)

        try:
            resp = http.get(canonical)
        except httpx.ConnectError as exc:
            result.warnings.append(
                f"Target unreachable at {base_url}; stopped crawl discovery: {exc}"
            )
            break
        except ScopeViolationError as exc:
            result.warnings.append(f"Crawl blocked off-scope URL {canonical}: {exc}")
            continue
        except RequestCapExceededError as exc:
            result.warnings.append(f"Crawl stopped at request cap: {exc}")
            break
        except Exception as exc:
            result.warnings.append(f"Crawl failed for {canonical}: {exc}")
            continue

        pages_fetched += 1
        content_type = (resp.headers.get("content-type") or "").lower()
        body = resp.text or ""

        if "javascript" in content_type or canonical.endswith(".js"):
            _extract_js_endpoints(body, result)
            continue

        if "html" not in content_type and "<html" not in body.lower():
            continue

        # Record form actions as endpoints.
        for match in _FORM_ACTION_RE.finditer(body):
            action_raw = match.group(1).strip()
            attrs = match.group(2) or ""
            if _is_ignored_href(action_raw):
                continue
            resolved = urljoin(canonical, action_raw)
            parsed_action = urlsplit(resolved)
            method_match = _FORM_METHOD_RE.search(attrs)
            form_method = method_match.group(1).upper() if method_match else "POST"
            result.add_endpoint(
                ParsedEndpoint(
                    method=form_method,
                    path=normalize_discovered_path(parsed_action.path or "/"),
                    summary="Discovered via HTML form action",
                    source=EndpointSource.DISCOVERED,
                    tags=["discovery:crawl"],
                ),
                "crawl",
            )

        # Scan inline <script> blocks heuristically.
        for script_match in _INLINE_SCRIPT_RE.finditer(body):
            _extract_js_endpoints(script_match.group(1), result)

        # Fetch same-origin external scripts (subject to max_pages and scope lock).
        for src_match in _SCRIPT_SRC_RE.finditer(body):
            if pages_fetched >= max_pages:
                break
            raw_src = src_match.group(1).strip()
            if _is_ignored_href(raw_src):
                continue
            resolved_js = urljoin(canonical, raw_src).split("#", 1)[0]
            if resolved_js in visited_scripts:
                continue
            visited_scripts.add(resolved_js)
            try:
                js_resp = http.get(resolved_js)
                pages_fetched += 1
                if 200 <= js_resp.status_code < 300:
                    _extract_js_endpoints(js_resp.text or "", result)
            except ScopeViolationError as exc:
                result.warnings.append(f"Skipped off-scope script {resolved_js}: {exc}")
            except RequestCapExceededError as exc:
                result.warnings.append(f"Crawl stopped at request cap: {exc}")
                return result
            except Exception as exc:
                result.warnings.append(f"Script fetch failed for {resolved_js}: {exc}")

        # Extract <a href> links.
        for href_match in _HREF_RE.finditer(body):
            raw_href = href_match.group(1).strip()
            if _is_ignored_href(raw_href):
                continue
            resolved = urljoin(canonical, raw_href).split("#", 1)[0]
            parsed_link = urlsplit(resolved)
            if parsed_link.scheme not in {"http", "https"}:
                continue
            if _STATIC_EXT_RE.search(parsed_link.path):
                continue

            # Only enqueue if depth < max_depth; off-scope URLs are blocked by LoggedHttpClient.
            if depth < max_depth and resolved not in visited_urls:
                queue.append((resolved, depth + 1))

            # Record path if it came from a same-host link (off-scope links are never recorded).
            base_host = (urlsplit(base_url).hostname or "").lower()
            if parsed_link.hostname and parsed_link.hostname.lower() == base_host:
                norm_path = normalize_discovered_path(parsed_link.path or "/")
                if norm_path != "/":
                    result.add_endpoint(
                        ParsedEndpoint(
                            method="GET",
                            path=norm_path,
                            summary="Discovered via HTML crawl",
                            source=EndpointSource.DISCOVERED,
                            tags=["discovery:crawl"],
                        ),
                        "crawl",
                    )

    return result
