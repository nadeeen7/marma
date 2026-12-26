from __future__ import annotations

import json
from typing import Any
from urllib.parse import parse_qsl, urlsplit

from app.db.models import EndpointSource
from engine.parsers.common import (
    MAX_PARSE_BYTES,
    SENSITIVE_HEADER_NAMES,
    SENSITIVE_PARAM_NAMES,
    ParsedEndpoint,
    ParsedParam,
    ParserError,
    ParseResult,
    infer_json_schema,
    load_json_or_yaml,
    normalize_observed_path,
)

STATIC_EXTENSIONS = frozenset(
    {
        ".css",
        ".js",
        ".mjs",
        ".cjs",
        ".map",
        ".png",
        ".jpg",
        ".jpeg",
        ".gif",
        ".svg",
        ".ico",
        ".webp",
        ".avif",
        ".bmp",
        ".woff",
        ".woff2",
        ".ttf",
        ".eot",
        ".otf",
        ".mp4",
        ".webm",
        ".mp3",
        ".wav",
        ".pdf",
        ".zip",
        ".gz",
        ".tar",
        ".wasm",
    }
)

STATIC_MIME_PREFIXES = ("image/", "font/", "audio/", "video/", "text/css")
STATIC_MIME_EXACT = frozenset(
    {
        "application/javascript",
        "text/javascript",
        "application/x-javascript",
        "application/font-woff",
        "application/font-woff2",
        "application/wasm",
    }
)

NOISE_METHODS = frozenset({"OPTIONS"})
AUTH_INDICATOR_HEADERS = frozenset(
    {
        "authorization",
        "proxy-authorization",
        "x-api-key",
        "api-key",
        "x-auth-token",
        "x-access-token",
    }
)


def _is_static_or_noise(method: str, path: str, scheme: str, mime_type: str) -> bool:
    if scheme.lower() not in {"http", "https"}:
        return True
    if method.upper() in NOISE_METHODS:
        return True

    lowered_path = path.lower()
    if any(lowered_path.endswith(ext) for ext in STATIC_EXTENSIONS):
        return True

    lowered_mime = mime_type.split(";", 1)[0].strip().lower()
    if lowered_mime in STATIC_MIME_EXACT or lowered_mime.startswith(STATIC_MIME_PREFIXES):
        return True

    return False


def _infer_body_schema(post_data: Any) -> dict[str, Any] | None:
    if not isinstance(post_data, dict):
        return None
    text = post_data.get("text")
    if isinstance(text, str) and text.strip():
        try:
            parsed = json.loads(text)
            return infer_json_schema(parsed)
        except json.JSONDecodeError:
            pass

    params = post_data.get("params")
    if isinstance(params, list) and params:
        props: dict[str, Any] = {}
        for item in params:
            if isinstance(item, dict) and item.get("name"):
                props[str(item["name"])] = {"type": "string"}
        if props:
            return {"type": "object", "properties": props}
    return None


def _infer_response_schema(response: Any) -> dict[str, Any] | None:
    if not isinstance(response, dict):
        return None
    content = response.get("content")
    if not isinstance(content, dict):
        return None
    text = content.get("text")
    if not isinstance(text, str) or not text.strip():
        return None
    mime = str(content.get("mimeType") or "").lower()
    if mime and "json" not in mime:
        return None
    try:
        parsed = json.loads(text)
    except json.JSONDecodeError:
        return None
    return infer_json_schema(parsed)


def parse_har(
    content: str | bytes,
    *,
    max_bytes: int = MAX_PARSE_BYTES,
) -> ParseResult:
    """Parse a HAR 1.2 JSON file into deduplicated, secret-free endpoints."""
    doc = load_json_or_yaml(content, max_bytes=max_bytes, allow_yaml=False)
    if not isinstance(doc, dict):
        raise ParserError("HAR input must be a JSON object.")

    log = doc.get("log")
    if not isinstance(log, dict):
        raise ParserError("Invalid HAR file: missing 'log' object.")

    entries = log.get("entries")
    if not isinstance(entries, list):
        raise ParserError("Invalid HAR file: missing 'log.entries' array.")

    servers: list[str] = []
    warnings: list[str] = []
    by_key: dict[tuple[str, str], ParsedEndpoint] = {}
    stripped_sensitive_count = 0
    skipped_static_count = 0

    for entry in entries:
        if not isinstance(entry, dict):
            continue
        request = entry.get("request")
        response = entry.get("response") or {}
        if not isinstance(request, dict):
            continue

        method = str(request.get("method") or "").strip().upper()
        raw_url = str(request.get("url") or "").strip()
        if not method or not raw_url:
            continue

        parsed_url = urlsplit(raw_url)
        mime_type = ""
        if isinstance(response, dict) and isinstance(response.get("content"), dict):
            mime_type = str(response["content"].get("mimeType") or "")

        if _is_static_or_noise(method, parsed_url.path, parsed_url.scheme, mime_type):
            skipped_static_count += 1
            continue

        server = f"{parsed_url.scheme}://{parsed_url.netloc}" if parsed_url.netloc else ""
        if server and server not in servers:
            servers.append(server)

        normalized_path, replaced_id = normalize_observed_path(parsed_url.path or "/")
        key = (method, normalized_path)

        has_auth = False
        params: list[ParsedParam] = []
        if replaced_id:
            params.append(ParsedParam(name="id", location="path", required=True))

        # Query params: keep parameter names only, drop sensitive values.
        seen_query_names: set[str] = set()
        raw_query_list = request.get("queryString")
        if isinstance(raw_query_list, list) and raw_query_list:
            for item in raw_query_list:
                if not isinstance(item, dict):
                    continue
                q_name = str(item.get("name") or "").strip()
                if not q_name or q_name in seen_query_names:
                    continue
                seen_query_names.add(q_name)
                if q_name.lower() in SENSITIVE_PARAM_NAMES:
                    stripped_sensitive_count += 1
                params.append(ParsedParam(name=q_name, location="query", required=False))
        elif parsed_url.query:
            for q_name, _ in parse_qsl(parsed_url.query, keep_blank_values=True):
                if not q_name or q_name in seen_query_names:
                    continue
                seen_query_names.add(q_name)
                if q_name.lower() in SENSITIVE_PARAM_NAMES:
                    stripped_sensitive_count += 1
                params.append(ParsedParam(name=q_name, location="query", required=False))

        # Headers: completely strip Authorization, Cookie, API keys, and tokens.
        for hdr in request.get("headers") or []:
            if not isinstance(hdr, dict):
                continue
            h_name = str(hdr.get("name") or "").strip()
            if not h_name or h_name.startswith(":"):
                continue
            lowered = h_name.lower()
            if lowered in SENSITIVE_HEADER_NAMES:
                stripped_sensitive_count += 1
                if lowered in AUTH_INDICATOR_HEADERS:
                    has_auth = True
                continue
            if lowered in {"host", "content-length", "user-agent", "accept-encoding", "connection"}:
                continue
            params.append(ParsedParam(name=h_name, location="header", required=False))

        req_schema = _infer_body_schema(request.get("postData"))
        resp_schema = _infer_response_schema(response)

        existing = by_key.get(key)
        if existing is None:
            by_key[key] = ParsedEndpoint(
                method=method,
                path=normalized_path,
                summary=None,
                params=params,
                request_schema=req_schema,
                response_schema=resp_schema,
                requires_auth=has_auth,
                security_schemes=["header"] if has_auth else [],
                source=EndpointSource.HAR,
            )
        else:
            if has_auth:
                existing.requires_auth = True
                if "header" not in existing.security_schemes:
                    existing.security_schemes.append("header")
            if existing.request_schema is None and req_schema is not None:
                existing.request_schema = req_schema
            if existing.response_schema is None and resp_schema is not None:
                existing.response_schema = resp_schema
            existing_param_keys = {(p.name, p.location) for p in existing.params}
            for param in params:
                if (param.name, param.location) not in existing_param_keys:
                    existing.params.append(param)
                    existing_param_keys.add((param.name, param.location))

    if stripped_sensitive_count:
        warnings.append(
            f"Stripped {stripped_sensitive_count} sensitive header/query value(s) from HAR entries."
        )
    if skipped_static_count:
        warnings.append(
            f"Skipped {skipped_static_count} static asset or non-API request(s) from HAR entries."
        )

    return ParseResult(
        endpoints=list(by_key.values()),
        servers=servers,
        security_schemes={},
        warnings=warnings,
        format="har",
    )
