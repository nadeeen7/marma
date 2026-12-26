from __future__ import annotations

from typing import Any

from engine.parsers.common import MAX_PARSE_BYTES, ParserError, ParseResult, load_json_or_yaml
from engine.parsers.har import parse_har
from engine.parsers.openapi import parse_openapi
from engine.parsers.postman import parse_postman


def detect_format(doc: Any, filename_hint: str | None = None) -> str:
    """Detect parser format ('openapi', 'postman', 'har') from parsed structure and filename."""
    if not isinstance(doc, dict):
        raise ParserError("Cannot detect API spec format: root document must be an object.")

    if isinstance(doc.get("openapi"), str) and doc["openapi"].startswith("3."):
        return "openapi"
    if isinstance(doc.get("swagger"), str) and doc["swagger"].startswith("2."):
        return "openapi"

    log = doc.get("log")
    if isinstance(log, dict) and isinstance(log.get("entries"), list):
        return "har"

    info = doc.get("info")
    if isinstance(info, dict) and isinstance(doc.get("item"), list):
        schema_val = str(info.get("schema") or "").lower()
        if "getpostman" in schema_val or "postman" in schema_val or "_postman_id" in info:
            return "postman"
        hint = (filename_hint or "").lower()
        if "postman" in hint:
            return "postman"
        # Fall back to postman when both info dict and item array exist without paths.
        if "paths" not in doc:
            return "postman"

    if isinstance(doc.get("paths"), dict):
        raise ParserError(
            "Document has 'paths' but is missing a supported "
            "'openapi' (3.x) or 'swagger' (2.0) version."
        )

    hint_str = f" (filename: {filename_hint})" if filename_hint else ""
    raise ParserError(
        f"Unrecognized API specification format{hint_str}. "
        "Supported formats: OpenAPI 3.0/3.1 (JSON/YAML), Swagger 2.0, Postman v2.0/v2.1, HAR."
    )


def detect_and_parse(
    content: str | bytes,
    filename_hint: str | None = None,
    *,
    max_bytes: int = MAX_PARSE_BYTES,
) -> ParseResult:
    """Auto-detect the input format and return a normalized ``ParseResult``."""
    hint = (filename_hint or "").lower()
    allow_yaml = not hint.endswith(".har")

    doc = load_json_or_yaml(content, max_bytes=max_bytes, allow_yaml=allow_yaml)
    fmt = detect_format(doc, filename_hint=filename_hint)

    if fmt == "openapi":
        return parse_openapi(content, max_bytes=max_bytes)
    if fmt == "postman":
        return parse_postman(content, max_bytes=max_bytes)
    if fmt == "har":
        return parse_har(content, max_bytes=max_bytes)

    raise ParserError(f"Unsupported format detected: {fmt}")
