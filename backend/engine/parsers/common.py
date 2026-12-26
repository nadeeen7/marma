from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from typing import Any
from uuid import UUID

import yaml
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db.models import Endpoint, EndpointSource

MAX_PARSE_BYTES = 10 * 1024 * 1024  # 10 MB
MAX_NESTING_DEPTH = 64
MAX_REF_DEPTH = 20
REDACTED_PLACEHOLDER = "[REDACTED]"

SENSITIVE_HEADER_NAMES = frozenset(
    {
        "authorization",
        "proxy-authorization",
        "cookie",
        "set-cookie",
        "x-api-key",
        "api-key",
        "x-auth-token",
        "x-access-token",
    }
)

SENSITIVE_PARAM_NAMES = frozenset(
    {
        "api_key",
        "apikey",
        "token",
        "access_token",
        "auth",
        "auth_token",
        "key",
        "secret",
        "password",
        "client_secret",
        "sig",
        "signature",
    }
)

_TEMPLATE_VAR_RE = re.compile(r"^\{\{[^{}]+\}\}$")
_ANGLE_PLACEHOLDER_RE = re.compile(r"^<[^<>]+>$")
_COLON_PARAM_RE = re.compile(r"/:([A-Za-z_][A-Za-z0-9_-]*)")
_ANGLE_PARAM_RE = re.compile(r"/<([A-Za-z_][A-Za-z0-9_-]*)>")
_MULTI_SLASH_RE = re.compile(r"/{2,}")
_UUID_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)
_NUMERIC_ID_RE = re.compile(r"^\d+$")
_OBJECT_ID_RE = re.compile(r"^[0-9a-fA-F]{24}$")
_ID_PARAM_RE = re.compile(r"^(?:id|uuid|guid|.*_id|.*Id|.*ID|userId|accountId|orderId|itemId)$")


class ParserError(ValueError):
    """Raised when parser input is oversized, deeply nested, malformed, or unsupported."""


@dataclass(slots=True)
class ParsedParam:
    """Normalized endpoint parameter."""

    name: str
    location: str  # "query", "path", "header", "body"
    required: bool = False
    schema: dict[str, Any] | None = None
    description: str | None = None
    example: Any = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "location": self.location,
            "required": self.required,
            "schema": self.schema,
            "description": self.description,
            "example": self.example,
        }


@dataclass(slots=True)
class ParsedEndpoint:
    """Normalized endpoint produced by any Marma parser."""

    method: str
    path: str
    summary: str | None = None
    params: list[ParsedParam] = field(default_factory=list)
    request_schema: dict[str, Any] | None = None
    response_schema: dict[str, Any] | None = None
    requires_auth: bool = False
    security_schemes: list[str] = field(default_factory=list)
    source: EndpointSource = EndpointSource.SPEC
    tags: list[str] = field(default_factory=list)
    deprecated: bool = False
    protocol: str = "rest"


@dataclass(slots=True)
class ParseResult:
    """Output returned by every parser."""

    endpoints: list[ParsedEndpoint] = field(default_factory=list)
    servers: list[str] = field(default_factory=list)
    security_schemes: dict[str, Any] = field(default_factory=dict)
    warnings: list[str] = field(default_factory=list)
    format: str = "unknown"


def ensure_size_and_decode(content: str | bytes, *, max_bytes: int = MAX_PARSE_BYTES) -> str:
    """Validate input size against ``max_bytes`` and decode UTF-8 text."""
    if isinstance(content, bytes):
        if len(content) > max_bytes:
            raise ParserError(
                f"Input size ({len(content)} bytes) exceeds maximum allowed ({max_bytes} bytes)."
            )
        try:
            return content.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise ParserError("Input is not valid UTF-8 text.") from exc

    if isinstance(content, str):
        byte_len = len(content.encode("utf-8"))
        if byte_len > max_bytes:
            raise ParserError(
                f"Input size ({byte_len} bytes) exceeds maximum allowed ({max_bytes} bytes)."
            )
        return content

    raise ParserError(f"Unsupported input type: {type(content).__name__}.")


def check_nesting_depth(obj: Any, *, max_depth: int = MAX_NESTING_DEPTH) -> None:
    """Iteratively ensure parsed JSON/YAML data does not exceed ``max_depth``."""
    stack: list[tuple[Any, int]] = [(obj, 0)]
    while stack:
        current, depth = stack.pop()
        if depth > max_depth:
            raise ParserError(f"Input nesting depth exceeds maximum allowed ({max_depth}).")
        if isinstance(current, dict):
            for value in current.values():
                if isinstance(value, (dict, list)):
                    stack.append((value, depth + 1))
        elif isinstance(current, list):
            for item in current:
                if isinstance(item, (dict, list)):
                    stack.append((item, depth + 1))


def load_json_or_yaml(
    content: str | bytes,
    *,
    max_bytes: int = MAX_PARSE_BYTES,
    max_depth: int = MAX_NESTING_DEPTH,
    allow_yaml: bool = True,
) -> Any:
    """Safely parse JSON or YAML (using ``yaml.safe_load`` only) with size and depth limits."""
    text = ensure_size_and_decode(content, max_bytes=max_bytes)
    stripped = text.strip()
    if not stripped:
        raise ParserError("Input content is empty.")

    data: Any
    try:
        data = json.loads(stripped)
    except RecursionError as exc:
        raise ParserError(f"Input nesting depth exceeds maximum allowed ({max_depth}).") from exc
    except json.JSONDecodeError as json_exc:
        if not allow_yaml:
            raise ParserError(f"Malformed JSON: {json_exc.msg}.") from json_exc
        try:
            data = yaml.safe_load(stripped)
        except RecursionError as exc:
            raise ParserError(
                f"Input nesting depth exceeds maximum allowed ({max_depth})."
            ) from exc
        except yaml.YAMLError as yaml_exc:
            raise ParserError(f"Malformed JSON/YAML input: {yaml_exc}") from yaml_exc

    if data is None:
        raise ParserError("Input parsed to an empty document.")

    check_nesting_depth(data, max_depth=max_depth)
    return data


def normalize_path(path: str) -> str:
    """Normalize an API path template (leading slash, ``{param}`` syntax, no trailing slash)."""
    raw = path.strip()
    if not raw:
        return "/"
    raw = raw.split("?", 1)[0].split("#", 1)[0]
    raw = _COLON_PARAM_RE.sub(r"/{\1}", raw)
    raw = _ANGLE_PARAM_RE.sub(r"/{\1}", raw)
    if not raw.startswith("/"):
        raw = f"/{raw}"
    raw = _MULTI_SLASH_RE.sub("/", raw)
    if len(raw) > 1:
        raw = raw.rstrip("/")
    return raw


def normalize_observed_path(path: str) -> tuple[str, bool]:
    """Normalize a concrete observed path, replacing numeric/UUID/ObjectID segments with ``{id}``.

    Returns ``(normalized_path, replaced_any)``.
    """
    base = normalize_path(path)
    if base == "/":
        return base, False

    segments = base.split("/")
    replaced = False
    new_segments: list[str] = []
    for seg in segments:
        if seg and (_NUMERIC_ID_RE.match(seg) or _UUID_RE.match(seg) or _OBJECT_ID_RE.match(seg)):
            new_segments.append("{id}")
            replaced = True
        else:
            new_segments.append(seg)
    return "/".join(new_segments) or "/", replaced


def is_id_like_param(name: str) -> bool:
    """Return True if a parameter name looks like an object identifier."""
    cleaned = name.strip().strip("{}")
    return bool(_ID_PARAM_RE.match(cleaned))


def is_placeholder_value(value: str) -> bool:
    """Return True if ``value`` looks like an empty value or variable placeholder."""
    stripped = value.strip()
    if not stripped:
        return True
    if stripped == REDACTED_PLACEHOLDER:
        return True
    if _TEMPLATE_VAR_RE.match(stripped) or _ANGLE_PLACEHOLDER_RE.match(stripped):
        return True
    return False


def looks_like_secret(value: Any) -> bool:
    """Return True if ``value`` is a non-empty literal that is not a placeholder."""
    if value is None:
        return False
    text = str(value).strip()
    return bool(text) and not is_placeholder_value(text)


def infer_json_schema(value: Any, *, max_depth: int = 8) -> dict[str, Any]:
    """Infer a minimal JSON schema (types only, never values) from a parsed JSON value."""
    if max_depth <= 0:
        return {}
    if isinstance(value, bool):
        return {"type": "boolean"}
    if isinstance(value, int):
        return {"type": "integer"}
    if isinstance(value, float):
        return {"type": "number"}
    if isinstance(value, str):
        return {"type": "string"}
    if value is None:
        return {"type": "null"}
    if isinstance(value, list):
        item_schema = infer_json_schema(value[0], max_depth=max_depth - 1) if value else {}
        return {"type": "array", "items": item_schema}
    if isinstance(value, dict):
        return {
            "type": "object",
            "properties": {
                str(k): infer_json_schema(v, max_depth=max_depth - 1) for k, v in value.items()
            },
        }
    return {}


def save_parsed_endpoints(
    db: Session,
    target_id: UUID,
    parse_result: ParseResult,
) -> list[Endpoint]:
    """Insert ``parse_result.endpoints`` into DB for ``target_id``, deduplicated by method+path.

    Returns the list of newly created ``Endpoint`` rows.
    """
    existing_rows = db.execute(
        select(Endpoint.method, Endpoint.path).where(Endpoint.target_id == target_id)
    ).all()

    def _norm_ep_path(raw: str) -> str:
        if "#" in raw:
            base_part, frag = raw.split("#", 1)
            return f"{normalize_path(base_part)}#{frag}"
        return normalize_path(raw)

    seen: set[tuple[str, str]] = {
        (method.strip().upper(), _norm_ep_path(path)) for method, path in existing_rows
    }

    created: list[Endpoint] = []
    for ep in parse_result.endpoints:
        method = ep.method.strip().upper()
        path = _norm_ep_path(ep.path) if ep.protocol == "graphql" else normalize_path(ep.path)
        key = (method, path)
        if key in seen:
            continue
        seen.add(key)

        row = Endpoint(
            target_id=target_id,
            method=method,
            path=path,
            summary=ep.summary,
            params=[param.to_dict() for param in ep.params],
            request_schema=ep.request_schema,
            requires_auth=bool(ep.requires_auth),
            source=ep.source,
            is_shadow=False,
            protocol=ep.protocol,
        )
        db.add(row)
        created.append(row)

    if created:
        db.commit()
        for row in created:
            db.refresh(row)

    return created
