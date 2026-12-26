from __future__ import annotations

from typing import Any

from app.db.models import EndpointSource
from engine.parsers.common import (
    MAX_PARSE_BYTES,
    MAX_REF_DEPTH,
    REDACTED_PLACEHOLDER,
    SENSITIVE_HEADER_NAMES,
    ParsedEndpoint,
    ParsedParam,
    ParserError,
    ParseResult,
    load_json_or_yaml,
    looks_like_secret,
    normalize_path,
)

HTTP_METHODS = frozenset({"get", "post", "put", "patch", "delete", "options", "head", "trace"})
SUCCESS_STATUS_ORDER = ("200", "201", "202", "203", "204", "2XX", "2xx", "default")


def _lookup_json_pointer(root: dict[str, Any], ref: str) -> Any | None:
    if not ref.startswith("#/"):
        return None
    current: Any = root
    for token in ref[2:].split("/"):
        unescaped = token.replace("~1", "/").replace("~0", "~")
        if isinstance(current, dict) and unescaped in current:
            current = current[unescaped]
        elif isinstance(current, list) and unescaped.isdigit():
            idx = int(unescaped)
            if 0 <= idx < len(current):
                current = current[idx]
            else:
                return None
        else:
            return None
    return current


class _RefResolver:
    """Resolve local ``#/`` JSON pointers with cycle detection and depth limits."""

    def __init__(
        self,
        doc: dict[str, Any],
        warnings: list[str],
        *,
        max_depth: int = MAX_REF_DEPTH,
    ) -> None:
        self._doc = doc
        self._warnings = warnings
        self._max_depth = max_depth
        self._warned: set[str] = set()

    def _warn_once(self, message: str) -> None:
        if message not in self._warned:
            self._warned.add(message)
            self._warnings.append(message)

    def resolve(
        self,
        node: Any,
        *,
        _stack: frozenset[str] = frozenset(),
        _depth: int = 0,
    ) -> Any:
        if _depth > self._max_depth:
            self._warn_once(f"$ref resolution depth limit ({self._max_depth}) reached.")
            return {"$truncated": True}

        if isinstance(node, list):
            return [self.resolve(item, _stack=_stack, _depth=_depth + 1) for item in node]

        if not isinstance(node, dict):
            return node

        ref = node.get("$ref")
        if isinstance(ref, str):
            if not ref.startswith("#/"):
                # Remote or external refs are strictly forbidden.
                self._warn_once(f"Skipped external/unsupported $ref '{ref}'.")
                return {"$external_ref": ref}
            if ref in _stack:
                self._warn_once(f"Circular $ref detected: '{ref}'.")
                return {"$circular_ref": ref}
            target = _lookup_json_pointer(self._doc, ref)
            if target is None:
                self._warn_once(f"Unresolved local $ref: '{ref}'.")
                return {"$unresolved_ref": ref}
            resolved_target = self.resolve(
                target,
                _stack=_stack | {ref},
                _depth=_depth + 1,
            )
            # Preserve sibling keywords if present alongside $ref (OpenAPI 3.1).
            siblings = {
                k: self.resolve(v, _stack=_stack, _depth=_depth + 1)
                for k, v in node.items()
                if k != "$ref"
            }
            if siblings and isinstance(resolved_target, dict):
                merged = dict(resolved_target)
                merged.update(siblings)
                return merged
            return resolved_target

        return {k: self.resolve(v, _stack=_stack, _depth=_depth + 1) for k, v in node.items()}


def _extract_servers(doc: dict[str, Any], is_swagger2: bool) -> list[str]:
    servers: list[str] = []
    if is_swagger2:
        host = str(doc.get("host") or "").strip()
        base_path = str(doc.get("basePath") or "").strip()
        schemes = doc.get("schemes")
        scheme = "https"
        if isinstance(schemes, list) and schemes:
            scheme = str(schemes[0]).strip().lower() or "https"
        if host:
            bp = base_path if base_path.startswith("/") or not base_path else f"/{base_path}"
            servers.append(f"{scheme}://{host}{bp.rstrip('/')}")
        elif base_path:
            servers.append(base_path)
        return servers

    raw_servers = doc.get("servers")
    if isinstance(raw_servers, list):
        for entry in raw_servers:
            if isinstance(entry, dict) and entry.get("url"):
                servers.append(str(entry["url"]).strip())
    return servers


def _evaluate_security(
    global_security: Any,
    operation: dict[str, Any],
) -> tuple[bool, list[str]]:
    if "security" in operation:
        active = operation.get("security")
    else:
        active = global_security

    if not isinstance(active, list) or len(active) == 0:
        return False, []

    schemes: list[str] = []
    has_optional_anonymous = False
    for requirement in active:
        if not isinstance(requirement, dict):
            continue
        if len(requirement) == 0:
            has_optional_anonymous = True
            continue
        for scheme_name in requirement:
            name = str(scheme_name)
            if name not in schemes:
                schemes.append(name)

    if not schemes:
        return False, []
    return not has_optional_anonymous, schemes


def _convert_param(raw_param: dict[str, Any]) -> ParsedParam | None:
    name = str(raw_param.get("name") or "").strip()
    location = str(raw_param.get("in") or "").strip().lower()
    if not name or not location:
        return None
    if location == "formdata":
        location = "body"
    if location not in {"query", "path", "header", "body", "cookie"}:
        return None

    schema = raw_param.get("schema")
    if not isinstance(schema, dict):
        inferred: dict[str, Any] = {}
        for key in ("type", "format", "enum", "items", "default"):
            if key in raw_param:
                inferred[key] = raw_param[key]
        schema = inferred or None

    example = raw_param.get("example")
    if (
        location == "header"
        and name.lower() in SENSITIVE_HEADER_NAMES
        and looks_like_secret(example)
    ):
        example = REDACTED_PLACEHOLDER

    return ParsedParam(
        name=name,
        location="header" if location == "cookie" else location,
        required=bool(raw_param.get("required", location == "path")),
        schema=schema,
        description=str(raw_param["description"]) if raw_param.get("description") else None,
        example=example,
    )


def _merge_parameters(
    path_params: Any,
    op_params: Any,
    resolver: _RefResolver,
) -> tuple[list[ParsedParam], dict[str, Any] | None]:
    merged: dict[tuple[str, str], dict[str, Any]] = {}
    swagger_body_schema: dict[str, Any] | None = None

    for source in (path_params, op_params):
        if not isinstance(source, list):
            continue
        for item in source:
            resolved = resolver.resolve(item)
            if not isinstance(resolved, dict):
                continue
            name = str(resolved.get("name") or "").strip()
            location = str(resolved.get("in") or "").strip().lower()
            if not name or not location:
                continue
            merged[(name, location)] = resolved

    parsed_params: list[ParsedParam] = []
    for (_, location), raw in merged.items():
        if location == "body":
            schema = raw.get("schema")
            if isinstance(schema, dict):
                swagger_body_schema = schema
            continue
        param = _convert_param(raw)
        if param is not None:
            parsed_params.append(param)

    return parsed_params, swagger_body_schema


def _extract_openapi3_request_schema(
    operation: dict[str, Any],
    resolver: _RefResolver,
) -> dict[str, Any] | None:
    req_body = operation.get("requestBody")
    if req_body is None:
        return None
    resolved_body = resolver.resolve(req_body)
    if not isinstance(resolved_body, dict):
        return None
    content = resolved_body.get("content")
    if not isinstance(content, dict) or not content:
        return None

    media = content.get("application/json")
    if not isinstance(media, dict):
        # Fallback to first available content type.
        media = next((v for v in content.values() if isinstance(v, dict)), None)
    if not isinstance(media, dict):
        return None
    schema = media.get("schema")
    return schema if isinstance(schema, dict) else None


def _extract_response_schema(
    operation: dict[str, Any],
    resolver: _RefResolver,
    is_swagger2: bool,
) -> dict[str, Any] | None:
    responses = operation.get("responses")
    if not isinstance(responses, dict) or not responses:
        return None

    chosen: Any = None
    for code in SUCCESS_STATUS_ORDER:
        if code in responses:
            chosen = responses[code]
            break
    if chosen is None:
        return None

    resolved_resp = resolver.resolve(chosen)
    if not isinstance(resolved_resp, dict):
        return None

    if is_swagger2:
        schema = resolved_resp.get("schema")
        return schema if isinstance(schema, dict) else None

    content = resolved_resp.get("content")
    if not isinstance(content, dict) or not content:
        return None
    media = content.get("application/json") or next(
        (v for v in content.values() if isinstance(v, dict)), None
    )
    if not isinstance(media, dict):
        return None
    schema = media.get("schema")
    return schema if isinstance(schema, dict) else None


def parse_openapi(
    content: str | bytes,
    *,
    max_bytes: int = MAX_PARSE_BYTES,
) -> ParseResult:
    """Parse an OpenAPI 3.0/3.1 or Swagger 2.0 specification (JSON or YAML)."""
    doc = load_json_or_yaml(content, max_bytes=max_bytes, allow_yaml=True)
    if not isinstance(doc, dict):
        raise ParserError("OpenAPI/Swagger document must be a JSON/YAML object.")

    openapi_ver = doc.get("openapi")
    swagger_ver = doc.get("swagger")

    is_swagger2 = False
    spec_format = ""
    if isinstance(openapi_ver, str) and openapi_ver.startswith("3."):
        spec_format = f"openapi-{openapi_ver}"
    elif isinstance(swagger_ver, str) and swagger_ver.startswith("2."):
        is_swagger2 = True
        spec_format = f"swagger-{swagger_ver}"
    else:
        raise ParserError(
            "Unsupported or missing specification version. "
            "Expected OpenAPI 3.x ('openapi') or Swagger 2.0 ('swagger')."
        )

    paths = doc.get("paths")
    if not isinstance(paths, dict):
        raise ParserError("OpenAPI/Swagger document is missing a valid 'paths' object.")

    warnings: list[str] = []
    resolver = _RefResolver(doc, warnings)
    servers = _extract_servers(doc, is_swagger2)

    raw_schemes = (
        doc.get("securityDefinitions")
        if is_swagger2
        else (doc.get("components") or {}).get("securitySchemes")
        if isinstance(doc.get("components"), dict)
        else {}
    )
    security_schemes = resolver.resolve(raw_schemes) if isinstance(raw_schemes, dict) else {}

    global_security = doc.get("security")
    endpoints: list[ParsedEndpoint] = []

    for raw_path, raw_path_item in paths.items():
        if not isinstance(raw_path, str):
            continue
        path_item = resolver.resolve(raw_path_item)
        if not isinstance(path_item, dict):
            continue
        path_params = path_item.get("parameters")
        normalized_path = normalize_path(raw_path)

        for key, raw_op in path_item.items():
            if not isinstance(key, str) or key.lower() not in HTTP_METHODS:
                continue
            if not isinstance(raw_op, dict):
                continue

            params, swagger_body_schema = _merge_parameters(
                path_params,
                raw_op.get("parameters"),
                resolver,
            )
            request_schema = (
                swagger_body_schema
                if is_swagger2
                else _extract_openapi3_request_schema(raw_op, resolver)
            )
            response_schema = _extract_response_schema(raw_op, resolver, is_swagger2)
            requires_auth, op_schemes = _evaluate_security(global_security, raw_op)

            summary_raw = raw_op.get("summary") or raw_op.get("operationId")
            tags_raw = raw_op.get("tags")
            tags = [str(t) for t in tags_raw] if isinstance(tags_raw, list) else []

            endpoints.append(
                ParsedEndpoint(
                    method=key.upper(),
                    path=normalized_path,
                    summary=str(summary_raw) if summary_raw else None,
                    params=params,
                    request_schema=request_schema,
                    response_schema=response_schema,
                    requires_auth=requires_auth,
                    security_schemes=op_schemes,
                    source=EndpointSource.SPEC,
                    tags=tags,
                    deprecated=bool(raw_op.get("deprecated", False)),
                )
            )

    return ParseResult(
        endpoints=endpoints,
        servers=servers,
        security_schemes=security_schemes if isinstance(security_schemes, dict) else {},
        warnings=warnings,
        format=spec_format,
    )
