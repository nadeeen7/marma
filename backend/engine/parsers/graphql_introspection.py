"""GraphQL introspection parser.

Converts a GraphQL ``__schema`` introspection payload (or live endpoint URL)
into normalized ``ParsedEndpoint`` objects tagged with ``protocol="graphql"``.
"""

from __future__ import annotations

from typing import Any
from urllib.parse import urlsplit

import httpx

from app.db.models import EndpointSource
from engine.parsers.common import ParsedEndpoint, ParsedParam, ParserError, ParseResult

INTROSPECTION_QUERY = """
query MarmaIntrospectionQuery {
  __schema {
    queryType { name }
    mutationType { name }
    subscriptionType { name }
    types {
      kind
      name
      fields(includeDeprecated: true) {
        name
        description
        isDeprecated
        args {
          name
          description
          type {
            kind
            name
            ofType {
              kind
              name
              ofType {
                kind
                name
              }
            }
          }
        }
        type {
          kind
          name
          ofType {
            kind
            name
            ofType {
              kind
              name
            }
          }
        }
      }
    }
  }
}
""".strip()


def _format_type_ref(type_obj: dict[str, Any] | None) -> str:
    if not isinstance(type_obj, dict):
        return "Unknown"
    kind = type_obj.get("kind")
    name = type_obj.get("name")
    of_type = type_obj.get("ofType")
    if kind == "NON_NULL":
        return f"{_format_type_ref(of_type)}!"
    if kind == "LIST":
        return f"[{_format_type_ref(of_type)}]"
    return str(name or "Unknown")


def parse_graphql_schema(
    schema_data: dict[str, Any],
    endpoint_path: str = "/graphql",
    *,
    requires_auth: bool = False,
    server_url: str | None = None,
) -> ParseResult:
    """Convert a GraphQL ``__schema`` dictionary into a ``ParseResult``."""
    if not isinstance(schema_data, dict):
        raise ParserError("GraphQL schema must be a JSON object.")

    schema = schema_data.get("__schema", schema_data)
    if not isinstance(schema, dict) or not isinstance(schema.get("types"), list):
        raise ParserError("Invalid GraphQL introspection response: missing '__schema.types'.")

    clean_path = endpoint_path.split("#", 1)[0] or "/graphql"
    if not clean_path.startswith("/"):
        clean_path = f"/{clean_path}"

    root_types: list[tuple[str, str]] = []
    for key, op_kind in (
        ("queryType", "query"),
        ("mutationType", "mutation"),
        ("subscriptionType", "subscription"),
    ):
        ref = schema.get(key)
        if isinstance(ref, dict) and isinstance(ref.get("name"), str):
            root_types.append((ref["name"], op_kind))

    types_by_name = {
        t.get("name"): t
        for t in schema["types"]
        if isinstance(t, dict) and isinstance(t.get("name"), str)
    }

    endpoints: list[ParsedEndpoint] = []
    for type_name, op_kind in root_types:
        type_def = types_by_name.get(type_name)
        if not isinstance(type_def, dict):
            continue
        for field_def in type_def.get("fields") or []:
            if not isinstance(field_def, dict):
                continue
            field_name = field_def.get("name")
            if not isinstance(field_name, str) or field_name.startswith("__"):
                continue

            params: list[ParsedParam] = []
            for arg in field_def.get("args") or []:
                if not isinstance(arg, dict) or not isinstance(arg.get("name"), str):
                    continue
                arg_type = _format_type_ref(arg.get("type"))
                params.append(
                    ParsedParam(
                        name=arg["name"],
                        location="body",
                        required=arg_type.endswith("!"),
                        schema={"graphql_type": arg_type},
                        description=arg.get("description"),
                    )
                )

            return_type = _format_type_ref(field_def.get("type"))
            endpoints.append(
                ParsedEndpoint(
                    method="POST",
                    path=f"{clean_path}#{op_kind}.{field_name}",
                    summary=field_def.get("description")
                    or f"GraphQL {op_kind} {field_name} -> {return_type}",
                    params=params,
                    request_schema={
                        "protocol": "graphql",
                        "operation": op_kind,
                        "field": field_name,
                        "return_type": return_type,
                    },
                    requires_auth=requires_auth,
                    source=EndpointSource.SPEC,
                    tags=["graphql", op_kind],
                    deprecated=bool(field_def.get("isDeprecated", False)),
                    protocol="graphql",
                )
            )

    warnings: list[str] = []
    if not endpoints:
        warnings.append("No GraphQL root fields found; registered base GraphQL endpoint.")
        endpoints.append(
            ParsedEndpoint(
                method="POST",
                path=clean_path,
                summary="GraphQL endpoint",
                request_schema={"protocol": "graphql"},
                requires_auth=requires_auth,
                source=EndpointSource.SPEC,
                tags=["graphql"],
                protocol="graphql",
            )
        )

    return ParseResult(
        endpoints=endpoints,
        servers=[server_url] if server_url else [],
        warnings=warnings,
        format="graphql",
    )


def introspect_graphql(
    endpoint_url: str,
    *,
    headers: dict[str, str] | None = None,
    allowed_hosts: list[str] | None = None,
    timeout: float = 10.0,
) -> ParseResult:
    """Run GraphQL introspection against ``endpoint_url`` (scope-locked) and parse schema."""
    parsed = urlsplit(endpoint_url.strip())
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        raise ParserError("GraphQL endpoint URL must be a valid http(s) URL.")

    if allowed_hosts:
        normalized_allowed = {h.strip().lower() for h in allowed_hosts if h.strip()}
        if parsed.hostname.lower() not in normalized_allowed:
            raise ParserError(
                f"Scope lock blocked GraphQL introspection for off-scope host '{parsed.hostname}'."
            )

    req_headers = {"Content-Type": "application/json", "Accept": "application/json"}
    if headers:
        req_headers.update(headers)

    try:
        resp = httpx.post(
            endpoint_url.strip(),
            json={"query": INTROSPECTION_QUERY},
            headers=req_headers,
            timeout=timeout,
            follow_redirects=False,
        )
    except httpx.ConnectError as exc:
        target_label = f"{parsed.hostname}:{parsed.port}" if parsed.port else parsed.hostname
        raise ParserError(
            f"Cannot reach GraphQL endpoint at {target_label} (connection refused). "
            "Verify the target service is running."
        ) from exc
    except httpx.TimeoutException as exc:
        target_label = f"{parsed.hostname}:{parsed.port}" if parsed.port else parsed.hostname
        raise ParserError(f"GraphQL introspection at {target_label} timed out.") from exc
    except httpx.HTTPError as exc:
        target_label = f"{parsed.hostname}:{parsed.port}" if parsed.port else parsed.hostname
        raise ParserError(
            f"Failed to reach GraphQL endpoint at {target_label} ({type(exc).__name__})."
        ) from exc

    endpoint_path = parsed.path or "/graphql"
    server_url = f"{parsed.scheme}://{parsed.netloc}"
    requires_auth = any(k.lower() in {"authorization", "x-api-key"} for k in req_headers)

    try:
        payload = resp.json()
    except ValueError:
        payload = None

    if (
        200 <= resp.status_code < 300
        and isinstance(payload, dict)
        and isinstance(payload.get("data"), dict)
        and isinstance(payload["data"].get("__schema"), dict)
    ):
        return parse_graphql_schema(
            payload["data"],
            endpoint_path=endpoint_path,
            requires_auth=requires_auth,
            server_url=server_url,
        )

    return ParseResult(
        endpoints=[
            ParsedEndpoint(
                method="POST",
                path=endpoint_path,
                summary="GraphQL endpoint (introspection disabled or restricted)",
                request_schema={"protocol": "graphql", "introspection_enabled": False},
                requires_auth=requires_auth,
                source=EndpointSource.SPEC,
                tags=["graphql"],
                protocol="graphql",
            )
        ],
        servers=[server_url],
        warnings=[
            f"GraphQL introspection did not return __schema (HTTP {resp.status_code}); "
            "registered base GraphQL endpoint."
        ],
        format="graphql",
    )
