from __future__ import annotations

import json
import re
from typing import Any
from urllib.parse import parse_qsl, urlsplit

from app.db.models import EndpointSource
from engine.parsers.common import (
    MAX_NESTING_DEPTH,
    MAX_PARSE_BYTES,
    REDACTED_PLACEHOLDER,
    SENSITIVE_HEADER_NAMES,
    SENSITIVE_PARAM_NAMES,
    ParsedEndpoint,
    ParsedParam,
    ParserError,
    ParseResult,
    infer_json_schema,
    load_json_or_yaml,
    looks_like_secret,
    normalize_path,
)

_LEADING_VAR_RE = re.compile(r"^\{\{([^{}]+)\}\}(.*)$")
_URL_PREFIX_RE = re.compile(r"^(https?://[^/?#]+)(.*)$", re.IGNORECASE)
_AUTH_SECRET_KEYS = frozenset(
    {
        "token",
        "value",
        "password",
        "key",
        "accesstoken",
        "access_token",
        "clientsecret",
        "client_secret",
        "aws_secret_access_key",
        "secretkey",
        "sessiontoken",
        "signature",
        "passphrase",
    }
)
_BODY_SECRET_KEYS = frozenset({"password", "passwd", "secret", "token", "api_key", "apikey"})


def _extract_variables(doc: dict[str, Any]) -> tuple[dict[str, str], list[str]]:
    raw_vars = doc.get("variable")
    variables: dict[str, str] = {}
    servers: list[str] = []
    if not isinstance(raw_vars, list):
        return variables, servers

    for entry in raw_vars:
        if not isinstance(entry, dict):
            continue
        key = str(entry.get("key") or "").strip()
        value = entry.get("value")
        if not key or value is None:
            continue
        text = str(value).strip()
        variables[key] = text
        if key.lower() in {"baseurl", "base_url", "host", "server", "apiurl", "api_url"} and text:
            if text not in servers:
                servers.append(text)
    return variables, servers


def _redact_auth_block(
    auth: dict[str, Any],
    *,
    context_label: str,
    warnings: list[str],
) -> tuple[str, dict[str, Any]]:
    auth_type = str(auth.get("type") or "").strip().lower()
    if not auth_type or auth_type == "noauth":
        return "noauth", {}

    sanitized_entries: dict[str, Any] = {}
    raw_entries = auth.get(auth_type)
    redacted_any = False

    if isinstance(raw_entries, list):
        safe_list: list[dict[str, Any]] = []
        for entry in raw_entries:
            if not isinstance(entry, dict):
                continue
            k = str(entry.get("key") or "")
            v = entry.get("value")
            if k.lower() in _AUTH_SECRET_KEYS and looks_like_secret(v):
                safe_list.append({"key": k, "value": REDACTED_PLACEHOLDER})
                redacted_any = True
            else:
                safe_list.append({"key": k, "value": v})
        sanitized_entries[auth_type] = safe_list
    elif isinstance(raw_entries, dict):
        safe_dict: dict[str, Any] = {}
        for k, v in raw_entries.items():
            if str(k).lower() in _AUTH_SECRET_KEYS and looks_like_secret(v):
                safe_dict[str(k)] = REDACTED_PLACEHOLDER
                redacted_any = True
            else:
                safe_dict[str(k)] = v
        sanitized_entries[auth_type] = safe_dict

    if redacted_any:
        warnings.append(
            f"Redacted secret value in Postman '{auth_type}' auth block for {context_label}."
        )
    return auth_type, sanitized_entries


def _parse_url(
    raw_url: Any,
    variables: dict[str, str],
    servers: list[str],
) -> tuple[str, list[ParsedParam]]:
    params: list[ParsedParam] = []
    raw_str = ""
    if isinstance(raw_url, str):
        raw_str = raw_url.strip()
    elif isinstance(raw_url, dict):
        raw_str = str(raw_url.get("raw") or "").strip()
        if not raw_str:
            protocol = str(raw_url.get("protocol") or "https").strip()
            host_part = raw_url.get("host")
            host = (
                ".".join(str(h) for h in host_part)
                if isinstance(host_part, list)
                else str(host_part or "")
            )
            path_part = raw_url.get("path")
            path = (
                "/" + "/".join(str(p) for p in path_part)
                if isinstance(path_part, list)
                else str(path_part or "")
            )
            if host:
                raw_str = f"{protocol}://{host}{path}"
            else:
                raw_str = path

        for q in raw_url.get("query") or []:
            if not isinstance(q, dict) or q.get("disabled"):
                continue
            name = str(q.get("key") or "").strip()
            if not name:
                continue
            val = q.get("value")
            if name.lower() in SENSITIVE_PARAM_NAMES and looks_like_secret(val):
                val = REDACTED_PLACEHOLDER
            params.append(
                ParsedParam(
                    name=name,
                    location="query",
                    required=False,
                    description=str(q["description"]) if q.get("description") else None,
                    example=val,
                )
            )
        for pv in raw_url.get("variable") or []:
            if not isinstance(pv, dict):
                continue
            name = str(pv.get("key") or "").strip()
            if name:
                params.append(
                    ParsedParam(
                        name=name,
                        location="path",
                        required=True,
                        description=str(pv["description"]) if pv.get("description") else None,
                    )
                )

    if not raw_str:
        return "/", params

    # Expand leading {{var}} for server extraction only; keep normalized path template.
    path_part = raw_str
    var_match = _LEADING_VAR_RE.match(raw_str)
    if var_match:
        var_name, rest = var_match.groups()
        resolved_base = variables.get(var_name)
        server_entry = resolved_base if resolved_base else f"{{{{{var_name}}}}}"
        if server_entry not in servers:
            servers.append(server_entry)
        path_part = rest or "/"
    else:
        url_match = _URL_PREFIX_RE.match(raw_str)
        if url_match:
            server_entry, rest = url_match.groups()
            if server_entry not in servers:
                servers.append(server_entry)
            path_part = rest or "/"

    # Extract query params if raw URL string carried them and structured query was absent.
    if "?" in path_part and not any(p.location == "query" for p in params):
        parsed_q = urlsplit(
            f"http://placeholder{path_part}" if path_part.startswith("/") else path_part
        )
        for q_name, q_val in parse_qsl(parsed_q.query, keep_blank_values=True):
            safe_val = (
                REDACTED_PLACEHOLDER
                if q_name.lower() in SENSITIVE_PARAM_NAMES and looks_like_secret(q_val)
                else q_val
            )
            params.append(
                ParsedParam(name=q_name, location="query", required=False, example=safe_val)
            )

    return normalize_path(path_part), params


def _parse_headers(
    raw_headers: Any,
    *,
    context_label: str,
    warnings: list[str],
) -> tuple[list[ParsedParam], bool]:
    params: list[ParsedParam] = []
    has_auth_header = False
    if not isinstance(raw_headers, list):
        return params, has_auth_header

    for hdr in raw_headers:
        if not isinstance(hdr, dict) or hdr.get("disabled"):
            continue
        name = str(hdr.get("key") or "").strip()
        if not name:
            continue
        val = hdr.get("value")
        if name.lower() in SENSITIVE_HEADER_NAMES:
            if name.lower() in {"authorization", "proxy-authorization", "x-api-key", "api-key"}:
                has_auth_header = True
            if looks_like_secret(val):
                val = REDACTED_PLACEHOLDER
                warnings.append(
                    f"Redacted sensitive header '{name}' in Postman request {context_label}."
                )
        params.append(
            ParsedParam(
                name=name,
                location="header",
                required=False,
                description=str(hdr["description"]) if hdr.get("description") else None,
                example=val,
            )
        )
    return params, has_auth_header


def _parse_body(body: Any) -> tuple[list[ParsedParam], dict[str, Any] | None]:
    if not isinstance(body, dict):
        return [], None
    mode = str(body.get("mode") or "").lower()
    if mode == "raw":
        raw_text = body.get("raw")
        if not isinstance(raw_text, str) or not raw_text.strip():
            return [], None
        try:
            parsed = json.loads(raw_text)
        except json.JSONDecodeError:
            return [], {"type": "string"}
        return [], infer_json_schema(parsed)

    if mode in {"urlencoded", "formdata"}:
        entries = body.get(mode)
        if not isinstance(entries, list):
            return [], None
        params: list[ParsedParam] = []
        props: dict[str, Any] = {}
        for item in entries:
            if not isinstance(item, dict) or item.get("disabled"):
                continue
            key = str(item.get("key") or "").strip()
            if not key:
                continue
            field_type = str(item.get("type") or "text").lower()
            schema_type = "string" if field_type != "file" else "string"
            val = item.get("value")
            if key.lower() in _BODY_SECRET_KEYS and looks_like_secret(val):
                val = REDACTED_PLACEHOLDER
            params.append(
                ParsedParam(
                    name=key,
                    location="body",
                    required=False,
                    schema={"type": schema_type},
                    example=val if field_type != "file" else None,
                )
            )
            props[key] = {"type": schema_type}
        return params, {"type": "object", "properties": props} if props else None

    return [], None


def parse_postman(
    content: str | bytes,
    *,
    max_bytes: int = MAX_PARSE_BYTES,
) -> ParseResult:
    """Parse a Postman Collection v2.0/v2.1 JSON document with secret redaction."""
    doc = load_json_or_yaml(content, max_bytes=max_bytes, allow_yaml=False)
    if not isinstance(doc, dict):
        raise ParserError("Postman collection must be a JSON object.")

    info = doc.get("info")
    items = doc.get("item")
    if not isinstance(info, dict) or not isinstance(items, list):
        raise ParserError("Invalid Postman collection: expected 'info' object and 'item' array.")

    schema_url = str(info.get("schema") or "")
    fmt = "postman-v2.1" if "v2.1" in schema_url else "postman-v2.0"

    variables, servers = _extract_variables(doc)
    warnings: list[str] = []
    security_schemes: dict[str, Any] = {}
    endpoints: list[ParsedEndpoint] = []

    root_auth: tuple[str, dict[str, Any]] | None = None
    if isinstance(doc.get("auth"), dict):
        auth_type, sanitized = _redact_auth_block(
            doc["auth"],
            context_label="collection root",
            warnings=warnings,
        )
        root_auth = (auth_type, sanitized)
        if auth_type != "noauth":
            security_schemes[auth_type] = {"type": auth_type, **sanitized}

    def _walk(
        nodes: list[Any],
        folder_tags: list[str],
        inherited_auth: tuple[str, dict[str, Any]] | None,
        depth: int,
    ) -> None:
        if depth > MAX_NESTING_DEPTH:
            raise ParserError(f"Postman folder nesting exceeds maximum ({MAX_NESTING_DEPTH}).")

        for node in nodes:
            if not isinstance(node, dict):
                continue
            name = str(node.get("name") or "").strip()

            current_auth = inherited_auth
            if isinstance(node.get("auth"), dict):
                auth_label = f"folder '{name}'" if "item" in node else f"request '{name}'"
                auth_type, sanitized = _redact_auth_block(
                    node["auth"],
                    context_label=auth_label,
                    warnings=warnings,
                )
                current_auth = (auth_type, sanitized)
                if auth_type != "noauth" and auth_type not in security_schemes:
                    security_schemes[auth_type] = {"type": auth_type, **sanitized}

            sub_items = node.get("item")
            if isinstance(sub_items, list):
                next_tags = [*folder_tags, name] if name else list(folder_tags)
                _walk(sub_items, next_tags, current_auth, depth + 1)
                continue

            req = node.get("request")
            if not isinstance(req, dict):
                continue

            method = str(req.get("method") or "GET").strip().upper()
            path, url_params = _parse_url(req.get("url"), variables, servers)

            req_auth = current_auth
            if isinstance(req.get("auth"), dict):
                auth_type, sanitized = _redact_auth_block(
                    req["auth"],
                    context_label=f"request '{name or path}'",
                    warnings=warnings,
                )
                req_auth = (auth_type, sanitized)
                if auth_type != "noauth" and auth_type not in security_schemes:
                    security_schemes[auth_type] = {"type": auth_type, **sanitized}

            header_params, has_auth_header = _parse_headers(
                req.get("header"),
                context_label=f"'{name or path}'",
                warnings=warnings,
            )
            body_params, request_schema = _parse_body(req.get("body"))

            auth_schemes: list[str] = []
            if req_auth is not None and req_auth[0] != "noauth":
                auth_schemes.append(req_auth[0])
                requires_auth = True
            elif req_auth is not None and req_auth[0] == "noauth":
                requires_auth = has_auth_header
            else:
                requires_auth = has_auth_header

            # Also synthesize path params for any {param} template segments not already listed.
            all_params = [*url_params, *header_params, *body_params]
            existing_path_names = {p.name for p in all_params if p.location == "path"}
            for match in re.finditer(r"\{([^{}]+)\}", path):
                pname = match.group(1)
                if pname not in existing_path_names:
                    all_params.append(ParsedParam(name=pname, location="path", required=True))
                    existing_path_names.add(pname)

            endpoints.append(
                ParsedEndpoint(
                    method=method,
                    path=path,
                    summary=name or None,
                    params=all_params,
                    request_schema=request_schema,
                    requires_auth=requires_auth,
                    security_schemes=auth_schemes,
                    source=EndpointSource.POSTMAN,
                    tags=list(folder_tags),
                )
            )

    _walk(items, [], root_auth, 0)

    return ParseResult(
        endpoints=endpoints,
        servers=servers,
        security_schemes=security_schemes,
        warnings=warnings,
        format=fmt,
    )
