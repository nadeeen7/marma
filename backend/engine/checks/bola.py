"""Broken Object Level Authorization (BOLA / OWASP API1:2023) check plugin."""

from __future__ import annotations

import json
import re
from typing import Any
from urllib.parse import urlsplit

from app.db.models import AuthType, RoleHint
from engine.base import BaseCheck, CheckResult, Confidence, FindingData, Severity
from engine.context import DecryptedAuthProfile, EndpointSnapshot, ScanContext
from engine.parsers.common import is_id_like_param

_PATH_PARAM_RE = re.compile(r"\{([^{}]+)\}")
_IGNORED_COMPARISON_KEYS = frozenset(
    {"timestamp", "created_at", "updated_at", "request_id", "trace_id", "nonce"}
)
_GENERIC_KEYS = frozenset({"ok", "status", "success", "message", "error", "code"})
_EXTRA_ID_KEYS = frozenset({"uuid", "id", "carid", "vehicleid"})
MAX_SAMPLE_IDS_PER_ENDPOINT = 3


def _join_url(base_url: str, path: str) -> str:
    parsed_base = urlsplit(base_url)
    base_path = parsed_base.path.rstrip("/")
    clean_path = path if path.startswith("/") else f"/{path}"
    if base_path and (clean_path == base_path or clean_path.startswith(f"{base_path}/")):
        return f"{parsed_base.scheme}://{parsed_base.netloc}{clean_path}"
    return f"{base_url.rstrip('/')}{clean_path}"


def _pick_two_profiles(
    profiles: list[DecryptedAuthProfile],
) -> tuple[DecryptedAuthProfile, DecryptedAuthProfile] | None:
    usable = [p for p in profiles if p.type != AuthType.NONE and p.secret]
    if len(usable) < 2:
        return None
    # Prefer two non-admin user profiles when available.
    users = [p for p in usable if p.role_hint == RoleHint.USER]
    if len(users) >= 2:
        return users[0], users[1]
    return usable[0], usable[1]


def _id_params_in_path(path: str) -> list[str]:
    return [m.group(1) for m in _PATH_PARAM_RE.finditer(path) if is_id_like_param(m.group(1))]


def _parent_collection_path(path: str) -> str | None:
    segments = [s for s in path.split("/") if s]
    if len(segments) >= 2 and _PATH_PARAM_RE.fullmatch(segments[-1]):
        return "/" + "/".join(segments[:-1])
    return None


def _resource_prefix_before_param(path: str) -> str | None:
    segments = [s for s in path.split("/") if s]
    for idx, seg in enumerate(segments):
        if _PATH_PARAM_RE.search(seg):
            if idx == 0:
                return None
            return "/" + "/".join(segments[:idx])
    return None


def _candidate_collection_paths(
    path: str,
    collection_paths: dict[str, EndpointSnapshot],
) -> list[str]:
    candidates: list[str] = []
    parent = _parent_collection_path(path)
    if parent and parent in collection_paths:
        candidates.append(parent)

    prefix = _resource_prefix_before_param(path)
    if prefix:
        if prefix in collection_paths and prefix not in candidates:
            candidates.append(prefix)
        last_seg = prefix.rsplit("/", 1)[-1].lower()
        plural_hints = {f"{last_seg}s", f"{last_seg}es", "list", "all"}
        sibling_matches: list[tuple[int, str]] = []
        for col_path in collection_paths:
            if col_path in candidates:
                continue
            if col_path.startswith(f"{prefix}/"):
                tail = col_path[len(prefix) + 1 :]
                if "/" not in tail:
                    priority = 0 if tail.lower() in plural_hints else 1
                    sibling_matches.append((priority, col_path))
        sibling_matches.sort()
        for _, col_path in sibling_matches:
            candidates.append(col_path)

    return candidates


def _extract_ids_from_json(payload: Any, *, limit: int = MAX_SAMPLE_IDS_PER_ENDPOINT) -> list[str]:
    found: list[str] = []

    def _add(value: Any) -> None:
        if len(found) >= limit:
            return
        if isinstance(value, bool) or value is None:
            return
        if isinstance(value, (int, str)):
            text = str(value).strip()
            if text and text not in found:
                found.append(text)

    def _walk(node: Any, depth: int = 0) -> None:
        if depth > 4 or len(found) >= limit:
            return
        if isinstance(node, list):
            for item in node:
                _walk(item, depth + 1)
                if len(found) >= limit:
                    return
        elif isinstance(node, dict):
            for key, val in node.items():
                key_str = str(key)
                if key_str.lower() in _EXTRA_ID_KEYS or is_id_like_param(key_str):
                    _add(val)
            for val in node.values():
                if isinstance(val, (dict, list)):
                    _walk(val, depth + 1)

    _walk(payload)
    return found


def _extract_example_id(endpoint: EndpointSnapshot, param_name: str) -> str | None:
    params = endpoint.params
    if not isinstance(params, list):
        return None
    for item in params:
        if not isinstance(item, dict):
            continue
        if item.get("name") == param_name and item.get("location") == "path":
            example = item.get("example")
            if example is not None and not isinstance(example, bool):
                text = str(example).strip()
                if text:
                    return text
    return None


def _normalize_json(value: Any) -> Any:
    if isinstance(value, dict):
        return {
            str(k): _normalize_json(v)
            for k, v in value.items()
            if str(k).lower() not in _IGNORED_COMPARISON_KEYS
        }
    if isinstance(value, list):
        return [_normalize_json(item) for item in value]
    return value


def _flatten_fields(value: Any, prefix: str = "") -> dict[str, Any]:
    fields: dict[str, Any] = {}
    if isinstance(value, dict):
        for k, v in value.items():
            key_lower = str(k).lower()
            if key_lower in _IGNORED_COMPARISON_KEYS or key_lower in _GENERIC_KEYS:
                continue
            full_key = f"{prefix}.{k}" if prefix else str(k)
            if isinstance(v, (dict, list)):
                fields.update(_flatten_fields(v, full_key))
            else:
                fields[full_key] = v
    elif isinstance(value, list):
        for idx, item in enumerate(value[:10]):
            full_key = f"{prefix}[{idx}]"
            if isinstance(item, (dict, list)):
                fields.update(_flatten_fields(item, full_key))
            else:
                fields[full_key] = item
    return fields


def _compare_responses(
    body_a: str,
    status_a: int,
    body_b: str,
    status_b: int,
    object_id: str,
) -> tuple[bool, Confidence, str]:
    """Compare Profile A and Profile B responses.

    Returns ``(is_finding, confidence, reason)``.
    """
    if status_b in {401, 403, 404}:
        return False, Confidence.HIGH, f"Profile B blocked with HTTP {status_b}."

    if status_b != status_a:
        if 200 <= status_b < 300:
            return (
                True,
                Confidence.MEDIUM,
                f"Profile A got HTTP {status_a} and Profile B unexpectedly got HTTP {status_b}.",
            )
        return False, Confidence.HIGH, f"Profile B received HTTP {status_b}."

    # Both responses share the same 2xx status: compare body structure and values.
    try:
        json_a = _normalize_json(json.loads(body_a))
        json_b = _normalize_json(json.loads(body_b))
    except (json.JSONDecodeError, ValueError):
        clean_a = body_a.strip()
        clean_b = body_b.strip()
        if clean_a and clean_a == clean_b:
            return (
                True,
                Confidence.MEDIUM,
                "Profile B received an identical non-JSON response body as Profile A.",
            )
        return False, Confidence.HIGH, "Non-JSON response bodies differed."

    if json_a == json_b and json_a not in ({}, []):
        return (
            True,
            Confidence.HIGH,
            f"Profile B received identical object data for ID '{object_id}'.",
        )

    fields_a = _flatten_fields(json_a)
    fields_b = _flatten_fields(json_b)
    if not fields_a or not fields_b:
        return False, Confidence.HIGH, "Responses contained no comparable data fields."

    keys_a = set(fields_a.keys())
    keys_b = set(fields_b.keys())
    shared_keys = keys_a & keys_b
    if not shared_keys:
        return False, Confidence.HIGH, "Response schemas differed between profiles."

    matching_values = sum(1 for k in shared_keys if fields_a[k] == fields_b[k])
    value_ratio = matching_values / len(shared_keys)
    structure_ratio = len(shared_keys) / len(keys_a | keys_b)

    if structure_ratio >= 0.7 and value_ratio >= 0.7:
        return (
            True,
            Confidence.HIGH,
            f"Profile B received {matching_values}/{len(shared_keys)} matching field values "
            f"for Profile A's object '{object_id}'.",
        )

    return (
        False,
        Confidence.HIGH,
        "Profile B received different object content from Profile A.",
    )


class BolaCheck(BaseCheck):
    """Detects Broken Object Level Authorization (API1:2023) using two auth profiles."""

    id = "bola"
    name = "Broken Object Level Authorization (BOLA)"
    owasp = "API1:2023"
    description = (
        "Calls ID-parameterized GET endpoints as auth profile A to obtain objects, "
        "then replays those requests as auth profile B and compares response data."
    )
    intrusive = False
    requires: list[str] = ["two_auth_profiles", "endpoints"]

    def run(self, ctx: ScanContext) -> list[CheckResult]:
        pair = _pick_two_profiles(ctx.auth_profiles)
        if pair is None:
            return [
                CheckResult.skipped(
                    "needs 2 auth profiles with credentials",
                    check_id=self.id,
                )
            ]
        profile_a, profile_b = pair

        id_endpoints = [
            ep for ep in ctx.endpoints if ep.method.upper() == "GET" and _id_params_in_path(ep.path)
        ]
        if not id_endpoints:
            return [
                CheckResult.skipped(
                    "no GET endpoints with ID-like path parameters found",
                    check_id=self.id,
                )
            ]

        collection_paths = {
            ep.path: ep for ep in ctx.endpoints if ep.method.upper() == "GET" and "{" not in ep.path
        }
        configured_ids = ctx.config.get("bola_sample_ids") or {}
        cached_list_ids_a: dict[str, list[str]] = {}
        cached_list_ids_b: dict[str, list[str]] = {}
        results: list[CheckResult] = []

        for endpoint in id_endpoints:
            id_params = _id_params_in_path(endpoint.path)
            if len(id_params) != 1:
                results.append(
                    CheckResult.skipped(
                        f"endpoint '{endpoint.path}' requires multiple ID path parameters",
                        check_id=self.id,
                        endpoint_id=endpoint.id,
                    )
                )
                continue

            param_name = id_params[0]
            candidate_ids: list[str] = []

            if isinstance(configured_ids, dict) and endpoint.path in configured_ids:
                for val in configured_ids[endpoint.path]:
                    text = str(val).strip()
                    if text and text not in candidate_ids:
                        candidate_ids.append(text)
            elif isinstance(configured_ids, list):
                for val in configured_ids:
                    text = str(val).strip()
                    if text and text not in candidate_ids:
                        candidate_ids.append(text)

            for col_path in _candidate_collection_paths(endpoint.path, collection_paths):
                if col_path not in cached_list_ids_a:
                    list_url = _join_url(ctx.target.base_url, col_path)
                    list_resp = ctx.http.get(list_url, auth_profile=profile_a)
                    extracted: list[str] = []
                    if 200 <= list_resp.status_code < 300:
                        try:
                            extracted = _extract_ids_from_json(list_resp.json())
                        except ValueError:
                            extracted = []
                    cached_list_ids_a[col_path] = extracted

                if col_path not in cached_list_ids_b:
                    list_url = _join_url(ctx.target.base_url, col_path)
                    list_resp_b = ctx.http.get(list_url, auth_profile=profile_b)
                    extracted_b: list[str] = []
                    if 200 <= list_resp_b.status_code < 300:
                        try:
                            extracted_b = _extract_ids_from_json(list_resp_b.json())
                        except ValueError:
                            extracted_b = []
                    cached_list_ids_b[col_path] = extracted_b

                shared_b = set(cached_list_ids_b[col_path])
                private_ids: list[str] = []
                shared_ids: list[str] = []
                for item_id in cached_list_ids_a[col_path]:
                    if item_id in shared_b:
                        shared_ids.append(item_id)
                    else:
                        private_ids.append(item_id)
                # Prefer IDs exclusive to Profile A; fall back to shared IDs if none are exclusive.
                ordered_ids = private_ids or shared_ids
                for item_id in ordered_ids:
                    if item_id not in candidate_ids:
                        candidate_ids.append(item_id)

            example_id = _extract_example_id(endpoint, param_name)
            if example_id and example_id not in candidate_ids:
                candidate_ids.append(example_id)

            candidate_ids = candidate_ids[:MAX_SAMPLE_IDS_PER_ENDPOINT]
            if not candidate_ids:
                results.append(
                    CheckResult.skipped(
                        f"could not discover sample object IDs for '{endpoint.path}'",
                        check_id=self.id,
                        endpoint_id=endpoint.id,
                    )
                )
                continue

            endpoint_findings: list[FindingData] = []
            tested_any = False

            for sample_id in candidate_ids:
                concrete_path = endpoint.path.replace(f"{{{param_name}}}", sample_id)
                url = _join_url(ctx.target.base_url, concrete_path)

                resp_a = ctx.http.get(url, auth_profile=profile_a)
                ex_a = ctx.http.last_exchange
                if not (200 <= resp_a.status_code < 300):
                    continue

                tested_any = True
                resp_b = ctx.http.get(url, auth_profile=profile_b)
                ex_b = ctx.http.last_exchange

                is_vuln, confidence, reason = _compare_responses(
                    resp_a.text,
                    resp_a.status_code,
                    resp_b.text,
                    resp_b.status_code,
                    sample_id,
                )
                if not is_vuln:
                    continue

                evidence = []
                if ex_a is not None:
                    evidence.append(
                        ex_a.to_evidence(
                            note=f"Profile A ({profile_a.label}) baseline GET {concrete_path}"
                        )
                    )
                if ex_b is not None:
                    evidence.append(
                        ex_b.to_evidence(
                            note=f"Profile B ({profile_b.label}) replay GET {concrete_path}"
                        )
                    )

                endpoint_findings.append(
                    FindingData(
                        check_id=self.id,
                        title=f"Broken Object Level Authorization on {endpoint.path}",
                        severity=Severity.HIGH,
                        confidence=confidence,
                        owasp_category=self.owasp,
                        cwe="CWE-639",
                        description=(
                            f"Authenticated user '{profile_b.label}' accessed object '{sample_id}' "
                            f"retrieved by '{profile_a.label}' on {endpoint.path}. {reason}"
                        ),
                        impact=(
                            "An authenticated attacker may read sensitive resources belonging "
                            "to other users by supplying their object IDs."
                        ),
                        remediation=(
                            "Enforce server-side object ownership or authorization checks on "
                            "every request using the authenticated principal's identity."
                        ),
                        endpoint_id=endpoint.id,
                        method="GET",
                        path=endpoint.path,
                        evidence=evidence,
                    )
                )
                break  # One confirmed finding per endpoint is sufficient.

            if endpoint_findings:
                results.append(
                    CheckResult.finding(
                        endpoint_findings,
                        check_id=self.id,
                        endpoint_id=endpoint.id,
                    )
                )
            elif not tested_any:
                results.append(
                    CheckResult.skipped(
                        f"profile A did not receive HTTP 2xx for sample IDs on '{endpoint.path}'",
                        check_id=self.id,
                        endpoint_id=endpoint.id,
                    )
                )
            else:
                results.append(
                    CheckResult.passed(
                        check_id=self.id,
                        endpoint_id=endpoint.id,
                    )
                )

        return results
