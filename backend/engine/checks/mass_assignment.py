"""Mass Assignment (OWASP API3:2023) intrusive check plugin."""

from __future__ import annotations

import json
from typing import Any
from urllib.parse import urlsplit

from engine.base import BaseCheck, CheckResult, Confidence, FindingData, Severity
from engine.context import EndpointSnapshot, ScanContext

_MUTATION_METHODS = frozenset({"POST", "PUT", "PATCH"})
_PRIVILEGED_FIELDS: dict[str, Any] = {
    "role": "admin",
    "isAdmin": True,
    "is_admin": True,
    "price": 0,
    "balance": 999999,
}


def _join_url(base_url: str, path: str) -> str:
    parsed_base = urlsplit(base_url)
    base_path = parsed_base.path.rstrip("/")
    clean_path = path if path.startswith("/") else f"/{path}"
    if base_path and (clean_path == base_path or clean_path.startswith(f"{base_path}/")):
        return f"{parsed_base.scheme}://{parsed_base.netloc}{clean_path}"
    return f"{base_url.rstrip('/')}{clean_path}"


def _build_base_payload(ep: EndpointSnapshot) -> dict[str, Any]:
    payload: dict[str, Any] = {}
    schema = ep.request_schema
    if isinstance(schema, dict):
        props = schema.get("properties")
        if isinstance(props, dict):
            for key, meta in props.items():
                if not isinstance(meta, dict):
                    continue
                t = meta.get("type")
                if t == "string":
                    payload[key] = "marma-probe"
                elif t == "integer":
                    payload[key] = 1
                elif t == "number":
                    payload[key] = 1.0
                elif t == "boolean":
                    payload[key] = False
    if not payload:
        payload = {"name": "marma-probe", "email": "marma-probe@example.test"}
    return payload


def _find_reflected_privileged_fields(data: Any) -> list[str]:
    if not isinstance(data, dict):
        return []
    hits: list[str] = []
    for key, injected_value in _PRIVILEGED_FIELDS.items():
        if key in data and data[key] == injected_value:
            hits.append(key)
    return hits


class MassAssignmentCheck(BaseCheck):
    """Injects privileged fields into create/update payloads to test mass assignment."""

    id = "mass_assignment"
    name = "Mass Assignment"
    owasp = "API3:2023"
    description = (
        "Sends create/update requests containing extra privileged fields (role, isAdmin, "
        "price, balance) and flags endpoints that reflect or persist them."
    )
    intrusive = True
    requires: list[str] = ["endpoints"]

    def run(self, ctx: ScanContext) -> list[CheckResult]:
        targets = [
            ep
            for ep in ctx.endpoints
            if ep.method.upper() in _MUTATION_METHODS and "{" not in ep.path
        ]
        if not targets:
            return [
                CheckResult.skipped(
                    "no non-parameterized POST/PUT/PATCH endpoints found",
                    check_id=self.id,
                )
            ]

        auth_profile = ctx.auth_profiles[0] if ctx.auth_profiles else None
        get_paths = {ep.path for ep in ctx.endpoints if ep.method.upper() == "GET"}
        results: list[CheckResult] = []

        for ep in targets:
            method = ep.method.upper()
            url = _join_url(ctx.target.base_url, ep.path)
            payload = {**_build_base_payload(ep), **_PRIVILEGED_FIELDS}

            resp = ctx.http.request(method, url, auth_profile=auth_profile, json=payload)
            write_ex = ctx.http.last_exchange

            if not (200 <= resp.status_code < 300):
                results.append(CheckResult.passed(check_id=self.id, endpoint_id=ep.id))
                continue

            try:
                body_json = json.loads(resp.text)
            except ValueError:
                results.append(CheckResult.passed(check_id=self.id, endpoint_id=ep.id))
                continue

            reflected = _find_reflected_privileged_fields(body_json)
            persisted = False
            get_ex = None

            if ep.path in get_paths:
                get_resp = ctx.http.get(url, auth_profile=auth_profile)
                get_ex = ctx.http.last_exchange
                if 200 <= get_resp.status_code < 300:
                    try:
                        get_json = json.loads(get_resp.text)
                    except ValueError:
                        get_json = None
                    if _find_reflected_privileged_fields(get_json):
                        persisted = True
                    elif isinstance(get_json, list):
                        if any(_find_reflected_privileged_fields(item) for item in get_json):
                            persisted = True

            if reflected or persisted:
                evidence = []
                if write_ex is not None:
                    evidence.append(
                        write_ex.to_evidence(
                            note=f"Injected privileged fields on {method} {ep.path}"
                        )
                    )
                if get_ex is not None:
                    evidence.append(
                        get_ex.to_evidence(note=f"Follow-up GET verification on {ep.path}")
                    )
                fields_str = ", ".join(reflected) if reflected else "injected privileged fields"
                results.append(
                    CheckResult.finding(
                        FindingData(
                            check_id=self.id,
                            title=f"Mass Assignment on {method} {ep.path}",
                            severity=Severity.HIGH,
                            confidence=Confidence.HIGH if persisted else Confidence.MEDIUM,
                            owasp_category=self.owasp,
                            cwe="CWE-915",
                            description=(
                                f"Endpoint {method} {ep.path} accepted extra privileged field(s): "
                                f"{fields_str}. "
                                + ("Follow-up GET confirmed persistence." if persisted else "")
                            ).strip(),
                            impact=(
                                "Attackers may elevate privileges or tamper with protected object "
                                "properties (e.g. role, balance, price)."
                            ),
                            remediation=(
                                "Use explicit allow-listed DTO/schema binding for request bodies "
                                "and never bind raw JSON directly to database models."
                            ),
                            endpoint_id=ep.id,
                            method=method,
                            path=ep.path,
                            evidence=evidence,
                        ),
                        check_id=self.id,
                        endpoint_id=ep.id,
                    )
                )
            else:
                results.append(CheckResult.passed(check_id=self.id, endpoint_id=ep.id))

        return results
