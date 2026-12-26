"""Excessive Data Exposure (OWASP API3:2023) check plugin."""

from __future__ import annotations

import json
import re
from typing import Any
from urllib.parse import urlsplit

from engine.base import BaseCheck, CheckResult, Confidence, FindingData, Severity
from engine.context import ScanContext

_SENSITIVE_KEY_NAMES = frozenset(
    {
        "password",
        "passwd",
        "password_hash",
        "passwordhash",
        "hash",
        "salt",
        "token",
        "access_token",
        "refresh_token",
        "secret",
        "api_key",
        "apikey",
        "ssn",
        "social_security",
        "private_key",
        "credit_card",
        "card_number",
        "cvv",
    }
)
_SSN_RE = re.compile(r"\b\d{3}-\d{2}-\d{4}\b")
_CARD_RE = re.compile(r"\b(?:\d{4}[-\s]?){3}\d{4}\b")


def _join_url(base_url: str, path: str) -> str:
    parsed_base = urlsplit(base_url)
    base_path = parsed_base.path.rstrip("/")
    clean_path = path if path.startswith("/") else f"/{path}"
    if base_path and (clean_path == base_path or clean_path.startswith(f"{base_path}/")):
        return f"{parsed_base.scheme}://{parsed_base.netloc}{clean_path}"
    return f"{base_url.rstrip('/')}{clean_path}"


def _find_sensitive_keys_and_patterns(node: Any) -> tuple[set[str], set[str]]:
    keys: set[str] = set()
    patterns: set[str] = set()

    def _walk(val: Any, depth: int = 0) -> None:
        if depth > 6:
            return
        if isinstance(val, dict):
            for k, v in val.items():
                norm_k = str(k).lower()
                if norm_k in _SENSITIVE_KEY_NAMES:
                    keys.add(str(k))
                _walk(v, depth + 1)
        elif isinstance(val, list):
            for item in val[:20]:
                _walk(item, depth + 1)
        elif isinstance(val, str):
            if _SSN_RE.search(val):
                patterns.add("SSN pattern")
            if _CARD_RE.search(val):
                patterns.add("card number pattern")

    _walk(node)
    return keys, patterns


def _declared_response_properties(spec_raw: dict[str, Any] | None, path: str) -> set[str] | None:
    if not isinstance(spec_raw, dict):
        return None
    paths = spec_raw.get("paths")
    if not isinstance(paths, dict):
        return None
    path_item = paths.get(path)
    if not isinstance(path_item, dict):
        return None
    op = path_item.get("get")
    if not isinstance(op, dict):
        return None
    responses = op.get("responses")
    if not isinstance(responses, dict):
        return None
    ok_resp = responses.get("200") or responses.get("201")
    if not isinstance(ok_resp, dict):
        return None
    content = ok_resp.get("content")
    if not isinstance(content, dict):
        return None
    media = content.get("application/json")
    if not isinstance(media, dict):
        return None
    schema = media.get("schema")
    if not isinstance(schema, dict):
        return None
    if schema.get("type") == "array" and isinstance(schema.get("items"), dict):
        schema = schema["items"]
    props = schema.get("properties")
    if isinstance(props, dict):
        return {str(k) for k in props.keys()}
    return None


def _top_level_object_keys(data: Any) -> set[str]:
    if isinstance(data, dict):
        return {str(k) for k in data.keys()}
    if isinstance(data, list) and data and isinstance(data[0], dict):
        return {str(k) for k in data[0].keys()}
    return set()


class ExcessiveDataExposureCheck(BaseCheck):
    """Detects sensitive keys, PII patterns, and undeclared OpenAPI response fields."""

    id = "excessive_data_exposure"
    name = "Excessive Data Exposure"
    owasp = "API3:2023"
    description = (
        "Scans GET response bodies for sensitive keys (password, hash, token, secret, ssn, "
        "card numbers) and compares returned keys against the OpenAPI response schema when "
        "a spec is available."
    )
    intrusive = False
    requires: list[str] = ["endpoints"]

    def run(self, ctx: ScanContext) -> list[CheckResult]:
        targets = [ep for ep in ctx.endpoints if ep.method.upper() == "GET" and "{" not in ep.path]
        if not targets:
            return [
                CheckResult.skipped(
                    "no non-parameterized GET endpoints found",
                    check_id=self.id,
                )
            ]

        auth_profile = ctx.auth_profiles[0] if ctx.auth_profiles else None
        results: list[CheckResult] = []

        for ep in targets:
            url = _join_url(ctx.target.base_url, ep.path)
            resp = ctx.http.get(url, auth_profile=auth_profile)
            ex = ctx.http.last_exchange

            if not (200 <= resp.status_code < 300):
                results.append(CheckResult.passed(check_id=self.id, endpoint_id=ep.id))
                continue

            try:
                data = json.loads(resp.text)
            except ValueError:
                results.append(CheckResult.passed(check_id=self.id, endpoint_id=ep.id))
                continue

            sens_keys, sens_patterns = _find_sensitive_keys_and_patterns(data)
            declared = _declared_response_properties(ctx.target.spec_raw, ep.path)
            undeclared: list[str] = []
            if declared is not None:
                actual_keys = _top_level_object_keys(data)
                undeclared = sorted(actual_keys - declared)

            if sens_keys or sens_patterns:
                details: list[str] = []
                if sens_keys:
                    details.append(f"sensitive keys: {', '.join(sorted(sens_keys))}")
                if sens_patterns:
                    details.append(f"patterns: {', '.join(sorted(sens_patterns))}")
                if undeclared:
                    details.append(f"undeclared spec fields: {', '.join(undeclared)}")

                results.append(
                    CheckResult.finding(
                        FindingData(
                            check_id=self.id,
                            title=f"Excessive data exposure on GET {ep.path}",
                            severity=Severity.HIGH,
                            confidence=Confidence.HIGH
                            if declared is not None
                            else Confidence.MEDIUM,
                            owasp_category=self.owasp,
                            cwe="CWE-200",
                            description=(
                                f"Response from GET {ep.path} exposed " + "; ".join(details) + "."
                            ),
                            impact="Sensitive credentials or PII may be leaked to API clients.",
                            remediation=(
                                "Return explicit response DTOs/serializers that omit secrets, "
                                "hashes, tokens, and unnecessary PII."
                            ),
                            endpoint_id=ep.id,
                            method="GET",
                            path=ep.path,
                            evidence=[ex.to_evidence(note="Sensitive fields detected")]
                            if ex
                            else [],
                        ),
                        check_id=self.id,
                        endpoint_id=ep.id,
                    )
                )
            elif undeclared:
                results.append(
                    CheckResult.finding(
                        FindingData(
                            check_id=f"{self.id}:undeclared_fields",
                            title=f"Undeclared response fields on GET {ep.path}",
                            severity=Severity.LOW,
                            confidence=Confidence.MEDIUM,
                            owasp_category=self.owasp,
                            cwe="CWE-200",
                            description=(
                                f"Response from GET {ep.path} included field(s) not declared in "
                                f"the OpenAPI schema: {', '.join(undeclared)}."
                            ),
                            impact="Undocumented fields may inadvertently leak internal data.",
                            remediation=(
                                "Keep response schemas in sync with explicit output serializers."
                            ),
                            endpoint_id=ep.id,
                            method="GET",
                            path=ep.path,
                            evidence=[ex.to_evidence(note="Schema drift detected")] if ex else [],
                        ),
                        check_id=f"{self.id}:undeclared_fields",
                        endpoint_id=ep.id,
                    )
                )
            else:
                results.append(CheckResult.passed(check_id=self.id, endpoint_id=ep.id))

        return results
