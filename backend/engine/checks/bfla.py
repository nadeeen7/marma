"""Broken Function Level Authorization (BFLA / OWASP API5:2023) check plugin."""

from __future__ import annotations

import json
from urllib.parse import urlsplit

from app.db.models import AuthType, RoleHint
from engine.base import BaseCheck, CheckResult, Confidence, FindingData, Severity
from engine.context import DecryptedAuthProfile, EndpointSnapshot, ScanContext

_ADMIN_PATH_HINTS = ("/admin", "/manage", "/internal", "/staff", "/roles", "/settings", "/system")
_ADMIN_METHODS = frozenset({"DELETE", "PUT", "PATCH"})


def _join_url(base_url: str, path: str) -> str:
    parsed_base = urlsplit(base_url)
    base_path = parsed_base.path.rstrip("/")
    clean_path = path if path.startswith("/") else f"/{path}"
    if base_path and (clean_path == base_path or clean_path.startswith(f"{base_path}/")):
        return f"{parsed_base.scheme}://{parsed_base.netloc}{clean_path}"
    return f"{base_url.rstrip('/')}{clean_path}"


def _pick_admin_and_low_priv(
    profiles: list[DecryptedAuthProfile],
) -> tuple[DecryptedAuthProfile, DecryptedAuthProfile] | None:
    usable = [p for p in profiles if p.type != AuthType.NONE and p.secret]
    admin = next((p for p in usable if p.role_hint == RoleHint.ADMIN), None)
    low = next((p for p in usable if p.role_hint == RoleHint.USER), None)
    if admin is None or low is None:
        return None
    return admin, low


def _is_admin_candidate(ep: EndpointSnapshot) -> bool:
    if "{" in ep.path:
        return False
    lowered = ep.path.lower()
    if any(hint in lowered for hint in _ADMIN_PATH_HINTS):
        return True
    return ep.method.upper() in _ADMIN_METHODS


def _looks_equivalent(body_a: str, body_b: str) -> bool:
    a = body_a.strip()
    b = body_b.strip()
    if not a or not b:
        return False
    if a == b:
        return True
    try:
        ja = json.loads(a)
        jb = json.loads(b)
    except ValueError:
        return False
    if isinstance(ja, dict) and isinstance(jb, dict):
        return bool(ja) and set(ja.keys()) == set(jb.keys())
    if isinstance(ja, list) and isinstance(jb, list):
        return True
    return False


class BflaCheck(BaseCheck):
    """Compares admin vs low-privilege access on admin-looking endpoints/methods."""

    id = "bfla"
    name = "Broken Function Level Authorization (BFLA)"
    owasp = "API5:2023"
    description = (
        "Calls admin-looking endpoints or privileged HTTP methods with a low-privilege "
        "auth profile and compares the response against an admin auth profile."
    )
    intrusive = False
    requires: list[str] = ["two_auth_profiles", "admin_profile", "endpoints"]

    def run(self, ctx: ScanContext) -> list[CheckResult]:
        pair = _pick_admin_and_low_priv(ctx.auth_profiles)
        if pair is None:
            return [
                CheckResult.skipped(
                    "needs both an admin auth profile and a low-privilege user auth profile",
                    check_id=self.id,
                )
            ]
        admin_profile, user_profile = pair

        candidates = [ep for ep in ctx.endpoints if _is_admin_candidate(ep)]
        if not candidates:
            return [
                CheckResult.skipped(
                    "no non-parameterized admin-looking endpoints or privileged methods found",
                    check_id=self.id,
                )
            ]

        results: list[CheckResult] = []
        for ep in candidates:
            method = ep.method.upper()
            url = _join_url(ctx.target.base_url, ep.path)

            admin_resp = ctx.http.request(method, url, auth_profile=admin_profile)
            admin_ex = ctx.http.last_exchange
            if not (200 <= admin_resp.status_code < 300):
                results.append(
                    CheckResult.skipped(
                        f"admin baseline for {method} {ep.path} returned "
                        f"HTTP {admin_resp.status_code}",
                        check_id=self.id,
                        endpoint_id=ep.id,
                    )
                )
                continue

            user_resp = ctx.http.request(method, url, auth_profile=user_profile)
            user_ex = ctx.http.last_exchange

            if user_resp.status_code in {401, 403, 404}:
                results.append(CheckResult.passed(check_id=self.id, endpoint_id=ep.id))
                continue

            if 200 <= user_resp.status_code < 300 and _looks_equivalent(
                admin_resp.text, user_resp.text
            ):
                evidence = []
                if admin_ex is not None:
                    evidence.append(
                        admin_ex.to_evidence(
                            note=f"Admin ({admin_profile.label}) {method} {ep.path}"
                        )
                    )
                if user_ex is not None:
                    evidence.append(
                        user_ex.to_evidence(
                            note=f"Low-priv ({user_profile.label}) {method} {ep.path}"
                        )
                    )
                results.append(
                    CheckResult.finding(
                        FindingData(
                            check_id=self.id,
                            title=f"BFLA on {method} {ep.path}",
                            severity=Severity.HIGH,
                            confidence=Confidence.HIGH,
                            owasp_category=self.owasp,
                            cwe="CWE-285",
                            description=(
                                f"Low-privilege profile '{user_profile.label}' received "
                                f"HTTP {user_resp.status_code} with equivalent response "
                                f"structure to admin '{admin_profile.label}' on {method} {ep.path}."
                            ),
                            impact=(
                                "Regular users may invoke administrative functions or access "
                                "privileged data."
                            ),
                            remediation=(
                                "Enforce role-based access control (RBAC) server-side on every "
                                "privileged route and method."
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
