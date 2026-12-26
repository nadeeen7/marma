"""Session Fixation & Post-Demotion Authorization Check (OWASP API2:2023 / API5:2023)."""

from __future__ import annotations

import json
from urllib.parse import urlsplit

from app.db.models import RoleHint
from engine.base import BaseCheck, CheckResult, Confidence, FindingData, Severity
from engine.context import DecryptedAuthProfile, EndpointSnapshot, ScanContext

_LOGIN_ACTION_HINTS = ("/login", "/signin", "/password", "/auth/login")
_ROLE_CHANGE_HINTS = ("/role", "/demote", "/promote", "/permissions")
_ADMIN_HINTS = ("/admin", "/internal", "/audit")


def _join_url(base_url: str, path: str) -> str:
    if path.startswith(("http://", "https://")):
        return path
    parsed_base = urlsplit(base_url)
    base_path = parsed_base.path.rstrip("/")
    clean_path = path if path.startswith("/") else f"/{path}"
    if base_path and (clean_path == base_path or clean_path.startswith(f"{base_path}/")):
        return f"{parsed_base.scheme}://{parsed_base.netloc}{clean_path}"
    return f"{base_url.rstrip('/')}{clean_path}"


def _find_ep(
    ctx: ScanContext, hints: tuple[str, ...], *, method: str | None = None
) -> EndpointSnapshot | None:
    for ep in ctx.endpoints:
        if "{" in ep.path:
            continue
        if method and ep.method.upper() != method:
            continue
        if any(h in ep.path.lower() for h in hints):
            return ep
    return None


def _extract_token(body_text: str) -> str | None:
    try:
        parsed = json.loads(body_text)
    except ValueError:
        return None
    if not isinstance(parsed, dict):
        return None
    for key in ("access_token", "token", "session_id", "jwt"):
        val = parsed.get(key)
        if isinstance(val, str) and val.strip():
            return val.strip()
    return None


def _split_profiles(
    profiles: list[DecryptedAuthProfile],
) -> tuple[DecryptedAuthProfile, DecryptedAuthProfile]:
    admins = [p for p in profiles if p.role_hint == RoleHint.ADMIN]
    others = [p for p in profiles if p.role_hint != RoleHint.ADMIN]
    if admins and others:
        return admins[0], others[0]
    return profiles[0], profiles[1]


class SessionAuthorizationCheck(BaseCheck):
    """Checks token rotation on privilege actions and stale authorization after role demotion."""

    id = "session_authorization"
    name = "Session Rotation & Role Demotion Enforcement"
    owasp = "API2:2023"
    description = (
        "Checks whether a new session/token identifier is issued on privilege-relevant actions "
        "and whether old tokens lose privileged access after role demotion."
    )
    intrusive = False
    requires: list[str] = ["two_auth_profiles"]

    def run(self, ctx: ScanContext) -> list[CheckResult]:
        if len(ctx.auth_profiles) < 2:
            return [
                CheckResult.skipped(
                    "needs at least 2 auth profiles",
                    check_id=self.id,
                )
            ]

        admin_profile, user_profile = _split_profiles(ctx.auth_profiles)
        login_ep = _find_ep(ctx, _LOGIN_ACTION_HINTS, method="POST")
        role_ep = _find_ep(ctx, _ROLE_CHANGE_HINTS, method="POST")
        admin_ep = _find_ep(ctx, _ADMIN_HINTS, method="GET")

        if login_ep is None and (role_ep is None or admin_ep is None):
            return [
                CheckResult.skipped(
                    "no login/privilege-action or role-change capability identifiable on target",
                    check_id=self.id,
                )
            ]

        results: list[CheckResult] = []

        # Sub-check 1: Session/token identifier rotation on login/privilege action.
        if login_ep is not None and user_profile.secret:
            login_url = _join_url(ctx.target.base_url, login_ep.path)
            payload = user_profile.extra.get("login_payload") or {
                "username": user_profile.label,
                "password": "marma-session-check",
            }
            resp = ctx.http.post(login_url, auth_profile=user_profile, json=payload)
            ex = ctx.http.last_exchange
            new_tok = _extract_token(resp.text) if 200 <= resp.status_code < 300 else None
            if new_tok and new_tok == user_profile.secret:
                results.append(
                    CheckResult.finding(
                        FindingData(
                            check_id=f"{self.id}:fixation",
                            title=f"Token/session not rotated on {login_ep.path}",
                            severity=Severity.MEDIUM,
                            confidence=Confidence.HIGH,
                            owasp_category=self.owasp,
                            cwe="CWE-384",
                            description=(
                                f"Sending a privilege/login request to {login_ep.path} while "
                                "presenting an existing token returned the exact same token."
                            ),
                            impact="Session fixation or stale credential reuse remains possible.",
                            remediation="Issue a fresh session/token identifier on authentication.",
                            endpoint_id=login_ep.id,
                            method="POST",
                            path=login_ep.path,
                            evidence=[ex.to_evidence(note="Same token reused")] if ex else [],
                        ),
                        check_id=f"{self.id}:fixation",
                        endpoint_id=login_ep.id,
                    )
                )
            elif 200 <= resp.status_code < 300:
                results.append(
                    CheckResult.passed(check_id=f"{self.id}:fixation", endpoint_id=login_ep.id)
                )

        # Sub-check 2: Old token still works on admin endpoint after role demotion.
        if role_ep is not None and admin_ep is not None:
            role_url = _join_url(ctx.target.base_url, role_ep.path)
            admin_url = _join_url(ctx.target.base_url, admin_ep.path)
            demote_resp = ctx.http.post(
                role_url,
                auth_profile=admin_profile,
                json={"user": user_profile.label, "role": "user"},
            )
            demote_ex = ctx.http.last_exchange
            if 200 <= demote_resp.status_code < 300:
                after_resp = ctx.http.get(admin_url, auth_profile=user_profile)
                after_ex = ctx.http.last_exchange
                if 200 <= after_resp.status_code < 300:
                    ev = []
                    if demote_ex is not None:
                        ev.append(demote_ex.to_evidence(note="Role demotion request"))
                    if after_ex is not None:
                        ev.append(
                            after_ex.to_evidence(
                                note="Old token still granted access to admin endpoint"
                            )
                        )
                    results.append(
                        CheckResult.finding(
                            FindingData(
                                check_id=f"{self.id}:stale_role",
                                title=(
                                    f"Old token retains access to {admin_ep.path} after "
                                    "role demotion"
                                ),
                                severity=Severity.HIGH,
                                confidence=Confidence.HIGH,
                                owasp_category="API5:2023",
                                cwe="CWE-613",
                                description=(
                                    f"After demoting '{user_profile.label}' via {role_ep.path}, "
                                    f"the old token still received HTTP {after_resp.status_code} "
                                    f"on {admin_ep.path}."
                                ),
                                impact=(
                                    "Demoted or revoked users retain stale privileged access "
                                    "until token expiration."
                                ),
                                remediation=(
                                    "Check current server-side role/permissions on each request "
                                    "and revoke active tokens upon role change."
                                ),
                                endpoint_id=admin_ep.id,
                                method="GET",
                                path=admin_ep.path,
                                evidence=ev,
                            ),
                            check_id=f"{self.id}:stale_role",
                            endpoint_id=admin_ep.id,
                        )
                    )
                else:
                    results.append(
                        CheckResult.passed(
                            check_id=f"{self.id}:stale_role", endpoint_id=admin_ep.id
                        )
                    )

        if not results:
            return [
                CheckResult.skipped(
                    "neither fixation nor role-demotion probe produced an applicable check",
                    check_id=self.id,
                )
            ]
        return results
