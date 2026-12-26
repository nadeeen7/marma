"""Refresh Token Security Check (OWASP API2:2023)."""

from __future__ import annotations

import json
from urllib.parse import urlsplit

from engine.base import BaseCheck, CheckResult, Confidence, FindingData, Severity
from engine.context import DecryptedAuthProfile, EndpointSnapshot, ScanContext

_REFRESH_HINTS = ("/refresh", "/token/refresh", "/auth/refresh")
_LOGOUT_HINTS = ("/logout", "/signout", "/revoke", "/auth/logout")


def _join_url(base_url: str, path: str) -> str:
    if path.startswith(("http://", "https://")):
        return path
    parsed_base = urlsplit(base_url)
    base_path = parsed_base.path.rstrip("/")
    clean_path = path if path.startswith("/") else f"/{path}"
    if base_path and (clean_path == base_path or clean_path.startswith(f"{base_path}/")):
        return f"{parsed_base.scheme}://{parsed_base.netloc}{clean_path}"
    return f"{base_url.rstrip('/')}{clean_path}"


def _find_refresh_profile(ctx: ScanContext) -> tuple[DecryptedAuthProfile, str] | None:
    for profile in ctx.auth_profiles:
        rt = profile.refresh_token or profile.extra.get("refresh_token")
        if isinstance(rt, str) and rt.strip():
            return profile, rt.strip()
    return None


def _find_endpoint_by_hints(
    ctx: ScanContext, hints: tuple[str, ...], explicit: object
) -> tuple[str | None, EndpointSnapshot | None]:
    if isinstance(explicit, str) and explicit.strip():
        return _join_url(ctx.target.base_url, explicit.strip()), None
    for ep in ctx.endpoints:
        lowered = ep.path.lower()
        if any(h in lowered for h in hints):
            return _join_url(ctx.target.base_url, ep.path), ep
    return None, None


def _extract_token(body_text: str) -> str | None:
    try:
        parsed = json.loads(body_text)
    except ValueError:
        return None
    if not isinstance(parsed, dict):
        return None
    for key in ("access_token", "token", "jwt"):
        val = parsed.get(key)
        if isinstance(val, str) and val.strip():
            return val.strip()
    return None


class RefreshTokenSecurityCheck(BaseCheck):
    """Tests refresh token rotation (reuse rejection) and post-logout revocation."""

    id = "refresh_token_security"
    name = "Refresh Token Rotation & Revocation"
    owasp = "API2:2023"
    description = (
        "Checks whether a configured refresh token can be reused after rotation and whether "
        "it remains valid after explicit logout/revocation."
    )
    intrusive = False
    requires: list[str] = ["auth_profile"]

    def run(self, ctx: ScanContext) -> list[CheckResult]:
        found = _find_refresh_profile(ctx)
        if found is None:
            return [
                CheckResult.skipped(
                    "no auth profile with a refresh_token configured",
                    check_id=self.id,
                )
            ]

        profile, refresh_token = found
        refresh_url, refresh_ep = _find_endpoint_by_hints(
            ctx, _REFRESH_HINTS, profile.extra.get("refresh_url")
        )
        if refresh_url is None:
            return [
                CheckResult.skipped(
                    "no refresh endpoint found in target endpoints or auth profile extra",
                    check_id=self.id,
                )
            ]

        refresh_ep_id = refresh_ep.id if refresh_ep is not None else None
        refresh_path = urlsplit(refresh_url).path or "/refresh"
        results: list[CheckResult] = []

        # Sub-check 1: Exchange once, then replay the same refresh token.
        first_resp = ctx.http.post(refresh_url, json={"refresh_token": refresh_token})
        first_ex = ctx.http.last_exchange
        if not (200 <= first_resp.status_code < 300):
            return [
                CheckResult.skipped(
                    f"initial refresh exchange returned HTTP {first_resp.status_code}",
                    check_id=self.id,
                    endpoint_id=refresh_ep_id,
                )
            ]

        rotated_rt = refresh_token
        try:
            first_json = json.loads(first_resp.text)
            if isinstance(first_json, dict) and isinstance(first_json.get("refresh_token"), str):
                rotated_rt = first_json["refresh_token"]
        except ValueError:
            pass

        replay_resp = ctx.http.post(refresh_url, json={"refresh_token": refresh_token})
        replay_ex = ctx.http.last_exchange
        if 200 <= replay_resp.status_code < 300 and _extract_token(replay_resp.text) is not None:
            evidence = []
            if first_ex is not None:
                evidence.append(first_ex.to_evidence(note="Initial refresh token exchange"))
            if replay_ex is not None:
                evidence.append(
                    replay_ex.to_evidence(note="Replayed same refresh token and received new token")
                )
            results.append(
                CheckResult.finding(
                    FindingData(
                        check_id=f"{self.id}:reuse",
                        title=f"Refresh token reuse allowed on {refresh_path}",
                        severity=Severity.HIGH,
                        confidence=Confidence.HIGH,
                        owasp_category=self.owasp,
                        cwe="CWE-613",
                        description=(
                            f"Replaying an already-exchanged refresh token on {refresh_path} "
                            "still issued a new access token."
                        ),
                        impact=(
                            "Stolen refresh tokens can be replayed repeatedly without detection "
                            "or rotation invalidation."
                        ),
                        remediation=(
                            "Implement single-use refresh token rotation and revoke the token "
                            "family on reuse detection."
                        ),
                        endpoint_id=refresh_ep_id,
                        method="POST",
                        path=refresh_path,
                        evidence=evidence,
                    ),
                    check_id=f"{self.id}:reuse",
                    endpoint_id=refresh_ep_id,
                )
            )
        else:
            results.append(
                CheckResult.passed(check_id=f"{self.id}:reuse", endpoint_id=refresh_ep_id)
            )

        # Sub-check 2: Post-logout refresh revocation.
        logout_url, logout_ep = _find_endpoint_by_hints(
            ctx, _LOGOUT_HINTS, profile.extra.get("logout_url")
        )
        if logout_url is None:
            results.append(
                CheckResult.skipped(
                    "no logout endpoint identifiable to test post-logout refresh revocation",
                    check_id=f"{self.id}:after_logout",
                )
            )
            return results

        logout_resp = ctx.http.post(
            logout_url,
            auth_profile=profile,
            json={"refresh_token": rotated_rt},
        )
        logout_ex = ctx.http.last_exchange
        if not (200 <= logout_resp.status_code < 300):
            results.append(
                CheckResult.skipped(
                    f"logout endpoint returned HTTP {logout_resp.status_code}",
                    check_id=f"{self.id}:after_logout",
                    endpoint_id=logout_ep.id if logout_ep else None,
                )
            )
            return results

        post_logout_resp = ctx.http.post(refresh_url, json={"refresh_token": rotated_rt})
        post_logout_ex = ctx.http.last_exchange
        if (
            200 <= post_logout_resp.status_code < 300
            and _extract_token(post_logout_resp.text) is not None
        ):
            ev2 = []
            if logout_ex is not None:
                ev2.append(logout_ex.to_evidence(note="Explicit logout request"))
            if post_logout_ex is not None:
                ev2.append(
                    post_logout_ex.to_evidence(note="Refresh token still accepted after logout")
                )
            results.append(
                CheckResult.finding(
                    FindingData(
                        check_id=f"{self.id}:after_logout",
                        title=f"Refresh token remains valid after logout ({refresh_path})",
                        severity=Severity.HIGH,
                        confidence=Confidence.HIGH,
                        owasp_category=self.owasp,
                        cwe="CWE-613",
                        description=(
                            f"After calling logout ({urlsplit(logout_url).path}), the refresh "
                            f"token was still accepted by {refresh_path}."
                        ),
                        impact="User logout does not terminate persistent refresh sessions.",
                        remediation="Revoke all associated refresh tokens on logout.",
                        endpoint_id=refresh_ep_id,
                        method="POST",
                        path=refresh_path,
                        evidence=ev2,
                    ),
                    check_id=f"{self.id}:after_logout",
                    endpoint_id=refresh_ep_id,
                )
            )
        else:
            results.append(
                CheckResult.passed(
                    check_id=f"{self.id}:after_logout",
                    endpoint_id=refresh_ep_id,
                )
            )

        return results
