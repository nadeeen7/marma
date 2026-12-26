"""JWT Authentication Checks (OWASP API2:2023) check plugin.

All requests go through ``ctx.http`` so authorization, scope lock, rate limiting,
secret redaction, and ``http_log`` persistence apply automatically. No offline or
online HS256 secret brute-forcing is performed in this check.
"""

from __future__ import annotations

import base64
import json
import re
import time
from typing import Any
from urllib.parse import urlsplit

from app.db.models import AuthType
from engine.base import BaseCheck, CheckResult, Confidence, FindingData, Severity
from engine.context import DecryptedAuthProfile, EndpointSnapshot, ScanContext

_JWT_SEGMENT_RE = re.compile(r"^[A-Za-z0-9_-]+$")
_ONE_YEAR_SECONDS = 365 * 24 * 60 * 60
_GARBAGE_TOKEN = "not-a-valid-jwt.invalid-payload.invalid-signature"


def _join_url(base_url: str, path: str) -> str:
    parsed_base = urlsplit(base_url)
    base_path = parsed_base.path.rstrip("/")
    clean_path = path if path.startswith("/") else f"/{path}"
    if base_path and (clean_path == base_path or clean_path.startswith(f"{base_path}/")):
        return f"{parsed_base.scheme}://{parsed_base.netloc}{clean_path}"
    return f"{base_url.rstrip('/')}{clean_path}"


def _b64url_decode(segment: str) -> bytes:
    padding = "=" * (-len(segment) % 4)
    return base64.urlsafe_b64decode(segment + padding)


def _b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _parse_jwt(token: str) -> tuple[dict[str, Any], dict[str, Any], str, str, str] | None:
    """Parse a JWT into ``(header, payload, header_b64, payload_b64, sig_b64)``."""
    parts = token.strip().split(".")
    if len(parts) != 3:
        return None
    header_b64, payload_b64, sig_b64 = parts
    if not header_b64 or not payload_b64:
        return None
    if not _JWT_SEGMENT_RE.match(header_b64) or not _JWT_SEGMENT_RE.match(payload_b64):
        return None
    if sig_b64 and not _JWT_SEGMENT_RE.match(sig_b64):
        return None
    try:
        header = json.loads(_b64url_decode(header_b64).decode("utf-8"))
        payload = json.loads(_b64url_decode(payload_b64).decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        return None
    if not isinstance(header, dict) or not isinstance(payload, dict):
        return None
    return header, payload, header_b64, payload_b64, sig_b64


def _find_jwt_profile(
    profiles: list[DecryptedAuthProfile],
) -> tuple[DecryptedAuthProfile, tuple[dict[str, Any], dict[str, Any], str, str, str]] | None:
    for profile in profiles:
        if profile.type not in {AuthType.JWT, AuthType.BEARER}:
            continue
        if not profile.secret:
            continue
        parsed = _parse_jwt(profile.secret)
        if parsed is not None:
            return profile, parsed
    return None


def _pick_probe_url(ctx: ScanContext) -> tuple[str, EndpointSnapshot | None, str]:
    candidates = [ep for ep in ctx.endpoints if ep.method.upper() == "GET" and "{" not in ep.path]
    auth_candidates = [ep for ep in candidates if ep.requires_auth]
    chosen = auth_candidates[0] if auth_candidates else (candidates[0] if candidates else None)
    if chosen is not None:
        return _join_url(ctx.target.base_url, chosen.path), chosen, chosen.path
    parsed = urlsplit(ctx.target.base_url)
    return ctx.target.base_url, None, parsed.path or "/"


def _build_alg_none_token(header: dict[str, Any], payload_b64: str) -> str:
    unsigned_header = dict(header)
    unsigned_header["alg"] = "none"
    header_json = json.dumps(unsigned_header, separators=(",", ":"), sort_keys=True).encode("utf-8")
    return f"{_b64url_encode(header_json)}.{payload_b64}."


def _build_tampered_payload_token(
    header_b64: str,
    payload: dict[str, Any],
    sig_b64: str,
) -> str:
    tampered = dict(payload)
    # Modify an existing string claim by flipping one character; otherwise add a marker claim.
    modified = False
    for key in ("sub", "user", "username", "email", "role"):
        val = tampered.get(key)
        if isinstance(val, str) and val:
            last = val[-1]
            replacement = "x" if last != "x" else "y"
            tampered[key] = val[:-1] + replacement
            modified = True
            break
    if not modified:
        tampered["_marma_tamper"] = not bool(tampered.get("_marma_tamper", False))

    tampered_json = json.dumps(tampered, separators=(",", ":"), sort_keys=True).encode("utf-8")
    return f"{header_b64}.{_b64url_encode(tampered_json)}.{sig_b64}"


def _responses_look_similar(baseline_body: str, candidate_body: str) -> bool:
    base_clean = baseline_body.strip()
    cand_clean = candidate_body.strip()
    if not base_clean or not cand_clean:
        return False
    if base_clean == cand_clean:
        return True
    try:
        base_json = json.loads(base_clean)
        cand_json = json.loads(cand_clean)
    except ValueError:
        return False
    if isinstance(base_json, dict) and isinstance(cand_json, dict):
        base_keys = set(base_json.keys())
        cand_keys = set(cand_json.keys())
        return bool(base_keys) and base_keys == cand_keys
    if isinstance(base_json, list) and isinstance(cand_json, list):
        return True
    return False


class JwtChecks(BaseCheck):
    """JWT authentication checks covering active and passive API2:2023 controls."""

    id = "jwt_checks"
    name = "JWT Authentication Checks"
    owasp = "API2:2023"
    description = (
        "Tests JWT validation: [Active] alg=none acceptance, [Active] unverified signature "
        "tampering, [Passive] missing/weak exp claim audit, and [Active] missing vs invalid "
        "token handling."
    )
    intrusive = False
    requires: list[str] = ["auth_profile"]

    def run(self, ctx: ScanContext) -> list[CheckResult]:
        found = _find_jwt_profile(ctx.auth_profiles)
        if found is None:
            return [
                CheckResult.skipped(
                    "needs a jwt or bearer auth profile with a valid JWT token",
                    check_id=self.id,
                )
            ]

        profile, (header, payload, header_b64, payload_b64, sig_b64) = found
        header_name = profile.header_name or "Authorization"
        probe_url, endpoint, norm_path = _pick_probe_url(ctx)
        endpoint_id = endpoint.id if endpoint is not None else None

        baseline_resp = ctx.http.get(probe_url, auth_profile=profile)
        baseline_ex = ctx.http.last_exchange
        baseline_ok = 200 <= baseline_resp.status_code < 300

        results: list[CheckResult] = []

        # Sub-check (c): Passive JWT expiry audit (+ active observation if already expired & 2xx).
        results.append(
            self._check_expiry(
                payload=payload,
                baseline_ok=baseline_ok,
                baseline_ex=baseline_ex,
                endpoint_id=endpoint_id,
                norm_path=norm_path,
            )
        )

        if not baseline_ok:
            reason = (
                f"baseline request returned HTTP {baseline_resp.status_code}, "
                "expected 2xx before running active JWT probes"
            )
            for sub_id in (
                "jwt_checks:alg_none",
                "jwt_checks:signature_not_verified",
                "jwt_checks:missing_vs_invalid",
            ):
                results.append(
                    CheckResult.skipped(
                        reason,
                        check_id=sub_id,
                        endpoint_id=endpoint_id,
                    )
                )
            return results

        # Sub-check (a): Active alg=none acceptance.
        results.append(
            self._check_alg_none(
                ctx=ctx,
                probe_url=probe_url,
                header_name=header_name,
                header=header,
                payload_b64=payload_b64,
                baseline_body=baseline_resp.text,
                baseline_ex=baseline_ex,
                endpoint_id=endpoint_id,
                norm_path=norm_path,
            )
        )

        # Sub-check (b): Active tampered payload / signature verification check.
        results.append(
            self._check_tampered_signature(
                ctx=ctx,
                probe_url=probe_url,
                header_name=header_name,
                header_b64=header_b64,
                payload=payload,
                sig_b64=sig_b64,
                baseline_body=baseline_resp.text,
                baseline_ex=baseline_ex,
                endpoint_id=endpoint_id,
                norm_path=norm_path,
            )
        )

        # Sub-check (d): Active missing vs invalid token behaviour.
        results.append(
            self._check_missing_vs_invalid(
                ctx=ctx,
                probe_url=probe_url,
                header_name=header_name,
                baseline_body=baseline_resp.text,
                baseline_ex=baseline_ex,
                endpoint_id=endpoint_id,
                norm_path=norm_path,
            )
        )

        return results

    def _check_alg_none(
        self,
        *,
        ctx: ScanContext,
        probe_url: str,
        header_name: str,
        header: dict[str, Any],
        payload_b64: str,
        baseline_body: str,
        baseline_ex: Any,
        endpoint_id: Any,
        norm_path: str,
    ) -> CheckResult:
        sub_id = "jwt_checks:alg_none"
        forged_token = _build_alg_none_token(header, payload_b64)
        resp = ctx.http.get(
            probe_url,
            auth_profile=None,
            headers={header_name: f"Bearer {forged_token}"},
        )
        probe_ex = ctx.http.last_exchange

        if resp.status_code in {401, 403}:
            return CheckResult.passed(check_id=sub_id, endpoint_id=endpoint_id)

        if 200 <= resp.status_code < 300 and _responses_look_similar(baseline_body, resp.text):
            evidence = []
            if baseline_ex is not None:
                evidence.append(baseline_ex.to_evidence(note="Baseline request with valid JWT"))
            if probe_ex is not None:
                evidence.append(
                    probe_ex.to_evidence(note="[Active] Probe with alg=none unsigned JWT")
                )
            return CheckResult.finding(
                FindingData(
                    check_id=sub_id,
                    title="[Active] JWT alg=none unsigned token accepted",
                    severity=Severity.CRITICAL,
                    confidence=Confidence.HIGH,
                    owasp_category=self.owasp,
                    cwe="CWE-347",
                    description=(
                        f"The endpoint {norm_path} accepted a forged JWT whose header set "
                        "alg='none' with an empty signature, returning the same response "
                        "structure as a valid authenticated request."
                    ),
                    impact=(
                        "An attacker can forge arbitrary JWTs (including admin claims) "
                        "without knowing the server signing key."
                    ),
                    remediation=(
                        "Enforce an explicit allow-list of expected signing algorithms "
                        "(e.g. RS256/HS256) and always reject alg='none'."
                    ),
                    endpoint_id=endpoint_id,
                    method="GET",
                    path=norm_path,
                    evidence=evidence,
                ),
                check_id=sub_id,
                endpoint_id=endpoint_id,
            )

        return CheckResult.skipped(
            f"[Active] inconclusive response HTTP {resp.status_code} for alg=none probe",
            check_id=sub_id,
            endpoint_id=endpoint_id,
        )

    def _check_tampered_signature(
        self,
        *,
        ctx: ScanContext,
        probe_url: str,
        header_name: str,
        header_b64: str,
        payload: dict[str, Any],
        sig_b64: str,
        baseline_body: str,
        baseline_ex: Any,
        endpoint_id: Any,
        norm_path: str,
    ) -> CheckResult:
        sub_id = "jwt_checks:signature_not_verified"
        if not sig_b64:
            return CheckResult.skipped(
                "[Active] original JWT has no signature segment to test tampering against",
                check_id=sub_id,
                endpoint_id=endpoint_id,
            )

        tampered_token = _build_tampered_payload_token(header_b64, payload, sig_b64)
        resp = ctx.http.get(
            probe_url,
            auth_profile=None,
            headers={header_name: f"Bearer {tampered_token}"},
        )
        probe_ex = ctx.http.last_exchange

        if resp.status_code in {401, 403}:
            return CheckResult.passed(check_id=sub_id, endpoint_id=endpoint_id)

        if 200 <= resp.status_code < 300 and _responses_look_similar(baseline_body, resp.text):
            evidence = []
            if baseline_ex is not None:
                evidence.append(baseline_ex.to_evidence(note="Baseline request with valid JWT"))
            if probe_ex is not None:
                evidence.append(
                    probe_ex.to_evidence(
                        note="[Active] Probe with tampered JWT payload and original signature"
                    )
                )
            return CheckResult.finding(
                FindingData(
                    check_id=sub_id,
                    title=(
                        "[Active] JWT signature verification bypassed (tampered payload accepted)"
                    ),
                    severity=Severity.CRITICAL,
                    confidence=Confidence.HIGH,
                    owasp_category=self.owasp,
                    cwe="CWE-347",
                    description=(
                        f"The endpoint {norm_path} accepted a JWT whose payload was modified "
                        "while keeping the original signature intact."
                    ),
                    impact=(
                        "Attackers can tamper with JWT claims (such as user ID or role) "
                        "to impersonate other users or escalate privileges."
                    ),
                    remediation=(
                        "Always verify JWT signatures server-side using a vetted JWT library "
                        "before trusting any claim values."
                    ),
                    endpoint_id=endpoint_id,
                    method="GET",
                    path=norm_path,
                    evidence=evidence,
                ),
                check_id=sub_id,
                endpoint_id=endpoint_id,
            )

        return CheckResult.skipped(
            f"[Active] inconclusive response HTTP {resp.status_code} for tampered signature probe",
            check_id=sub_id,
            endpoint_id=endpoint_id,
        )

    def _check_expiry(
        self,
        *,
        payload: dict[str, Any],
        baseline_ok: bool,
        baseline_ex: Any,
        endpoint_id: Any,
        norm_path: str,
    ) -> CheckResult:
        sub_id = "jwt_checks:expiry"
        exp = payload.get("exp")
        now = time.time()

        evidence = (
            [
                baseline_ex.to_evidence(
                    note="[Passive] Token claim inspection (active expired-token replay requires "
                    "a validly signed expired token since signing secret is unknown)"
                )
            ]
            if baseline_ex is not None
            else []
        )

        if exp is None or isinstance(exp, bool) or not isinstance(exp, (int, float)):
            return CheckResult.finding(
                FindingData(
                    check_id=sub_id,
                    title="[Passive] JWT missing exp (expiration) claim",
                    severity=Severity.MEDIUM,
                    confidence=Confidence.HIGH,
                    owasp_category=self.owasp,
                    cwe="CWE-613",
                    description=(
                        "Passive inspection found no valid numeric 'exp' claim in the JWT "
                        "payload. Note: active replay of a forged expired token is not performed "
                        "because the signing secret is unknown."
                    ),
                    impact=(
                        "Compromised tokens without an expiration may remain valid indefinitely."
                    ),
                    remediation="Include a short-lived 'exp' claim and enforce it on verification.",
                    endpoint_id=endpoint_id,
                    method="GET",
                    path=norm_path,
                    evidence=evidence,
                ),
                check_id=sub_id,
                endpoint_id=endpoint_id,
            )

        remaining = exp - now
        if remaining < 0:
            # Active replay of an already-expired JWT is handled by token_expiration.py so the
            # passive claim-inspection check and active replay check never emit duplicate findings.
            return CheckResult.passed(check_id=sub_id, endpoint_id=endpoint_id)

        if remaining > _ONE_YEAR_SECONDS:
            days = int(remaining // 86400)
            return CheckResult.finding(
                FindingData(
                    check_id=sub_id,
                    title="[Passive] JWT has excessively long expiration (> 1 year)",
                    severity=Severity.LOW,
                    confidence=Confidence.HIGH,
                    owasp_category=self.owasp,
                    cwe="CWE-613",
                    description=(
                        f"Passive inspection found the JWT 'exp' claim is approximately {days} "
                        "days in the future (greater than 1 year). Note: active replay of a "
                        "forged expired token is not performed without the signing secret."
                    ),
                    impact=(
                        "Long-lived tokens widen the exposure window if a token is leaked "
                        "or stolen."
                    ),
                    remediation=(
                        "Use short-lived access tokens (e.g. 15-60 minutes) paired with "
                        "rotatable refresh tokens."
                    ),
                    endpoint_id=endpoint_id,
                    method="GET",
                    path=norm_path,
                    evidence=evidence,
                ),
                check_id=sub_id,
                endpoint_id=endpoint_id,
            )

        return CheckResult.passed(check_id=sub_id, endpoint_id=endpoint_id)

    def _check_missing_vs_invalid(
        self,
        *,
        ctx: ScanContext,
        probe_url: str,
        header_name: str,
        baseline_body: str,
        baseline_ex: Any,
        endpoint_id: Any,
        norm_path: str,
    ) -> CheckResult:
        sub_id = "jwt_checks:missing_vs_invalid"
        missing_resp = ctx.http.get(probe_url, auth_profile=None)
        missing_ex = ctx.http.last_exchange

        invalid_resp = ctx.http.get(
            probe_url,
            auth_profile=None,
            headers={header_name: f"Bearer {_GARBAGE_TOKEN}"},
        )
        invalid_ex = ctx.http.last_exchange

        missing_accepted = missing_resp.status_code == 200 and _responses_look_similar(
            baseline_body, missing_resp.text
        )
        invalid_accepted = invalid_resp.status_code == 200 and _responses_look_similar(
            baseline_body, invalid_resp.text
        )

        if missing_accepted or invalid_accepted:
            evidence = []
            if baseline_ex is not None:
                evidence.append(baseline_ex.to_evidence(note="Baseline request with valid JWT"))
            if missing_ex is not None:
                evidence.append(missing_ex.to_evidence(note="[Active] Probe with missing token"))
            if invalid_ex is not None:
                evidence.append(
                    invalid_ex.to_evidence(note="[Active] Probe with invalid/garbage JWT")
                )

            if missing_accepted and invalid_accepted:
                title = "[Active] Endpoint accepts missing and invalid JWT tokens"
                desc = (
                    f"The endpoint {norm_path} returned HTTP 200 with matching response content "
                    "both without an Authorization header and with a malformed Bearer token."
                )
            elif missing_accepted:
                title = "[Active] Endpoint accepts requests with missing JWT token"
                desc = (
                    f"The endpoint {norm_path} returned HTTP 200 with matching response content "
                    "when no Authorization header was sent."
                )
            else:
                title = "[Active] Endpoint accepts requests with invalid JWT token"
                desc = (
                    f"The endpoint {norm_path} returned HTTP 200 with matching response content "
                    "when a malformed Bearer token was sent."
                )

            return CheckResult.finding(
                FindingData(
                    check_id=sub_id,
                    title=title,
                    severity=Severity.HIGH,
                    confidence=Confidence.HIGH,
                    owasp_category=self.owasp,
                    cwe="CWE-306",
                    description=desc,
                    impact=(
                        "Unauthenticated callers may access protected API functionality or data."
                    ),
                    remediation=(
                        "Require authentication middleware on protected endpoints and return "
                        "HTTP 401 when credentials are missing or invalid."
                    ),
                    endpoint_id=endpoint_id,
                    method="GET",
                    path=norm_path,
                    evidence=evidence,
                ),
                check_id=sub_id,
                endpoint_id=endpoint_id,
            )

        if missing_resp.status_code in {401, 403} and invalid_resp.status_code in {401, 403}:
            return CheckResult.passed(check_id=sub_id, endpoint_id=endpoint_id)

        return CheckResult.skipped(
            f"[Active] inconclusive responses (missing={missing_resp.status_code}, "
            f"invalid={invalid_resp.status_code})",
            check_id=sub_id,
            endpoint_id=endpoint_id,
        )
