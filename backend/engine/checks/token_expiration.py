"""Active Token Expiration Check (OWASP API2:2023)."""

from __future__ import annotations

import time

from engine.base import BaseCheck, CheckResult, Confidence, FindingData, Severity
from engine.checks.jwt_checks import _find_jwt_profile, _pick_probe_url
from engine.context import ScanContext

_NEAR_EXPIRY_WINDOW_S = 2.0


class TokenExpirationCheck(BaseCheck):
    """Actively replays near-expiry or expired JWTs to verify server-side rejection."""

    id = "token_expiration"
    name = "Active Token Expiration Enforcement"
    owasp = "API2:2023"
    description = (
        "Actively replays an expired or near-expiry auth token against the target to verify "
        "the server rejects expired credentials (distinct from passive claim inspection)."
    )
    intrusive = False
    requires: list[str] = ["auth_profile"]

    def run(self, ctx: ScanContext) -> list[CheckResult]:
        found = _find_jwt_profile(ctx.auth_profiles)
        if found is None:
            return [
                CheckResult.skipped(
                    "needs a jwt or bearer auth profile with a 3-segment JWT token",
                    check_id=self.id,
                )
            ]

        profile, (_header, payload, _hb, _pb, _sb) = found
        exp = payload.get("exp")
        if exp is None or isinstance(exp, bool) or not isinstance(exp, (int, float)):
            return [
                CheckResult.skipped(
                    "token has no numeric 'exp' claim for active expiration testing "
                    "(covered passively by jwt_checks)",
                    check_id=self.id,
                )
            ]

        remaining = float(exp) - time.time()
        if remaining > _NEAR_EXPIRY_WINDOW_S:
            return [
                CheckResult.skipped(
                    "token is not expired or within near-expiry window; cannot test expired-token "
                    "rejection without the signing secret",
                    check_id=self.id,
                )
            ]

        if 0 < remaining <= _NEAR_EXPIRY_WINDOW_S:
            time.sleep(remaining + 0.05)

        probe_url, endpoint, norm_path = _pick_probe_url(ctx)
        endpoint_id = endpoint.id if endpoint is not None else None

        resp = ctx.http.get(probe_url, auth_profile=profile)
        ex = ctx.http.last_exchange

        if 200 <= resp.status_code < 300:
            evidence = (
                [
                    ex.to_evidence(
                        note=f"[Active] Replayed expired JWT (exp={int(exp)}) and received HTTP "
                        f"{resp.status_code}"
                    )
                ]
                if ex is not None
                else []
            )
            return [
                CheckResult.finding(
                    FindingData(
                        check_id=self.id,
                        title=f"[Active] Expired JWT accepted by server on {norm_path}",
                        severity=Severity.HIGH,
                        confidence=Confidence.HIGH,
                        owasp_category=self.owasp,
                        cwe="CWE-613",
                        description=(
                            f"Actively replayed an expired JWT (exp={int(exp)}) to {norm_path} "
                            f"and the server returned HTTP {resp.status_code} instead of rejecting "
                            "the expired credential."
                        ),
                        impact=(
                            "Stolen or leaked tokens remain valid indefinitely even after their "
                            "intended expiration timestamp."
                        ),
                        remediation=(
                            "Validate the 'exp' claim on every request and return HTTP 401 for "
                            "expired tokens."
                        ),
                        endpoint_id=endpoint_id,
                        method="GET",
                        path=norm_path,
                        evidence=evidence,
                    ),
                    check_id=self.id,
                    endpoint_id=endpoint_id,
                )
            ]

        return [CheckResult.passed(check_id=self.id, endpoint_id=endpoint_id)]
