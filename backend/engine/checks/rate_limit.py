"""Rate Limiting (OWASP API4:2023) intrusive check plugin."""

from __future__ import annotations

import time
from urllib.parse import urlsplit

from engine.base import BaseCheck, CheckResult, Confidence, FindingData, Severity
from engine.context import EndpointSnapshot, ScanContext

DEFAULT_BURST_COUNT = 20
_MAX_BURST_COUNT = 200
_MIN_BURST_COUNT = 2
_MAX_RETRY_AFTER_SLEEP_S = 1.0
_PRIMARY_LOGIN_HINTS = ("/login", "/signin", "/token", "/otp")
_SECONDARY_AUTH_HINTS = ("/auth", "/signup", "/register")
# RFC 5737 TEST-NET addresses used solely for header-rotation bypass checks.
_ROTATION_IPS = ("192.0.2.10", "198.51.100.20", "203.0.113.30")


def _join_url(base_url: str, path: str) -> str:
    parsed_base = urlsplit(base_url)
    base_path = parsed_base.path.rstrip("/")
    clean_path = path if path.startswith("/") else f"/{path}"
    if base_path and (clean_path == base_path or clean_path.startswith(f"{base_path}/")):
        return f"{parsed_base.scheme}://{parsed_base.netloc}{clean_path}"
    return f"{base_url.rstrip('/')}{clean_path}"


def _pick_target_endpoint(ctx: ScanContext) -> EndpointSnapshot | None:
    non_param = [ep for ep in ctx.endpoints if "{" not in ep.path]
    posts = [ep for ep in non_param if ep.method.upper() == "POST"]
    primary_posts = [ep for ep in posts if any(h in ep.path.lower() for h in _PRIMARY_LOGIN_HINTS)]
    if primary_posts:
        return primary_posts[0]
    secondary_posts = [
        ep for ep in posts if any(h in ep.path.lower() for h in _SECONDARY_AUTH_HINTS)
    ]
    if secondary_posts:
        return secondary_posts[0]
    if posts:
        return posts[0]
    gets = [ep for ep in non_param if ep.method.upper() == "GET"]
    if gets:
        return gets[0]
    return None


def _parse_retry_after_seconds(value: str | None) -> float | None:
    if not value:
        return None
    stripped = value.strip()
    try:
        seconds = float(stripped)
    except ValueError:
        return None
    return max(0.0, seconds)


def _send_probe(
    ctx: ScanContext,
    method: str,
    url: str,
    *,
    headers: dict[str, str] | None = None,
) -> tuple[int, str | None, object]:
    if method == "POST":
        resp = ctx.http.post(
            url,
            json={"username": "marma-probe", "password": "marma-invalid-probe"},
            headers=headers,
        )
    else:
        resp = ctx.http.get(url, headers=headers)
    return resp.status_code, resp.headers.get("retry-after"), ctx.http.last_exchange


class RateLimitCheck(BaseCheck):
    """Intrusive burst check for missing rate limiting and IP-header bypass."""

    id = "rate_limit"
    name = "Rate Limiting"
    owasp = "API4:2023"
    description = (
        "Sends a configurable burst of requests (default 20) to a login-like or POST "
        "endpoint, stops early on HTTP 429, respects Retry-After, and tests whether "
        "X-Forwarded-For / X-Real-IP rotation bypasses the limit."
    )
    intrusive = True
    requires: list[str] = ["endpoints"]

    def run(self, ctx: ScanContext) -> list[CheckResult]:
        endpoint = _pick_target_endpoint(ctx)
        if endpoint is None:
            return [
                CheckResult.skipped(
                    "no non-parameterized endpoint available for rate-limit testing",
                    check_id=self.id,
                )
            ]

        raw_burst = ctx.config.get("rate_limit_burst", DEFAULT_BURST_COUNT)
        try:
            burst_count = int(raw_burst)
        except (TypeError, ValueError):
            burst_count = DEFAULT_BURST_COUNT
        burst_count = max(_MIN_BURST_COUNT, min(_MAX_BURST_COUNT, burst_count))

        method = endpoint.method.upper()
        url = _join_url(ctx.target.base_url, endpoint.path)

        first_ex = None
        last_ex = None
        throttled_at: int | None = None
        retry_after_header: str | None = None
        pre_limit_status: int | None = None

        for idx in range(1, burst_count + 1):
            status_code, retry_after, ex = _send_probe(ctx, method, url)
            if first_ex is None:
                first_ex = ex
            last_ex = ex

            if status_code == 429 or (status_code == 503 and retry_after):
                throttled_at = idx
                retry_after_header = retry_after
                wait_s = _parse_retry_after_seconds(retry_after)
                if wait_s is not None and wait_s > 0:
                    time.sleep(min(wait_s, _MAX_RETRY_AFTER_SLEEP_S))
                break

            if pre_limit_status is None:
                pre_limit_status = status_code

        if throttled_at is None:
            evidence = []
            if first_ex is not None:
                evidence.append(first_ex.to_evidence(note=f"Burst request #1 to {endpoint.path}"))
            if last_ex is not None and last_ex is not first_ex:
                evidence.append(
                    last_ex.to_evidence(note=f"Burst request #{burst_count} (still not throttled)")
                )
            return [
                CheckResult.finding(
                    FindingData(
                        check_id=self.id,
                        title=f"No rate limiting observed on {method} {endpoint.path}",
                        severity=Severity.MEDIUM,
                        confidence=Confidence.HIGH,
                        owasp_category=self.owasp,
                        cwe="CWE-770",
                        description=(
                            f"Sent {burst_count} sequential {method} requests to {endpoint.path} "
                            "without triggering HTTP 429 or a Retry-After throttle response."
                        ),
                        impact=(
                            "Endpoints without rate limiting are vulnerable to credential "
                            "stuffing, brute-force attempts, scraping, and resource exhaustion."
                        ),
                        remediation=(
                            "Enforce per-IP and per-account rate limits (returning HTTP 429 with "
                            "Retry-After) on sensitive and authentication endpoints."
                        ),
                        endpoint_id=endpoint.id,
                        method=method,
                        path=endpoint.path,
                        evidence=evidence,
                    ),
                    check_id=self.id,
                    endpoint_id=endpoint.id,
                )
            ]

        results: list[CheckResult] = [CheckResult.passed(check_id=self.id, endpoint_id=endpoint.id)]

        # Test whether rotating X-Forwarded-For / X-Real-IP headers bypasses the rate limit.
        bypass_ex = None
        bypass_ip: str | None = None
        bypass_status: int | None = None
        for spoof_ip in _ROTATION_IPS:
            status_code, _, ex = _send_probe(
                ctx,
                method,
                url,
                headers={"X-Forwarded-For": spoof_ip, "X-Real-IP": spoof_ip},
            )
            if status_code != 429 and status_code != 503:
                bypass_ex = ex
                bypass_ip = spoof_ip
                bypass_status = status_code
                break

        if bypass_ex is not None:
            evidence = []
            if last_ex is not None:
                ra_note = f" (Retry-After: {retry_after_header})" if retry_after_header else ""
                evidence.append(
                    last_ex.to_evidence(
                        note=f"Rate limit triggered on request #{throttled_at}{ra_note}"
                    )
                )
            evidence.append(
                bypass_ex.to_evidence(
                    note=(
                        f"Bypass succeeded with X-Forwarded-For/X-Real-IP={bypass_ip} "
                        f"(HTTP {bypass_status})"
                    )
                )
            )
            results.append(
                CheckResult.finding(
                    FindingData(
                        check_id="rate_limit:header_bypass",
                        title=(
                            f"Rate limit bypassed via X-Forwarded-For / X-Real-IP on "
                            f"{method} {endpoint.path}"
                        ),
                        severity=Severity.HIGH,
                        confidence=Confidence.HIGH,
                        owasp_category=self.owasp,
                        cwe="CWE-770",
                        description=(
                            f"HTTP 429 triggered at request #{throttled_at}, but sending "
                            f"X-Forwarded-For / X-Real-IP={bypass_ip} returned "
                            f"HTTP {bypass_status}, bypassing the observed rate limit."
                        ),
                        impact=(
                            "Attackers can evade rate limits indefinitely by spoofing "
                            "client IP forwarding headers."
                        ),
                        remediation=(
                            "Ignore untrusted X-Forwarded-For / X-Real-IP headers from clients; "
                            "trust only headers set by known reverse proxies and rate-limit by "
                            "authenticated identity as well."
                        ),
                        endpoint_id=endpoint.id,
                        method=method,
                        path=endpoint.path,
                        evidence=evidence,
                    ),
                    check_id="rate_limit:header_bypass",
                    endpoint_id=endpoint.id,
                )
            )
        else:
            results.append(
                CheckResult.passed(check_id="rate_limit:header_bypass", endpoint_id=endpoint.id)
            )

        return results
