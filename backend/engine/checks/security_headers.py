"""HTTP Security Headers (OWASP API8:2023) check plugin."""

from __future__ import annotations

import re
from urllib.parse import urlsplit

from engine.base import BaseCheck, CheckResult, Confidence, FindingData, Severity
from engine.context import EndpointSnapshot, ScanContext

_MIN_HSTS_MAX_AGE = 31536000  # 1 year
_MAX_AGE_RE = re.compile(r"(?:^|[;\s])max-age\s*=\s*(\d+)", re.IGNORECASE)
_AUTH_PATH_HINTS = ("/auth", "/login", "/token", "/signin", "/oauth", "/session", "/refresh")
_VALID_XFO_VALUES = frozenset({"deny", "sameorigin"})


def _join_url(base_url: str, path: str) -> str:
    parsed_base = urlsplit(base_url)
    base_path = parsed_base.path.rstrip("/")
    clean_path = path if path.startswith("/") else f"/{path}"
    if base_path and (clean_path == base_path or clean_path.startswith(f"{base_path}/")):
        return f"{parsed_base.scheme}://{parsed_base.netloc}{clean_path}"
    return f"{base_url.rstrip('/')}{clean_path}"


def _is_auth_path(path: str) -> bool:
    lowered = path.lower()
    return any(hint in lowered for hint in _AUTH_PATH_HINTS)


def _pick_primary_endpoint(ctx: ScanContext) -> tuple[str, EndpointSnapshot | None, str]:
    candidates = [ep for ep in ctx.endpoints if ep.method.upper() == "GET" and "{" not in ep.path]
    chosen = next(
        (ep for ep in candidates if ep.path == "/"), candidates[0] if candidates else None
    )
    if chosen is not None:
        return _join_url(ctx.target.base_url, chosen.path), chosen, chosen.path
    parsed = urlsplit(ctx.target.base_url)
    return ctx.target.base_url, None, parsed.path or "/"


def _pick_auth_endpoint(ctx: ScanContext, primary_path: str) -> EndpointSnapshot | None:
    for ep in ctx.endpoints:
        if ep.method.upper() == "GET" and "{" not in ep.path and _is_auth_path(ep.path):
            if ep.path != primary_path:
                return ep
    return None


def _make_finding_result(
    *,
    check_id: str,
    title: str,
    severity: Severity,
    cwe: str,
    description: str,
    remediation: str,
    endpoint_id: object,
    path: str,
    exchange: object,
    note: str,
) -> CheckResult:
    evidence = [exchange.to_evidence(note=note)] if exchange is not None else []
    return CheckResult.finding(
        FindingData(
            check_id=check_id,
            title=title,
            severity=severity,
            confidence=Confidence.HIGH,
            owasp_category="API8:2023",
            cwe=cwe,
            description=description,
            remediation=remediation,
            endpoint_id=endpoint_id,  # type: ignore[arg-type]
            method="GET",
            path=path,
            evidence=evidence,
        ),
        check_id=check_id,
        endpoint_id=endpoint_id,  # type: ignore[arg-type]
    )


class SecurityHeadersCheck(BaseCheck):
    """Checks presence and strength of recommended HTTP security headers."""

    id = "security_headers"
    name = "HTTP Security Headers"
    owasp = "API8:2023"
    description = (
        "Inspects HSTS (max-age, includeSubDomains), X-Content-Type-Options, "
        "Content-Security-Policy, Cache-Control (no-store on auth/token responses), "
        "X-Frame-Options/frame-ancestors, Referrer-Policy, and version-leak headers."
    )
    intrusive = False
    requires: list[str] = []

    def run(self, ctx: ScanContext) -> list[CheckResult]:
        probe_url, endpoint, norm_path = _pick_primary_endpoint(ctx)
        endpoint_id = endpoint.id if endpoint is not None else None
        auth_profile = ctx.auth_profiles[0] if ctx.auth_profiles else None

        resp = ctx.http.get(probe_url, auth_profile=auth_profile)
        exchange = ctx.http.last_exchange
        headers = resp.headers
        results: list[CheckResult] = []

        # 1. Strict-Transport-Security (HSTS)
        hsts = headers.get("strict-transport-security", "").strip()
        if not hsts:
            results.append(
                _make_finding_result(
                    check_id="security_headers:hsts",
                    title="Missing Strict-Transport-Security (HSTS) header",
                    severity=Severity.MEDIUM,
                    cwe="CWE-319",
                    description=(
                        f"Response from {norm_path} did not include Strict-Transport-Security."
                    ),
                    remediation=(
                        "Add 'Strict-Transport-Security: max-age=31536000; includeSubDomains' "
                        "over HTTPS."
                    ),
                    endpoint_id=endpoint_id,
                    path=norm_path,
                    exchange=exchange,
                    note="Missing HSTS header",
                )
            )
        else:
            match = _MAX_AGE_RE.search(hsts)
            max_age = int(match.group(1)) if match else 0
            has_subdomains = "includesubdomains" in hsts.lower()
            issues: list[str] = []
            if max_age < _MIN_HSTS_MAX_AGE:
                issues.append(f"max-age={max_age} is below {_MIN_HSTS_MAX_AGE}")
            if not has_subdomains:
                issues.append("missing includeSubDomains")
            if issues:
                results.append(
                    _make_finding_result(
                        check_id="security_headers:hsts",
                        title="Weak Strict-Transport-Security (HSTS) configuration",
                        severity=Severity.LOW,
                        cwe="CWE-319",
                        description=(
                            f"HSTS header on {norm_path} ('{hsts}') has weaknesses: "
                            + ", ".join(issues)
                            + "."
                        ),
                        remediation=(
                            "Set 'Strict-Transport-Security: max-age=31536000; includeSubDomains'."
                        ),
                        endpoint_id=endpoint_id,
                        path=norm_path,
                        exchange=exchange,
                        note="Weak HSTS header",
                    )
                )

        # 2. X-Content-Type-Options
        xcto = headers.get("x-content-type-options", "").strip().lower()
        if xcto != "nosniff":
            detail = "missing" if not xcto else f"set to '{headers.get('x-content-type-options')}'"
            results.append(
                _make_finding_result(
                    check_id="security_headers:x_content_type_options",
                    title="Missing or invalid X-Content-Type-Options header",
                    severity=Severity.LOW,
                    cwe="CWE-16",
                    description=f"X-Content-Type-Options on {norm_path} is {detail}.",
                    remediation="Set 'X-Content-Type-Options: nosniff' on all responses.",
                    endpoint_id=endpoint_id,
                    path=norm_path,
                    exchange=exchange,
                    note="Missing/invalid X-Content-Type-Options",
                )
            )

        # 3. Content-Security-Policy
        csp = headers.get("content-security-policy", "").strip()
        if not csp:
            results.append(
                _make_finding_result(
                    check_id="security_headers:csp",
                    title="Missing Content-Security-Policy header",
                    severity=Severity.MEDIUM,
                    cwe="CWE-693",
                    description=f"Response from {norm_path} did not include a CSP header.",
                    remediation=(
                        "Add a strict Content-Security-Policy (e.g. default-src 'none'; "
                        "frame-ancestors 'none')."
                    ),
                    endpoint_id=endpoint_id,
                    path=norm_path,
                    exchange=exchange,
                    note="Missing CSP header",
                )
            )

        # 4. Clickjacking protection (X-Frame-Options or CSP frame-ancestors)
        xfo = headers.get("x-frame-options", "").strip().lower()
        has_frame_ancestors = "frame-ancestors" in csp.lower()
        if xfo not in _VALID_XFO_VALUES and not has_frame_ancestors:
            results.append(
                _make_finding_result(
                    check_id="security_headers:clickjacking",
                    title="Missing X-Frame-Options or CSP frame-ancestors directive",
                    severity=Severity.LOW,
                    cwe="CWE-1021",
                    description=(
                        f"Response from {norm_path} lacks clickjacking protection "
                        "(neither X-Frame-Options DENY/SAMEORIGIN nor CSP frame-ancestors)."
                    ),
                    remediation=(
                        "Set 'X-Frame-Options: DENY' or include CSP 'frame-ancestors \\'none\\''."
                    ),
                    endpoint_id=endpoint_id,
                    path=norm_path,
                    exchange=exchange,
                    note="Missing clickjacking header",
                )
            )

        # 5. Referrer-Policy
        referrer_policy = headers.get("referrer-policy", "").strip()
        if not referrer_policy:
            results.append(
                _make_finding_result(
                    check_id="security_headers:referrer_policy",
                    title="Missing Referrer-Policy header",
                    severity=Severity.LOW,
                    cwe="CWE-200",
                    description=f"Response from {norm_path} did not include Referrer-Policy.",
                    remediation=(
                        "Set 'Referrer-Policy: strict-origin-when-cross-origin' or 'no-referrer'."
                    ),
                    endpoint_id=endpoint_id,
                    path=norm_path,
                    exchange=exchange,
                    note="Missing Referrer-Policy",
                )
            )

        # 6. Cache-Control: no-store on auth/token/authenticated responses
        cache_targets: list[tuple[str, object, str, object]] = []
        if _is_auth_path(norm_path) or auth_profile is not None:
            cache_targets.append(
                (norm_path, endpoint_id, headers.get("cache-control", ""), exchange)
            )

        auth_ep = _pick_auth_endpoint(ctx, norm_path)
        if auth_ep is not None:
            auth_url = _join_url(ctx.target.base_url, auth_ep.path)
            auth_resp = ctx.http.get(auth_url, auth_profile=auth_profile)
            auth_ex = ctx.http.last_exchange
            cache_targets.append(
                (auth_ep.path, auth_ep.id, auth_resp.headers.get("cache-control", ""), auth_ex)
            )

        for cc_path, cc_ep_id, cc_val, cc_ex in cache_targets:
            directives = {
                d.strip().lower().split("=", 1)[0] for d in cc_val.split(",") if d.strip()
            }
            if "no-store" not in directives:
                results.append(
                    _make_finding_result(
                        check_id="security_headers:cache_control",
                        title="Missing Cache-Control: no-store on auth/token response",
                        severity=Severity.MEDIUM,
                        cwe="CWE-525",
                        description=(
                            f"Auth/authenticated response from {cc_path} is missing "
                            "'no-store' in Cache-Control."
                        ),
                        remediation=(
                            "Set 'Cache-Control: no-store' on auth and sensitive responses."
                        ),
                        endpoint_id=cc_ep_id,
                        path=cc_path,
                        exchange=cc_ex,
                        note="Missing Cache-Control: no-store",
                    )
                )
                break

        # 7. Version-leaking headers (Server, X-Powered-By)
        leaked = [
            f"{name}: {headers.get(name)}"
            for name in ("server", "x-powered-by")
            if headers.get(name, "").strip()
        ]
        if leaked:
            results.append(
                _make_finding_result(
                    check_id="security_headers:version_leak",
                    title="Server/framework version-leaking headers exposed",
                    severity=Severity.LOW,
                    cwe="CWE-200",
                    description=(
                        f"Response from {norm_path} exposed identifying header(s): "
                        + ", ".join(leaked)
                        + "."
                    ),
                    remediation=(
                        "Suppress or strip 'Server' and 'X-Powered-By' headers at the proxy "
                        "or application server."
                    ),
                    endpoint_id=endpoint_id,
                    path=norm_path,
                    exchange=exchange,
                    note="Version-leaking headers present",
                )
            )

        if not results:
            return [CheckResult.passed(check_id=self.id, endpoint_id=endpoint_id)]

        return results
