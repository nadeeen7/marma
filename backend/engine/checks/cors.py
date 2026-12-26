"""CORS Misconfiguration (OWASP API8:2023) check plugin."""

from __future__ import annotations

from urllib.parse import urlsplit

from engine.base import BaseCheck, CheckResult, Confidence, FindingData, Severity
from engine.context import EndpointSnapshot, ScanContext


def _join_url(base_url: str, path: str) -> str:
    parsed_base = urlsplit(base_url)
    base_path = parsed_base.path.rstrip("/")
    clean_path = path if path.startswith("/") else f"/{path}"
    if base_path and (clean_path == base_path or clean_path.startswith(f"{base_path}/")):
        return f"{parsed_base.scheme}://{parsed_base.netloc}{clean_path}"
    return f"{base_url.rstrip('/')}{clean_path}"


def _pick_probe_url(ctx: ScanContext) -> tuple[str, EndpointSnapshot | None, str]:
    candidates = [ep for ep in ctx.endpoints if ep.method.upper() == "GET" and "{" not in ep.path]
    chosen = candidates[0] if candidates else None
    if chosen is not None:
        return _join_url(ctx.target.base_url, chosen.path), chosen, chosen.path
    parsed = urlsplit(ctx.target.base_url)
    return ctx.target.base_url, None, parsed.path or "/"


def _build_test_origins(base_url: str) -> list[tuple[str, str]]:
    host = (urlsplit(base_url).hostname or "target.local").lower()
    return [
        ("arbitrary", "https://evil.example.test"),
        ("null", "null"),
        ("subdomain_trick", f"https://{host}.evil.example.test"),
    ]


def _classify_cors(
    origin_kind: str,
    test_origin: str,
    acao: str,
    allow_credentials: bool,
) -> tuple[str, Severity, Confidence, str, str] | None:
    """Return ``(finding_key, severity, confidence, title, description)`` or ``None``."""
    cleaned = acao.strip()
    if not cleaned:
        return None

    if cleaned == "*":
        if allow_credentials:
            return (
                "wildcard_with_credentials",
                Severity.HIGH,
                Confidence.HIGH,
                "CORS wildcard origin combined with Access-Control-Allow-Credentials",
                (
                    "The server returned Access-Control-Allow-Origin: * together with "
                    "Access-Control-Allow-Credentials: true."
                ),
            )
        return (
            "wildcard_no_credentials",
            Severity.LOW,
            Confidence.MEDIUM,
            "CORS allows wildcard origin (*) without credentials",
            (
                "The server returned Access-Control-Allow-Origin: * without credentials. "
                "Verify this endpoint is intentionally public."
            ),
        )

    if cleaned.lower() != test_origin.lower():
        return None

    if origin_kind == "null":
        if allow_credentials:
            return (
                "null_origin_with_credentials",
                Severity.HIGH,
                Confidence.HIGH,
                "CORS allows 'null' origin with credentials",
                (
                    "The server reflected Origin: null with "
                    "Access-Control-Allow-Credentials: true, allowing sandboxed iframes "
                    "or local files to make credentialed cross-origin reads."
                ),
            )
        return (
            "null_origin_no_credentials",
            Severity.LOW,
            Confidence.HIGH,
            "CORS allows 'null' origin without credentials",
            "The server reflected Origin: null without credentials.",
        )

    # Arbitrary or subdomain-trick origin reflected.
    label = "subdomain-trick" if origin_kind == "subdomain_trick" else "arbitrary"
    if allow_credentials:
        return (
            f"reflected_{origin_kind}_with_credentials",
            Severity.HIGH,
            Confidence.HIGH,
            f"CORS reflects {label} origin with credentials",
            (
                f"The server reflected the untrusted {label} origin '{test_origin}' "
                "with Access-Control-Allow-Credentials: true."
            ),
        )
    return (
        f"reflected_{origin_kind}_no_credentials",
        Severity.MEDIUM,
        Confidence.HIGH,
        f"CORS reflects {label} origin without credentials",
        (
            f"The server reflected the untrusted {label} origin '{test_origin}' "
            "without Access-Control-Allow-Credentials: true."
        ),
    )


class CorsCheck(BaseCheck):
    """Detects overly permissive CORS configurations on actual and preflight responses."""

    id = "cors"
    name = "CORS Misconfiguration"
    owasp = "API8:2023"
    description = (
        "Tests actual GET and preflight OPTIONS responses with arbitrary, null, and "
        "subdomain-trick Origin headers, escalating severity when credentials are allowed."
    )
    intrusive = False
    requires: list[str] = []

    def run(self, ctx: ScanContext) -> list[CheckResult]:
        probe_url, endpoint, norm_path = _pick_probe_url(ctx)
        endpoint_id = endpoint.id if endpoint is not None else None
        auth_profile = ctx.auth_profiles[0] if ctx.auth_profiles else None

        findings_by_key: dict[str, FindingData] = {}
        seen_evidence_notes: dict[str, set[str]] = {}

        for origin_kind, test_origin in _build_test_origins(ctx.target.base_url):
            probes = (
                (
                    "GET",
                    f"Actual GET with Origin: {test_origin}",
                    lambda o=test_origin: ctx.http.get(
                        probe_url,
                        auth_profile=auth_profile,
                        headers={"Origin": o},
                    ),
                ),
                (
                    "OPTIONS",
                    f"Preflight OPTIONS with Origin: {test_origin}",
                    lambda o=test_origin: ctx.http.options(
                        probe_url,
                        auth_profile=auth_profile,
                        headers={
                            "Origin": o,
                            "Access-Control-Request-Method": "GET",
                            "Access-Control-Request-Headers": "Authorization",
                        },
                    ),
                ),
            )

            for method_label, note, call in probes:
                resp = call()
                exchange = ctx.http.last_exchange
                acao = resp.headers.get("access-control-allow-origin", "")
                acac = resp.headers.get("access-control-allow-credentials", "").strip().lower()
                allow_credentials = acac == "true"

                classified = _classify_cors(origin_kind, test_origin, acao, allow_credentials)
                if classified is None:
                    continue

                key, severity, confidence, title, description = classified
                if key not in findings_by_key:
                    findings_by_key[key] = FindingData(
                        check_id=f"{self.id}:{key}",
                        title=title,
                        severity=severity,
                        confidence=confidence,
                        owasp_category=self.owasp,
                        cwe="CWE-942",
                        description=f"{description} Detected on {method_label} {norm_path}.",
                        impact=(
                            "Malicious origins may read API responses cross-origin in a "
                            "victim's browser (including authenticated data when credentials "
                            "are allowed)."
                        ),
                        remediation=(
                            "Validate Origin strictly against an explicit server-side allowlist, "
                            "never reflect arbitrary origins or 'null', and avoid combining "
                            "permissive origins with Access-Control-Allow-Credentials: true."
                        ),
                        endpoint_id=endpoint_id,
                        method=method_label,
                        path=norm_path,
                        evidence=[],
                    )
                    seen_evidence_notes[key] = set()

                if exchange is not None and note not in seen_evidence_notes[key]:
                    findings_by_key[key].evidence.append(exchange.to_evidence(note=note))
                    seen_evidence_notes[key].add(note)

        if not findings_by_key:
            return [CheckResult.passed(check_id=self.id, endpoint_id=endpoint_id)]

        return [
            CheckResult.finding(finding, check_id=finding.check_id, endpoint_id=endpoint_id)
            for finding in findings_by_key.values()
        ]
