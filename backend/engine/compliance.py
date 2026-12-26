"""Static compliance-relevance awareness mapping (guidance only, NOT legal advice)."""

from __future__ import annotations

from collections.abc import Iterable
from typing import Any

COMPLIANCE_DISCLAIMER = (
    "Guidance only — NOT legal or compliance advice. These tags indicate that a finding type "
    "is commonly relevant to the listed control; they do not determine whether the target is "
    "or is not compliant."
)

# Exact check_id or prefix (matched via `check_id == key or check_id.startswith(f"{key}:")`).
COMPLIANCE_MAPPING: dict[str, list[str]] = {
    "excessive_data_exposure": [
        "GDPR Art. 32 (Security of Processing) — may constitute a personal data exposure if "
        "the leaked fields include PII.",
        "OWASP ASVS 8.x (Data Protection) — relevant sensitive data exposure control.",
    ],
    "bola": [
        "GDPR Art. 32 (Security of Processing) — may constitute unauthorized access to personal "
        "data if object records contain PII.",
        "PCI-DSS 6.2.4 / 7.2 (Access Control) — relevant object-level authorization control.",
    ],
    "auth_missing": [
        "GDPR Art. 32 (Security of Processing) — unauthenticated endpoints exposing user data "
        "may constitute a personal data exposure.",
        "OWASP ASVS 2.x / 4.x (Authentication & Access Control) — relevant authentication gate.",
    ],
    "mass_assignment": [
        "PCI-DSS 6.2.4 (Access Control & Input Validation) — relevant if the target handles "
        "payment, pricing, or privilege attributes.",
        "OWASP ASVS 4.1 (General Access Control) — relevant property-level binding control.",
    ],
    "bfla": [
        "PCI-DSS 6.2.4 / 7.2 (Access Control) — relevant function-level authorization control "
        "if the target handles payment or privileged operations.",
        "OWASP ASVS 4.2 (Operation Level Access Control) — relevant role enforcement control.",
    ],
    "security_headers": [
        "OWASP ASVS 14.x (HTTP Security Headers) — relevant baseline transport and browser "
        "hardening control.",
    ],
    "cors": [
        "OWASP ASVS 14.5 (HTTP Request Header / CORS Validation) — relevant cross-origin "
        "access control.",
    ],
    "jwt_checks": [
        "OWASP ASVS 2.x / 3.x (Token & Session Management) — relevant cryptographic token "
        "verification control.",
        "PCI-DSS 8.2 / 6.2.4 — relevant session authentication control.",
    ],
    "injection": [
        "PCI-DSS 6.2.4 (Injection Prevention) — relevant parameterized query / input validation "
        "control.",
        "OWASP ASVS 5.3 (Output Encoding & Injection Prevention).",
    ],
    "verbose_errors": [
        "OWASP ASVS 7.4 (Error Handling) — relevant stack-trace and debug information "
        "suppression control.",
    ],
    "rate_limit": [
        "OWASP ASVS 11.1 / 2.2 (Anti-Automation & Brute-Force Protection) — relevant throttling "
        "control.",
    ],
    "unrestricted_resource": [
        "OWASP ASVS 11.x (Business Logic & Resource Limits) — relevant availability control.",
    ],
    "graphql_introspection_exposed": [
        "OWASP ASVS 14.x (Configuration) — relevant API surface minimization control.",
    ],
    "graphql_field_suggestion_leak": [
        "OWASP ASVS 7.4 / 14.x — relevant schema error-leakage control.",
    ],
    "graphql_batching_dos": [
        "OWASP ASVS 11.x — relevant query batching and resource-throttling control.",
    ],
    "graphql_depth_limit": [
        "OWASP ASVS 11.x — relevant query depth/complexity limiting control.",
    ],
}


def get_compliance_notes(check_id: str) -> list[str]:
    """Return compliance-relevance guidance notes for ``check_id`` (empty list if unmapped)."""
    if not check_id:
        return []
    if check_id in COMPLIANCE_MAPPING:
        return list(COMPLIANCE_MAPPING[check_id])
    base = check_id.split(":", 1)[0]
    if base in COMPLIANCE_MAPPING:
        return list(COMPLIANCE_MAPPING[base])
    return []


def build_compliance_appendix(findings: Iterable[Any]) -> list[dict[str, Any]]:
    """Group serialized or ORM findings by compliance guidance note for report appendices."""
    by_note: dict[str, list[dict[str, str]]] = {}
    for f in findings:
        cid = f.get("check_id") if isinstance(f, dict) else getattr(f, "check_id", "")
        title = f.get("title") if isinstance(f, dict) else getattr(f, "title", "")
        sev = f.get("severity") if isinstance(f, dict) else getattr(f, "severity", "")
        if hasattr(sev, "value"):
            sev = sev.value
        for note in get_compliance_notes(str(cid or "")):
            by_note.setdefault(note, []).append(
                {
                    "check_id": str(cid),
                    "title": str(title),
                    "severity": str(sev),
                }
            )
    return [{"note": note, "findings": items} for note, items in by_note.items()]
