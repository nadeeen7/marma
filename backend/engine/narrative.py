"""Deterministic, readability-balanced narrative helpers for findings and report limitations."""

from __future__ import annotations

import re

_SENTENCE_SPLIT_RE = re.compile(r"(?<=[.!?])\s+")

_PLAIN_LANGUAGE_FRAMING: dict[str, str] = {
    "bola": (
        "This API let one user view another user's private data by changing an ID in the request."
    ),
    "bfla": (
        "This API let a regular user run an administrative action meant only for "
        "privileged accounts."
    ),
    "rbac_matrix": (
        "This API enforced role permissions inconsistently, letting a lower-privilege "
        "user access a restricted route."
    ),
    "auth_missing": "This endpoint responded without requiring any login or authentication token.",
    "mass_assignment": (
        "This API accepted extra hidden fields that can overwrite protected attributes "
        "like roles or balances."
    ),
    "jwt_checks": (
        "This API accepted an authentication token without properly verifying its "
        "cryptographic signature."
    ),
    "token_expiration": "This API continued to accept an expired authentication token.",
    "refresh_token_security": (
        "This API allowed an old refresh token to be reused to mint new access sessions."
    ),
    "session_authorization": (
        "This API did not refresh or invalidate session permissions after a privilege "
        "or login change."
    ),
    "cors": (
        "This API trusted untrusted websites in cross-origin responses, exposing data "
        "to malicious pages."
    ),
    "security_headers": (
        "This endpoint omitted standard browser security headers that protect users "
        "against client-side attacks."
    ),
    "rate_limit": (
        "This endpoint did not limit repeated requests, leaving it open to automated "
        "abuse or brute force."
    ),
    "http_methods": (
        "This endpoint allowed unexpected HTTP methods that can bypass intended access "
        "or state controls."
    ),
    "excessive_data_exposure": (
        "This API returned sensitive internal fields that should be stripped before "
        "sending the response."
    ),
    "verbose_errors": (
        "This endpoint exposed internal error details or stack traces when given unexpected input."
    ),
    "unrestricted_resource": (
        "This endpoint accepted an oversized request or unbounded page size without rejecting it."
    ),
    "injection": (
        "This endpoint passed untrusted input into a backend query in a way that "
        "altered query behavior."
    ),
    "shadow_endpoints": "This server exposed an undocumented or sensitive internal path.",
    "graphql_introspection_exposed": (
        "This GraphQL API exposed its full schema blueprint to any caller."
    ),
    "graphql_batching_dos": (
        "This GraphQL endpoint executed a large batch of queries in one request without limits."
    ),
    "graphql_depth_limit": (
        "This GraphQL endpoint allowed deeply nested queries without a depth limit."
    ),
    "graphql_field_suggestion_leak": (
        "This GraphQL endpoint revealed valid field names in error messages."
    ),
}

_PLAIN_IMPACT: dict[str, str] = {
    "bola": (
        "An attacker can read or modify other customers' private records without their permission."
    ),
    "bfla": (
        "A low-privilege user can trigger admin-only actions such as viewing or "
        "changing other accounts."
    ),
    "rbac_matrix": "Unauthorized users can reach restricted admin functionality.",
    "auth_missing": "Anyone who can reach this URL can access data or actions without logging in.",
    "mass_assignment": (
        "An attacker can elevate their own privileges or alter protected account fields."
    ),
    "jwt_checks": "An attacker can forge tokens to impersonate any user.",
    "token_expiration": "A stolen token stays usable even after it should have expired.",
    "refresh_token_security": (
        "A leaked refresh token can be replayed to keep minting new sessions."
    ),
    "session_authorization": (
        "Stale or hijacked sessions retain access after logout or role changes."
    ),
    "cors": (
        "A malicious website visited by a logged-in user can read their private API responses."
    ),
    "security_headers": (
        "Users' browsers lack defense-in-depth protections against clickjacking or "
        "script injection."
    ),
    "rate_limit": (
        "Attackers can brute-force credentials or flood the endpoint with automated traffic."
    ),
    "http_methods": "Callers may invoke unintended actions using permissive HTTP verbs.",
    "excessive_data_exposure": (
        "Sensitive fields such as secrets or personal details leak to callers."
    ),
    "verbose_errors": (
        "Attackers gain internal framework, path, or database details to plan further attacks."
    ),
    "unrestricted_resource": (
        "A single large or unbounded request can exhaust server memory or slow the service."
    ),
    "injection": ("An attacker can manipulate backend queries to read or tamper with stored data."),
    "shadow_endpoints": (
        "Exposed internal or debug routes can leak configuration or unmonitored data."
    ),
    "graphql_introspection_exposed": (
        "Attackers can quickly map every query, mutation, and sensitive field."
    ),
    "graphql_batching_dos": "A single batched HTTP request can overload backend resolvers.",
    "graphql_depth_limit": "A deeply nested query can tie up server CPU and memory.",
    "graphql_field_suggestion_leak": (
        "Attackers can enumerate hidden GraphQL fields even when introspection is off."
    ),
}

_CORE_REMEDIATION: dict[str, tuple[str, str]] = {
    "bola": (
        "Check that the logged-in user owns the requested record before returning it.",
        "Enforcing server-side ownership stops callers from reading others' records via IDs.",
    ),
    "bfla": (
        "Enforce role checks on every privileged endpoint in backend middleware.",
        "Checking the caller's role on the server blocks low-privilege accounts from admin routes.",
    ),
    "rbac_matrix": (
        "Apply one consistent role-based authorization rule across all restricted routes.",
        "Centralized role checks eliminate gaps between endpoints.",
    ),
    "auth_missing": (
        "Require a valid authenticated session or token before running this endpoint.",
        "Requiring authentication ensures anonymous callers cannot reach protected resources.",
    ),
    "mass_assignment": (
        "Allowlist only safe input fields when binding request payloads to models.",
        "An explicit allowlist stops callers from overwriting protected fields like roles.",
    ),
    "jwt_checks": (
        "Reject unsigned tokens and verify JWT signatures against a pinned server key.",
        "Strict signature verification ensures forged or tampered tokens are rejected.",
    ),
    "token_expiration": (
        "Validate the token's exp claim on every request and reject expired tokens.",
        "Enforcing expiration limits the lifetime of any leaked token.",
    ),
    "refresh_token_security": (
        "Rotate refresh tokens on every use and revoke them on reuse or logout.",
        "Single-use rotation prevents replaying an already-exchanged refresh token.",
    ),
    "session_authorization": (
        "Regenerate session IDs on login and re-check roles on each request.",
        "Fresh session binding prevents fixation and stale-privilege reuse.",
    ),
    "cors": (
        "Restrict Access-Control-Allow-Origin to an explicit list of trusted origins.",
        "An explicit allowlist stops untrusted websites from reading authenticated responses.",
    ),
    "security_headers": (
        "Add the missing security headers at the API gateway or application middleware.",
        "Standard security headers harden browser handling of API responses.",
    ),
    "rate_limit": (
        "Enforce per-user or per-IP rate limits on this endpoint and return HTTP 429.",
        "Rate limiting caps automated abuse and brute-force attempts.",
    ),
    "http_methods": (
        "Disable unused HTTP methods and allow only the verbs this endpoint needs.",
        "Restricting allowed verbs closes unintended method-based bypasses.",
    ),
    "excessive_data_exposure": (
        "Return an explicit response DTO containing only fields the client needs.",
        "Explicitly filtering response fields prevents accidental leaks of internal attributes.",
    ),
    "verbose_errors": (
        "Return generic error messages to clients and log stack traces only on the server.",
        "Generic error responses hide internal implementation details from attackers.",
    ),
    "unrestricted_resource": (
        "Set strict maximum request body sizes and pagination limits, returning HTTP 413 or 400.",
        "Bounding payload and page sizes protects server memory and CPU.",
    ),
    "injection": (
        "Use parameterized queries and strict input validation instead of string concatenation.",
        "Parameterized queries keep user input separate from query commands.",
    ),
    "shadow_endpoints": (
        "Remove or restrict access to undocumented and internal paths.",
        "Removing unmonitored routes shrinks the exposed attack surface.",
    ),
    "graphql_introspection_exposed": (
        "Disable GraphQL introspection in production environments.",
        "Disabling introspection prevents callers from dumping the full schema.",
    ),
    "graphql_batching_dos": (
        "Cap the maximum number of operations allowed per GraphQL batch request.",
        "Batch limits prevent single-request resolver amplification.",
    ),
    "graphql_depth_limit": (
        "Enforce a maximum query depth limit in the GraphQL server configuration.",
        "Depth limits block expensive recursive queries.",
    ),
    "graphql_field_suggestion_leak": (
        "Disable GraphQL field-suggestion hints in production error responses.",
        "Suppressing suggestions stops schema enumeration via typo probes.",
    ),
}

_SEVERITY_REASON: dict[str, str] = {
    "critical": "Rated Critical because it allows direct unauthorized compromise or access bypass.",
    "high": "Rated High because it exposes sensitive data or privileged actions without access.",
    "medium": "Rated Medium because it weakens security controls and increases attack surface.",
    "low": "Rated Low because it is a minor hardening gap with limited direct impact.",
    "info": "Rated Info as a best-practice observation with minimal immediate risk.",
}


def _first_sentence(text: str, *, max_words: int = 24) -> str:
    cleaned = " ".join((text or "").split()).strip()
    if not cleaned:
        return ""
    parts = _SENTENCE_SPLIT_RE.split(cleaned, maxsplit=1)
    sentence = parts[0].strip()
    words = sentence.split()
    if len(words) > max_words:
        sentence = " ".join(words[:max_words]).rstrip(".,;:") + "."
    elif sentence[-1] not in ".!?":
        sentence += "."
    return sentence


def _truncate_words(text: str, max_words: int) -> str:
    words = " ".join((text or "").split()).split()
    if len(words) <= max_words:
        return " ".join(words)
    return " ".join(words[:max_words]).rstrip(".,;:") + "."


def enrich_finding_narrative(
    *,
    check_id: str,
    title: str,
    owasp_category: str | None,
    description: str | None,
    impact: str | None,
    remediation: str | None,
    severity: str | None = None,
    endpoint: str | None = None,
) -> tuple[str, str, str]:
    """Compose concise, readability-balanced Description, Impact, and Remediation."""
    base_id = (check_id or "").split(":", 1)[0].strip().lower()
    raw_desc = (description or "").strip()

    # 1. DESCRIPTION: 1 plain-language sentence + concise technical detail (<60 words total).
    if raw_desc.startswith("Plain language:") or (
        "\n" in raw_desc and any(raw_desc.startswith(p) for p in _PLAIN_LANGUAGE_FRAMING.values())
    ):
        enriched_desc = _truncate_words(raw_desc, 58)
    else:
        plain_lead = _PLAIN_LANGUAGE_FRAMING.get(base_id) or (
            f"This endpoint has a security weakness ({owasp_category or 'API'}) "
            "that may allow unintended access or data exposure."
        )
        tech_detail = (
            _first_sentence(raw_desc, max_words=30)
            if raw_desc
            else f"Check {check_id} flagged {endpoint or 'this endpoint'} for '{title}'."
        )
        combined_desc = f"{plain_lead}\n{tech_detail}"
        if len(combined_desc.split()) > 58:
            remaining = max(12, 56 - len(plain_lead.split()))
            tech_detail = _truncate_words(tech_detail, remaining)
            combined_desc = f"{plain_lead}\n{tech_detail}"
        enriched_desc = combined_desc

    # 2. IMPACT: 3 short labeled parts, each 1 sentence max (<50 words total).
    raw_impact = (impact or "").strip()
    if (
        "In plain terms:" in raw_impact
        and "Technical impact:" in raw_impact
        and "Severity reason:" in raw_impact
    ):
        enriched_impact = _truncate_words(raw_impact, 48)
    else:
        plain_imp = _PLAIN_IMPACT.get(
            base_id,
            "An attacker could exploit this weakness to access data or disrupt service.",
        )
        tech_imp = (
            _first_sentence(raw_impact, max_words=16) if raw_impact else f"Allows {title.lower()}."
        )
        sev_key = (severity or "medium").lower()
        sev_reason = _SEVERITY_REASON.get(sev_key, _SEVERITY_REASON["medium"])

        plain_imp = _truncate_words(plain_imp, 14)
        tech_imp = _truncate_words(tech_imp, 14)
        sev_reason = _truncate_words(sev_reason, 13)
        enriched_impact = (
            f"In plain terms: {plain_imp}\n"
            f"Technical impact: {tech_imp}\n"
            f"Severity reason: {sev_reason}"
        )

    # 3. REMEDIATION: ordered list, max 4 steps, <=20 words per step, last step = verification.
    raw_rem = (remediation or "").strip()
    if "1." in raw_rem and "Re-run Marma against this endpoint afterward" in raw_rem:
        enriched_rem = raw_rem
    else:
        core_fix, why_works = _CORE_REMEDIATION.get(
            base_id,
            (
                "Apply strict server-side validation and least-privilege access controls.",
                "Server-side enforcement ensures unsafe or unauthorized requests are blocked.",
            ),
        )
        steps: list[str] = [_first_sentence(core_fix, max_words=18)]
        if raw_rem:
            extra_step = _first_sentence(raw_rem, max_words=18)
            if extra_step and extra_step.lower() != steps[0].lower():
                steps.append(extra_step)
        steps.append(
            f"Re-run Marma against this endpoint afterward — {base_id} should then report Passed."
        )
        steps = [_truncate_words(s, 19) for s in steps[:4]]
        numbered = "\n".join(f"{idx}. {step}" for idx, step in enumerate(steps, start=1))
        enriched_rem = f"{numbered}\nWhy this works: {_first_sentence(why_works, max_words=18)}"

    return enriched_desc, enriched_impact, enriched_rem


def build_skip_enable_hint(check_id: str, skip_reason: str | None) -> str:
    """Return a one-line actionable hint explaining what is needed to enable a skipped check."""
    reason = (skip_reason or "").lower()
    base_id = (check_id or "").split(":", 1)[0].strip().lower()

    if "admin" in reason or "privileged" in reason or base_id in {"bfla", "rbac_matrix"}:
        return (
            "Add an Admin-role Auth Profile (and a lower-privilege profile) under this target's "
            "Auth Profiles to enable this check next time."
        )
    if "two" in reason or "profile b" in reason or "second" in reason or base_id == "bola":
        return (
            "Configure at least two distinct Auth Profiles (User A and User B) under this target's "
            "Auth Profiles to enable cross-account testing."
        )
    if "refresh" in reason or base_id == "refresh_token_security":
        return (
            "Configure a refresh token and refresh endpoint on an Auth Profile under this target "
            "to enable refresh-token reuse checks."
        )
    if "jwt" in reason or "bearer" in reason or "auth_profile" in reason:
        return (
            "Add a valid JWT or Bearer Auth Profile under this target's Auth Profiles to enable "
            "authenticated checks."
        )
    if "intrusive" in reason:
        return (
            "Enable 'Include intrusive checks' in the Scan Configuration wizard (for authorized "
            "non-production or lab targets only)."
        )
    if "graphql" in reason or base_id.startswith("graphql_"):
        return (
            "Import or discover a GraphQL endpoint on this target to enable "
            "GraphQL-specific checks."
        )
    if any(k in reason for k in ("endpoint", "id-like", "parameter", "mutation")):
        return (
            "Import an OpenAPI/Postman/HAR specification or run API Discovery so "
            "matching endpoints are in scope."
        )
    return "Satisfy the prerequisite listed in the Skip Reason column and re-run the scan."
