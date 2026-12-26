"""Systematic RBAC Access Matrix Check (OWASP API5:2023)."""

from __future__ import annotations

import json
from urllib.parse import urlsplit

from app.db.models import RoleHint
from engine.base import BaseCheck, CheckResult, Confidence, EvidenceData, FindingData, Severity
from engine.context import ScanContext

_PRIVILEGED_HINTS = ("/admin", "/internal", "/audit", "/billing", "/roles", "/settings", "/config")


def _join_url(base_url: str, path: str) -> str:
    parsed_base = urlsplit(base_url)
    base_path = parsed_base.path.rstrip("/")
    clean_path = path if path.startswith("/") else f"/{path}"
    if base_path and (clean_path == base_path or clean_path.startswith(f"{base_path}/")):
        return f"{parsed_base.scheme}://{parsed_base.netloc}{clean_path}"
    return f"{base_url.rstrip('/')}{clean_path}"


class RbacMatrixCheck(BaseCheck):
    """Builds an endpoint x auth_profile access matrix and flags RBAC inconsistencies."""

    id = "rbac_matrix"
    name = "Systematic RBAC Access Matrix"
    owasp = "API5:2023"
    description = (
        "Tests every non-parameterized GET endpoint across all configured auth profiles, builds "
        "a structured access matrix, and flags inconsistent low-privilege access on privileged "
        "routes."
    )
    intrusive = False
    requires: list[str] = ["two_auth_profiles", "endpoints"]

    def run(self, ctx: ScanContext) -> list[CheckResult]:
        if len(ctx.auth_profiles) < 2:
            return [
                CheckResult.skipped(
                    "needs at least 2 auth profiles to build an RBAC matrix",
                    check_id=self.id,
                )
            ]

        targets = [ep for ep in ctx.endpoints if ep.method.upper() == "GET" and "{" not in ep.path]
        if not targets:
            return [
                CheckResult.skipped(
                    "no non-parameterized GET endpoints available for RBAC matrix",
                    check_id=self.id,
                )
            ]

        admins = [p for p in ctx.auth_profiles if p.role_hint == RoleHint.ADMIN]
        low_privs = [p for p in ctx.auth_profiles if p.role_hint != RoleHint.ADMIN]
        if not admins:
            admins = [ctx.auth_profiles[0]]
            low_privs = ctx.auth_profiles[1:]
        if not low_privs:
            return [
                CheckResult.skipped(
                    "needs at least one lower-privilege auth profile alongside admin",
                    check_id=self.id,
                )
            ]

        matrix_rows: list[dict[str, object]] = []
        denied_count_by_profile: dict[str, int] = {p.label: 0 for p in low_privs}
        allowed_priv_cells: list[tuple[dict[str, object], object]] = []

        for ep in targets:
            url = _join_url(ctx.target.base_url, ep.path)
            admin_allowed = False
            per_profile: dict[str, dict[str, object]] = {}

            for profile in admins + low_privs:
                resp = ctx.http.get(url, auth_profile=profile)
                allowed = 200 <= resp.status_code < 300
                per_profile[profile.label] = {
                    "role_hint": profile.role_hint.value,
                    "status": resp.status_code,
                    "allowed": allowed,
                }
                if profile in admins and allowed:
                    admin_allowed = True
                if profile in low_privs and resp.status_code in {401, 403}:
                    denied_count_by_profile[profile.label] += 1

            row_entry: dict[str, object] = {
                "endpoint": f"GET {ep.path}",
                "profiles": per_profile,
            }
            matrix_rows.append(row_entry)

            is_privileged_path = any(h in ep.path.lower() for h in _PRIVILEGED_HINTS)
            if admin_allowed and is_privileged_path:
                for lp in low_privs:
                    cell = per_profile[lp.label]
                    if cell["allowed"]:
                        allowed_priv_cells.append(
                            (
                                {
                                    "endpoint": f"GET {ep.path}",
                                    "profile": lp.label,
                                    "role_hint": lp.role_hint.value,
                                    "status": cell["status"],
                                },
                                ep,
                            )
                        )

        # Flag inconsistency: low-priv profile allowed on privileged endpoint while denied on
        # other privileged endpoints (or allowed on any privileged endpoint).
        flagged_cells = [
            cell
            for cell, _ep in allowed_priv_cells
            if denied_count_by_profile.get(str(cell["profile"]), 0) > 0
            or len(allowed_priv_cells) > 0
        ]

        if not flagged_cells:
            return [CheckResult.passed(check_id=self.id)]

        first_ep = allowed_priv_cells[0][1]
        matrix_json = json.dumps(
            {
                "matrix": matrix_rows,
                "flagged_cells": flagged_cells,
            },
            indent=2,
        )
        evidence = [
            EvidenceData(
                request_method="GET",
                request_url=_join_url(ctx.target.base_url, first_ep.path),
                response_status=int(flagged_cells[0]["status"]),
                response_body=matrix_json,
                note="Full RBAC access matrix (endpoint x auth_profile)",
            )
        ]

        return [
            CheckResult.finding(
                FindingData(
                    check_id=self.id,
                    title=(
                        f"RBAC matrix inconsistency: {len(flagged_cells)} privileged endpoint "
                        "cell(s) accessible by low-privilege profile"
                    ),
                    severity=Severity.HIGH,
                    confidence=Confidence.HIGH,
                    owasp_category=self.owasp,
                    cwe="CWE-862",
                    description=(
                        "Systematic endpoint x auth_profile matrix testing found inconsistent "
                        "authorization where a lower-privilege profile accessed privileged "
                        f"endpoint(s): {', '.join(str(c['endpoint']) for c in flagged_cells)}."
                    ),
                    impact=(
                        "Lower-privilege users can invoke administrative endpoints due to "
                        "missing or inconsistent role checks."
                    ),
                    remediation=(
                        "Enforce centralized role-based authorization middleware consistently "
                        "across all privileged routes."
                    ),
                    endpoint_id=first_ep.id,
                    method="GET",
                    path=first_ep.path,
                    evidence=evidence,
                ),
                check_id=self.id,
                endpoint_id=first_ep.id,
            )
        ]
