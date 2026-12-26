from __future__ import annotations

import base64
import csv
import io
import json
import os
import re
import shutil
import subprocess
import tempfile
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from uuid import UUID

from jinja2 import Environment, FileSystemLoader, select_autoescape
from sqlalchemy import select
from sqlalchemy.orm import Session, selectinload

from app.db.models import (
    CheckResult,
    CheckResultStatus,
    Endpoint,
    Finding,
    Report,
    ReportFormat,
    Scan,
    ScanStatus,
    Severity,
    Target,
)
from engine.compliance import COMPLIANCE_DISCLAIMER, build_compliance_appendix
from engine.http_client import REDACTED
from engine.narrative import build_skip_enable_hint, enrich_finding_narrative
from engine.registry import discover_checks
from engine.scorecard import compute_grade_from_findings

REPORT_EVIDENCE_BODY_LIMIT = 2048

BACKEND_DIR = Path(__file__).resolve().parents[2]
REPO_ROOT = BACKEND_DIR.parent
TEMPLATES_DIR = BACKEND_DIR / "app" / "templates"
REPORTS_DIR = BACKEND_DIR / "reports"
WORDMARK_PATH = REPO_ROOT / "frontend" / "src" / "assets" / "logo-marma-wordmark.jpg"

_SEVERITY_ORDER = {
    Severity.CRITICAL: 0,
    Severity.HIGH: 1,
    Severity.MEDIUM: 2,
    Severity.LOW: 3,
    Severity.INFO: 4,
}

_SARIF_LEVEL = {
    Severity.CRITICAL: "error",
    Severity.HIGH: "error",
    Severity.MEDIUM: "warning",
    Severity.LOW: "note",
    Severity.INFO: "note",
}

_JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]*\b")
_BEARER_RE = re.compile(r"(Bearer\s+)[A-Za-z0-9._~+/=-]{6,}", re.IGNORECASE)
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_SSN_RE = re.compile(r"\b\d{3}-\d{2}-\d{4}\b")
_CARD_RE = re.compile(r"\b(?:\d{4}[-\s]?){3}\d{4}\b")
_SENSITIVE_JSON_KEY_RE = re.compile(
    r'("(?:password|passwd|password_hash|token|access_token|refresh_token|secret|api_key|apikey|ssn|credit_card|card_number)"\s*:\s*")[^"]*(")',
    re.IGNORECASE,
)

_JINJA_ENV = Environment(
    loader=FileSystemLoader(str(TEMPLATES_DIR)),
    autoescape=select_autoescape(["html", "xml"]),
)


def redact_text_aggressively(text: str | None) -> str | None:
    """Apply aggressive token and PII masking for exported reports."""
    if text is None:
        return None
    out = _JWT_RE.sub(REDACTED, text)
    out = _BEARER_RE.sub(rf"\1{REDACTED}", out)
    out = _EMAIL_RE.sub("[EMAIL_REDACTED]", out)
    out = _SSN_RE.sub("[SSN_REDACTED]", out)
    out = _CARD_RE.sub("[CARD_REDACTED]", out)
    out = _SENSITIVE_JSON_KEY_RE.sub(rf"\1{REDACTED}\2", out)
    return out


def _redact_headers_for_export(
    headers: dict[str, Any] | None,
    *,
    aggressive: bool,
) -> dict[str, str]:
    result: dict[str, str] = {}
    for k, v in (headers or {}).items():
        val = str(v)
        if aggressive:
            val = redact_text_aggressively(val) or ""
        result[str(k)] = val
    return result


def _truncate_report_body(
    raw_body: str | None,
    *,
    finding_id: str,
    aggressive: bool,
    limit: int = REPORT_EVIDENCE_BODY_LIMIT,
) -> str | None:
    """Cap exported evidence bodies to ``limit`` chars without modifying stored DB evidence."""
    if raw_body is None:
        return None
    total_bytes = len(raw_body.encode("utf-8", errors="replace"))
    processed = redact_text_aggressively(raw_body) if aggressive else raw_body
    if processed is None:
        return None
    if len(processed) <= limit and total_bytes <= limit:
        return processed
    prefix = processed[:limit]
    return (
        f"{prefix}\n"
        f"[Body truncated for report — {total_bytes} bytes total; "
        f"view full evidence in the Marma app for finding {finding_id}]"
    )


def _serialize_finding(finding: Finding, *, aggressive: bool) -> dict[str, Any]:
    finding_id_str = str(finding.id)
    evidence_items: list[dict[str, Any]] = []
    for ev in finding.evidence:
        req_url = (
            redact_text_aggressively(ev.request_url) if aggressive else ev.request_url
        ) or ev.request_url
        req_body = _truncate_report_body(
            ev.request_body,
            finding_id=finding_id_str,
            aggressive=aggressive,
        )
        resp_body = _truncate_report_body(
            ev.response_body,
            finding_id=finding_id_str,
            aggressive=aggressive,
        )
        evidence_items.append(
            {
                "id": str(ev.id),
                "request_method": ev.request_method,
                "request_url": req_url,
                "request_headers": _redact_headers_for_export(
                    ev.request_headers, aggressive=aggressive
                ),
                "request_body": req_body,
                "response_status": ev.response_status,
                "response_headers": _redact_headers_for_export(
                    ev.response_headers, aggressive=aggressive
                ),
                "response_body": resp_body,
                "response_time_ms": ev.response_time_ms,
                "note": ev.note,
            }
        )

    affected_method = evidence_items[0]["request_method"] if evidence_items else "N/A"
    affected_endpoint = evidence_items[0]["request_url"] if evidence_items else "Target-wide"
    raw_description = (
        redact_text_aggressively(finding.description) if aggressive else finding.description
    )
    enriched_desc, enriched_impact, enriched_remediation = enrich_finding_narrative(
        check_id=finding.check_id,
        title=finding.title,
        owasp_category=finding.owasp_category,
        description=raw_description,
        impact=finding.impact,
        remediation=finding.remediation,
        severity=finding.severity.value,
        endpoint=(
            f"{affected_method} {affected_endpoint}" if affected_endpoint != "Target-wide" else None
        ),
    )

    return {
        "id": finding_id_str,
        "short_id": finding_id_str[:8],
        "check_id": finding.check_id,
        "title": finding.title,
        "severity": finding.severity.value,
        "confidence": finding.confidence.value,
        "cvss": "Not assessed (Marma uses a custom severity/confidence model, not CVSS)",
        "owasp_category": finding.owasp_category,
        "cwe": finding.cwe,
        "description": enriched_desc,
        "impact": enriched_impact,
        "remediation": enriched_remediation,
        "status": finding.status.value,
        "fingerprint": finding.fingerprint,
        "affected_method": affected_method,
        "affected_endpoint": affected_endpoint,
        "reproduction_steps": [
            (
                f"Replay the {ev['request_method']} request to {ev['request_url']}"
                + (f" ({ev['note']})" if ev.get("note") else "")
                + (
                    f" and observe HTTP {ev['response_status']}."
                    if ev.get("response_status") is not None
                    else "."
                )
            )
            for ev in evidence_items
        ]
        or ["Re-run the check against the target endpoint and inspect the captured response."],
        "references": _build_finding_references(finding.owasp_category, finding.cwe),
        "evidence": evidence_items,
        "ai_patch_review": _build_ai_patch_review_note(finding.ai_fix_patch),
    }


def _build_ai_patch_review_note(ai_fix_patch: dict[str, Any] | None) -> str | None:
    if not isinstance(ai_fix_patch, dict) or not ai_fix_patch.get("diff"):
        return None
    verification = ai_fix_patch.get("verification") or {}
    if verification.get("status") == "passed":
        return (
            "An AI-generated patch proposal passed isolated mock-server verification, "
            "but has not been applied to the target application or retested live."
        )
    return (
        "An AI-generated patch proposal was marked unverified/unsuitable during human review "
        "and is NOT included as an approved remediation. Implement server-side ownership "
        "validation in the backend application; actual remediation has not been implemented "
        "or retested."
    )


def _load_wordmark_data_uri() -> str | None:
    if not WORDMARK_PATH.is_file():
        return None
    encoded = base64.b64encode(WORDMARK_PATH.read_bytes()).decode("ascii")
    return f"data:image/jpeg;base64,{encoded}"


def _build_finding_references(owasp_category: str | None, cwe: str | None) -> list[str]:
    refs: list[str] = []
    if owasp_category:
        refs.append(
            f"OWASP API Security Top 10 (2023) — {owasp_category}: "
            "https://owasp.org/API-Security/editions/2023/en/0x11-t10/"
        )
    if cwe and cwe.upper().startswith("CWE-"):
        cwe_num = cwe.split("-", 1)[1].strip()
        if cwe_num.isdigit():
            refs.append(
                f"MITRE {cwe.upper()}: https://cwe.mitre.org/data/definitions/{cwe_num}.html"
            )
    return refs


def _build_retest_summary(
    db: Session,
    scan: Scan,
    findings: list[Finding],
) -> tuple[dict[str, Any], dict[str, str]]:
    """Compare this scan against the latest later completed scan on the same target."""
    later_scan = db.scalar(
        select(Scan)
        .where(
            Scan.target_id == scan.target_id,
            Scan.status == ScanStatus.COMPLETED,
            Scan.created_at > scan.created_at,
        )
        .order_by(Scan.created_at.desc())
        .limit(1)
    )
    if later_scan is None:
        return (
            {
                "performed": False,
                "message": "No retest performed yet.",
                "retest_scan_id": None,
                "retest_date": None,
                "fixed_count": 0,
                "still_open_count": 0,
                "new_count": 0,
                "fixed_titles": [],
                "still_open_titles": [],
                "new_titles": [],
            },
            {},
        )

    later_findings = list(db.scalars(select(Finding).where(Finding.scan_id == later_scan.id)).all())
    base_by_fp = {f.fingerprint: f for f in findings}
    later_by_fp = {f.fingerprint: f for f in later_findings}

    fixed_fps = sorted(set(base_by_fp) - set(later_by_fp))
    still_open_fps = sorted(set(base_by_fp) & set(later_by_fp))
    new_fps = sorted(set(later_by_fp) - set(base_by_fp))

    retest_status_by_fp: dict[str, str] = {}
    for fp in fixed_fps:
        retest_status_by_fp[fp] = "Fixed in retest"
    for fp in still_open_fps:
        retest_status_by_fp[fp] = "Still Open"

    return (
        {
            "performed": True,
            "message": None,
            "retest_scan_id": str(later_scan.id),
            "retest_date": (
                (later_scan.finished_at or later_scan.created_at).isoformat()
                if (later_scan.finished_at or later_scan.created_at)
                else None
            ),
            "fixed_count": len(fixed_fps),
            "still_open_count": len(still_open_fps),
            "new_count": len(new_fps),
            "fixed_titles": [base_by_fp[fp].title for fp in fixed_fps],
            "still_open_titles": [base_by_fp[fp].title for fp in still_open_fps],
            "new_titles": [later_by_fp[fp].title for fp in new_fps],
        },
        retest_status_by_fp,
    )


def _build_report_context(
    db: Session,
    scan_id: UUID,
    *,
    aggressive_redaction: bool,
    include_compliance: bool = False,
) -> dict[str, Any]:
    scan = db.get(Scan, scan_id)
    if scan is None:
        raise ValueError(f"Scan not found: {scan_id}")
    target = db.get(Target, scan.target_id)
    if target is None:
        raise ValueError(f"Target not found: {scan.target_id}")

    findings = list(
        db.scalars(
            select(Finding)
            .options(selectinload(Finding.evidence))
            .where(Finding.scan_id == scan.id)
        ).all()
    )
    findings.sort(key=lambda f: (_SEVERITY_ORDER.get(f.severity, 99), f.title))

    skipped_rows = list(
        db.scalars(
            select(CheckResult)
            .where(
                CheckResult.scan_id == scan.id,
                CheckResult.status == CheckResultStatus.SKIPPED,
            )
            .order_by(CheckResult.check_id.asc())
        ).all()
    )

    severity_counts = {s.value: 0 for s in Severity}
    for f in findings:
        severity_counts[f.severity.value] += 1

    config = dict(scan.config or {})
    selected_checks = config.get("checks")
    checks_summary = (
        ", ".join(str(c) for c in selected_checks)
        if isinstance(selected_checks, list) and selected_checks
        else "All discovered checks"
    )

    totals = {
        "passed": int((scan.totals or {}).get("passed", 0)),
        "finding": int((scan.totals or {}).get("finding", 0)),
        "skipped": int((scan.totals or {}).get("skipped", 0)),
        "failed": int((scan.totals or {}).get("failed", 0)),
    }

    scorecard = compute_grade_from_findings(findings)

    endpoints = list(db.scalars(select(Endpoint).where(Endpoint.target_id == target.id)).all())
    endpoint_sources: dict[str, int] = {"spec": 0, "postman": 0, "har": 0, "discovered": 0}
    graphql_count = 0
    for ep in endpoints:
        src = ep.source.value if hasattr(ep.source, "value") else str(ep.source)
        endpoint_sources[src] = endpoint_sources.get(src, 0) + 1
        params = ep.params if isinstance(ep.params, dict) else {}
        if params.get("protocol") == "graphql" or "#" in (ep.path or ""):
            graphql_count += 1

    registry = discover_checks()
    if isinstance(selected_checks, list) and selected_checks:
        check_ids_run = [str(c) for c in selected_checks]
    else:
        check_ids_run = sorted(registry.keys())

    check_categories: list[dict[str, Any]] = []
    for cid in check_ids_run:
        base_id = cid.split(":", 1)[0]
        chk = registry.get(base_id)
        check_categories.append(
            {
                "id": cid,
                "name": chk.name if chk else cid,
                "owasp": chk.owasp if chk else "N/A",
                "intrusive": bool(chk.intrusive) if chk else False,
            }
        )

    retest_summary, retest_by_fp = _build_retest_summary(db, scan, findings)
    serialized_findings = [_serialize_finding(f, aggressive=aggressive_redaction) for f in findings]
    for item in serialized_findings:
        item["retest_status"] = retest_by_fp.get(item["fingerprint"], "Not yet retested")
        if not item.get("affected_endpoint") or item["affected_endpoint"] == "Target-wide":
            item["affected_endpoint"] = target.base_url

    remediation_groups_map: dict[str, dict[str, Any]] = {}
    for item in serialized_findings:
        base_check = item["check_id"].split(":", 1)[0]
        grp = remediation_groups_map.setdefault(
            base_check,
            {
                "check_id": base_check,
                "owasp": item.get("owasp_category") or "N/A",
                "highest_severity": item["severity"],
                "remediation": item.get("remediation")
                or "Review affected endpoint configuration and enforce least privilege.",
                "finding_ids": [],
                "titles": [],
            },
        )
        grp["finding_ids"].append(item["short_id"])
        grp["titles"].append(item["title"])

    priority_windows = {
        "critical": "Immediate (24–48 hours)",
        "high": "Short-term (7 days)",
        "medium": "Planned (30 days)",
        "low": "Maintenance (60–90 days)",
        "info": "Informational / Hardening backlog",
    }
    priority_matrix = [
        {
            "severity": sev.value,
            "label": sev.value.capitalize(),
            "count": severity_counts[sev.value],
            "window": priority_windows[sev.value],
            "checks": sorted(
                {
                    item["check_id"].split(":", 1)[0]
                    for item in serialized_findings
                    if item["severity"] == sev.value
                }
            ),
        }
        for sev in (Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.INFO)
    ]

    impact_tiers: list[dict[str, Any]] = []
    for sev in (Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.INFO):
        tier_items = [item for item in serialized_findings if item["severity"] == sev.value]
        if not tier_items:
            continue
        sample_impacts = "; ".join(
            dict.fromkeys(
                (item.get("impact") or item["title"]).rstrip(".") for item in tier_items[:3]
            )
        )
        tier_checks = ", ".join(sorted({i["check_id"].split(":", 1)[0] for i in tier_items}))
        impact_tiers.append(
            {
                "severity": sev.value,
                "label": sev.value.capitalize(),
                "count": len(tier_items),
                "summary": (
                    f"{len(tier_items)} {sev.value} finding(s) were identified in this scan, "
                    f"affecting {tier_checks}. "
                    f"Observed impact: {sample_impacts}."
                ),
            }
        )

    total_findings = len(serialized_findings)
    if total_findings == 0:
        exec_biggest_risk = "No vulnerabilities were identified during this automated assessment."
    else:
        top = serialized_findings[0]
        exec_biggest_risk = (
            f"The highest-priority issue observed is '{top['title']}' "
            f"({top['severity'].upper()} severity"
            + (f", {top['owasp_category']}" if top.get("owasp_category") else "")
            + "). "
            + (top.get("impact") or top.get("description") or "")
        )

    max_sev_count = max(severity_counts.values()) if any(severity_counts.values()) else 1

    return {
        "generated_at": datetime.now(UTC).isoformat(),
        "report_version": "1.0",
        "classification": "Confidential — Authorized Testing Only",
        "wordmark_data_uri": _load_wordmark_data_uri(),
        "aggressive_redaction": aggressive_redaction,
        "scan": {
            "id": str(scan.id),
            "short_id": str(scan.id)[:8],
            "status": scan.status.value,
            "started_at": scan.started_at.isoformat() if scan.started_at else None,
            "finished_at": scan.finished_at.isoformat() if scan.finished_at else None,
        },
        "target": {
            "id": str(target.id),
            "name": target.name,
            "base_url": target.base_url,
            "allowed_hosts": list(target.allowed_hosts or []),
            "authorized_confirmed": bool(target.authorized_confirmed),
            "authorized_at": target.authorized_at.isoformat() if target.authorized_at else None,
            "tech_stack": target.tech_stack,
        },
        "scope_summary": {
            "endpoints_total": len(endpoints),
            "endpoint_sources": endpoint_sources,
            "graphql_count": graphql_count,
            "out_of_scope": [
                "Intrusive checks (rate limiting, mass assignment, injection probes)"
                if not bool(config.get("include_intrusive", False))
                else "Destructive state-altering payloads beyond non-destructive probes",
                "Manual business-logic penetration testing and social engineering",
                "Hosts outside target.allowed_hosts (enforced by engine scope-lock)",
            ],
        },
        "methodology": {
            "checks": checks_summary,
            "check_categories": check_categories,
            "include_intrusive": bool(config.get("include_intrusive", False)),
            "rate_limit_rps": config.get("rate_limit_rps", 5),
            "delay_ms": config.get("delay_ms", 0),
        },
        "scorecard": {
            "grade": scorecard.grade,
            "score": scorecard.score,
            "open_findings": scorecard.open_findings,
            "deductions": scorecard.deductions,
            "grade_cap": {
                "applied": scorecard.grade_cap.applied,
                "reason": scorecard.grade_cap.reason,
                "maximum_grade": scorecard.grade_cap.maximum_grade,
            },
        },
        "executive_biggest_risk": exec_biggest_risk,
        "totals": totals,
        "severity_counts": severity_counts,
        "severity_chart": [
            {
                "label": "Critical",
                "count": severity_counts["critical"],
                "color": "#b91c1c",
                "pct": round((severity_counts["critical"] / max_sev_count) * 100),
            },
            {
                "label": "High",
                "count": severity_counts["high"],
                "color": "#c2410c",
                "pct": round((severity_counts["high"] / max_sev_count) * 100),
            },
            {
                "label": "Medium",
                "count": severity_counts["medium"],
                "color": "#c9825b",
                "pct": round((severity_counts["medium"] / max_sev_count) * 100),
            },
            {
                "label": "Low",
                "count": severity_counts["low"],
                "color": "#5c6843",
                "pct": round((severity_counts["low"] / max_sev_count) * 100),
            },
            {
                "label": "Info",
                "count": severity_counts["info"],
                "color": "#64748b",
                "pct": round((severity_counts["info"] / max_sev_count) * 100),
            },
        ],
        "findings": serialized_findings,
        "impact_tiers": impact_tiers,
        "remediation_groups": list(remediation_groups_map.values()),
        "priority_matrix": priority_matrix,
        "retest": retest_summary,
        "skipped_checks": [
            {
                "check_id": row.check_id,
                "skip_reason": row.skip_reason,
                "enable_hint": build_skip_enable_hint(row.check_id, row.skip_reason),
            }
            for row in skipped_rows
        ],
        "include_compliance": include_compliance,
        "compliance_disclaimer": COMPLIANCE_DISCLAIMER,
        "compliance_appendix": build_compliance_appendix(findings) if include_compliance else [],
    }


def render_html_report(context: dict[str, Any]) -> str:
    template = _JINJA_ENV.get_template("report.html.j2")
    return template.render(**context)


def render_csv_report(context: dict[str, Any]) -> str:
    """Render findings from a report context as an RFC 4180 CSV export."""
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(
        [
            "finding_id",
            "short_id",
            "check_id",
            "title",
            "severity",
            "confidence",
            "status",
            "owasp_category",
            "cwe",
            "affected_method",
            "affected_endpoint",
            "cvss",
            "retest_status",
            "fingerprint",
            "description",
            "impact",
            "remediation",
        ]
    )
    for f in context.get("findings", []):
        writer.writerow(
            [
                f.get("id", ""),
                f.get("short_id", ""),
                f.get("check_id", ""),
                f.get("title", ""),
                f.get("severity", ""),
                f.get("confidence", ""),
                f.get("status", ""),
                f.get("owasp_category") or "",
                f.get("cwe") or "",
                f.get("affected_method") or "",
                f.get("affected_endpoint") or "",
                f.get("cvss") or "",
                f.get("retest_status") or "",
                f.get("fingerprint") or "",
                f.get("description") or "",
                f.get("impact") or "",
                f.get("remediation") or "",
            ]
        )
    return buf.getvalue()


def render_json_report(context: dict[str, Any]) -> dict[str, Any]:
    """Return structured JSON export with nested VAPT sections and backward-compatible keys."""
    return {
        "generated_at": context["generated_at"],
        "report_version": context["report_version"],
        "aggressive_redaction": context["aggressive_redaction"],
        "cover": {
            "target_name": context["target"]["name"],
            "base_url": context["target"]["base_url"],
            "report_version": context["report_version"],
            "classification": context["classification"],
            "generated_at": context["generated_at"],
            "assessment_window": {
                "started_at": context["scan"]["started_at"],
                "finished_at": context["scan"]["finished_at"],
            },
        },
        "scope": {
            "base_url": context["target"]["base_url"],
            "allowed_hosts": context["target"]["allowed_hosts"],
            "authorized_confirmed": context["target"]["authorized_confirmed"],
            "authorized_at": context["target"]["authorized_at"],
            **context["scope_summary"],
        },
        "methodology": context["methodology"],
        "security_posture": {
            "scorecard": context["scorecard"],
            "totals": context["totals"],
            "severity_counts": context["severity_counts"],
        },
        "scan": context["scan"],
        "target": context["target"],
        "totals": context["totals"],
        "severity_counts": context["severity_counts"],
        "findings": context["findings"],
        "impact_analysis": context["impact_tiers"],
        "remediation_recommendations": context["remediation_groups"],
        "priority_matrix": context["priority_matrix"],
        "retest": context["retest"],
        "limitations": {
            "automated_only": True,
            "skipped_checks": context["skipped_checks"],
            "out_of_scope": context["scope_summary"]["out_of_scope"],
        },
        "skipped_checks": context["skipped_checks"],
        "include_compliance": context["include_compliance"],
        "compliance_disclaimer": context["compliance_disclaimer"],
        "compliance_appendix": context["compliance_appendix"],
    }


def render_sarif_report(context: dict[str, Any]) -> dict[str, Any]:
    rules_by_id: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []

    for f in context["findings"]:
        rule_id = f["check_id"]
        if rule_id not in rules_by_id:
            rules_by_id[rule_id] = {
                "id": rule_id,
                "name": f["title"],
                "shortDescription": {"text": f["title"]},
                "help": {"text": f.get("remediation") or f["description"]},
                "properties": {
                    "owasp": f.get("owasp_category"),
                    "cwe": f.get("cwe"),
                },
            }

        sev_enum = Severity(f["severity"])
        location_uri = (
            f["evidence"][0]["request_url"] if f["evidence"] else context["target"]["base_url"]
        )
        results.append(
            {
                "ruleId": rule_id,
                "level": _SARIF_LEVEL.get(sev_enum, "warning"),
                "message": {"text": f"{f['title']}: {f['description']}"},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": location_uri},
                        }
                    }
                ],
                "partialFingerprints": {
                    "marma/v1": f["fingerprint"],
                },
                "properties": {
                    "severity": f["severity"],
                    "confidence": f["confidence"],
                    "owasp_category": f.get("owasp_category"),
                    "status": f["status"],
                },
            }
        )

    scorecard = context["scorecard"]
    summary = (
        f"Automated assessment of {context['target']['name']}, "
        f"grade {scorecard['grade']}, {scorecard['open_findings']} open findings."
    )

    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "Marma",
                        "informationUri": "https://github.com/marma-api-security",
                        "version": "0.1.0",
                        "rules": list(rules_by_id.values()),
                    }
                },
                "properties": {
                    "summary": summary,
                },
                "results": results,
            }
        ],
    }


def _find_chromium_binary() -> Path | None:
    """Locate an installed Chromium, Chrome, or Edge binary for headless PDF rendering."""
    env_override = os.getenv("MARMA_PDF_BROWSER", "").strip()
    if env_override:
        p = Path(env_override)
        if p.is_file():
            return p

    for cmd in ("google-chrome", "chromium", "chromium-browser", "msedge"):
        found = shutil.which(cmd)
        if found:
            return Path(found)

    local_appdata = os.getenv("LOCALAPPDATA", "")
    if local_appdata:
        pw_root = Path(local_appdata) / "ms-playwright"
        if pw_root.is_dir():
            for pattern in (
                "chromium_headless_shell-*/chrome-headless-shell-win*/chrome-headless-shell.exe",
                "chromium-*/chrome-win*/chrome.exe",
            ):
                matches = sorted(pw_root.glob(pattern), reverse=True)
                if matches:
                    return matches[0]

    for candidate in (
        Path(r"C:\Program Files\Google\Chrome\Application\chrome.exe"),
        Path(r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe"),
        Path(r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe"),
        Path(r"C:\Program Files\Microsoft\Edge\Application\msedge.exe"),
    ):
        if candidate.is_file():
            return candidate

    return None


def _render_pdf_with_chromium(html_content: str) -> bytes:
    browser = _find_chromium_binary()
    if browser is None:
        raise RuntimeError(
            "PDF rendering unavailable: WeasyPrint lacks native Pango/GTK libraries on this "
            "system and no Chromium/Chrome/Edge browser binary was found."
        )

    with tempfile.TemporaryDirectory(prefix="marma_pdf_") as tmpdir:
        tmp_path = Path(tmpdir)
        html_path = tmp_path / "report.html"
        pdf_path = tmp_path / "report.pdf"
        html_path.write_text(html_content, encoding="utf-8")

        cmd = [
            str(browser),
            "--headless=new",
            "--disable-gpu",
            "--no-sandbox",
            "--disable-dev-shm-usage",
            "--no-pdf-header-footer",
            f"--print-to-pdf={pdf_path}",
            html_path.as_uri(),
        ]
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )
        if not pdf_path.is_file() or pdf_path.stat().st_size == 0:
            err_detail = (proc.stderr or proc.stdout or "").strip()[:300]
            raise RuntimeError(f"Headless browser PDF generation failed: {err_detail}")

        pdf_bytes = pdf_path.read_bytes()
        if not pdf_bytes.startswith(b"%PDF-"):
            raise RuntimeError("Generated PDF output did not contain a valid PDF header.")
        return pdf_bytes


def render_pdf_bytes(html_content: str) -> bytes:
    try:
        from weasyprint import HTML  # type: ignore[import-untyped]

        return bytes(HTML(string=html_content).write_pdf())
    except (OSError, ImportError):
        return _render_pdf_with_chromium(html_content)


def generate_and_store_report(
    db: Session,
    scan_id: UUID,
    fmt: ReportFormat,
    *,
    aggressive_redaction: bool = True,
    include_compliance: bool = False,
) -> Report:
    """Render the requested report format, write it to backend/reports/, and save a DB row."""
    context = _build_report_context(
        db,
        scan_id,
        aggressive_redaction=aggressive_redaction,
        include_compliance=include_compliance,
    )
    REPORTS_DIR.mkdir(parents=True, exist_ok=True)
    timestamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
    ext = fmt.value
    filename = f"marma-report-{scan_id}-{timestamp}.{ext}"
    output_path = REPORTS_DIR / filename

    if fmt == ReportFormat.HTML:
        output_path.write_text(render_html_report(context), encoding="utf-8")
    elif fmt == ReportFormat.PDF:
        html_content = render_html_report(context)
        output_path.write_bytes(render_pdf_bytes(html_content))
    elif fmt == ReportFormat.JSON:
        output_path.write_text(json.dumps(render_json_report(context), indent=2), encoding="utf-8")
    elif fmt == ReportFormat.SARIF:
        sarif = render_sarif_report(context)
        output_path.write_text(json.dumps(sarif, indent=2), encoding="utf-8")
    else:
        raise ValueError(f"Unsupported report format: {fmt}")

    row = Report(
        scan_id=scan_id,
        format=fmt,
        file_path=str(output_path),
    )
    db.add(row)
    db.commit()
    db.refresh(row)
    return row


def render_finding_markdown(
    finding: Finding,
    *,
    aggressive_redaction: bool = True,
) -> str:
    """Render a single finding as a bug-report Markdown template."""
    data = _serialize_finding(finding, aggressive=aggressive_redaction)
    lines = [
        f"# {data['title']}",
        "",
        f"- **Severity:** {data['severity'].upper()}",
        f"- **Confidence:** {data['confidence']}",
        f"- **Status:** {data['status']}",
        f"- **OWASP:** {data['owasp_category'] or 'N/A'}",
        f"- **CWE:** {data['cwe'] or 'N/A'}",
        f"- **Check ID:** `{data['check_id']}`",
        "",
        "## Description",
        data["description"] or "N/A",
        "",
        "## Steps to Reproduce",
    ]

    if not data["evidence"]:
        lines.append("1. Run the check against the affected endpoint.")
    else:
        for idx, ev in enumerate(data["evidence"], start=1):
            lines.append(
                f"{idx}. Send `{ev['request_method']} {ev['request_url']}`"
                + (f" ({ev['note']})" if ev.get("note") else "")
            )
            lines.extend(["", "```http"])
            lines.append(f"{ev['request_method']} {ev['request_url']} HTTP/1.1")
            for k, v in ev["request_headers"].items():
                lines.append(f"{k}: {v}")
            if ev["request_body"]:
                lines.extend(["", ev["request_body"]])
            lines.append("```")
            if ev["response_status"] is not None:
                lines.extend(
                    [
                        "",
                        f"Observed response: **HTTP {ev['response_status']}** "
                        f"({ev['response_time_ms'] or 0} ms)",
                    ]
                )
                if ev["response_body"]:
                    lines.extend(["", "```json", ev["response_body"], "```"])
            lines.append("")

    lines.extend(
        [
            "## Impact",
            data["impact"] or "N/A",
            "",
            "## Remediation",
            data["remediation"] or "N/A",
            "",
        ]
    )
    return "\n".join(lines)
