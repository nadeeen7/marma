"""Deterministic Security & Assessment Intelligence aggregation helpers."""

from __future__ import annotations

from collections.abc import Iterable
from typing import Any
from urllib.parse import urlsplit

from app.db.models import FindingStatus, ScanStatus
from engine.registry import discover_checks
from engine.scorecard import (
    SEVERITY_DEDUCTIONS,
    compute_grade_from_findings,
    deduplicate_findings,
    unassessed_scorecard,
)

OWASP_API_TOP_10: list[tuple[str, str]] = [
    ("API1:2023", "Broken Object Level Authorization"),
    ("API2:2023", "Broken Authentication"),
    ("API3:2023", "Broken Object Property Level Authorization"),
    ("API4:2023", "Unrestricted Resource Consumption"),
    ("API5:2023", "Broken Function Level Authorization"),
    ("API6:2023", "Unrestricted Access to Sensitive Business Flows"),
    ("API7:2023", "Server Side Request Forgery"),
    ("API8:2023", "Security Misconfiguration"),
    ("API9:2023", "Improper Inventory Management"),
    ("API10:2023", "Unsafe Consumption of APIs"),
]

_OWASP_CODES = {code for code, _ in OWASP_API_TOP_10}
_SEVERITY_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


def _enum_str(value: Any) -> str:
    if value is None:
        return ""
    if hasattr(value, "value"):
        return str(value.value).strip().lower()
    return str(value).strip().lower()


def normalize_endpoint_path(url_or_path: str) -> str:
    """Normalize a URL or path by removing scheme, host, query string, and fragment."""
    raw = (url_or_path or "").strip()
    if not raw:
        return "/"
    parsed = urlsplit(raw)
    path = parsed.path or "/"
    if not path.startswith("/"):
        path = f"/{path}"
    if len(path) > 1 and path.endswith("/"):
        path = path.rstrip("/")
    return path


def _default_check_owasp_map() -> dict[str, str]:
    return {cid: chk.owasp for cid, chk in discover_checks().items() if chk.owasp}


def compute_owasp_coverage(
    check_results: Iterable[Any],
    findings: Iterable[Any],
    *,
    check_owasp_map: dict[str, str] | None = None,
) -> list[dict[str, Any]]:
    """Compute honest OWASP API Top 10 (2023) coverage across API1:2023..API10:2023.

    States:
        - ``vulnerable`` ("Vulnerable / Open"): at least one open finding in the category.
        - ``passed`` ("Passed"): no open findings AND at least one successful check result.
        - ``skipped`` ("Skipped / Not Tested"): checks skipped/failed or no checks ran.
    """
    owasp_map = check_owasp_map if check_owasp_map is not None else _default_check_owasp_map()
    unique_findings = deduplicate_findings(findings)

    open_by_cat: dict[str, list[Any]] = {code: [] for code, _ in OWASP_API_TOP_10}
    total_by_cat: dict[str, int] = {code: 0 for code, _ in OWASP_API_TOP_10}
    for f in unique_findings:
        cat = str(getattr(f, "owasp_category", None) or "").strip()
        if cat not in _OWASP_CODES:
            base_cid = str(getattr(f, "check_id", "") or "").split(":", 1)[0]
            cat = owasp_map.get(base_cid, "")
        if cat in _OWASP_CODES:
            total_by_cat[cat] += 1
            if _enum_str(getattr(f, "status", None)) == FindingStatus.OPEN.value:
                open_by_cat[cat].append(f)

    passed_checks_by_cat: dict[str, int] = {code: 0 for code, _ in OWASP_API_TOP_10}
    skipped_checks_by_cat: dict[str, int] = {code: 0 for code, _ in OWASP_API_TOP_10}
    for cr in check_results:
        cid = str(getattr(cr, "check_id", "") or "")
        base_cid = cid.split(":", 1)[0]
        cat = owasp_map.get(cid) or owasp_map.get(base_cid, "")
        if cat not in _OWASP_CODES:
            continue
        st = _enum_str(getattr(cr, "status", None))
        if st in {"passed", "finding"}:
            passed_checks_by_cat[cat] += 1
        elif st in {"skipped", "failed"}:
            skipped_checks_by_cat[cat] += 1

    rows: list[dict[str, Any]] = []
    for code, name in OWASP_API_TOP_10:
        open_items = open_by_cat[code]
        passed_cnt = passed_checks_by_cat[code]
        skipped_cnt = skipped_checks_by_cat[code]
        if open_items:
            status = "vulnerable"
            label = "Vulnerable / Open"
            highest = min(
                (_enum_str(getattr(i, "severity", None)) for i in open_items),
                key=lambda s: _SEVERITY_RANK.get(s, 99),
            )
        elif passed_cnt > 0:
            status = "passed"
            label = "Passed"
            highest = None
        else:
            status = "skipped"
            label = "Skipped / Not Tested"
            highest = None

        rows.append(
            {
                "category": code,
                "name": name,
                "status": status,
                "label": label,
                "open_findings": len(open_items),
                "total_findings": total_by_cat[code],
                "passed_checks": passed_cnt,
                "skipped_checks": skipped_cnt,
                "highest_severity": highest,
            }
        )
    return rows


def compute_cwe_distribution(findings: Iterable[Any]) -> list[dict[str, Any]]:
    """Aggregate deduplicated stored findings by CWE identifier."""
    unique_findings = deduplicate_findings(findings)
    buckets: dict[str, dict[str, Any]] = {}

    for f in unique_findings:
        cwe = str(getattr(f, "cwe", None) or "").strip()
        if not cwe:
            continue
        entry = buckets.setdefault(
            cwe,
            {
                "cwe": cwe,
                "count": 0,
                "open_count": 0,
                "severity_breakdown": {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0},
                "status_breakdown": {"open": 0, "fixed": 0, "accepted": 0, "false_positive": 0},
            },
        )
        entry["count"] += 1
        st = _enum_str(getattr(f, "status", None))
        if st in entry["status_breakdown"]:
            entry["status_breakdown"][st] += 1
        if st == FindingStatus.OPEN.value:
            entry["open_count"] += 1
        sev = _enum_str(getattr(f, "severity", None))
        if sev in entry["severity_breakdown"]:
            entry["severity_breakdown"][sev] += 1

    return sorted(
        buckets.values(),
        key=lambda item: (-item["open_count"], -item["count"], item["cwe"]),
    )


def _is_placeholder_segment(seg: str) -> bool:
    return seg.startswith("{") and seg.endswith("}") and len(seg) > 2


def match_endpoint_template(
    concrete_path: str,
    endpoint_templates: Iterable[str] | None = None,
    *,
    method: str | None = None,
    template_methods: Iterable[tuple[str, str]] | None = None,
) -> str:
    """Match a sanitized concrete path against known parameterized endpoint templates.

    Never invents placeholders for unknown paths: if no reliable inventory template
    matches, returns the sanitized concrete path (without query/fragment/host).
    """
    normalized = normalize_endpoint_path(concrete_path)
    if not endpoint_templates and not template_methods:
        return normalized

    candidates: list[tuple[str | None, str]] = []
    if template_methods:
        for m, p in template_methods:
            candidates.append((str(m).upper() if m else None, normalize_endpoint_path(p)))
    if endpoint_templates:
        for p in endpoint_templates:
            candidates.append((None, normalize_endpoint_path(p)))

    norm_method = method.upper() if method else None
    c_segs = [s for s in normalized.split("/") if s]

    # 1. Exact literal match first (preferring matching HTTP method).
    for cand_method, cand_path in candidates:
        if cand_path == normalized and (
            norm_method is None or cand_method is None or cand_method == norm_method
        ):
            return cand_path

    # 2. Parameterized template match (same segment count, all static segments identical).
    best_match: tuple[int, int, str] | None = None
    for cand_method, cand_path in candidates:
        t_segs = [s for s in cand_path.split("/") if s]
        if len(t_segs) != len(c_segs):
            continue
        placeholder_count = 0
        matched = True
        for t_seg, c_seg in zip(t_segs, c_segs, strict=True):
            if _is_placeholder_segment(t_seg):
                if not c_seg:
                    matched = False
                    break
                placeholder_count += 1
            elif t_seg != c_seg:
                matched = False
                break
        if not matched or placeholder_count == 0:
            continue
        method_penalty = 0 if (norm_method and cand_method == norm_method) else 1
        score = (method_penalty, placeholder_count, cand_path)
        if best_match is None or score < best_match:
            best_match = score

    return best_match[2] if best_match is not None else normalized


def _extract_endpoint_from_finding(
    finding: Any,
    *,
    endpoint_templates: Iterable[str] | None = None,
    template_methods: Iterable[tuple[str, str]] | None = None,
) -> str | None:
    evidence = getattr(finding, "evidence", None) or []
    for ev in evidence:
        url = getattr(ev, "request_url", None)
        if isinstance(url, str) and url.strip():
            method = getattr(ev, "request_method", None)
            return match_endpoint_template(
                url,
                endpoint_templates,
                method=method,
                template_methods=template_methods,
            )
    title = str(getattr(finding, "title", "") or "")
    for token in title.split():
        if token.startswith("/"):
            return match_endpoint_template(
                token,
                endpoint_templates,
                template_methods=template_methods,
            )
    return None


def compute_endpoint_risk(
    findings: Iterable[Any],
    *,
    endpoint_templates: Iterable[str] | None = None,
    template_methods: Iterable[tuple[str, str]] | None = None,
    templates_by_scan_id: dict[str, list[tuple[str, str]]] | None = None,
) -> list[dict[str, Any]]:
    """Group deduplicated findings by normalized endpoint path and rank by open risk."""
    unique_findings = deduplicate_findings(findings)
    buckets: dict[str, dict[str, Any]] = {}

    for f in unique_findings:
        scan_id = str(getattr(f, "scan_id", "") or "")
        scoped_methods = (
            templates_by_scan_id.get(scan_id) if templates_by_scan_id and scan_id else None
        )
        ep_path = _extract_endpoint_from_finding(
            f,
            endpoint_templates=endpoint_templates,
            template_methods=scoped_methods or template_methods,
        )
        if ep_path is None:
            continue
        entry = buckets.setdefault(
            ep_path,
            {
                "endpoint": ep_path,
                "open_findings": 0,
                "total_findings": 0,
                "risk_score": 0,
                "highest_severity": None,
                "severity_breakdown": {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0},
            },
        )
        entry["total_findings"] += 1
        st = _enum_str(getattr(f, "status", None))
        if st != FindingStatus.OPEN.value:
            continue
        sev = _enum_str(getattr(f, "severity", None))
        entry["open_findings"] += 1
        if sev in entry["severity_breakdown"]:
            entry["severity_breakdown"][sev] += 1
        entry["risk_score"] += SEVERITY_DEDUCTIONS.get(sev, 0)
        cur_best = entry["highest_severity"]
        if cur_best is None or _SEVERITY_RANK.get(sev, 99) < _SEVERITY_RANK.get(cur_best, 99):
            entry["highest_severity"] = sev

    return sorted(
        buckets.values(),
        key=lambda item: (-item["risk_score"], -item["open_findings"], item["endpoint"]),
    )


def compute_remediation_progress(findings: Iterable[Any]) -> dict[str, Any]:
    """Track open, fixed, accepted, and false_positive counts and transparent remediation %."""
    unique_findings = deduplicate_findings(findings)
    counts = {"open": 0, "fixed": 0, "accepted": 0, "false_positive": 0}
    for f in unique_findings:
        st = _enum_str(getattr(f, "status", None))
        if st in counts:
            counts[st] += 1

    total = sum(counts.values())
    # Only genuinely fixed findings count toward remediation percentage.
    remediation_pct = round((counts["fixed"] / total) * 100.0, 1) if total > 0 else 0.0
    return {
        **counts,
        "total": total,
        "remediation_pct": remediation_pct,
    }


def compute_workspace_intelligence(
    scans: Iterable[Any],
    *,
    scope: str = "workspace",
    project_id: Any = None,
    target_id: Any = None,
    endpoint_templates_by_target: dict[str, list[tuple[str, str]]] | None = None,
) -> dict[str, Any]:
    """Aggregate posture, OWASP coverage, CWEs, endpoint risk, and remediation for a scope."""
    filtered_scans: list[Any] = []
    for scan in scans:
        if scope == "target" and target_id is not None:
            if str(getattr(scan, "target_id", "")) != str(target_id):
                continue
        elif scope == "project" and project_id is not None:
            scan_target = getattr(scan, "target", None)
            scan_proj_id = getattr(scan_target, "project_id", None) if scan_target else None
            if str(scan_proj_id) != str(project_id):
                continue
        filtered_scans.append(scan)

    completed_scans = [
        s
        for s in filtered_scans
        if _enum_str(getattr(s, "status", None)) == ScanStatus.COMPLETED.value
    ]

    # Pick latest completed scan per target for current posture without cross-scan double-counting.
    latest_by_target: dict[str, Any] = {}
    for s in completed_scans:
        tid = str(getattr(s, "target_id", ""))
        prev = latest_by_target.get(tid)
        s_ts = getattr(s, "finished_at", None) or getattr(s, "created_at", None)
        p_ts = (
            (getattr(prev, "finished_at", None) or getattr(prev, "created_at", None))
            if prev is not None
            else None
        )
        if prev is None or (s_ts is not None and (p_ts is None or s_ts > p_ts)):
            latest_by_target[tid] = s

    latest_scans = list(latest_by_target.values())
    all_findings: list[Any] = []
    all_check_results: list[Any] = []
    templates_by_scan_id: dict[str, list[tuple[str, str]]] = {}
    for s in latest_scans:
        s_findings = getattr(s, "findings", None) or []
        all_findings.extend(s_findings)
        all_check_results.extend(getattr(s, "check_results", None) or [])
        if endpoint_templates_by_target:
            tid = str(getattr(s, "target_id", ""))
            sid = str(getattr(s, "id", ""))
            if tid in endpoint_templates_by_target and sid:
                templates_by_scan_id[sid] = endpoint_templates_by_target[tid]

    if not latest_scans:
        scorecard = unassessed_scorecard()
    else:
        scorecard = compute_grade_from_findings(all_findings, check_results=all_check_results)

    return {
        "scope": scope,
        "assessed_targets": len(latest_scans),
        "assessed": scorecard.assessed,
        "score": scorecard.score,
        "grade": scorecard.grade,
        "open_findings": scorecard.open_findings,
        "severity_breakdown": scorecard.severity_breakdown,
        "status_breakdown": scorecard.status_breakdown,
        "check_coverage": scorecard.check_coverage,
        "remediation_progress": compute_remediation_progress(all_findings),
        "owasp_coverage": compute_owasp_coverage(all_check_results, all_findings),
        "cwe_distribution": compute_cwe_distribution(all_findings),
        "endpoint_risk": compute_endpoint_risk(
            all_findings,
            templates_by_scan_id=templates_by_scan_id or None,
        ),
    }
