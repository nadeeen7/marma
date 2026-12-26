"""Accuracy benchmark runner comparing Marma scan findings against benchmarks/expected.yaml.

Usage (from backend/):
    python -m engine.benchmark
    python -m engine.benchmark --targets vampi dvga
"""

from __future__ import annotations

import argparse
import sys
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import httpx
import yaml
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db.models import (
    Endpoint,
    EndpointSource,
    Finding,
    Project,
    Scan,
    ScanStatus,
    Target,
)
from app.db.session import SessionLocal
from engine.runner import run_scan

REPO_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_EXPECTED_PATH = REPO_ROOT / "benchmarks" / "expected.yaml"


@dataclass(slots=True)
class BenchmarkRow:
    check_id: str
    tp: int = 0
    fp: int = 0
    fn: int = 0
    tn: int = 0

    @property
    def detection_rate(self) -> float | None:
        denom = self.tp + self.fn
        return (self.tp / denom) if denom > 0 else None

    @property
    def precision(self) -> float | None:
        denom = self.tp + self.fp
        return (self.tp / denom) if denom > 0 else None

    @property
    def recall(self) -> float | None:
        return self.detection_rate


def load_expected_yaml(path: Path = DEFAULT_EXPECTED_PATH) -> dict[str, Any]:
    raw = yaml.safe_load(path.read_text(encoding="utf-8"))
    if not isinstance(raw, dict) or not isinstance(raw.get("targets"), dict):
        raise ValueError(f"Invalid benchmark expectations file: {path}")
    return raw


def _finding_matches_expectation(
    finding: Finding,
    check_id: str,
    endpoint_path: str | None,
) -> bool:
    if not (finding.check_id == check_id or finding.check_id.startswith(f"{check_id}:")):
        return False
    if not endpoint_path:
        return True
    if endpoint_path in (finding.title or "") or endpoint_path in (finding.description or ""):
        return True
    return False


def evaluate_benchmark_results(
    expectations: list[dict[str, Any]],
    findings: list[Finding],
) -> dict[str, BenchmarkRow]:
    """Compare actual ``Finding`` rows against expected ground truth for one target.

    Every finding emitted by a tracked ``check_id`` that does not match a positive
    (``expected: true``) expectation is counted as a False Positive so noisy checks
    that fire on every endpoint are penalized in Precision.
    """
    rows: dict[str, BenchmarkRow] = {}
    by_check: dict[str, list[dict[str, Any]]] = {}
    for exp in expectations:
        cid = str(exp["check_id"])
        by_check.setdefault(cid, []).append(exp)

    for check_id, exps in by_check.items():
        row = rows.setdefault(check_id, BenchmarkRow(check_id=check_id))
        check_findings = [
            f for f in findings if f.check_id == check_id or f.check_id.startswith(f"{check_id}:")
        ]
        matched_positive_finding_ids: set[int] = set()

        for exp in exps:
            expected_vuln = bool(exp["expected"])
            endpoint_path = str(exp["endpoint"]) if exp.get("endpoint") else None
            matching = [
                f
                for f in check_findings
                if _finding_matches_expectation(f, check_id, endpoint_path)
            ]

            if expected_vuln:
                if matching:
                    row.tp += 1
                    for f in matching:
                        matched_positive_finding_ids.add(id(f))
                else:
                    row.fn += 1
            elif not matching:
                row.tn += 1

        for f in check_findings:
            if id(f) not in matched_positive_finding_ids:
                row.fp += 1

    return rows


def merge_benchmark_rows(
    all_rows: list[dict[str, BenchmarkRow]],
) -> list[BenchmarkRow]:
    merged: dict[str, BenchmarkRow] = {}
    for mapping in all_rows:
        for check_id, row in mapping.items():
            agg = merged.setdefault(check_id, BenchmarkRow(check_id=check_id))
            agg.tp += row.tp
            agg.fp += row.fp
            agg.fn += row.fn
            agg.tn += row.tn
    return [merged[k] for k in sorted(merged)]


def _fmt_pct(value: float | None) -> str:
    return f"{value * 100:.1f}%" if value is not None else "N/A"


def format_benchmark_table(rows: list[BenchmarkRow]) -> str:
    headers = (
        "check",
        "TP",
        "FP",
        "FN",
        "TN",
        "Det. Rate",
        "Precision",
        "Recall",
    )
    data = [
        (
            r.check_id,
            str(r.tp),
            str(r.fp),
            str(r.fn),
            str(r.tn),
            _fmt_pct(r.detection_rate),
            _fmt_pct(r.precision),
            _fmt_pct(r.recall),
        )
        for r in rows
    ]
    total_row = BenchmarkRow(
        check_id="OVERALL",
        tp=sum(r.tp for r in rows),
        fp=sum(r.fp for r in rows),
        fn=sum(r.fn for r in rows),
        tn=sum(r.tn for r in rows),
    )
    totals = (
        total_row.check_id,
        str(total_row.tp),
        str(total_row.fp),
        str(total_row.fn),
        str(total_row.tn),
        _fmt_pct(total_row.detection_rate),
        _fmt_pct(total_row.precision),
        _fmt_pct(total_row.recall),
    )
    widths = [len(h) for h in headers]
    for record in [*data, totals]:
        for idx, cell in enumerate(record):
            widths[idx] = max(widths[idx], len(cell))

    def _fmt(record: tuple[str, ...]) -> str:
        return " | ".join(cell.ljust(widths[i]) for i, cell in enumerate(record))

    sep = "-+-".join("-" * w for w in widths)
    lines = [_fmt(headers), sep, *[_fmt(r) for r in data], sep, _fmt(totals)]
    return "\n".join(lines)


def _ensure_lab_target(db: Session, spec: dict[str, Any]) -> Target:
    project = db.scalar(select(Project).where(Project.name == "Marma Benchmark Lab"))
    if project is None:
        project = Project(
            name="Marma Benchmark Lab",
            description="Automated accuracy benchmark against local vulnerable lab containers.",
        )
        db.add(project)
        db.flush()

    target = db.scalar(
        select(Target).where(
            Target.project_id == project.id,
            Target.name == str(spec["name"]),
        )
    )
    if target is None:
        target = Target(
            project_id=project.id,
            name=str(spec["name"]),
            base_url=str(spec["base_url"]),
            authorized_confirmed=True,
            authorized_at=datetime.now(UTC),
            allowed_hosts=list(spec.get("allowed_hosts") or ["127.0.0.1", "localhost"]),
        )
        db.add(target)
        db.flush()
    else:
        target.base_url = str(spec["base_url"])
        target.allowed_hosts = list(spec.get("allowed_hosts") or ["127.0.0.1", "localhost"])
        target.authorized_confirmed = True
        target.authorized_at = datetime.now(UTC)

    existing_eps = {
        (ep.method.upper(), ep.path)
        for ep in db.scalars(select(Endpoint).where(Endpoint.target_id == target.id)).all()
    }
    for ep_spec in spec.get("endpoints") or []:
        method = str(ep_spec["method"]).upper()
        path = str(ep_spec["path"])
        if (method, path) not in existing_eps:
            db.add(
                Endpoint(
                    target_id=target.id,
                    method=method,
                    path=path,
                    requires_auth=bool(ep_spec.get("requires_auth", False)),
                    source=EndpointSource.SPEC,
                )
            )

    db.commit()
    db.refresh(target)
    return target


def _is_reachable(base_url: str, setup_get: str | None = None) -> bool:
    try:
        resp = httpx.get(base_url, timeout=3.0)
        if setup_get:
            httpx.get(f"{base_url.rstrip('/')}{setup_get}", timeout=3.0)
        return resp.status_code < 500
    except httpx.HTTPError:
        return False


def run_benchmark(
    *,
    expected_path: Path = DEFAULT_EXPECTED_PATH,
    target_keys: list[str] | None = None,
) -> int:
    data = load_expected_yaml(expected_path)
    targets_map: dict[str, Any] = data["targets"]
    selected_keys = target_keys or list(targets_map.keys())

    per_target_rows: list[dict[str, BenchmarkRow]] = []
    ran_any = False

    with SessionLocal() as db:
        for key in selected_keys:
            if key not in targets_map:
                print(f"[benchmark] Unknown target '{key}' in {expected_path}", file=sys.stderr)
                continue
            spec = targets_map[key]
            base_url = str(spec["base_url"])
            if not _is_reachable(base_url, spec.get("setup_get")):
                print(
                    f"[benchmark] SKIP {spec['name']} ({base_url}) — lab container not reachable. "
                    "Start with: docker compose --profile lab up -d"
                )
                continue

            ran_any = True
            target = _ensure_lab_target(db, spec)
            scan = Scan(
                target_id=target.id,
                status=ScanStatus.QUEUED,
                config={"include_intrusive": True, "rate_limit_rps": 20.0},
            )
            db.add(scan)
            db.commit()
            db.refresh(scan)

            print(f"[benchmark] Running scan against {target.name} ({target.base_url})...")
            run_scan(db, scan.id)

            findings = list(db.scalars(select(Finding).where(Finding.scan_id == scan.id)).all())
            per_target_rows.append(
                evaluate_benchmark_results(list(spec.get("expectations") or []), findings)
            )

    if not ran_any:
        print("\nNo lab containers were reachable. Benchmark did not execute.")
        return 1

    merged = merge_benchmark_rows(per_target_rows)
    print("\n" + format_benchmark_table(merged))
    return 0


def main() -> None:
    parser = argparse.ArgumentParser(description="Run Marma accuracy benchmark against lab apps.")
    parser.add_argument(
        "--expected",
        type=Path,
        default=DEFAULT_EXPECTED_PATH,
        help="Path to expected.yaml",
    )
    parser.add_argument(
        "--targets",
        nargs="*",
        default=None,
        help="Optional subset of target keys (e.g. vampi dvga crapi)",
    )
    args = parser.parse_args()
    raise SystemExit(run_benchmark(expected_path=args.expected, target_keys=args.targets))


if __name__ == "__main__":
    main()
