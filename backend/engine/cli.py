"""Marma CLI mode.

Usage:
    marma scan --target <target-uuid> --checks all --out report.html
    python -m engine.cli scan --target <target-uuid> --checks bola --format sarif --out out.sarif
"""

from __future__ import annotations

import argparse
import json
import shutil
import sys
from pathlib import Path
from uuid import UUID

from sqlalchemy import func, select, text

from app.db.models import Project, Report, ReportFormat, Scan, ScanStatus, Target
from app.db.session import SessionLocal
from app.services.report_service import (
    REPORTS_DIR,
    _build_report_context,
    render_html_report,
    render_pdf_bytes,
    render_sarif_report,
)
from engine.runner import AuthorizationError, run_scan

_EXT_TO_FORMAT = {
    ".html": ReportFormat.HTML,
    ".htm": ReportFormat.HTML,
    ".pdf": ReportFormat.PDF,
    ".json": ReportFormat.JSON,
    ".sarif": ReportFormat.SARIF,
}


def _resolve_format(explicit: str | None, out_path: Path | None) -> ReportFormat:
    if explicit:
        return ReportFormat(explicit.lower())
    if out_path is not None:
        inferred = _EXT_TO_FORMAT.get(out_path.suffix.lower())
        if inferred is not None:
            return inferred
    return ReportFormat.HTML


def _parse_checks_arg(raw: str) -> list[str] | None:
    cleaned = raw.strip()
    if not cleaned or cleaned.lower() == "all":
        return None
    items = [part.strip() for part in cleaned.split(",") if part.strip()]
    return items or None


def run_cli_scan(
    *,
    target_id: UUID,
    checks_arg: str,
    include_intrusive: bool,
    rps: float,
    out_path: Path | None,
    fmt: ReportFormat,
    redact: bool,
) -> int:
    with SessionLocal() as db:
        target = db.get(Target, target_id)
        if target is None:
            print(f"Error: Target not found: {target_id}", file=sys.stderr)
            return 2

        if not target.authorized_confirmed:
            print(
                f"Error: Target '{target.name}' ({target.id}) is not authorized for scanning "
                "(authorized_confirmed is False). Authorize it first before scanning.",
                file=sys.stderr,
            )
            return 3

        selected_checks = _parse_checks_arg(checks_arg)
        config: dict[str, object] = {
            "include_intrusive": include_intrusive,
            "rate_limit_rps": rps,
        }
        if selected_checks is not None:
            config["checks"] = selected_checks

        scan = Scan(
            target_id=target.id,
            status=ScanStatus.QUEUED,
            config=config,
            totals={"passed": 0, "finding": 0, "skipped": 0, "failed": 0},
        )
        db.add(scan)
        db.commit()
        db.refresh(scan)

        try:
            completed = run_scan(db, scan.id)
        except AuthorizationError as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 3

        totals = completed.totals or {}
        print(
            f"Scan {completed.id} finished ({completed.status.value}): "
            f"passed={totals.get('passed', 0)} finding={totals.get('finding', 0)} "
            f"skipped={totals.get('skipped', 0)} failed={totals.get('failed', 0)}"
        )

        if out_path is not None:
            out_path.parent.mkdir(parents=True, exist_ok=True)
            context = _build_report_context(db, completed.id, aggressive_redaction=redact)
            if fmt == ReportFormat.HTML:
                out_path.write_text(render_html_report(context), encoding="utf-8")
            elif fmt == ReportFormat.PDF:
                out_path.write_bytes(render_pdf_bytes(render_html_report(context)))
            elif fmt == ReportFormat.JSON:
                out_path.write_text(json.dumps(context, indent=2), encoding="utf-8")
            elif fmt == ReportFormat.SARIF:
                out_path.write_text(
                    json.dumps(render_sarif_report(context), indent=2), encoding="utf-8"
                )

            db.add(Report(scan_id=completed.id, format=fmt, file_path=str(out_path.resolve())))
            db.commit()
            print(f"Wrote {fmt.value.upper()} report to {out_path}")

    return 0


_RESET_TABLES = (
    "projects",
    "targets",
    "auth_profiles",
    "endpoints",
    "scans",
    "check_results",
    "findings",
    "evidence",
    "http_log",
    "reports",
)


def run_cli_reset_workspace(*, confirm: bool, reports_dir: Path | None = None) -> int:
    target_reports_dir = REPORTS_DIR if reports_dir is None else reports_dir
    tables_list = ", ".join(_RESET_TABLES)

    if not confirm:
        print(
            "Refusing to reset workspace without --confirm.\n"
            f"This will permanently delete all rows from: {tables_list}\n"
            f"and remove all generated report files under {target_reports_dir}.\n"
            "Schema and alembic_version will NOT be modified.\n"
            "Re-run with: marma reset-workspace --confirm",
            file=sys.stderr,
        )
        return 2

    report_files = (
        [p for p in target_reports_dir.iterdir() if p.name != ".gitkeep"]
        if target_reports_dir.exists()
        else []
    )
    print(
        f"Resetting workspace...\n"
        f"  Tables to truncate: {tables_list}\n"
        f"  Report files to delete under {target_reports_dir}: {len(report_files)}"
    )

    with SessionLocal() as db:
        db.execute(
            text(
                "TRUNCATE TABLE reports, http_log, evidence, findings, check_results, "
                "scans, endpoints, auth_profiles, targets, projects RESTART IDENTITY CASCADE"
            )
        )
        db.commit()

        for item in report_files:
            if item.is_dir():
                shutil.rmtree(item)
            else:
                item.unlink(missing_ok=True)

        remaining_projects = db.scalar(select(func.count()).select_from(Project)) or 0
        remaining_targets = db.scalar(select(func.count()).select_from(Target)) or 0
        remaining_scans = db.scalar(select(func.count()).select_from(Scan)) or 0

    print(
        f"Workspace reset. {remaining_projects} projects, "
        f"{remaining_targets} targets, {remaining_scans} scans remaining."
    )
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="marma",
        usage="Marma — Beyond Every Endpoint\n\n%(prog)s [-h] {scan,targets,reset-workspace} ...",
        description="Marma: API Security Testing Framework CLI",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    scan_cmd = sub.add_parser("scan", help="Run a security scan against an authorized target.")
    scan_cmd.add_argument("--target", required=True, help="Target UUID")
    scan_cmd.add_argument(
        "--checks",
        default="all",
        help="Comma-separated check IDs or 'all' (default: all)",
    )
    scan_cmd.add_argument(
        "--intrusive",
        action="store_true",
        help="Explicitly enable intrusive checks (off by default)",
    )
    scan_cmd.add_argument(
        "--rps",
        type=float,
        default=5.0,
        help="Max requests per second (default: 5.0)",
    )
    scan_cmd.add_argument(
        "--format",
        choices=["html", "pdf", "json", "sarif"],
        default=None,
        help="Report format (inferred from --out extension if omitted)",
    )
    scan_cmd.add_argument("--out", type=Path, default=None, help="Output report file path")
    scan_cmd.add_argument(
        "--no-redact",
        action="store_true",
        help="Disable aggressive PII/token masking on exported report",
    )

    list_cmd = sub.add_parser("targets", help="List registered targets and authorization state.")
    list_cmd.set_defaults(_list_targets=True)

    reset_cmd = sub.add_parser(
        "reset-workspace",
        help="Delete ALL workspace data and generated reports (preserves DB schema).",
    )
    reset_cmd.add_argument(
        "--confirm",
        action="store_true",
        help="Required flag to confirm wiping all workspace data.",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "reset-workspace":
        return run_cli_reset_workspace(confirm=bool(args.confirm))

    if args.command == "targets":
        with SessionLocal() as db:
            rows = list(db.scalars(select(Target).order_by(Target.created_at.desc())).all())
            for t in rows:
                auth_flag = "AUTHORIZED" if t.authorized_confirmed else "UNAUTH"
                print(f"{t.id}  [{auth_flag}]  {t.name}  ({t.base_url})")
        return 0

    if args.command == "scan":
        try:
            target_id = UUID(args.target)
        except ValueError:
            print(f"Error: Invalid target UUID: {args.target}", file=sys.stderr)
            return 2

        fmt = _resolve_format(args.format, args.out)
        return run_cli_scan(
            target_id=target_id,
            checks_arg=args.checks,
            include_intrusive=bool(args.intrusive),
            rps=float(args.rps),
            out_path=args.out,
            fmt=fmt,
            redact=not bool(args.no_redact),
        )

    return 1


if __name__ == "__main__":
    raise SystemExit(main())
