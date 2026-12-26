from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from abi.analyzers.artifact_inspector import inspect_artifact
from abi.analyzers.email_analyzer import analyze_email
from abi.analyzers.log_analyzer import analyze_logs
from abi.models import IncidentReport
from abi.parsers.email import parse_email_file
from abi.parsers.files import read_file_static
from abi.parsers.logs import parse_log_file
from abi.reporting import build_report, load_report, merge_reports, write_report
from abi.sanitize import Sanitizer, sanitize_email_text, sanitize_log_text


def _add_output_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("-o", "--output", help="Output file path (.md/.json). Omit to print to stdout.")
    parser.add_argument(
        "-f",
        "--format",
        choices=["markdown", "md", "json", "both", "auto"],
        default="auto",
        help="Output format (default: auto based on output path, else markdown).",
    )


def _emit(report, args: argparse.Namespace) -> int:
    fmt = args.format
    if args.output is None and fmt == "auto":
        fmt = "markdown"
    paths = write_report(report, args.output, fmt)
    if paths:
        for p in paths:
            print(f"Report written: {p}")
    return 0


def _analyze_log(path: Path, args: argparse.Namespace) -> IncidentReport:
    events = parse_log_file(path, log_format=args.log_format)
    result = analyze_logs(
        events,
        failure_threshold=args.failure_threshold,
        window_minutes=args.window_minutes,
        otp_threshold=args.otp_threshold,
        spraying_users_threshold=args.spraying_users_threshold,
        high_freq_threshold=args.high_freq_threshold,
        business_start=args.business_start,
        business_end=args.business_end,
        rapid_travel_minutes=args.rapid_travel_minutes,
    )
    return build_report(str(path), "log", [result])


def _analyze_email(path: Path) -> IncidentReport:
    msg = parse_email_file(path)
    result = analyze_email(msg)
    return build_report(str(path), "email", [result])


def _analyze_file(path: Path, args: argparse.Namespace) -> IncidentReport:
    artifact = read_file_static(path, max_bytes=args.max_bytes)
    result = inspect_artifact(artifact, rules_path=args.yara_rules)
    return build_report(str(path), "artifact", [result])


def cmd_triage_log(args: argparse.Namespace) -> int:
    path = Path(args.input)
    if not path.exists():
        print(f"Error: log file not found: {path}", file=sys.stderr)
        return 2
    return _emit(_analyze_log(path, args), args)


def cmd_triage_email(args: argparse.Namespace) -> int:
    path = Path(args.input)
    if not path.exists():
        print(f"Error: email file not found: {path}", file=sys.stderr)
        return 2
    return _emit(_analyze_email(path), args)


def cmd_triage_file(args: argparse.Namespace) -> int:
    path = Path(args.input)
    if not path.exists():
        print(f"Error: file not found: {path}", file=sys.stderr)
        return 2
    return _emit(_analyze_file(path, args), args)


def _batch_inputs(input_dir: Path, output_dir: Path, recursive: bool) -> list[Path]:
    paths = input_dir.rglob("*") if recursive else input_dir.iterdir()
    input_root = input_dir.resolve()
    output_root = output_dir.resolve()
    output_is_inside_input = input_root in output_root.parents
    files = []
    for path in sorted(paths):
        if path.is_symlink() or not path.is_file():
            continue
        resolved = path.resolve()
        try:
            resolved.relative_to(input_root)
        except ValueError:
            continue
        if output_is_inside_input and output_root in resolved.parents:
            continue
        files.append(path)
    return files


def _analyze_batch_file(path: Path, args: argparse.Namespace) -> IncidentReport:
    suffix = path.suffix.lower()
    if suffix == ".eml":
        return _analyze_email(path)
    if suffix in {".json", ".jsonl", ".ndjson", ".csv", ".log"}:
        return _analyze_log(path, args)
    return _analyze_file(path, args)


def cmd_batch(args: argparse.Namespace) -> int:
    input_dir = Path(args.input).resolve()
    output_dir = Path(args.output_dir).resolve()
    if not input_dir.exists() or not input_dir.is_dir():
        print(f"Error: input directory not found: {input_dir}", file=sys.stderr)
        return 2
    if output_dir == input_dir:
        print("Error: output directory must not be the input directory.", file=sys.stderr)
        return 2

    inputs = _batch_inputs(input_dir, output_dir, args.recursive)
    if not inputs:
        print(f"Error: no files found in {input_dir}.", file=sys.stderr)
        return 2

    output_dir.mkdir(parents=True, exist_ok=True)
    reports: list[IncidentReport] = []
    results = []
    failures = 0
    reports_written = []
    for path in inputs:
        relative_path = path.relative_to(input_dir)
        report_path = output_dir / f"{relative_path}.report.json"
        try:
            report = _analyze_batch_file(path, args)
            report_path.parent.mkdir(parents=True, exist_ok=True)
            report_path.write_text(report.to_json(), encoding="utf-8")
        except Exception as exc:  # noqa: BLE001
            failures += 1
            error = f"{type(exc).__name__}: {exc}"
            print(f"Failed: {relative_path}: {error}", file=sys.stderr)
            results.append({"path": relative_path.as_posix(), "status": "failed", "error": error})
            continue

        reports.append(report)
        report_name = report_path.relative_to(output_dir).as_posix()
        reports_written.append(report_name)
        results.append({"path": relative_path.as_posix(), "status": "completed", "report": report_name})

    summary = merge_reports(reports, target=f"Batch triage: {input_dir}")
    summary.statistics.update(
        {
            "batch.files_found": len(inputs),
            "batch.completed": len(reports),
            "batch.failed": failures,
        }
    )
    write_report(summary, output_dir / "summary.md", "both")

    manifest = {
        "input_directory": str(input_dir),
        "recursive": args.recursive,
        "files_found": len(inputs),
        "completed": len(reports),
        "failed": failures,
        "results": results,
        "summary_reports": ["summary.md", "summary.json"],
        "reports_written": reports_written,
    }
    (output_dir / "batch-manifest.json").write_text(
        json.dumps(manifest, indent=2, ensure_ascii=False),
        encoding="utf-8",
    )
    print(f"Batch complete: {len(reports)}/{len(inputs)} files analyzed; {failures} failed.")
    print(f"Reports and manifest written to: {output_dir}")
    return 1 if failures else 0


def cmd_report(args: argparse.Namespace) -> int:
    reports = []
    for p in args.inputs:
        path = Path(p)
        if not path.exists():
            print(f"Error: report file not found: {path}", file=sys.stderr)
            return 2
        try:
            reports.append(load_report(path))
        except Exception as exc:  # noqa: BLE001
            print(f"Error loading '{path}': {exc}", file=sys.stderr)
            return 2
    merged = merge_reports(reports, target=args.title or "")
    return _emit(merged, args)


def cmd_sanitize(args: argparse.Namespace) -> int:
    src = Path(args.input)
    if not src.exists():
        print(f"Error: input not found: {src}", file=sys.stderr)
        return 2
    text = src.read_text(encoding="utf-8", errors="replace")
    sanitizer = Sanitizer(salt=args.salt, redact_urls=not args.keep_urls, redact_names=not args.keep_names)
    kind = args.kind
    if kind == "auto":
        if src.suffix.lower() == ".eml" or text.lstrip().lower().startswith(("from:", "return-path:", "received:", "mime-version:", "delivered-to:")):
            kind = "email"
        else:
            kind = "log"
    sanitized = sanitize_email_text(text, sanitizer=sanitizer) if kind == "email" else sanitize_log_text(text, filename=str(src), sanitizer=sanitizer)
    if args.output:
        out = Path(args.output)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(sanitized, encoding="utf-8")
        print(f"Sanitized {kind} written: {out}")
    else:
        print(sanitized)
    return 0


def cmd_gui(args: argparse.Namespace) -> int:
    from abi.gui import run_gui

    run_gui(host=args.host, port=args.port, open_browser=not args.no_browser)
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="abi",
        description="A.B.I. (Automated Breach Investigator) - local-first incident triage CLI.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_log = sub.add_parser("triage-log", help="Triage auth/web/firewall logs (JSON/CSV/syslog/nginx/apache).")
    p_log.add_argument("input", help="Path to log file")
    p_log.add_argument("--log-format", choices=["auto", "json", "csv", "syslog", "nginx", "apache", "line"], default="auto")
    p_log.add_argument("--failure-threshold", type=int, default=10, help="Failed attempts to flag a brute-force burst (default: 10)")
    p_log.add_argument("--window-minutes", type=int, default=5, help="Burst window in minutes (default: 5)")
    p_log.add_argument("--otp-threshold", type=int, default=3, help="Failed OTP/MFA attempts to flag (default: 3)")
    p_log.add_argument("--spraying-users-threshold", type=int, default=5, help="Distinct users/IPs for spraying detection (default: 5)")
    p_log.add_argument("--high-freq-threshold", type=int, default=50, help="Events from one IP to flag as high-frequency (default: 50)")
    p_log.add_argument("--business-start", type=int, default=7, help="Business-hours start hour UTC (default: 7)")
    p_log.add_argument("--business-end", type=int, default=19, help="Business-hours end hour UTC (default: 19)")
    p_log.add_argument("--rapid-travel-minutes", type=int, default=120, help="Window for impossible-travel/rapid-IP checks (default: 120)")
    _add_output_args(p_log)
    p_log.set_defaults(func=cmd_triage_log)

    p_batch = sub.add_parser("batch", help="Triage all files in a folder and write individual and combined reports.")
    p_batch.add_argument("input", help="Folder containing files to triage")
    p_batch.add_argument("-o", "--output-dir", required=True, help="Directory for individual reports, summary, and manifest")
    p_batch.add_argument("--recursive", action="store_true", help="Include files in subdirectories")
    p_batch.add_argument("--log-format", choices=["auto", "json", "csv", "syslog", "nginx", "apache", "line"], default="auto")
    p_batch.add_argument("--failure-threshold", type=int, default=10, help="Failed attempts to flag a brute-force burst (default: 10)")
    p_batch.add_argument("--window-minutes", type=int, default=5, help="Window for brute-force detection (default: 5)")
    p_batch.add_argument("--otp-threshold", type=int, default=3, help="Failed OTP/MFA attempts to flag (default: 3)")
    p_batch.add_argument("--spraying-users-threshold", type=int, default=5, help="Distinct users/IPs for spraying detection (default: 5)")
    p_batch.add_argument("--high-freq-threshold", type=int, default=50, help="Events from one IP to flag as high-frequency (default: 50)")
    p_batch.add_argument("--business-start", type=int, default=7, help="Business-hours start hour UTC (default: 7)")
    p_batch.add_argument("--business-end", type=int, default=19, help="Business-hours end hour UTC (default: 19)")
    p_batch.add_argument("--rapid-travel-minutes", type=int, default=120, help="Window for impossible-travel/rapid-IP checks (default: 120)")
    p_batch.add_argument("--max-bytes", type=int, default=32 * 1024 * 1024, help="Max bytes to read per artifact for string analysis (default: 32MiB)")
    p_batch.add_argument("--yara-rules", help="Optional path to a YARA/YARA-X rule file or directory")
    p_batch.set_defaults(func=cmd_batch)

    p_email = sub.add_parser("triage-email", help="Triage an .eml or raw email file for phishing indicators.")
    p_email.add_argument("input", help="Path to .eml or raw email file")
    _add_output_args(p_email)
    p_email.set_defaults(func=cmd_triage_email)

    p_file = sub.add_parser("triage-file", help="Static-only artifact inspection (hashes, entropy, strings, optional YARA).")
    p_file.add_argument("input", help="Path to file to inspect (never executed)")
    p_file.add_argument("--max-bytes", type=int, default=32 * 1024 * 1024, help="Max bytes to read for string analysis (default: 32MiB)")
    p_file.add_argument("--yara-rules", help="Optional path to a YARA/YARA-X rule file or directory")
    _add_output_args(p_file)
    p_file.set_defaults(func=cmd_triage_file)

    p_report = sub.add_parser("report", help="Merge one or more A.B.I. JSON reports into a consolidated report.")
    p_report.add_argument("inputs", nargs="+", help="A.B.I. JSON report file(s)")
    p_report.add_argument("--title", help="Target/title for the consolidated report")
    _add_output_args(p_report)
    p_report.set_defaults(func=cmd_report)

    p_sanitize = sub.add_parser("sanitize", help="Sanitize a real log/email export for safe sharing/testing (local-only).")
    p_sanitize.add_argument("input", help="Path to log/email file to sanitize")
    p_sanitize.add_argument("-o", "--output", help="Output file (omit to print)")
    p_sanitize.add_argument("--kind", choices=["auto", "log", "email"], default="auto", help="Input kind (default: auto)")
    p_sanitize.add_argument("--salt", default="abi-sanitize", help="Salt for deterministic pseudonymization")
    p_sanitize.add_argument("--keep-urls", action="store_true", help="Keep URL domains/hosts as-is (default: redact)")
    p_sanitize.add_argument("--keep-names", action="store_true", help="Keep usernames/hostnames as-is (less safe)")
    p_sanitize.set_defaults(func=cmd_sanitize)

    p_gui = sub.add_parser("gui", help="Launch the local-only A.B.I. web GUI (no telemetry, no uploads).")
    p_gui.add_argument("--host", default="127.0.0.1", help="Bind host (default: 127.0.0.1)")
    p_gui.add_argument("--port", type=int, default=8787, help="Bind port (default: 8787)")
    p_gui.add_argument("--no-browser", action="store_true", help="Do not auto-open a browser")
    p_gui.set_defaults(func=cmd_gui)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
