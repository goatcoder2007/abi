from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from abi.models import AnalysisResult, IncidentReport


def build_report(target: str, analysis_type: str, results: list[AnalysisResult]) -> IncidentReport:
    report = IncidentReport(target=target, analysis_type=analysis_type)
    for result in results:
        report.findings.extend(result.findings)
        report.iocs.extend(result.iocs)
        report.timeline.extend(result.timeline)
        for key, value in result.stats.items():
            report.statistics[f"{result.analysis_type}.{key}"] = value
    return report.finalize()


def merge_reports(reports: list[IncidentReport], target: str = "") -> IncidentReport:
    combined = IncidentReport(
        target=target or ", ".join(dict.fromkeys(r.target for r in reports)),
        analysis_type="consolidated",
    )
    for report in reports:
        combined.findings.extend(report.findings)
        combined.iocs.extend(report.iocs)
        combined.timeline.extend(report.timeline)
        prefix = report.target or report.analysis_type
        for key, value in report.statistics.items():
            combined.statistics[f"{prefix}.{key}"] = value
    return combined.finalize()


def load_report(path: str | Path) -> IncidentReport:
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(data, dict) or "findings" not in data:
        raise ValueError(f"'{path}' is not an A.B.I. JSON incident report")
    return IncidentReport.from_dict(data)


def render_report(report: IncidentReport, output_format: str = "markdown") -> str:
    fmt = output_format.lower()
    if fmt == "json":
        return report.to_json()
    if fmt in {"markdown", "md"}:
        return report.to_markdown()
    raise ValueError(f"Unsupported output format: {output_format}")


def write_report(
    report: IncidentReport,
    output: str | Path | None,
    output_format: str = "auto",
) -> list[Path]:
    """Write report file(s) or print to stdout. Returns paths written."""
    fmt = output_format.lower()
    if output is None:
        chosen = "json" if fmt == "json" else "markdown"
        print(render_report(report, chosen))
        return []

    path = Path(output)
    if fmt == "auto":
        fmt = "json" if path.suffix.lower() == ".json" else "markdown"

    if fmt == "both":
        md_path = path.with_suffix(".md")
        json_path = path.with_suffix(".json")
        md_path.write_text(report.to_markdown(), encoding="utf-8")
        json_path.write_text(report.to_json(), encoding="utf-8")
        return [md_path, json_path]

    content = render_report(report, fmt)
    path.write_text(content, encoding="utf-8")
    return [path]
