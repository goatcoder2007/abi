from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any

from abi import __version__


class Severity(str, Enum):
    LOW = "Low"
    MEDIUM = "Medium"
    HIGH = "High"
    CRITICAL = "Critical"

    @property
    def weight(self) -> int:
        return {
            Severity.LOW: 8,
            Severity.MEDIUM: 20,
            Severity.HIGH: 45,
            Severity.CRITICAL: 75,
        }[self]

    @classmethod
    def from_score(cls, score: int) -> "Severity":
        if score >= 75:
            return cls.CRITICAL
        if score >= 45:
            return cls.HIGH
        if score >= 20:
            return cls.MEDIUM
        return cls.LOW


def compute_severity(findings: list["Finding"]) -> tuple[int, Severity]:
    score = sum(f.severity.weight for f in findings)
    score = min(score, 100)
    return score, Severity.from_score(score)


@dataclass
class Finding:
    title: str
    severity: Severity
    category: str
    description: str
    evidence: dict[str, Any] = field(default_factory=dict)
    recommendation: str = ""

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["severity"] = self.severity.value
        return data


@dataclass
class IOC:
    type: str
    value: str
    context: str = ""
    severity: Severity = Severity.LOW

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["severity"] = self.severity.value
        return data


@dataclass
class TimelineEvent:
    timestamp: str
    source: str
    actor: str
    action: str
    outcome: str
    detail: str
    severity: Severity = Severity.LOW

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["severity"] = self.severity.value
        return data


@dataclass
class AnalysisResult:
    analysis_type: str
    findings: list[Finding] = field(default_factory=list)
    iocs: list[IOC] = field(default_factory=list)
    timeline: list[TimelineEvent] = field(default_factory=list)
    stats: dict[str, Any] = field(default_factory=dict)


@dataclass
class IncidentReport:
    target: str
    analysis_type: str
    generated_at: str = field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat(timespec="seconds")
    )
    tool: str = "A.B.I. (Automated Breach Investigator)"
    version: str = __version__
    severity: Severity = Severity.LOW
    severity_score: int = 0
    executive_summary: str = ""
    findings: list[Finding] = field(default_factory=list)
    iocs: list[IOC] = field(default_factory=list)
    timeline: list[TimelineEvent] = field(default_factory=list)
    recommended_next_steps: list[str] = field(default_factory=list)
    statistics: dict[str, Any] = field(default_factory=dict)

    def finalize(self) -> "IncidentReport":
        self.findings.sort(key=lambda f: -f.severity.weight)
        self.severity_score, self.severity = compute_severity(self.findings)
        self.executive_summary = build_executive_summary(self)
        self.recommended_next_steps = build_next_steps(self)
        seen: set[tuple[str, str]] = set()
        unique_iocs: list[IOC] = []
        for ioc in self.iocs:
            key = (ioc.type, ioc.value)
            if key not in seen:
                seen.add(key)
                unique_iocs.append(ioc)
        self.iocs = sorted(unique_iocs, key=lambda i: (i.type, i.value))
        self.timeline.sort(key=lambda e: _sortable_timestamp(e.timestamp))
        return self

    def to_dict(self) -> dict[str, Any]:
        return {
            "tool": self.tool,
            "version": self.version,
            "generated_at": self.generated_at,
            "target": self.target,
            "analysis_type": self.analysis_type,
            "severity": self.severity.value,
            "severity_score": self.severity_score,
            "executive_summary": self.executive_summary,
            "findings": [f.to_dict() for f in self.findings],
            "iocs": [i.to_dict() for i in self.iocs],
            "timeline": [t.to_dict() for t in self.timeline],
            "recommended_next_steps": self.recommended_next_steps,
            "statistics": self.statistics,
        }

    def to_json(self, indent: int = 2) -> str:
        import json

        return json.dumps(self.to_dict(), indent=indent, ensure_ascii=False)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "IncidentReport":
        findings = [
            Finding(
                title=f["title"],
                severity=Severity(f.get("severity", "Low")),
                category=f.get("category", ""),
                description=f.get("description", ""),
                evidence=f.get("evidence", {}),
                recommendation=f.get("recommendation", ""),
            )
            for f in data.get("findings", [])
        ]
        iocs = [
            IOC(
                type=i["type"],
                value=i["value"],
                context=i.get("context", ""),
                severity=Severity(i.get("severity", "Low")),
            )
            for i in data.get("iocs", [])
        ]
        timeline = [
            TimelineEvent(
                timestamp=t.get("timestamp", ""),
                source=t.get("source", ""),
                actor=t.get("actor", ""),
                action=t.get("action", ""),
                outcome=t.get("outcome", ""),
                detail=t.get("detail", ""),
                severity=Severity(t.get("severity", "Low")),
            )
            for t in data.get("timeline", [])
        ]
        return cls(
            target=data.get("target", ""),
            analysis_type=data.get("analysis_type", ""),
            generated_at=data.get("generated_at", ""),
            tool=data.get("tool", "A.B.I. (Automated Breach Investigator)"),
            version=data.get("version", __version__),
            severity=Severity(data.get("severity", "Low")),
            severity_score=int(data.get("severity_score", 0)),
            executive_summary=data.get("executive_summary", ""),
            findings=findings,
            iocs=iocs,
            timeline=timeline,
            recommended_next_steps=list(data.get("recommended_next_steps", [])),
            statistics=dict(data.get("statistics", {})),
        )

    def to_markdown(self) -> str:
        return render_markdown(self)


def _sortable_timestamp(value: str) -> str:
    if not value:
        return ""
    parsed = parse_timestamp(value)
    if parsed is not None:
        return parsed.astimezone(timezone.utc).isoformat()
    return value


def parse_timestamp(value: Any) -> datetime | None:
    if value is None or value == "":
        return None
    if isinstance(value, (int, float)) or (isinstance(value, str) and value.strip().isdigit()):
        try:
            num = float(value)
            if num > 1e12:
                num /= 1000.0
            if 1e8 < num < 4e9:
                return datetime.fromtimestamp(num, tz=timezone.utc)
        except (ValueError, OSError, OverflowError):
            return None
    text = str(value).strip()
    if not text:
        return None
    cleaned = text.replace("Z", "+00:00")
    try:
        dt = datetime.fromisoformat(cleaned)
        return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    except ValueError:
        pass
    from email.utils import parsedate_to_datetime

    try:
        dt = parsedate_to_datetime(text)
        return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    except (TypeError, ValueError, IndexError):
        pass
    formats = (
        "%d/%b/%Y:%H:%M:%S %z",
        "%Y-%m-%d %H:%M:%S,%f",
        "%Y-%m-%d %H:%M:%S.%f",
        "%Y-%m-%d %H:%M:%S",
        "%Y/%m/%d %H:%M:%S",
        "%b %d %H:%M:%S",
        "%b %d %H:%M:%S.%f",
        "%Y %b %d %H:%M:%S",
    )
    for fmt in formats:
        try:
            dt = datetime.strptime(text, fmt)
            return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
        except ValueError:
            continue
    return None


def build_executive_summary(report: IncidentReport) -> str:
    counts: dict[str, int] = {}
    for finding in report.findings:
        label = finding.severity.value
        counts[label] = counts.get(label, 0) + 1
    if not report.findings:
        return (
            f"No triage indicators were flagged in {report.target}. "
            "Baseline activity appears consistent with normal operations; "
            "retain the report for comparison if new alerts emerge."
        )
    parts = [f"{counts.get(k, 0)} {k.lower()}" for k in ("Critical", "High", "Medium", "Low") if counts.get(k)]
    top = ", ".join(f.title for f in report.findings[:3])
    return (
        f"Overall severity: {report.severity.value} (score {report.severity_score}/100) "
        f"across {len(report.findings)} finding(s): {', '.join(parts)}. "
        f"Most significant indicators: {top}. "
        f"Analysis covered {report.target} ({report.analysis_type}); "
        "all processing was performed locally with static-only inspection."
    )


def build_next_steps(report: IncidentReport) -> list[str]:
    steps: list[str] = []
    severities = {f.severity for f in report.findings}
    if Severity.CRITICAL in severities:
        steps.append(
            "Treat as an active incident: isolate affected accounts or hosts and preserve volatile evidence before remediation."
        )
    if Severity.HIGH in severities:
        steps.append(
            "Validate the flagged activity against authoritative logs (IdP, firewall, EDR) and confirm whether it was authorized."
        )
    if any(f.category in {"email", "phishing"} for f in report.findings):
        steps.append(
            "Quarantine the message across mailboxes, block sender domains/URLs at the gateway, and notify potential recipients."
        )
    if any(f.category == "authentication" for f in report.findings):
        steps.append(
            "Force password resets and revoke active sessions/tokens for affected accounts; enforce MFA and review MFA enrollment."
        )
    if any(f.category == "artifact" for f in report.findings):
        steps.append(
            "Submit extracted hashes to your local threat-intel process or sandbox (in an isolated lab) and hunt for matching files."
        )
    steps.append("Export IOCs into your SIEM/watchlist and monitor for recurrence over the next 7–14 days.")
    steps.append("Retain this report and the original source artifacts with their hashes as chain-of-custody evidence.")
    return steps


def render_markdown(report: IncidentReport) -> str:
    lines = [
        f"# A.B.I. Incident Triage Report — {report.severity.value}",
        "",
        f"- **Generated (UTC):** {report.generated_at}",
        f"- **Target:** `{report.target}`",
        f"- **Analysis type:** {report.analysis_type}",
        f"- **Severity:** {report.severity.value} ({report.severity_score}/100)",
        f"- **Tool:** {report.tool} v{report.version}",
        "",
        "## Executive Summary",
        "",
        report.executive_summary,
        "",
    ]
    if report.statistics:
        lines += ["## Statistics", ""]
        for key, value in report.statistics.items():
            lines.append(f"- **{key}:** {value}")
        lines.append("")

    lines += [f"## Findings ({len(report.findings)})", ""]
    if not report.findings:
        lines.append("No findings.")
    else:
        for idx, finding in enumerate(report.findings, 1):
            lines.append(f"### {idx}. [{finding.severity.value}] {finding.title}")
            lines.append("")
            lines.append(f"- **Category:** {finding.category}")
            lines.append(f"- **Detail:** {finding.description}")
            if finding.evidence:
                lines.append(f"- **Evidence:** `{_inline_json(finding.evidence)}`")
            if finding.recommendation:
                lines.append(f"- **Recommendation:** {finding.recommendation}")
            lines.append("")

    lines += [f"## Extracted IOCs ({len(report.iocs)})", ""]
    if not report.iocs:
        lines.append("None.")
    else:
        lines.append("| Type | Indicator | Context | Severity |")
        lines.append("| --- | --- | --- | --- |")
        for ioc in report.iocs:
            ctx = ioc.context.replace("|", "\\|")
            lines.append(f"| {ioc.type} | `{ioc.value}` | {ctx} | {ioc.severity.value} |")
        lines.append("")

    lines += [f"## Chronological Timeline ({len(report.timeline)})", ""]
    if not report.timeline:
        lines.append("No timestamped events.")
    else:
        lines.append("| Timestamp | Source | Actor | Action | Outcome | Detail | Severity |")
        lines.append("| --- | --- | --- | --- | --- | --- | --- |")
        for event in report.timeline[:250]:
            detail = event.detail.replace("|", "\\|").replace("\n", " ")
            lines.append(
                f"| {event.timestamp} | {event.source} | {event.actor} | "
                f"{event.action} | {event.outcome} | {detail} | {event.severity.value} |"
            )
        if len(report.timeline) > 250:
            lines.append(f"\n_Showing first 250 of {len(report.timeline)} events; full timeline in JSON output._")
        lines.append("")

    lines += ["## Recommended Next Steps", ""]
    for idx, step in enumerate(report.recommended_next_steps, 1):
        lines.append(f"{idx}. {step}")
    lines.append("")
    lines.append("---")
    lines.append("_Generated locally by A.B.I. No files were executed and no data was transmitted._")
    lines.append("")
    return "\n".join(lines)


def _inline_json(value: Any) -> str:
    import json

    return json.dumps(value, ensure_ascii=False, default=str)
