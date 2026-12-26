from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from abi.indicators import extract_domains, extract_ips, extract_urls
from abi.models import AnalysisResult, Finding, IOC, Severity, TimelineEvent
from abi.parsers.files import Artifact, shannon_entropy

ASCII_STRING_RE = re.compile(rb"[\x20-\x7e]{6,}")
UTF16_STRING_RE = re.compile(rb"(?:[\x20-\x7e]\x00){6,}")
SUSPICIOUS_KEYWORDS: tuple[tuple[str, str], ...] = (
    (r"powershell(?:\.exe)?\s+.*-enc(?:odedcommand)?", "encoded PowerShell command"),
    (r"cmd\.exe\s+/c", "command interpreter invocation"),
    (r"bitsadmin|certutil\s+-decode", "living-off-the-land download/decoding utility"),
    (r"CreateRemoteThread|VirtualAllocEx|WriteProcessMemory", "process injection API names"),
    (r"HKEY_LOCAL_MACHINE\\Software\\Microsoft\\Windows\\CurrentVersion\\Run", "registry persistence"),
    (r"/etc/(?:passwd|shadow|cron)", "Unix credential/schedule reference"),
    (r"base64_decode|eval\s*\(", "encoded payload execution pattern"),
    (r"password|passwd|credential|secret|api[_-]?key", "credential-related string"),
    (r"https?://", "embedded network URL"),
)
ENTROPY_HIGH = 7.2
ENTROPY_ELEVATED = 6.5


def inspect_artifact(artifact: Artifact, rules_path: str | Path | None = None) -> AnalysisResult:
    findings: list[Finding] = []
    iocs: list[IOC] = []
    data = artifact.data
    entropy = shannon_entropy(data)
    printable = sum(1 for b in data if 32 <= b <= 126 or b in (9, 10, 13))
    printable_ratio = printable / len(data) if data else 0.0

    iocs.append(IOC(type="hash_sha256", value=artifact.sha256, context="Artifact SHA-256", severity=Severity.LOW))
    if artifact.blake3:
        iocs.append(IOC(type="hash_blake3", value=artifact.blake3, context="Artifact BLAKE3", severity=Severity.LOW))

    if entropy >= ENTROPY_HIGH:
        findings.append(
            Finding(
                title="High Shannon entropy (possible packed/encrypted payload)",
                severity=Severity.HIGH,
                category="artifact",
                description=(
                    f"Byte entropy is {entropy:.2f} bits/byte (>= {ENTROPY_HIGH}), "
                    f"with printable ratio {printable_ratio * 100:.1f}%. "
                    "This is common in packed, encrypted, or compressed payloads."
                ),
                evidence={"entropy": round(entropy, 3), "printable_ratio": round(printable_ratio, 3), "size": artifact.size},
                recommendation="Inspect in an isolated sandbox; do not execute the artifact on a production host.",
            )
        )
    elif entropy >= ENTROPY_ELEVATED:
        findings.append(
            Finding(
                title="Elevated Shannon entropy",
                severity=Severity.MEDIUM,
                category="artifact",
                description=f"Byte entropy is {entropy:.2f} bits/byte, elevated compared with typical text/configuration files.",
                evidence={"entropy": round(entropy, 3), "printable_ratio": round(printable_ratio, 3)},
                recommendation="Confirm the file format is expected; compare against a known-good baseline or hash.",
            )
        )

    strings = _extract_strings(data)
    joined = "\n".join(strings)
    urls = extract_urls(joined)
    domains = extract_domains(joined)
    ips = extract_ips(joined)
    keyword_hits = _keyword_hits(joined)

    if urls:
        findings.append(
            Finding(
                title=f"Suspicious/embedded URLs in artifact ({len(urls)})",
                severity=Severity.HIGH,
                category="artifact",
                description="Extracted URL(s): " + "; ".join(urls[:8]),
                evidence={"urls": urls[:25]},
                recommendation="Block extracted destinations and check proxy/DNS logs for contact attempts.",
            )
        )
        for url in urls[:25]:
            iocs.append(IOC(type="url", value=url, context="Embedded in artifact strings", severity=Severity.HIGH))

    if keyword_hits:
        sev = Severity.HIGH if any(k[0] <= 6 for k in keyword_hits) else Severity.MEDIUM
        findings.append(
            Finding(
                title="Suspicious command/payload strings",
                severity=sev,
                category="artifact",
                description="Matched patterns: " + ", ".join(f"{label} ({count}x)" for _, label, count in keyword_hits),
                evidence={"patterns": [{"pattern": label, "count": count} for _, label, count in keyword_hits]},
                recommendation="Review matched strings in context and validate the artifact in an isolated lab.",
            )
        )

    for domain in domains[:25]:
        iocs.append(IOC(type="domain", value=domain, context="Extracted from artifact strings", severity=Severity.LOW))
    for ip in ips[:25]:
        iocs.append(IOC(type="ip", value=ip, context="Extracted from artifact strings", severity=Severity.MEDIUM))

    if rules_path is not None:
        findings.extend(_run_yara_rules(data, Path(rules_path)))

    stats = {
        "path": artifact.path,
        "size_bytes": artifact.size,
        "sha256": artifact.sha256,
        "blake3": artifact.blake3 or None,
        "shannon_entropy": round(entropy, 3),
        "printable_ratio": round(printable_ratio, 3),
        "strings_extracted": len(strings),
        "urls_found": len(urls),
        "domains_found": len(domains),
        "ips_found": len(ips),
        "analysis_truncated": artifact.truncated,
    }
    timeline = [
        TimelineEvent(
            timestamp="",
            source="artifact",
            actor=Path(artifact.path).name,
            action="static inspection",
            outcome="completed",
            detail=f"SHA-256={artifact.sha256}; entropy={entropy:.2f}; strings={len(strings)}",
        )
    ]
    return AnalysisResult("artifact", findings, iocs, timeline, stats)


def _extract_strings(data: bytes, limit: int = 4000) -> list[str]:
    found: list[str] = []
    for match in ASCII_STRING_RE.finditer(data):
        text = match.group(0).decode("ascii", errors="ignore").strip()
        if text and text not in found:
            found.append(text)
        if len(found) >= limit:
            break
    if len(found) < limit:
        for match in UTF16_STRING_RE.finditer(data):
            text = match.group(0).decode("utf-16le", errors="ignore").strip()
            if text and text not in found:
                found.append(text)
            if len(found) >= limit:
                break
    return found


def _keyword_hits(joined: str) -> list[tuple[int, str, int]]:
    hits: list[tuple[int, str, int]] = []
    for idx, (pattern, label) in enumerate(SUSPICIOUS_KEYWORDS):
        count = len(re.findall(pattern, joined, re.IGNORECASE))
        if count:
            hits.append((idx, label, count))
    return hits


def _run_yara_rules(data: bytes, rules_path: Path) -> list[Finding]:
    try:
        import yara_x
    except ImportError:
        return [
            Finding(
                title="YARA/YARA-X rules requested but not installed",
                severity=Severity.LOW,
                category="artifact",
                description="Install the optional 'yara-x' package to enable local rule scanning.",
                recommendation="pip install yara-x",
            )
        ]

    sources: list[tuple[str, str]] = []
    if rules_path.is_file():
        sources.append((rules_path.name, rules_path.read_text(encoding="utf-8", errors="replace")))
    elif rules_path.is_dir():
        for ext in ("*.yar", "*.yara"):
            for path in sorted(rules_path.glob(ext)):
                sources.append((path.name, path.read_text(encoding="utf-8", errors="replace")))
    else:
        return [
            Finding(
                title="YARA rule path not found",
                severity=Severity.LOW,
                category="artifact",
                description=f"No YARA rule file or directory at '{rules_path}'.",
            )
        ]

    findings: list[Finding] = []
    for name, source in sources:
        try:
            rules = yara_x.compile(source)
            matches = rules.scan(data).matching_rules
        except Exception as exc:  # noqa: BLE001 - surface compiler/scan errors without aborting triage
            findings.append(
                Finding(
                    title=f"YARA-X compilation/scan error in {name}",
                    severity=Severity.LOW,
                    category="artifact",
                    description=str(exc)[:400],
                    recommendation="Fix or remove the invalid rule file and re-run triage.",
                )
            )
            continue
        for match in matches:
            tags = list(match.tags)
            severity = Severity.HIGH if any(t.lower() in {"malware", "phishing", "exploit", "critical"} for t in tags) else Severity.MEDIUM
            findings.append(
                Finding(
                    title=f"YARA-X rule match: {match.identifier}",
                    severity=severity,
                    category="artifact",
                    description=f"Rule '{match.identifier}' from '{name}' matched the artifact bytes. Tags: {', '.join(tags) or 'none'}.",
                    evidence={"rule": match.identifier, "source": name, "tags": tags},
                    recommendation="Investigate the matched rule and submit the hash to your threat-intel workflow.",
                )
            )
    return findings
