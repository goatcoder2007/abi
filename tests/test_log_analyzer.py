import json
from pathlib import Path

from abi.analyzers.log_analyzer import analyze_logs
from abi.parsers.logs import parse_log_file
from abi.reporting import build_report


def test_log_parser_jsonl_and_analysis_detects_credential_stuffing():
    events = parse_log_file(Path("samples/auth_credential_stuffing.json"))
    assert len(events) == 18
    assert events[0].source_ip == "185.220.101.44"
    assert events[0].outcome == "failure"

    result = analyze_logs(events, failure_threshold=8, window_minutes=5)
    titles = [f.title for f in result.findings]
    assert any("Credential-stuffing" in t for t in titles)

    critical = [f for f in result.findings if f.severity.value == "Critical"]
    assert critical, "Expected a critical finding for burst followed by success"
    assert any("finance.ap" in (f.evidence.get("subsequent_user") or "") for f in result.findings)

    ioc_values = {(i.type, i.value) for i in result.iocs}
    assert ("ip", "185.220.101.44") in ioc_values

    report = build_report("samples/auth_credential_stuffing.json", "log", [result])
    payload = json.loads(report.to_json())
    assert payload["severity"] in {"High", "Critical"}
    assert payload["severity_score"] > 0
    assert payload["timeline"]
