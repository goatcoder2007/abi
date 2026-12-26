import json
import subprocess
import sys
from pathlib import Path


def run_abi(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-m", "abi", *args],
        capture_output=True,
        text=True,
        cwd=Path(__file__).resolve().parents[1],
    )


def test_cli_triage_log_json_output():
    proc = run_abi("triage-log", "samples/auth_credential_stuffing.json", "-f", "json")
    assert proc.returncode == 0, proc.stderr
    payload = json.loads(proc.stdout)
    assert payload["analysis_type"] == "log"
    assert payload["severity"] in {"High", "Critical"}
    assert any(f["category"] == "authentication" for f in payload["findings"])


def test_cli_triage_email_markdown_output():
    proc = run_abi("triage-email", "samples/phishing_password_reset.eml", "-f", "markdown")
    assert proc.returncode == 0, proc.stderr
    out = proc.stdout
    assert "# A.B.I. Incident Triage Report" in out
    assert "Executive Summary" in out
    assert "belizebank-secure-reset.xyz" in out
    assert "Recommended Next Steps" in out


def test_cli_batch_mixed_files_writes_reports_and_manifest(tmp_path):
    input_dir = tmp_path / "evidence"
    nested_dir = input_dir / "nested"
    nested_dir.mkdir(parents=True)
    (input_dir / "events.json").write_text(
        json.dumps([{"timestamp": "2025-01-01T00:00:00Z", "user": "alice", "action": "login", "outcome": "failure"}]),
        encoding="utf-8",
    )
    (input_dir / "message.eml").write_text(
        "From: sender@example.com\nSubject: Test\n\nHello\n",
        encoding="utf-8",
    )
    (input_dir / "artifact.bin").write_bytes(b"harmless static artifact")
    (nested_dir / "events.log").write_text("ordinary log line\n", encoding="utf-8")
    output_dir = input_dir / "reports"

    for _ in range(2):
        proc = run_abi("batch", str(input_dir), "-o", str(output_dir), "--recursive")
        assert proc.returncode == 0, proc.stderr

    manifest = json.loads((output_dir / "batch-manifest.json").read_text(encoding="utf-8"))
    assert manifest["files_found"] == 4
    assert manifest["completed"] == 4
    assert manifest["failed"] == 0
    assert len(manifest["reports_written"]) == 4
    assert (output_dir / "summary.md").is_file()
    summary = json.loads((output_dir / "summary.json").read_text(encoding="utf-8"))
    assert summary["analysis_type"] == "consolidated"
    assert summary["statistics"]["batch.completed"] == 4


def test_cli_batch_records_file_errors_and_continues(tmp_path, monkeypatch):
    from abi import cli

    input_dir = tmp_path / "evidence"
    input_dir.mkdir()
    (input_dir / "broken.log").write_text("line\n", encoding="utf-8")
    (input_dir / "good.log").write_text("line\n", encoding="utf-8")
    output_dir = tmp_path / "reports"
    analyze_file = cli._analyze_batch_file

    def analyze_with_failure(path, args):
        if path.name == "broken.log":
            raise OSError("synthetic read failure")
        return analyze_file(path, args)

    monkeypatch.setattr(cli, "_analyze_batch_file", analyze_with_failure)
    args = cli.build_parser().parse_args(["batch", str(input_dir), "-o", str(output_dir)])

    assert cli.cmd_batch(args) == 1
    manifest = json.loads((output_dir / "batch-manifest.json").read_text(encoding="utf-8"))
    assert manifest["completed"] == 1
    assert manifest["failed"] == 1
    failure = next(result for result in manifest["results"] if result["status"] == "failed")
    assert failure["path"] == "broken.log"
    assert "synthetic read failure" in failure["error"]
    assert (output_dir / "good.log.report.json").is_file()
