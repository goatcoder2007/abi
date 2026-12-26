# A.B.I. (Automated Breach Investigator)

A.B.I. is a lightweight, local-first Python CLI for rapid first-response incident triage. It helps small IT teams and defenders (including Belizean SMEs and organizations without a 24/7 SOC or expensive SIEM) quickly turn raw logs, suspicious emails, and files into a structured incident report with severity, IOCs, a timeline, and next steps.

A.B.I. complements a SIEM by handling fast, explainable "first look" triage on exported evidence (JSON/CSV/Syslog/Wazuh/Splunk/Sentinel exports, `.eml` messages, or static files) without sending data anywhere.

## What It Solves
- **Credential abuse triage:** Detects brute-force/credential-stuffing spikes, password spraying, repeated failed OTP/MFA attempts, unusual-hour logins, and rapid multi-IP/impossible-travel patterns.
- **Phishing triage:** Parses `.eml`/raw headers, checks SPF/DKIM/DMARC anomalies, flags sender mismatches, lookalike banking/financial domains, suspicious URLs, and risky attachments.
- **Static artifact triage:** Computes SHA-256 and BLAKE3 hashes, measures Shannon entropy (packed/encrypted hint), extracts suspicious strings/URLs/IPs/domains, and can run local YARA/YARA-X rules.
- **Actionable output:** Produces timestamped Markdown and/or JSON incident reports (executive summary, severity, IOCs, chronological timeline, recommended next steps).

## Safe & Local-First Design
- Zero external telemetry and no automatic file uploads.
- Static-only artifact analysis: files are read as bytes and never executed.
- No paid API keys required for core triage.

## Project Layout
```text
abi/
  cli.py                 # CLI entrypoint (argparse)
  models.py              # Findings/IOCs/timeline/report models + severity
  reporting.py           # Markdown/JSON report builder/merge
  indicators.py          # URL/domain/IP extraction helpers
  parsers/
    logs.py              # JSON/CSV/syslog/nginx/apache log parsing + normalization
    email.py             # .eml/raw header parsing, URL/attachment extraction
    files.py             # Safe static byte reader + SHA-256/BLAKE3
  analyzers/
    log_analyzer.py      # Auth/log triage detections
    email_analyzer.py    # Phishing/header/domain/URL/attachment analysis
    artifact_inspector.py# Entropy/strings/IOC extraction + optional YARA-X
samples/                 # Synthetic demo data (safe)
tests/                   # Unit tests
```

## Requirements
- Python 3.10+ (tested with Python 3.14)
- Dependencies: `blake3` (hashing), `pytest` (dev). Optional: `yara-x` for local YARA scanning.

## Install
```powershell
cd C:\Users\Allen\Documents\A.B.I
python -m pip install -r requirements.txt
# or editable install:
python -m pip install -e .
```

## Usage
Run as a module (no install required) or via the `abi` console script after install.

### Local GUI (recommended for demos/community testing)
```powershell
python -m abi gui
# then open http://127.0.0.1:8787 (auto-opens by default)
```
The GUI is local-only (binds to `127.0.0.1`, no telemetry, no uploads). It lets you load sample data, paste logs/emails, or pick a local file, run triage, and also **sanitize logs/emails** for safe sharing/testing (download sanitized output).

### 1) Triage auth/web/firewall logs
```powershell
python -m abi triage-log samples/auth_credential_stuffing.json -o reports/auth.md -f markdown
python -m abi triage-log samples/auth_credential_stuffing.json -f json
```
Supports auto-detected JSON/JSONL, CSV, syslog, and Apache/Nginx combined-style lines. Useful options:
```powershell
python -m abi triage-log exported_wazuh_alerts.json --log-format json --failure-threshold 8 --window-minutes 5
```

### 2) Triage a suspicious email (`.eml`)
```powershell
python -m abi triage-email samples/phishing_password_reset.eml -o reports/phish.md
```

### 3) Static file/artifact inspection (never executes)
```powershell
python -m abi triage-file samples/suspicious_artifact.txt -o reports/artifact.json -f json
# optional local YARA/YARA-X rules (file or directory):
python -m abi triage-file samples/suspicious_artifact.txt --yara-rules .\rules\
```

### 4) Merge JSON reports
```powershell
python -m abi triage-log samples/auth_credential_stuffing.json -o reports/log.json -f json
python -m abi triage-email samples/phishing_password_reset.eml -o reports/email.json -f json
python -m abi report reports/log.json reports/email.json -o reports/incident.md -f markdown
```

### Batch triage a folder
```powershell
python -m abi batch .\evidence -o .\reports\batch --recursive
```
Batch mode analyzes `.eml` files as email, `.json`/`.jsonl`/`.ndjson`/`.csv`/`.log` files as logs, and other files as static artifacts. Without `--recursive`, it only processes files directly inside the input folder. It writes an individual JSON report per file, a combined `summary.md` and `summary.json`, and a `batch-manifest.json` with each file's status. A failed file does not stop the remaining analyses; the command returns exit code `1` if any file failed. The output folder may be inside the input folder and will be skipped during input discovery.

## Output
Each report includes:
- Executive summary and severity score (`Low`/`Medium`/`High`/`Critical`)
- Findings with evidence and recommendations
- Extracted IOCs (IPs, domains, URLs, hashes, emails)
- Chronological event timeline
- Recommended next steps

Use `-f json` for machine-readable output (SIEM/ticketing ingestion) or `-f both` to write `.md` and `.json` side-by-side.

## Sample Demo Data
The `samples/` folder contains synthetic, safe demo artifacts:
- `auth_credential_stuffing.json` — banking/auth log showing a credential-stuffing burst followed by a successful login.
- `phishing_password_reset.eml` — post-outage password-reset phishing lure with SPF/DKIM/DMARC failures and a lookalike domain.
- `benign_note.txt` — harmless file.
- `suspicious_artifact.txt` — mock suspicious text artifact containing strings/URLs for static extraction demos (not executable).

## Real-World Data & Sanitization
To validate with real data (recommended before relying on detections):

1. **Collect real exports (local/owned systems):** Windows Security/Event logs, Linux `auth.log`, nginx/apache, firewall/syslog, M365/Entra sign-ins, Wazuh/Splunk/Sentinel alert exports (JSON/CSV), or reported-phish `.eml` files from your mail gateway.
2. **Sanitize before sharing/committing:**
```powershell
python -m abi sanitize .\real-auth-export.json -o .\tests\fixtures\real-auth.sanitized.json
python -m abi sanitize .\reported-phish.eml --kind email -o .\tests\fixtures\reported-phish.sanitized.eml
```
The sanitizer (local-only) pseudonymizes IPs/emails/users/hosts/URLs/message-IDs deterministically (salted) so timelines/correlations remain testable without exposing PII/secrets.
3. **Triage and turn into tests:** run `triage-log`/`triage-email` on the sanitized file, confirm findings, then add a `pytest` golden test in `tests/fixtures/`.

Public sources for practice data (not Belize-specific): Loghub, OTRF Security-Datasets/Mordor, Splunk BOTS, CIC datasets, Nazario/PhishingPot/SpamAssassin corpora.

## How It Complements a SIEM
A.B.I. is not a SIEM replacement. Use your SIEM (Wazuh/Splunk/Microsoft Sentinel/etc.) for collection, correlation, alerting, and retention; export the relevant alert/log records and run A.B.I. for fast local triage, evidence packaging, and responder-friendly reporting. Because it is static and local-only, it is safe to use during early incident handling when sharing data externally is risky.

## Development
```powershell
python -m pytest -q
python -m abi triage-log samples/auth_credential_stuffing.json
python -m abi triage-email samples/phishing_password_reset.eml
```

## License
MIT (add a LICENSE file if you plan to distribute).
