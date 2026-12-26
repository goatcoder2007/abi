from __future__ import annotations

import csv
import io
import json
import re
from dataclasses import dataclass, field
from datetime import timezone
from pathlib import Path
from typing import Any

from abi.models import parse_timestamp

TIMESTAMP_KEYS = (
    "@timestamp", "timestamp", "time", "ts", "event_time", "eventtime", "datetime",
    "date", "created_at", "occurred_at", "log_time", "reported_at", "event.created",
)
IP_KEYS = (
    "src_ip", "source_ip", "client_ip", "remote_addr", "remote_ip", "ip", "srcip",
    "sourceip", "source.ip", "client.ip", "host.ip", "network.source.ip", "src_ip_address",
    "source_ip_address", "caller_ip", "origin_ip",
)
USER_KEYS = (
    "user", "username", "user_name", "account", "uid", "dst_user", "target_user",
    "logon_user", "user.name", "user.username", "account_name", "principal", "email",
)
OUTCOME_KEYS = (
    "outcome", "result", "status", "disposition", "event.outcome", "event.result",
    "action_result", "auth_result", "verdict",
)
ACTION_KEYS = (
    "event_type", "event.action", "action", "event", "event_action", "type",
    "operation", "method", "rule", "event.kind", "category",
)
STATUS_KEYS = (
    "status_code", "http_status", "http.response.status_code", "response_code", "code", "status",
)
MESSAGE_KEYS = (
    "message", "msg", "reason", "description", "event_reason", "details", "detail",
    "event.message", "log.message", "text",
)
COUNTRY_KEYS = ("country", "country_code", "geo.country", "geo.country_name", "geoip.country_name", "src_country")
CITY_KEYS = ("city", "geo.city", "geoip.city_name", "src_city")

FAILURE_TOKENS = (
    "failed", "failure", "denied", "blocked", "rejected", "invalid", "unauthorized",
    "forbidden", "refused", "lockout", "locked out", "drop", "attack", "malicious",
)
SUCCESS_TOKENS = (
    "success", "accepted", "allowed", "permit", "authenticated", "logged in",
    "login ok", "verified", "granted",
)

COMBINED_RE = re.compile(
    r'^(?P<ip>\S+)\s+\S+\s+(?P<user>\S+)\s+\[(?P<ts>[^\]]+)\]\s+'
    r'"(?P<request>[^"]*)"\s+(?P<status>\d{3})\s+(?P<bytes>\S+)'
    r'(?:\s+"(?P<referer>[^"]*)"\s+"(?P<ua>[^"]*)")?'
)
SYSLOG_RE = re.compile(
    r'^(?:<(?P<pri>\d+)>)?(?P<ts>(?:[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})|'
    r'(?:\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)) '
    r'(?P<host>\S+)\s+(?P<tag>[^\s:\[]+)(?:\[(?P<pid>\d+)\])?:\s*(?P<msg>.*)$'
)
KV_RE = re.compile(r'\b([A-Za-z_][A-Za-z0-9_.\-]*)=("[^"]*"|\'[^\']*\'|[^\s,;]+)')


@dataclass
class LogEvent:
    timestamp: str
    epoch: float | None
    source_ip: str | None
    user: str | None
    action: str
    outcome: str
    status: str | None
    message: str
    raw: str
    line_number: int | None = None
    country: str | None = None
    city: str | None = None
    extra: dict[str, Any] = field(default_factory=dict)

    @property
    def hour(self) -> int | None:
        dt = parse_timestamp(self.timestamp)
        return dt.hour if dt else None

    def to_dict(self) -> dict[str, Any]:
        return {
            "timestamp": self.timestamp,
            "epoch": self.epoch,
            "source_ip": self.source_ip,
            "user": self.user,
            "action": self.action,
            "outcome": self.outcome,
            "status": self.status,
            "message": self.message,
            "line_number": self.line_number,
            "country": self.country,
            "city": self.city,
            "extra": self.extra,
        }


def parse_log_file(path: str | Path, log_format: str = "auto") -> list[LogEvent]:
    text = Path(path).read_text(encoding="utf-8", errors="replace")
    return parse_log_text(text, log_format=log_format, filename=str(path))


def parse_log_text(text: str, log_format: str = "auto", filename: str = "") -> list[LogEvent]:
    fmt = detect_format(text, log_format, filename)
    if fmt == "json":
        return _parse_json(text)
    if fmt == "csv":
        return _parse_csv(text)
    return _parse_line_based(text)


def detect_format(text: str, log_format: str = "auto", filename: str = "") -> str:
    hint = log_format.lower()
    if hint in {"json", "ndjson", "jsonl", "csv", "syslog", "nginx", "apache", "line"}:
        return "json" if hint in {"json", "ndjson", "jsonl"} else ("csv" if hint == "csv" else "line")
    suffix = Path(filename).suffix.lower() if filename else ""
    stripped = text.lstrip()
    if stripped.startswith(("{", "[")):
        return "json"
    if suffix in {".json", ".jsonl", ".ndjson"}:
        return "json"
    if suffix == ".csv":
        return "csv"
    first_line = text.splitlines()[0] if text.splitlines() else ""
    if first_line.count(",") >= 2 and (
        any(k in first_line.lower() for k in ("timestamp", "src_ip", "user", "status", "action"))
    ) and "[" not in first_line:
        return "csv"
    if stripped.startswith("<") or SYSLOG_RE.match(first_line):
        return "line"
    return "line"


def _parse_json(text: str) -> list[LogEvent]:
    stripped = text.strip()
    if not stripped:
        return []
    records: list[Any] = []
    try:
        loaded = json.loads(stripped)
        if isinstance(loaded, list):
            records = loaded
        elif isinstance(loaded, dict):
            for container in ("events", "logs", "hits", "results", "data", "alerts"):
                value = loaded.get(container)
                if isinstance(value, list):
                    records = value
                    break
            else:
                records = [loaded]
        else:
            records = [{"message": str(loaded)}]
    except json.JSONDecodeError:
        for line in stripped.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                records.append(json.loads(line))
            except json.JSONDecodeError:
                records.append({"message": line})
    events: list[LogEvent] = []
    for idx, record in enumerate(records, 1):
        if isinstance(record, dict):
            events.append(_normalize_record(record, idx))
        else:
            events.append(
                LogEvent(
                    timestamp="", epoch=None, source_ip=None, user=None, action="event",
                    outcome="unknown", status=None, message=str(record), raw=str(record),
                    line_number=idx,
                )
            )
    return events


def _parse_csv(text: str) -> list[LogEvent]:
    reader = csv.DictReader(io.StringIO(text))
    events: list[LogEvent] = []
    for idx, row in enumerate(reader, 1):
        clean = {(k or "").strip(): v for k, v in row.items() if k is not None}
        if any(v not in (None, "") for v in clean.values()):
            events.append(_normalize_record(clean, idx))
    return events


def _parse_line_based(text: str) -> list[LogEvent]:
    events: list[LogEvent] = []
    for idx, line in enumerate(text.splitlines(), 1):
        line = line.strip()
        if not line:
            continue
        record: dict[str, Any] = {"message": line}
        combined = COMBINED_RE.match(line)
        if combined:
            g = combined.groupdict()
            record = {
                "timestamp": g["ts"],
                "src_ip": g["ip"],
                "user": None if g["user"] in ("-", "") else g["user"],
                "status": g["status"],
                "request": g["request"],
                "bytes": g["bytes"],
                "referer": g.get("referer"),
                "user_agent": g.get("ua"),
                "message": line,
            }
            events.append(_normalize_record(record, idx, raw=line))
            continue
        syslog = SYSLOG_RE.match(line)
        if syslog:
            g = syslog.groupdict()
            record = {
                "timestamp": g["ts"],
                "host": g["host"],
                "tag": g["tag"],
                "pid": g["pid"],
                "message": g["msg"],
            }
            for key, value in KV_RE.findall(g["msg"]):
                record[key.strip('"\'')] = value.strip('"\'')
        else:
            for key, value in KV_RE.findall(line):
                record[key] = value.strip('"\'')
        events.append(_normalize_record(record, idx, raw=line))
    return events


def _flatten(data: dict[str, Any], prefix: str = "") -> dict[str, Any]:
    flat: dict[str, Any] = {}
    for key, value in data.items():
        name = f"{prefix}.{key}" if prefix else str(key)
        if isinstance(value, dict):
            flat.update(_flatten(value, name))
        else:
            flat[name.lower()] = value
    return flat


def _lookup(flat: dict[str, Any], keys: tuple[str, ...]) -> Any:
    for key in keys:
        if key in flat and flat[key] not in (None, ""):
            return flat[key]
    for key in keys:
        if "." not in key:
            for flat_key, value in flat.items():
                if flat_key.split(".")[-1] == key and value not in (None, ""):
                    return value
    return None


def _first_str(value: Any) -> str | None:
    if value is None:
        return None
    if isinstance(value, (dict, list)):
        return json.dumps(value, ensure_ascii=False, default=str)
    text = str(value).strip()
    return text or None


def _normalize_record(record: dict[str, Any], line_number: int, raw: str = "") -> LogEvent:
    flat = _flatten(record)
    ts_raw = _lookup(flat, TIMESTAMP_KEYS)
    dt = parse_timestamp(ts_raw)
    timestamp = dt.astimezone(timezone.utc).isoformat(timespec="seconds") if dt else (_first_str(ts_raw) or "")
    epoch = dt.timestamp() if dt else None

    source_ip = _first_str(_lookup(flat, IP_KEYS))
    user = _first_str(_lookup(flat, USER_KEYS))
    status = _first_str(_lookup(flat, STATUS_KEYS))
    message = _first_str(_lookup(flat, MESSAGE_KEYS)) or (raw or json.dumps(record, ensure_ascii=False, default=str))
    action_raw = _first_str(_lookup(flat, ACTION_KEYS)) or ""
    outcome_raw = _first_str(_lookup(flat, OUTCOME_KEYS))
    country = _first_str(_lookup(flat, COUNTRY_KEYS))
    city = _first_str(_lookup(flat, CITY_KEYS))

    haystack = f"{action_raw} {message}".lower()
    action = _infer_action(action_raw, haystack)
    outcome = _infer_outcome(outcome_raw, status, haystack)

    extra = {k: v for k, v in flat.items() if isinstance(v, (str, int, float, bool))}
    return LogEvent(
        timestamp=timestamp,
        epoch=epoch,
        source_ip=source_ip,
        user=user,
        action=action,
        outcome=outcome,
        status=status,
        message=message,
        raw=raw or json.dumps(record, ensure_ascii=False, default=str),
        line_number=line_number,
        country=country,
        city=city,
        extra=extra,
    )


def _infer_action(action_raw: str, haystack: str) -> str:
    combined = f"{action_raw} {haystack}".lower()
    if any(tok in combined for tok in ("otp", "mfa", "2fa", "one-time", "verification code", "totp")):
        return "otp"
    if any(tok in combined for tok in ("login", "logon", "log-in", "signin", "sign-in", "auth", "password", "credential", "kerberos")):
        return "login"
    if any(tok in combined for tok in ("firewall", "deny", "drop", "block", "allow", "acl", "port")):
        if action_raw:
            return action_raw.lower()
        return "firewall"
    if any(tok in combined for tok in ("get ", "post ", "put ", "delete ", "http", "request")):
        return "http"
    return action_raw.lower() or "event"


def _infer_outcome(outcome_raw: str | None, status: str | None, haystack: str) -> str:
    if outcome_raw:
        val = outcome_raw.strip().lower()
        if any(tok in val for tok in ("block", "deny", "drop", "reject")):
            return "blocked"
        if any(tok in val for tok in FAILURE_TOKENS):
            return "failure"
        if any(tok in val for tok in ("success", "allow", "accept", "pass", "permit", "ok")):
            return "allowed" if any(t in val for t in ("allow", "permit")) else "success"
    if status:
        normalized = status.strip().lower()
        if normalized in {"401", "403", "407", "500", "502", "503"} or any(
            tok in normalized for tok in ("fail", "deny", "block", "invalid", "reject")
        ):
            return "failure"
        if normalized in {"200", "201", "204", "301", "302", "0"} or any(
            tok in normalized for tok in ("success", "allow", "accept", "ok")
        ):
            return "success"
    if any(tok in haystack for tok in FAILURE_TOKENS):
        return "failure"
    if any(tok in haystack for tok in SUCCESS_TOKENS):
        return "success"
    return "unknown"
