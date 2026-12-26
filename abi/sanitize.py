from __future__ import annotations

import csv
import hashlib
import io
import ipaddress
import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from abi.indicators import EMAIL_RE, IPV4_RE, URL_RE

PRIVATE_IP_RE = re.compile(r"\b(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[0-1])\.\d{1,3}\.\d{1,3})\b")
# Common PII-ish tokens in free text (simple, conservative)
PHONE_RE = re.compile(r"\b(?:\+?1[-.\s]?)?(?:\(?\d{3}\)?[-.\s]?){1,2}\d{4}\b")
# key names whose values should be redacted/mapped in structured logs
SENSITIVE_KEYS = {
    "user", "username", "user_name", "account", "account_name", "actor", "principal", "email",
    "src_user", "dst_user", "target_user", "logon_user", "subject", "recipient", "recipients",
    "to", "from", "cc", "bcc", "reply_to", "return_path", "sender", "message_id", "host",
    "hostname", "computer", "device", "workstation", "fqdn", "domain", "url", "uri",
}


@dataclass
class Sanitizer:
    salt: str = "abi-sanitize"
    redact_ips: bool = True
    redact_emails: bool = True
    redact_urls: bool = True
    redact_phones: bool = True
    redact_names: bool = True
    _map: dict[str, str] = field(default_factory=dict)
    _counters: dict[str, int] = field(default_factory=dict)

    def _digest(self, value: str) -> int:
        h = hashlib.sha256((self.salt + "\x00" + value).encode("utf-8", errors="ignore")).hexdigest()
        return int(h[:8], 16)

    def _next(self, kind: str) -> int:
        self._counters[kind] = self._counters.get(kind, 0) + 1
        return self._counters[kind]

    def map_ip(self, ip: str) -> str:
        key = f"ip:{ip}"
        if key in self._map:
            return self._map[key]
        try:
            obj = ipaddress.ip_address(ip)
        except ValueError:
            return ip
        n = self._digest(ip)
        if obj.version == 4:
            # Keep private/public shape roughly by mapping into documentation ranges.
            if obj.is_private:
                mapped = f"10.{(n >> 16) & 255}.{(n >> 8) & 255}.{(n & 254) or 1}"
            else:
                mapped = f"203.0.113.{(n % 200) + 1}"
        else:
            mapped = f"2001:db8::{n & 0xffff:x}"
        self._map[key] = mapped
        return mapped

    def map_email(self, email: str) -> str:
        key = f"email:{email.lower()}"
        if key in self._map:
            return self._map[key]
        n = self._next("email")
        local = f"user{n}"
        domain = email.rsplit("@", 1)[-1].lower() if "@" in email else "example.com"
        mapped_domain = self.map_domain(domain) if self.redact_names else "example.com"
        mapped = f"{local}@{mapped_domain}"
        self._map[key] = mapped
        return mapped

    def map_domain(self, domain: str) -> str:
        d = domain.lower().strip(".")
        key = f"domain:{d}"
        if key in self._map:
            return self._map[key]
        n = self._digest(d) % 900 + 100
        # preserve TLD class lightly for realism but neutralize
        tld = d.rsplit(".", 1)[-1] if "." in d else "test"
        safe_tld = tld if tld in {"com", "org", "net", "edu", "gov", "bz"} else "test"
        mapped = f"domain-{n}.example.{safe_tld}" if safe_tld == "bz" else f"domain-{n}.example.{safe_tld}"
        # simpler/clearer
        mapped = f"domain-{n}.example.com"
        self._map[key] = mapped
        return mapped

    def map_user(self, value: str) -> str:
        v = value.strip()
        key = f"user:{v.lower()}"
        if key in self._map:
            return self._map[key]
        if not v:
            return v
        # keep form a bit (email-like handled elsewhere)
        if "@" in v and EMAIL_RE.fullmatch(v):
            mapped = self.map_email(v)
        else:
            n = self._next("user")
            mapped = f"user{n}"
        self._map[key] = mapped
        return mapped

    def map_host(self, value: str) -> str:
        v = value.strip().lower()
        key = f"host:{v}"
        if key in self._map:
            return self._map[key]
        n = self._digest(v) % 900 + 100
        mapped = f"host-{n}.example.local"
        self._map[key] = mapped
        return mapped

    def map_url(self, url: str) -> str:
        key = f"url:{url}"
        if key in self._map:
            return self._map[key]
        m = re.match(r"^([a-zA-Z][a-zA-Z0-9+.-]*://)([^/\s?#]+)(.*)$", url)
        if not m:
            return url
        scheme, hostport, rest = m.groups()
        host = hostport.split(":", 1)[0]
        port = (":" + hostport.split(":", 1)[1]) if ":" in hostport else ""
        if re.fullmatch(r"(?:\d{1,3}\.){3}\d{1,3}", host):
            new_host = self.map_ip(host)
        else:
            new_host = self.map_domain(host)
        # also sanitize query/fragment values lightly
        rest = EMAIL_RE.sub(lambda mm: self.map_email(mm.group(0)), rest)
        if self.redact_ips:
            rest = IPV4_RE.sub(lambda mm: self.map_ip(mm.group(0)) if _is_ip(mm.group(0)) else mm.group(0), rest)
        mapped = f"{scheme}{new_host}{port}{rest}"
        self._map[key] = mapped
        return mapped

    def sanitize_text(self, text: str) -> str:
        out = text
        if self.redact_emails:
            out = EMAIL_RE.sub(lambda m: self.map_email(m.group(0)), out)
        if self.redact_urls:
            out = URL_RE.sub(lambda m: self.map_url(m.group(0)), out)
        if self.redact_ips:
            out = IPV4_RE.sub(lambda m: self.map_ip(m.group(0)) if _is_ip(m.group(0)) else m.group(0), out)
        if self.redact_phones:
            out = PHONE_RE.sub("[REDACTED-PHONE]", out)
        return out

    def sanitize_value_for_key(self, key: str, value: Any) -> Any:
        if value is None:
            return None
        k = key.lower().strip().split(".")[-1]
        if isinstance(value, list):
            return [self.sanitize_value_for_key(key, v) for v in value]
        if isinstance(value, dict):
            return {kk: self.sanitize_value_for_key(kk, vv) for kk, vv in value.items()}
        if not isinstance(value, str):
            return value
        if k in {"src_ip", "ip", "source_ip", "client_ip", "remote_addr", "remote_ip", "dest_ip", "dst_ip"} or k.endswith("_ip"):
            if _is_ip(value.strip()):
                return self.map_ip(value.strip()) if self.redact_ips else value
        if k in {"email", "from", "to", "cc", "bcc", "reply_to", "return_path", "sender"}:
            return self.sanitize_text(value) if self.redact_emails else value
        if k in {"user", "username", "user_name", "account", "account_name", "actor", "principal", "src_user", "dst_user", "target_user", "logon_user"}:
            return self.map_user(value) if self.redact_names else value
        if k in {"host", "hostname", "computer", "device", "workstation", "fqdn"}:
            return self.map_host(value) if self.redact_names else value
        if k in {"message_id"}:
            return f"<sanitized-{self._digest(value) & 0xffff:04x}@example.com>"
        if k in {"url", "uri", "request", "referrer", "referer"}:
            return self.sanitize_text(value)
        # default: sanitize common PII patterns inside strings
        return self.sanitize_text(value)


def _is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def sanitize_log_text(text: str, *, filename: str = "", sanitizer: Sanitizer | None = None) -> str:
    s = sanitizer or Sanitizer()
    stripped = text.lstrip()
    suffix = Path(filename).suffix.lower()
    # JSON / JSONL
    if suffix in {".json", ".jsonl", ".ndjson"} or stripped.startswith("{") or stripped.startswith("["):
        try:
            obj = json.loads(stripped)
            return json.dumps(_sanitize_obj(obj, s), ensure_ascii=False, indent=2 if "\n" in stripped else None) + ("\n" if text.endswith("\n") else "")
        except json.JSONDecodeError:
            # try JSONL
            lines = []
            ok = False
            for line in text.splitlines():
                if not line.strip():
                    lines.append(line)
                    continue
                try:
                    obj = json.loads(line)
                    lines.append(json.dumps(_sanitize_obj(obj, s), ensure_ascii=False))
                    ok = True
                except json.JSONDecodeError:
                    lines.append(s.sanitize_text(line))
            if ok:
                return "\n".join(lines) + ("\n" if text.endswith("\n") else "")
    # CSV
    if suffix == ".csv" or _looks_like_csv(text):
        try:
            reader = csv.DictReader(io.StringIO(text))
            fieldnames = list(reader.fieldnames or [])
            if fieldnames:
                buf = io.StringIO()
                writer = csv.DictWriter(buf, fieldnames=fieldnames, lineterminator="\n")
                writer.writeheader()
                for row in reader:
                    clean = {k: _sanitize_csv_value(k, v, s) for k, v in row.items() if k is not None}
                    writer.writerow(clean)
                return buf.getvalue()
        except Exception:
            pass
    # plain text / syslog / nginx
    return "\n".join(s.sanitize_text(line) for line in text.splitlines()) + ("\n" if text.endswith("\n") else "")


def _sanitize_obj(obj: Any, s: Sanitizer) -> Any:
    if isinstance(obj, list):
        return [_sanitize_obj(v, s) for v in obj]
    if isinstance(obj, dict):
        return {k: _sanitize_obj_value(k, v, s) for k, v in obj.items()}
    if isinstance(obj, str):
        return s.sanitize_text(obj)
    return obj


def _sanitize_obj_value(key: str, value: Any, s: Sanitizer) -> Any:
    if isinstance(value, (dict, list)):
        return _sanitize_obj(value, s)
    return s.sanitize_value_for_key(key, value)


def _sanitize_csv_value(key: str, value: Any, s: Sanitizer) -> Any:
    if value is None:
        return value
    if isinstance(value, str):
        return s.sanitize_value_for_key(key, value)
    return value


def _looks_like_csv(text: str) -> bool:
    first = text.splitlines()[0] if text.splitlines() else ""
    return first.count(",") >= 2 and any(k in first.lower() for k in ("user", "ip", "timestamp", "status", "email"))


def sanitize_email_text(text: str, *, sanitizer: Sanitizer | None = None) -> str:
    s = sanitizer or Sanitizer()
    lines = text.splitlines()
    out: list[str] = []
    in_headers = True
    current_header = ""
    for line in lines:
        if in_headers and line == "":
            out.append(line)
            in_headers = False
            current_header = ""
            continue
        if in_headers:
            if line.startswith((" ", "\t")) and current_header:
                # continuation
                out[-1] = _sanitize_header(current_header, out[-1] + "\n" + line, s)
                continue
            if ":" in line:
                name, _ = line.split(":", 1)
                current_header = name.strip().lower()
                out.append(_sanitize_header(current_header, line, s))
            else:
                out.append(s.sanitize_text(line))
        else:
            out.append(s.sanitize_text(line))
    return "\n".join(out) + ("\n" if text.endswith("\n") else "")


def _sanitize_header(name: str, line: str, s: Sanitizer) -> str:
    lname = name.lower()
    if ":" not in line:
        return s.sanitize_text(line)
    key, value = line.split(":", 1)
    if lname in {"from", "to", "cc", "bcc", "reply-to", "return-path", "sender", "x-original-to", "delivered-to"}:
        return f"{key}:{_sanitize_address_value(value, s)}"
    if lname == "subject":
        # keep subject words but redact emails/urls/ips; optionally genericize
        return f"{key}: {s.sanitize_text(value.strip())}" if value.strip() else line
    if lname == "message-id":
        v = value.strip().strip("<>")
        mapped = f"<sanitized-{s._digest(v) & 0xffffffffffff:012x}@example.com>"
        return f"{key}: {mapped}"
    if lname in {"received", "authentication-results", "received-spf", "dkim-signature", "arc-seal", "arc-authentication-results"}:
        return f"{key}:{s.sanitize_text(value)}"
    if lname in {"date"}:
        return line
    # default
    return f"{key}:{s.sanitize_text(value)}"


def _sanitize_address_value(value: str, s: Sanitizer) -> str:
    # Replace emails and redact display names
    def repl(m: re.Match[str]) -> str:
        return s.map_email(m.group(0))

    original = value
    out = EMAIL_RE.sub(repl, original)
    # Redact quoted display names: "Name" <email>
    out = re.sub(r'"[^"]+"(\s*<[^>]+>)', lambda m: f'"Redacted User" {m.group(1).lstrip()}', out)
    # Redact unquoted display names before <email>
    out = re.sub(r'(?<=:)\s*([^"<,\n][^<,\n]*?)\s*(<[^>]+@[^>]+>)', lambda m: f" Redacted User {m.group(2)}", out)
    out = re.sub(r'(?<=,)\s*([^"<,\n][^<,\n]*?)\s*(<[^>]+@[^>]+>)', lambda m: f" Redacted User {m.group(2)}", out)
    return out


def _name_placeholder(addr: str, s: Sanitizer) -> str:
    m = re.search(r"([^<@\s]+)@[^>]+", addr)
    if m:
        return s.map_user(m.group(0)).split("@")[0].replace("user", "User ")
    n = s._next("name")
    return f"User {n}"
