from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field
from email import policy
from email.parser import BytesParser
from email.utils import getaddresses, parseaddr
from html.parser import HTMLParser
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from abi.indicators import extract_domains, extract_urls

AUTH_HEADER_RE = re.compile(r"\b(spf|dkim|dmarc|arc|compauth)=([a-z0-9_\-]+)", re.IGNORECASE)


@dataclass
class Attachment:
    filename: str
    content_type: str
    size: int
    sha256: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "filename": self.filename,
            "content_type": self.content_type,
            "size": self.size,
            "sha256": self.sha256,
        }


@dataclass
class EmailMessage:
    subject: str
    from_address: str
    from_display: str
    from_domain: str
    to: list[str]
    reply_to: list[str]
    return_path: str
    sender: str
    date: str
    message_id: str
    headers: dict[str, str] = field(default_factory=dict)
    auth_results: dict[str, str] = field(default_factory=dict)
    body_text: str = ""
    html: str = ""
    urls: list[str] = field(default_factory=list)
    domains: list[str] = field(default_factory=list)
    attachments: list[Attachment] = field(default_factory=list)
    received_hops: list[str] = field(default_factory=list)
    raw_size: int = 0

    def header(self, name: str) -> str:
        return self.headers.get(name.lower(), "")

    def to_dict(self) -> dict[str, Any]:
        return {
            "subject": self.subject,
            "from_address": self.from_address,
            "from_display": self.from_display,
            "from_domain": self.from_domain,
            "to": self.to,
            "reply_to": self.reply_to,
            "return_path": self.return_path,
            "sender": self.sender,
            "date": self.date,
            "message_id": self.message_id,
            "auth_results": self.auth_results,
            "urls": self.urls,
            "domains": self.domains,
            "attachments": [a.to_dict() for a in self.attachments],
            "raw_size": self.raw_size,
        }


class _HTMLTextExtractor(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.parts: list[str] = []
        self.links: list[tuple[str, str]] = []
        self._current_href: str | None = None
        self._current_text: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        attr_map = {k.lower(): v for k, v in attrs}
        if tag in ("a", "area", "link") and attr_map.get("href"):
            self._current_href = attr_map["href"]
            self._current_text = []
        if tag == "img" and attr_map.get("src"):
            self.links.append(("", attr_map["src"] or ""))
        if tag in ("p", "div", "br", "tr", "li"):
            self.parts.append("\n")

    def handle_data(self, data: str) -> None:
        self.parts.append(data)
        if self._current_href is not None:
            self._current_text.append(data)

    def handle_endtag(self, tag: str) -> None:
        if tag in ("a", "area", "link") and self._current_href is not None:
            self.links.append(("".join(self._current_text).strip(), self._current_href))
            self._current_href = None
            self._current_text = []


def parse_email_file(path: str | Path) -> EmailMessage:
    data = Path(path).read_bytes()
    return _from_bytes(data)


def parse_email_text(text: str) -> EmailMessage:
    raw = text.encode("utf-8", errors="replace")
    return _from_bytes(raw)


def _from_bytes(data: bytes) -> EmailMessage:
    msg = BytesParser(policy=policy.default).parsebytes(data)
    return _convert(msg, len(data))


def _convert(msg: Any, raw_size: int) -> EmailMessage:
    headers: dict[str, str] = {}
    for key, value in msg.items():
        headers.setdefault(key.lower(), str(value))

    from_display, from_address = parseaddr(headers.get("from", ""))
    _, return_path = parseaddr(headers.get("return-path", ""))
    _, sender = parseaddr(headers.get("sender", ""))
    to = [addr for _, addr in getaddresses([headers.get("to", "")]) if addr]
    reply_to = [addr for _, addr in getaddresses([headers.get("reply-to", "")]) if addr]
    from_domain = _domain_of(from_address)

    body_text = ""
    html = ""
    attachments: list[Attachment] = []
    if msg.is_multipart():
        for part in msg.walk():
            if part.is_multipart():
                continue
            disposition = str(part.get_content_disposition() or "").lower()
            filename_part = part.get_filename()
            if disposition == "attachment" or filename_part:
                payload = part.get_payload(decode=True) or b""
                attachments.append(
                    Attachment(
                        filename=str(filename_part or "unnamed-attachment"),
                        content_type=str(part.get_content_type()),
                        size=len(payload),
                        sha256=hashlib.sha256(payload).hexdigest(),
                    )
                )
                continue
            content_type = str(part.get_content_type())
            payload = part.get_payload(decode=True)
            decoded = _decode_payload(payload, part) if payload is not None else ""
            if content_type == "text/plain":
                body_text += decoded
            elif content_type == "text/html":
                html += decoded
    else:
        payload = msg.get_payload(decode=True)
        decoded = _decode_payload(payload, msg) if payload is not None else str(msg.get_payload() or "")
        if str(msg.get_content_type()) == "text/html":
            html = decoded
        else:
            body_text = decoded

    extractor = _HTMLTextExtractor()
    if html:
        extractor.feed(html)
        if not body_text:
            body_text = "".join(extractor.parts)
    urls = extract_urls(body_text)
    for _, href in extractor.links:
        for url in extract_urls(href):
            if url not in urls:
                urls.append(url)
    domains = extract_domains(f"{body_text}\n{headers.get('from', '')}\n{headers.get('reply-to', '')}")
    for url in urls:
        try:
            host = (urlparse(url).hostname or "").lower()
        except ValueError:
            continue
        if host and host not in domains:
            domains.append(host)

    auth_results: dict[str, str] = {}
    for header_name in ("authentication-results", "received-spf", "dkim-signature", "dmarc-filter-result"):
        value = headers.get(header_name, "")
        if not value:
            continue
        for mech, result in AUTH_HEADER_RE.findall(value):
            auth_results.setdefault(mech.lower(), result.lower())
        if header_name == "received-spf" and "spf" not in auth_results:
            match = re.search(r"\b(pass|fail|softfail|neutral|none|temperror|permerror)\b", value, re.IGNORECASE)
            if match:
                auth_results["spf"] = match.group(1).lower()
        if header_name == "dmarc-filter-result" and "dmarc" not in auth_results:
            match = re.search(r"\b(pass|fail|none|temperror|permerror)\b", value, re.IGNORECASE)
            if match:
                auth_results["dmarc"] = match.group(1).lower()

    received_hops = [str(v) for v in msg.get_all("received") or []]
    return EmailMessage(
        subject=headers.get("subject", ""),
        from_address=from_address,
        from_display=from_display.strip().strip('"'),
        from_domain=from_domain,
        to=to,
        reply_to=reply_to,
        return_path=return_path,
        sender=sender,
        date=headers.get("date", ""),
        message_id=headers.get("message-id", ""),
        headers=headers,
        auth_results=auth_results,
        body_text=body_text,
        html=html,
        urls=urls,
        domains=domains,
        attachments=attachments,
        received_hops=received_hops,
        raw_size=raw_size,
    )


def _decode_payload(payload: bytes, part: Any) -> str:
    charset = str(part.get_content_charset() or "utf-8")
    try:
        return payload.decode(charset, errors="replace")
    except LookupError:
        return payload.decode("utf-8", errors="replace")


def _domain_of(address: str) -> str:
    if "@" not in address:
        return ""
    return address.rsplit("@", 1)[1].strip().lower().strip(">")
