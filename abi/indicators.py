from __future__ import annotations

import ipaddress
import re
from urllib.parse import urlparse

URL_RE = re.compile(
    r"(?:https?|ftp|sftp)://[^\s<>\"'`\)\]\},;]+",
    re.IGNORECASE,
)
DOMAIN_RE = re.compile(
    r"\b(?:(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)\.)+"
    r"(?:[a-z]{2,63}|xn--[a-z0-9-]+)\b",
    re.IGNORECASE,
)
IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b")


def extract_urls(text: str) -> list[str]:
    found: list[str] = []
    for match in URL_RE.findall(text or ""):
        url = match.rstrip(".,;:!?")
        if url not in found:
            found.append(url)
    return found


def extract_domains(text: str, include_url_hosts: bool = True) -> list[str]:
    domains: list[str] = []
    sources = [text or ""]
    if include_url_hosts:
        sources.extend(extract_urls(text or ""))
    file_exts = {
        "png", "jpg", "jpeg", "gif", "svg", "css", "js", "html", "htm",
        "exe", "dll", "txt", "pdf", "zip", "py", "log",
    }
    for src in sources:
        for candidate in DOMAIN_RE.findall(src):
            domain = candidate.lower().rstrip(".")
            if domain.split(".")[-1] in file_exts:
                continue
            if domain not in domains:
                domains.append(domain)
    if include_url_hosts:
        for url in extract_urls(text or ""):
            try:
                host = (urlparse(url).hostname or "").lower()
            except ValueError:
                continue
            if host and host not in domains and not _is_ip(host):
                domains.append(host)
    return domains


def extract_ips(text: str) -> list[str]:
    ips: list[str] = []
    for candidate in IPV4_RE.findall(text or ""):
        if _is_ip(candidate) and candidate not in ips:
            ips.append(candidate)
    return ips


def extract_emails(text: str) -> list[str]:
    return list(dict.fromkeys(e.lower() for e in EMAIL_RE.findall(text or "")))


def _is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def is_ip_address(value: str) -> bool:
    return _is_ip(value.strip())


def registered_domain(host: str) -> str:
    host = host.lower().strip(".")
    if _is_ip(host):
        return host
    parts = host.split(".")
    if len(parts) <= 2:
        return host
    two_level = {"co.uk", "com.au", "co.nz", "com.bz", "org.bz", "net.bz", "edu.bz", "gov.bz"}
    if ".".join(parts[-2:]) in two_level and len(parts) >= 3:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])
