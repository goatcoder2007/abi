from __future__ import annotations

import re
from collections import Counter
from datetime import datetime, timezone
from typing import Any
from urllib.parse import urlparse

from abi.indicators import extract_emails, extract_ips, is_ip_address, registered_domain
from abi.models import AnalysisResult, Finding, IOC, Severity, TimelineEvent, parse_timestamp
from abi.parsers.email import EmailMessage

FINANCIAL_BRANDS = frozenset(
    {
        "belizebank", "belize", "bbl", "scotiabank", "barclays", "hsbc", "citibank",
        "bankofamerica", "wellsfargo", "chase", "capitalone", "santander", "paypal",
        "mastercard", "visa", "amex", "stripe", "cibc", "firstcaribbean", "royalbank",
        "standardchartered", "bpay", "venmo", "cashapp", "revolut", "monzo",
    }
)
FINANCIAL_TERMS = frozenset(
    {
        "bank", "banking", "payment", "payments", "bpay", "credit", "debit", "account",
        "finance", "financial", "wallet", "verify", "secure", "security", "password",
        "login", "signin", "reset", "invoice", "transfer", "funds", "card", "billing",
    }
)
FREE_MAIL_DOMAINS = frozenset(
    {
        "gmail.com", "yahoo.com", "hotmail.com", "outlook.com", "live.com", "aol.com",
        "icloud.com", "protonmail.com", "proton.me", "mail.com", "ymail.com", "gmx.com",
    }
)
HIGH_RISK_TLDS = frozenset(
    {
        "xyz", "top", "tk", "ml", "ga", "cf", "gq", "click", "link", "icu", "vip",
        "work", "support", "site", "online", "info", "biz", "pw", "cc", "store", "fun",
    }
)
DANGEROUS_EXTENSIONS = frozenset(
    {
        ".exe", ".scr", ".pif", ".com", ".bat", ".cmd", ".ps1", ".vbs", ".vbe",
        ".js", ".jse", ".wsf", ".wsh", ".hta", ".lnk", ".iso", ".img", ".jar",
        ".msi", ".msp", ".reg", ".dll", ".docm", ".xlsm", ".pptm", ".one", ".chm",
    }
)
ARCHIVE_EXTENSIONS = frozenset({".zip", ".rar", ".7z", ".gz", ".tar", ".cab"})
LURE_PATTERNS: tuple[tuple[str, str], ...] = (
    (r"password\s+(?:reset|expir|change|update)", "password reset"),
    (r"(?:scheduled|system|network|planned|service)\s+(?:outage|maintenance|interruption)", "post-outage/service interruption"),
    (r"urgent(?:ly)?\s+(?:action|attention|update|verify)", "urgency"),
    (r"(?:account|access)\s+(?:will be\s+)?(?:suspend|lock|deactivat|terminat)", "account suspension threat"),
    (r"verify\s+(?:your|the)\s+(?:account|identity|details|information)", "verification request"),
    (r"(?:confirm|update|re-?validate)\s+(?:your\s+)?(?:account|billing|card|details)", "credential/billing update"),
    (r"(?:unauthorized|suspicious)\s+(?:login|access|activity|sign-?in)", "unauthorized activity claim"),
    (r"click\s+(?:the\s+)?(?:link|button)\s+below", "call to action"),
    (r"immediate\s+action\s+required", "immediate action pressure"),
    (r"(?:reset|restore|recover)\s+your\s+(?:password|access|account)", "account recovery lure"),
    (r"claim\s+your\s+(?:refund|reward|compensation|payment)", "payment/refund lure"),
)
RECEIVED_DATE_RE = re.compile(r";\s*(.+)$")
DIGIT_MAP = str.maketrans({"0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "7": "t", "8": "b"})


def analyze_email(msg: EmailMessage) -> AnalysisResult:
    findings: list[Finding] = []
    iocs: list[IOC] = []
    from_domain = msg.from_domain.lower()
    headers = msg.headers

    def add_ioc(kind: str, value: str, context: str, severity: Severity = Severity.MEDIUM) -> None:
        if value:
            iocs.append(IOC(type=kind, value=value, context=context, severity=severity))

    body_lure = _find_lures(f"{msg.subject}\n{msg.body_text}")
    auth_failures = {
        mech: result for mech, result in msg.auth_results.items()
        if result in {"fail", "softfail", "permerror", "temperror", "none"}
    }
    hard_failures = {k: v for k, v in auth_failures.items() if v != "none"}
    missing_auth = [m for m in ("spf", "dkim", "dmarc") if m not in msg.auth_results]
    all_domains = _candidate_domains(msg)
    lookalikes = [(d, _lookalike_reason(d)) for d in all_domains]
    lookalikes = [(d, reason) for d, reason in lookalikes if reason]
    suspicious_urls = _suspicious_urls(msg, lookalikes)

    # 1. SPF / DKIM / DMARC anomalies
    if hard_failures:
        sev = (
            Severity.CRITICAL
            if ("dmarc" in hard_failures and ("spf" in hard_failures or "dkim" in hard_failures))
            else Severity.HIGH
        )
        findings.append(
            Finding(
                title=f"Email authentication failure ({', '.join(sorted(hard_failures))})",
                severity=sev,
                category="email",
                description=(
                    "Sender authentication results indicate "
                    + ", ".join(f"{k.upper()}={v}" for k, v in sorted(hard_failures.items()))
                    + ". This strongly suggests spoofing or an unauthorized sending infrastructure."
                ),
                evidence={"auth_results": msg.auth_results, "from": msg.from_address},
                recommendation="Quarantine the message and verify legitimate mail routing for the claimed sender domain.",
            )
        )
    elif missing_auth:
        sev = Severity.MEDIUM if (body_lure or lookalikes or suspicious_urls) else Severity.LOW
        findings.append(
            Finding(
                title="Missing email authentication verdicts",
                severity=sev,
                category="email",
                description=(
                    f"No {', '.join(m.upper() for m in missing_auth)} result found in headers; "
                    "authenticity of the sender cannot be confirmed from this message alone."
                ),
                evidence={"missing": missing_auth, "auth_results": msg.auth_results},
                recommendation="Check upstream gateway authentication logs before trusting the message.",
            )
        )

    # 2. Sender identity mismatches
    return_path = msg.return_path.lower().strip()
    if return_path and from_domain and registered_domain(_domain_of(return_path)) != registered_domain(from_domain):
        findings.append(
            Finding(
                title="Return-Path / From domain mismatch",
                severity=Severity.HIGH,
                category="email",
                description=(
                    f"Message claims From '{msg.from_address}' but bounce/Return-Path is '{return_path}', "
                    "a common spoofing and phishing indicator."
                ),
                evidence={"from": msg.from_address, "return_path": return_path},
                recommendation="Treat the sender as untrusted and inspect Received hops for the true origin.",
            )
        )
        add_ioc("email", return_path, "Mismatched Return-Path", Severity.HIGH)

    mismatched_reply_to = [r for r in msg.reply_to if registered_domain(_domain_of(r)) != registered_domain(from_domain)]
    if mismatched_reply_to and from_domain:
        sev = Severity.HIGH if (body_lure or lookalikes or hard_failures) else Severity.MEDIUM
        findings.append(
            Finding(
                title="Reply-To domain differs from From domain",
                severity=sev,
                category="email",
                description=(
                    f"From '{msg.from_address}' requests replies to "
                    f"{', '.join(mismatched_reply_to)}, redirecting victim responses to another domain."
                ),
                evidence={"from": msg.from_address, "reply_to": msg.reply_to},
                recommendation="Block the Reply-To domain and warn users not to respond or disclose credentials.",
            )
        )
        for addr in mismatched_reply_to:
            add_ioc("email", addr, "Mismatched Reply-To", sev)

    msgid_domain = _domain_of(msg.message_id.strip().strip("<>").split("@")[-1]) if "@" in msg.message_id else ""
    if msgid_domain and from_domain and registered_domain(msgid_domain) != registered_domain(from_domain):
        findings.append(
            Finding(
                title="Message-ID domain differs from From domain",
                severity=Severity.LOW,
                category="email",
                description=f"Message-ID domain '{msgid_domain}' does not align with From domain '{from_domain}'.",
                evidence={"message_id": msg.message_id, "from_domain": from_domain},
                recommendation="Correlate with Received headers to confirm the originating mail server.",
            )
        )

    # 3. Display-name brand impersonation
    display_brands = _matched_brands(msg.from_display)
    if display_brands and not any(b in from_domain for b in display_brands):
        findings.append(
            Finding(
                title="Brand impersonation in sender display name",
                severity=Severity.HIGH,
                category="phishing",
                description=(
                    f"Display name '{msg.from_display}' invokes financial brand(s) "
                    f"{', '.join(sorted(display_brands))} but the From domain is '{from_domain}'."
                ),
                evidence={"from_display": msg.from_display, "from_domain": from_domain, "brands": sorted(display_brands)},
                recommendation="Block the sender and alert staff about brand-impersonation phishing.",
            )
        )

    # 4. Lookalike domains targeting banking/financial terms
    if lookalikes:
        sev = Severity.CRITICAL if (body_lure and (hard_failures or suspicious_urls)) else Severity.HIGH
        findings.append(
            Finding(
                title="Lookalike banking/financial domain detected",
                severity=sev,
                category="phishing",
                description=(
                    "Domain(s) mimic banking or financial branding: "
                    + "; ".join(f"{d} ({reason})" for d, reason in lookalikes[:8])
                    + "."
                ),
                evidence={"lookalike_domains": [{"domain": d, "reason": r} for d, r in lookalikes[:15]]},
                recommendation="Block these domains at DNS/email gateways and add them to the phishing watchlist.",
            )
        )
        for d, reason in lookalikes:
            add_ioc("domain", d, reason, sev)

    # 5. Phishing lure language
    if body_lure:
        sev = Severity.HIGH if (suspicious_urls or lookalikes or hard_failures or msg.attachments) else Severity.MEDIUM
        findings.append(
            Finding(
                title="Phishing / social-engineering lure language",
                severity=sev,
                category="phishing",
                description=(
                    f"Subject/body contains {len(body_lure)} phishing lure indicator(s): "
                    f"{', '.join(body_lure[:10])}."
                ),
                evidence={"subject": msg.subject, "lure_indicators": body_lure},
                recommendation="Verify any password-reset or account notice through the organization's official portal, not email links.",
            )
        )

    # 6. Suspicious URLs
    if suspicious_urls:
        sev = Severity.HIGH if any(s["severity"] == Severity.HIGH for s in suspicious_urls) else Severity.MEDIUM
        findings.append(
            Finding(
                title=f"Suspicious link(s) in message ({len(suspicious_urls)})",
                severity=sev,
                category="phishing",
                description="; ".join(f"{u['url']} — {u['reason']}" for u in suspicious_urls[:8]),
                evidence={"suspicious_urls": suspicious_urls[:20]},
                recommendation="Do not open these links; block the URL/domain at the web proxy and check for clicks in web logs.",
            )
        )
        for entry in suspicious_urls:
            add_ioc("url", entry["url"], entry["reason"], entry["severity"])
            host = _host_of(entry["url"])
            if host:
                add_ioc("domain" if not is_ip_address(host) else "ip", host, "Suspicious link host", entry["severity"])

    # 7. Attachments
    if msg.attachments:
        risky: list[dict[str, Any]] = []
        for att in msg.attachments:
            lower_name = att.filename.lower()
            ext = _extension(lower_name)
            reasons: list[str] = []
            if ext in DANGEROUS_EXTENSIONS:
                reasons.append("executable/script/macro-enabled extension")
            elif ext in ARCHIVE_EXTENSIONS:
                reasons.append("archive attachment (inspect in isolated lab)")
            if _has_double_extension(lower_name):
                reasons.append("double extension")
            if reasons:
                risky.append({"filename": att.filename, "sha256": att.sha256, "size": att.size, "reasons": reasons})
            add_ioc("hash_sha256", att.sha256, f"Attachment: {att.filename}", Severity.MEDIUM if reasons else Severity.LOW)
        if risky:
            sev = Severity.CRITICAL if (body_lure and any("executable" in r["reasons"][0] for r in risky)) else Severity.HIGH
            findings.append(
                Finding(
                    title=f"Risky email attachment(s) ({len(risky)})",
                    severity=sev,
                    category="email",
                    description="; ".join(
                        f"{r['filename']} ({', '.join(r['reasons'])}, sha256={r['sha256'][:16]}...)"
                        for r in risky[:8]
                    ),
                    evidence={"attachments": risky[:20]},
                    recommendation="Quarantine the attachment, hash it for threat lookup, and inspect only in an isolated sandbox.",
                )
            )

    for ip in extract_ips(f"{headers.get('received', '')}\n{msg.body_text}")[:15]:
        add_ioc("ip", ip, "IP found in Received headers or body", Severity.LOW)

    timeline = _build_timeline(msg)
    stats = {
        "subject": msg.subject,
        "from": msg.from_address,
        "to": msg.to,
        "raw_size_bytes": msg.raw_size,
        "url_count": len(msg.urls),
        "domain_count": len(all_domains),
        "attachment_count": len(msg.attachments),
        "auth_results": msg.auth_results,
        "lure_indicators": body_lure,
        "received_hops": len(msg.received_hops),
    }
    return AnalysisResult("email", findings, iocs, timeline, stats)


def _domain_of(address: str) -> str:
    return address.strip().lower().rsplit("@", 1)[-1].strip(">") if "@" in address else ""


def _host_of(url: str) -> str:
    try:
        return (urlparse(url).hostname or "").lower()
    except ValueError:
        return ""


def _extension(name: str) -> str:
    import os

    return os.path.splitext(name)[1].lower()


def _has_double_extension(name: str) -> bool:
    parts = re.findall(r"\.[a-z0-9]{1,8}", name)
    return len(parts) >= 2 and parts[-1] in DANGEROUS_EXTENSIONS | ARCHIVE_EXTENSIONS


def _find_lures(text: str) -> list[str]:
    found: list[str] = []
    for pattern, label in LURE_PATTERNS:
        if re.search(pattern, text, re.IGNORECASE) and label not in found:
            found.append(label)
    return found


def _matched_brands(text: str) -> set[str]:
    tokens = re.findall(r"[A-Za-z0-9]+", text.lower())
    joined = "".join(tokens)
    return {brand for brand in FINANCIAL_BRANDS if len(brand) >= 5 and brand in joined}


def _candidate_domains(msg: EmailMessage) -> list[str]:
    candidates: list[str] = []
    for addr in (msg.from_address, msg.return_path, msg.sender, *msg.reply_to):
        d = _domain_of(addr)
        if d and d not in candidates:
            candidates.append(d)
    for url in msg.urls:
        host = _host_of(url)
        if host and not is_ip_address(host) and host not in candidates:
            candidates.append(host)
    for d in msg.domains:
        if d not in candidates:
            candidates.append(d)
    return candidates


def _levenshtein(a: str, b: str, max_dist: int = 3) -> int:
    if abs(len(a) - len(b)) > max_dist:
        return max_dist + 1
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        curr = [i] + [0] * len(b)
        for j, cb in enumerate(b, 1):
            curr[j] = min(prev[j] + 1, curr[j - 1] + 1, prev[j - 1] + (ca != cb))
        if min(curr) > max_dist:
            return max_dist + 1
        prev = curr
    return prev[-1]


def _lookalike_reason(host: str) -> str | None:
    host = host.lower().strip(".")
    if is_ip_address(host) or host in FREE_MAIL_DOMAINS:
        return None
    base = registered_domain(host)
    label = base.split(".")[0] if "." in base else base
    de_digit = label.translate(DIGIT_MAP)
    brand_hits = [b for b in FINANCIAL_BRANDS if len(b) >= 5 and b in label]
    term_hits = [t for t in FINANCIAL_TERMS if t in label]
    typo_hits = [
        b for b in FINANCIAL_BRANDS
        if len(b) >= 5 and len(label) >= 4 and 1 <= _levenshtein(label[: len(b) + 1], b, 2) <= 2
    ]
    tld = base.rsplit(".", 1)[-1] if "." in base else ""
    legit_brand_domain = bool(brand_hits) and base.replace("-", "") in {
        f"{b}.com" for b in FINANCIAL_BRANDS
    } | {f"{b}.com.bz" for b in FINANCIAL_BRANDS}

    if "xn--" in host:
        return "punycode/IDN homograph domain"
    if any(ch.isdigit() for ch in label) and (
        any(b in de_digit for b in FINANCIAL_BRANDS) or any(t in de_digit for t in FINANCIAL_TERMS)
    ):
        return "digit-substitution in financial/bank name"
    if typo_hits and not legit_brand_domain:
        return f"typosquatting near '{typo_hits[0]}'"
    if tld in HIGH_RISK_TLDS and (brand_hits or term_hits):
        return f"financial/banking term on high-risk TLD '.{tld}'"
    if "-" in label and (brand_hits or term_hits) and not legit_brand_domain:
        return "hyphenated brand/financial lookalike domain"
    registered = registered_domain(host)
    if (brand_hits or term_hits) and host != registered and not legit_brand_domain:
        return "brand/financial term in subdomain of unrelated registered domain"
    return None


def _suspicious_urls(msg: EmailMessage, lookalikes: list[tuple[str, str]]) -> list[dict[str, Any]]:
    lookalike_map = dict(lookalikes)
    anchor_mismatches = _anchor_mismatches(msg.html)
    results: list[dict[str, Any]] = []
    for url in msg.urls:
        host = _host_of(url)
        reasons: list[str] = []
        severity = Severity.MEDIUM
        if host in lookalike_map:
            reasons.append(lookalike_map[host])
            severity = Severity.HIGH
        if is_ip_address(host):
            reasons.append("IP-literal URL host")
            severity = Severity.HIGH
        if "xn--" in host:
            reasons.append("punycode host")
            severity = Severity.HIGH
        try:
            parsed = urlparse(url)
            if parsed.username or parsed.password:
                reasons.append("embedded credentials in URL")
                severity = Severity.HIGH
            path_lower = (parsed.path or "").lower()
        except ValueError:
            path_lower = ""
        if any(word in path_lower for word in ("reset", "verify", "login", "password", "confirm", "account")):
            if url.lower().startswith("http://"):
                reasons.append("plaintext HTTP credential/account link")
                severity = max(severity, Severity.MEDIUM, key=lambda s: s.weight)
        if url in anchor_mismatches:
            reasons.append(f"link text '{anchor_mismatches[url]}' hides a different destination")
            severity = Severity.HIGH
        if reasons:
            results.append({"url": url, "reason": "; ".join(reasons), "severity": severity})
    return results


def _anchor_mismatches(html: str) -> dict[str, str]:
    from abi.parsers.email import _HTMLTextExtractor

    if not html:
        return {}
    extractor = _HTMLTextExtractor()
    extractor.feed(html)
    mismatches: dict[str, str] = {}
    legit_words = ("bank", "login", "account", "password", "secure", "portal", "reset", "verify")
    for text, href in extractor.links:
        urls = [u for u in _url_list(href)]
        if not urls or not text or not any(w in text.lower() for w in legit_words):
            continue
        host = _host_of(urls[0])
        if host and host not in text.lower():
            mismatches[urls[0]] = text[:80]
    return mismatches


def _url_list(text: str) -> list[str]:
    from abi.indicators import extract_urls

    return extract_urls(text)


def _build_timeline(msg: EmailMessage) -> list[TimelineEvent]:
    events: list[TimelineEvent] = []
    for hop in msg.received_hops:
        date_match = RECEIVED_DATE_RE.search(hop)
        ts = parse_timestamp(date_match.group(1).strip()) if date_match else None
        events.append(
            TimelineEvent(
                timestamp=ts.astimezone(timezone.utc).isoformat(timespec="seconds") if ts else "",
                source="Received",
                actor=_first_ip(hop) or "mail relay",
                action="relay",
                outcome="observed",
                detail=hop[:300],
            )
        )
    sent = parse_timestamp(msg.date)
    events.append(
        TimelineEvent(
            timestamp=sent.astimezone(timezone.utc).isoformat(timespec="seconds") if sent else msg.date,
            source="Date",
            actor=msg.from_address or "unknown",
            action="message sent",
            outcome="claimed",
            detail=f"Subject: {msg.subject}",
        )
    )
    events.sort(key=lambda e: e.timestamp)
    return events


def _first_ip(text: str) -> str:
    ips = extract_ips(text)
    return ips[0] if ips else ""
