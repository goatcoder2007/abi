from __future__ import annotations

from collections import Counter, defaultdict
from datetime import datetime, timezone
from typing import Any

from abi.indicators import is_ip_address
from abi.models import AnalysisResult, Finding, IOC, Severity, TimelineEvent
from abi.parsers.logs import LogEvent


def analyze_logs(
    events: list[LogEvent],
    *,
    failure_threshold: int = 10,
    window_minutes: int = 5,
    otp_threshold: int = 3,
    spraying_users_threshold: int = 5,
    high_freq_threshold: int = 50,
    business_start: int = 7,
    business_end: int = 19,
    rapid_travel_minutes: int = 120,
) -> AnalysisResult:
    findings: list[Finding] = []
    iocs: list[IOC] = []
    flagged_ips: set[str] = set()
    critical_ips: set[str] = set()

    by_ip: dict[str, list[LogEvent]] = defaultdict(list)
    by_user: dict[str, list[LogEvent]] = defaultdict(list)
    for ev in events:
        if ev.source_ip:
            by_ip[ev.source_ip].append(ev)
        if ev.user:
            by_user[ev.user].append(ev)

    def add_ioc(ip: str, severity: Severity, context: str) -> None:
        if ip and is_ip_address(ip):
            iocs.append(IOC(type="ip", value=ip, context=context, severity=severity))

    def add_finding(finding: Finding) -> None:
        findings.append(finding)

    for ip, ip_events in sorted(by_ip.items()):
        failures = [e for e in ip_events if e.outcome == "failure" and e.action in ("login", "otp", "http")]
        if len(failures) < failure_threshold:
            continue
        successes = [e for e in ip_events if e.outcome == "success" and e.action in ("login", "otp")]
        best = _max_burst(failures, window_minutes)
        if best is None:
            continue
        burst_events, burst_start, burst_end, peak = best
        if peak < failure_threshold:
            continue
        users = sorted({e.user for e in burst_events if e.user})
        follow_up = next(
            (e for e in successes if e.epoch is not None and e.epoch >= burst_start
             and (burst_end is None or e.epoch <= burst_end + 3600)),
            None,
        )
        severity = Severity.CRITICAL if follow_up else Severity.HIGH
        flagged_ips.add(ip)
        if follow_up:
            critical_ips.add(ip)
        title = (
            f"Credential-stuffing burst followed by successful login from {ip}"
            if follow_up
            else f"Brute-force failed authentication spike from {ip}"
        )
        description = (
            f"{peak} failed authentication attempt(s) observed from {ip} within a "
            f"{window_minutes}-minute window (total {len(failures)} failures)."
        )
        if users:
            description += f" Targeted accounts: {', '.join(users[:10])}" + (" ..." if len(users) > 10 else "") + "."
        if follow_up:
            description += (
                f" A successful {follow_up.action} for '{follow_up.user or 'unknown user'}' "
                f"followed at {follow_up.timestamp}, indicating possible account compromise."
            )
        add_finding(
            Finding(
                title=title,
                severity=severity,
                category="authentication",
                description=description,
                evidence={
                    "source_ip": ip,
                    "failures_in_window": peak,
                    "total_failures": len(failures),
                    "window_minutes": window_minutes,
                    "targeted_users": users[:25],
                    "window_start": _iso(burst_start),
                    "window_end": _iso(burst_end),
                    "subsequent_success": follow_up.timestamp if follow_up else None,
                    "subsequent_user": follow_up.user if follow_up else None,
                },
                recommendation=(
                    "Immediately verify and lock/reset the affected account(s), revoke active sessions, "
                    "and block or rate-limit the source IP at the perimeter."
                    if follow_up
                    else "Rate-limit or block the source IP and confirm no subsequent successful authentication occurred."
                ),
            )
        )
        add_ioc(ip, severity, "Brute-force / credential-stuffing source")

    for ip, ip_events in sorted(by_ip.items()):
        failed_users = {e.user for e in ip_events if e.outcome == "failure" and e.user}
        if len(failed_users) >= spraying_users_threshold and ip not in critical_ips:
            add_finding(
                Finding(
                    title=f"Password spraying across {len(failed_users)} accounts from {ip}",
                    severity=Severity.HIGH,
                    category="authentication",
                    description=(
                        f"Source {ip} generated authentication failures for {len(failed_users)} distinct "
                        f"usernames: {', '.join(sorted(failed_users)[:12])}."
                    ),
                    evidence={"source_ip": ip, "distinct_users": len(failed_users), "users": sorted(failed_users)[:25]},
                    recommendation="Enforce MFA, account lockout thresholds, and review password hygiene for targeted users.",
                )
            )
            flagged_ips.add(ip)
            add_ioc(ip, Severity.HIGH, "Password spraying source")

    for user, user_events in sorted(by_user.items()):
        failed_ips = {e.source_ip for e in user_events if e.outcome == "failure" and e.source_ip}
        if len(failed_ips) >= spraying_users_threshold:
            add_finding(
                Finding(
                    title=f"Distributed credential-stuffing against account '{user}'",
                    severity=Severity.HIGH,
                    category="authentication",
                    description=(
                        f"Account '{user}' saw failed logins from {len(failed_ips)} distinct source IPs, "
                        "consistent with distributed credential stuffing."
                    ),
                    evidence={"user": user, "distinct_source_ips": len(failed_ips), "source_ips": sorted(failed_ips)[:25]},
                    recommendation="Reset the account password, revoke sessions, and verify MFA enrollment.",
                )
            )
            for ip in sorted(failed_ips)[:25]:
                add_ioc(ip, Severity.HIGH, f"Distributed attempts against {user}")

    otp_failures: dict[tuple[str, str], list[LogEvent]] = defaultdict(list)
    for ev in events:
        if ev.action == "otp" and ev.outcome == "failure":
            key = (ev.user or "", ev.source_ip or "")
            otp_failures[key].append(ev)
    for (user, ip), otp_events in sorted(otp_failures.items()):
        if len(otp_events) < otp_threshold:
            continue
        later_success = next(
            (
                e for e in events
                if e.outcome == "success" and e.action in ("otp", "login")
                and (not user or e.user == user)
                and (not ip or e.source_ip == ip)
                and e.epoch is not None
                and e.epoch >= (otp_events[0].epoch or 0)
            ),
            None,
        )
        severity = Severity.CRITICAL if later_success else Severity.HIGH
        actor = user or ip or "unknown"
        if ip:
            flagged_ips.add(ip)
        add_finding(
            Finding(
                title=f"Repeated failed OTP/MFA attempts for '{actor}'",
                severity=severity,
                category="authentication",
                description=(
                    f"{len(otp_events)} failed OTP/MFA verification attempts for '{actor}'"
                    + (f" from {ip}" if ip else "")
                    + (f", followed by a successful {later_success.action} at {later_success.timestamp}." if later_success else ".")
                ),
                evidence={
                    "user": user or None,
                    "source_ip": ip or None,
                    "failed_attempts": len(otp_events),
                    "subsequent_success": later_success.timestamp if later_success else None,
                },
                recommendation="Check whether MFA fatigue or SIM-swap abuse occurred; reset credentials and re-enroll MFA if needed.",
            )
        )
        add_ioc(ip, severity, "Repeated OTP/MFA failures")

    for user, user_events in sorted(by_user.items()):
        successes = sorted(
            [e for e in user_events if e.outcome == "success" and e.action in ("login", "otp") and e.epoch is not None],
            key=lambda e: e.epoch or 0,
        )
        geo_events = [e for e in successes if e.country or e.city]
        if len(geo_events) >= 2:
            for prev, curr in zip(geo_events, geo_events[1:]):
                prev_loc = (prev.country or prev.city or "").lower()
                curr_loc = (curr.country or curr.city or "").lower()
                delta_min = ((curr.epoch or 0) - (prev.epoch or 0)) / 60
                if prev_loc != curr_loc and 0 <= delta_min <= rapid_travel_minutes:
                    add_finding(
                        Finding(
                            title=f"Impossible travel for account '{user}'",
                            severity=Severity.HIGH,
                            category="authentication",
                            description=(
                                f"Successful logins for '{user}' from {prev_loc} ({prev.source_ip}) and "
                                f"{curr_loc} ({curr.source_ip}) only {delta_min:.0f} minute(s) apart."
                            ),
                            evidence={
                                "user": user,
                                "first": {"timestamp": prev.timestamp, "ip": prev.source_ip, "location": prev_loc},
                                "second": {"timestamp": curr.timestamp, "ip": curr.source_ip, "location": curr_loc},
                                "elapsed_minutes": round(delta_min, 1),
                            },
                            recommendation="Confirm with the user, revoke active sessions, and require password reset + MFA.",
                        )
                    )
                    for e in (prev, curr):
                        add_ioc(e.source_ip or "", Severity.HIGH, f"Impossible-travel login for {user}")
                    break
        else:
            rapid = _rapid_multi_ip(successes, rapid_travel_minutes)
            if rapid is not None:
                first, last, ips = rapid
                add_finding(
                    Finding(
                        title=f"Rapid multi-IP successful logins for '{user}'",
                        severity=Severity.MEDIUM,
                        category="authentication",
                        description=(
                            f"Account '{user}' authenticated from {len(ips)} different IPs "
                            f"({', '.join(ips)}) within {rapid_travel_minutes} minutes "
                            f"({first.timestamp} to {last.timestamp}); review for session hijacking or impossible travel."
                        ),
                        evidence={"user": user, "ips": ips, "first": first.timestamp, "last": last.timestamp},
                        recommendation="Verify the logins with the account owner and invalidate unrecognized sessions.",
                    )
                )
                for ip in ips:
                    add_ioc(ip, Severity.MEDIUM, f"Rapid multi-IP login for {user}")

        off_hours = [
            e for e in successes
            if e.hour is not None and not (business_start <= e.hour < business_end)
        ]
        if off_hours:
            hours = sorted({e.hour for e in off_hours if e.hour is not None})
            ips = sorted({e.source_ip for e in off_hours if e.source_ip})
            has_attack = any(e.outcome == "failure" for e in by_user[user])
            sev = Severity.MEDIUM if has_attack else Severity.LOW
            add_finding(
                Finding(
                    title=f"Unusual-hour successful login(s) for '{user}'",
                    severity=sev,
                    category="authentication",
                    description=(
                        f"{len(off_hours)} successful login(s) for '{user}' occurred outside "
                        f"business hours ({business_start:02d}:00–{business_end:02d}:00), at hour(s) "
                        f"{', '.join(str(h) for h in hours)}."
                    ),
                    evidence={"user": user, "count": len(off_hours), "hours": hours, "source_ips": ips},
                    recommendation="Confirm the activity was authorized, particularly if paired with failed-login noise.",
                )
            )
            for ip in ips:
                add_ioc(ip, sev, f"Unusual-hour login for {user}")

    for ip, ip_events in sorted(by_ip.items()):
        failures = sum(1 for e in ip_events if e.outcome == "failure")
        ratio = failures / len(ip_events) if ip_events else 0.0
        high_volume = len(ip_events) >= high_freq_threshold
        high_failure = len(ip_events) >= max(failure_threshold, 10) and ratio >= 0.7
        if not (high_volume or high_failure) or ip in flagged_ips:
            continue
        severity = Severity.HIGH if high_failure else Severity.MEDIUM
        actions = Counter(e.action for e in ip_events).most_common(3)
        add_finding(
            Finding(
                title=f"High-frequency suspicious source IP {ip}",
                severity=severity,
                category="network",
                description=(
                    f"{ip} generated {len(ip_events)} event(s) with {failures} failures "
                    f"({ratio * 100:.0f}%); top actions: {', '.join(f'{a}={c}' for a, c in actions)}."
                ),
                evidence={
                    "source_ip": ip,
                    "events": len(ip_events),
                    "failures": failures,
                    "failure_ratio": round(ratio, 3),
                    "top_actions": dict(actions),
                },
                recommendation="Correlate with firewall/WAF telemetry and apply rate limiting or a temporary block if unauthorized.",
            )
        )
        flagged_ips.add(ip)
        add_ioc(ip, severity, "High-frequency / high-failure source IP")

    timeline = _build_timeline(events, flagged_ips, critical_ips)
    stats = _build_stats(events, by_ip, by_user)
    return AnalysisResult("log", findings, iocs, timeline, stats)


def _max_burst(failures: list[LogEvent], window_minutes: int) -> tuple[list[LogEvent], float, float | None, int] | None:
    anchored = [e for e in failures if e.epoch is not None]
    if not anchored:
        return None
    anchored.sort(key=lambda e: e.epoch or 0)
    window = window_minutes * 60
    best: tuple[list[LogEvent], float, float | None, int] | None = None
    left = 0
    for right, ev in enumerate(anchored):
        while (ev.epoch or 0) - (anchored[left].epoch or 0) > window:
            left += 1
        burst = anchored[left : right + 1]
        if best is None or len(burst) > best[3]:
            best = (burst, anchored[left].epoch or 0, anchored[right].epoch, len(burst))
    return best


def _rapid_multi_ip(
    successes: list[LogEvent], window_minutes: int
) -> tuple[LogEvent, LogEvent, list[str]] | None:
    window = window_minutes * 60
    for start_idx, first in enumerate(successes):
        ips = {first.source_ip} if first.source_ip else set()
        for curr in successes[start_idx + 1 :]:
            if (curr.epoch or 0) - (first.epoch or 0) > window:
                break
            if curr.source_ip:
                ips.add(curr.source_ip)
            if len(ips) >= 2:
                return first, curr, sorted(ips)
    return None


def _iso(epoch: float | None) -> str | None:
    if epoch is None:
        return None
    return datetime.fromtimestamp(epoch, tz=timezone.utc).isoformat(timespec="seconds")


def _build_timeline(events: list[LogEvent], flagged: set[str], critical: set[str]) -> list[TimelineEvent]:
    items: list[TimelineEvent] = []
    for ev in events:
        actor = ev.user or ev.source_ip or "unknown"
        severity = Severity.LOW
        if ev.source_ip in critical and ev.outcome == "success":
            severity = Severity.HIGH
        elif ev.source_ip in flagged:
            severity = Severity.MEDIUM
        items.append(
            TimelineEvent(
                timestamp=ev.timestamp,
                source=ev.extra.get("host") or ev.extra.get("tag") or "log",
                actor=actor,
                action=ev.action,
                outcome=ev.outcome,
                detail=ev.message[:300],
                severity=severity,
            )
        )
    return items


def _build_stats(
    events: list[LogEvent], by_ip: dict[str, list[LogEvent]], by_user: dict[str, list[LogEvent]]
) -> dict[str, Any]:
    outcomes = Counter(e.outcome for e in events)
    epochs = [e.epoch for e in events if e.epoch is not None]
    top_ips = sorted(((ip, len(evs)) for ip, evs in by_ip.items()), key=lambda x: -x[1])[:10]
    return {
        "total_events": len(events),
        "time_range": f"{_iso(min(epochs))} to {_iso(max(epochs))}" if epochs else "unknown",
        "unique_source_ips": len(by_ip),
        "unique_users": len(by_user),
        "success_events": outcomes.get("success", 0),
        "failure_events": outcomes.get("failure", 0),
        "blocked_events": outcomes.get("blocked", 0),
        "unknown_outcome_events": outcomes.get("unknown", 0),
        "top_source_ips": [{"ip": ip, "events": count} for ip, count in top_ips],
        "actions": dict(Counter(e.action for e in events).most_common()),
    }
