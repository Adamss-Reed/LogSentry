"""Detection rules.

Every detector takes ``(events, cfg)`` and returns a list of raw alerts. Raw
alerts are merged, scored and ranked later (see :mod:`logsentry.scoring`).
"""
from __future__ import annotations

import ipaddress
import re
import statistics
from collections import Counter, defaultdict, deque
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any, Callable, Iterator
from urllib.parse import unquote

from .config import Config, parse_networks
from .events import (
    HTTP_METHOD_RE, event_kind, event_status, event_time, event_user, fields_of,
    is_failed_login, is_login_success, is_packet_event, as_port, NON_AUTH_KINDS,
)
from .utils import shannon_entropy, to_text

Alert = dict[str, Any]
Event = dict[str, Any]


@dataclass(frozen=True)
class RuleInfo:
    """Static metadata describing one detection rule."""

    name: str
    title: str
    summary: str
    base_score: int          # severity of the behaviour (0-100)
    confidence: float        # how reliable the detector is (0-1)
    mitre_id: str | None
    mitre_name: str | None
    recommendation: str
    category: str


RULES: dict[str, RuleInfo] = {r.name: r for r in (
    RuleInfo("repeated_failed_logins", "Repeated failed logins",
             "Many failed logins from one source IP inside a rolling window.",
             70, 0.80, "T1110.001", "Brute Force: Password Guessing",
             "Block or rate-limit the source, enforce MFA, and review the targeted accounts.",
             "Authentication"),
    RuleInfo("password_spraying", "Password spraying / user enumeration",
             "One source IP trying many different usernames in a short time.",
             75, 0.80, "T1110.003", "Brute Force: Password Spraying",
             "Block the source, check which usernames exist, and enforce MFA and lockout policy.",
             "Authentication"),
    RuleInfo("login_success_after_failures", "Successful login after repeated failures",
             "A login succeeded from an IP that had just failed several times (sequence rule).",
             90, 0.85, "T1078", "Valid Accounts",
             "Treat the account as compromised: reset credentials, revoke sessions, review activity.",
             "Authentication"),
    RuleInfo("off_hours_login", "Login outside normal hours",
             "A successful login outside the configured working hours (UTC).",
             25, 0.40, "T1078", "Valid Accounts",
             "Confirm with the account owner that the login was expected.", "Authentication"),
    RuleInfo("privilege_escalation", "Privilege escalation indicators",
             "Sudo/su failures, sudoers violations, or additions to privileged groups.",
             70, 0.70, "T1548.003", "Abuse Elevation Control: Sudo and Sudo Caching",
             "Verify the change was authorised; review the user's recent commands and group membership.",
             "Privilege"),
    RuleInfo("possible_port_scan", "Possible port scan",
             "One source touching many distinct destination ports quickly.",
             55, 0.70, "T1046", "Network Service Discovery",
             "Block or monitor the source and confirm exposed services are intentional.", "Network"),
    RuleInfo("high_packet_rate", "High packet rate",
             "An unusually large number of packets from one source in a rolling window.",
             50, 0.60, "T1498", "Network Denial of Service",
             "Check for flooding or scanning; apply rate limits or upstream filtering.", "Network"),
    RuleInfo("traffic_spike", "Statistical traffic spike",
             "A minute whose event count is far above the dataset's mean (z-score).",
             40, 0.50, "T1498", "Network Denial of Service",
             "Inspect the busiest source and event types in that minute.", "Statistical"),
    RuleInfo("dns_tunnelling", "Possible DNS tunnelling",
             "Many unusually long or high-entropy DNS query names from one host.",
             65, 0.60, "T1071.004", "Application Layer Protocol: DNS",
             "Inspect the queried domain, check the host for malware and restrict DNS egress.",
             "Network"),
    RuleInfo("suspicious_http_path", "Sensitive HTTP path requested",
             "Requests for admin panels, configuration/secret files or path traversal.",
             45, 0.60, "T1595.003", "Active Scanning: Wordlist Scanning",
             "Confirm these paths are not exposed; block repeat offenders.", "Web"),
    RuleInfo("sql_injection", "SQL injection attempt",
             "SQL injection signatures in a web request.",
             70, 0.75, "T1190", "Exploit Public-Facing Application",
             "Review the application's input handling and confirm queries are parameterised.", "Web"),
    RuleInfo("cross_site_scripting", "Cross-site scripting attempt",
             "Script or event-handler payloads in a web request.",
             55, 0.65, "T1190", "Exploit Public-Facing Application",
             "Check output encoding and Content-Security-Policy for the affected page.", "Web"),
    RuleInfo("command_injection", "Command injection attempt",
             "Shell metacharacters followed by system commands in a web request.",
             75, 0.75, "T1059", "Command and Scripting Interpreter",
             "Check whether the parameter reaches a shell; block the source and review the host.", "Web"),
    RuleInfo("log4shell_exploit", "Log4Shell (JNDI) exploit attempt",
             "A ${jndi:...} lookup string, as used against vulnerable Log4j versions.",
             85, 0.85, "T1190", "Exploit Public-Facing Application",
             "Confirm Log4j is patched, and look for outbound LDAP/RMI/DNS connections.", "Web"),
    RuleInfo("scanner_user_agent", "Known scanner / attack tool",
             "A request whose User-Agent names a well-known scanning or attack tool.",
             45, 0.90, "T1595.002", "Active Scanning: Vulnerability Scanning",
             "Block the source unless this is an authorised assessment.", "Web"),
    RuleInfo("http_error_burst", "Burst of HTTP client errors",
             "Many 4xx responses to one source in a short time (directory brute forcing).",
             50, 0.65, "T1595.003", "Active Scanning: Wordlist Scanning",
             "Rate-limit or block the source; check for exposed paths it did find.", "Web"),
    RuleInfo("blocklisted_ip", "Traffic involving a blocklisted IP",
             "A source or destination address that is on your supplied blocklist.",
             80, 0.90, None, None,
             "Investigate the host's activity and block the address at the perimeter.", "Intelligence"),
    RuleInfo("ml_anomalous_source", "Anomalous source (machine learning)",
             "An IsolationForest model flags this source's behaviour as unusual versus its peers.",
             40, 0.50, None, None,
             "Review the source's activity; treat as a lead, not as evidence.", "Statistical"),
)}


# -------------------------------------------------------------------- helpers
def sliding_window(records: list[tuple], window: timedelta) -> Iterator[tuple[datetime, deque]]:
    """Yield ``(time, recent)`` for each record in time order.

    ``recent`` holds every record in the inclusive rolling window and is the
    live deque (not a copy): copy what you need before advancing the iterator.
    """
    recent: deque = deque()
    for record in sorted(records, key=lambda item: item[0]):
        recent.append(record)
        cutoff = record[0] - window
        while recent[0][0] < cutoff:
            recent.popleft()
        yield record[0], recent


def distinct_window(records: list[tuple], window: timedelta,
                    key: Callable[[tuple], Any]) -> Iterator[tuple[datetime, deque, Counter]]:
    """Like :func:`sliding_window` but also tracks counts of ``key(record)``."""
    recent: deque = deque()
    counts: Counter = Counter()
    for record in sorted(records, key=lambda item: item[0]):
        recent.append(record)
        counts[key(record)] += 1
        cutoff = record[0] - window
        while recent[0][0] < cutoff:
            old = key(recent.popleft())
            counts[old] -= 1
            if not counts[old]:
                del counts[old]
        yield record[0], recent, counts


def build_alert(rule: str, source_ip: str | None, timestamp: datetime | str | None,
                description: str, event_indices: list[int], title: str | None = None,
                **extra: Any) -> Alert:
    info = RULES[rule]
    if title is None:
        title = f"{info.title} from {source_ip}" if source_ip else info.title
    return {
        "rule": rule, "title": title, "src_ip": source_ip,
        "timestamp": to_text(timestamp) if isinstance(timestamp, datetime) else timestamp,
        "description": description, "event_indices": sorted(set(event_indices)), **extra,
    }


def _minutes(value: int) -> timedelta:
    return timedelta(minutes=value)


def _decode(text: str) -> str:
    """URL-decode twice (defeats double encoding), turn '+' into a space, lower-case."""
    if "%" in text:
        text = unquote(unquote(text))
    if "+" in text:
        text = text.replace("+", " ")
    return text.lower()


def _http_target(event: Event) -> str:
    """The request target (path and query) of an HTTP-like event, or ''."""
    fields = fields_of(event)
    uri = str(fields.get("http_uri") or "")
    if not uri:
        match = HTTP_METHOD_RE.search(str(event.get("raw", "")))
        uri = match.group(2) if match else ""
    return uri


def _is_http(event: Event) -> bool:
    return event_kind(event) == "http_request" or bool(_http_target(event))


# --------------------------------------------------------------- authentication
def detect_failed_logins(events: list[Event], cfg: Config) -> list[Alert]:
    grouped: dict[str, list[tuple[datetime, int]]] = defaultdict(list)
    for index, event in enumerate(events):
        stamp, ip = event_time(event), event.get("src_ip")
        if stamp and ip and is_failed_login(event):
            grouped[ip].append((stamp, index))
    alerts = []
    for ip, records in grouped.items():
        for stamp, recent in sliding_window(records, _minutes(cfg.window)):
            if len(recent) >= cfg.threshold:
                indices = [i for _, i in recent]
                users = sorted({u for i in indices if (u := event_user(events[i]))})
                alerts.append(build_alert(
                    "repeated_failed_logins", ip, stamp,
                    f"{len(indices)} failed logins from {ip} within {cfg.window} minute(s) "
                    f"({len(records)} failures in total).",
                    indices, total_failed_attempts=len(records), usernames=users[:10]))
                break
    return alerts


def detect_password_spraying(events: list[Event], cfg: Config) -> list[Alert]:
    grouped: dict[str, list[tuple[datetime, str, int]]] = defaultdict(list)
    for index, event in enumerate(events):
        stamp, ip, user = event_time(event), event.get("src_ip"), event_user(event)
        if not (stamp and ip and user):
            continue
        if is_failed_login(event) or event_kind(event) == "invalid_user":
            grouped[ip].append((stamp, user.lower(), index))
    alerts = []
    for ip, records in grouped.items():
        for stamp, recent, counts in distinct_window(records, _minutes(cfg.spray_window),
                                                     key=lambda r: r[1]):
            if len(counts) >= cfg.spray_users:
                alerts.append(build_alert(
                    "password_spraying", ip, stamp,
                    f"{ip} tried {len(counts)} different usernames within "
                    f"{cfg.spray_window} minute(s).",
                    [r[2] for r in recent], usernames=sorted(counts)[:20]))
                break
    return alerts


def detect_compromise_sequence(events: list[Event], cfg: Config) -> list[Alert]:
    """Failures from an IP followed by a success from the same IP."""
    grouped: dict[str, list[tuple[datetime, bool, int]]] = defaultdict(list)
    for index, event in enumerate(events):
        stamp, ip = event_time(event), event.get("src_ip")
        if not (stamp and ip):
            continue
        if is_failed_login(event):
            grouped[ip].append((stamp, False, index))
        elif is_login_success(event):
            grouped[ip].append((stamp, True, index))
    alerts = []
    window = _minutes(cfg.compromise_window)
    for ip, items in grouped.items():
        failures: deque[tuple[datetime, int]] = deque()
        for stamp, success, index in sorted(items, key=lambda item: item[0]):
            while failures and stamp - failures[0][0] > window:
                failures.popleft()
            if not success:
                failures.append((stamp, index))
            elif len(failures) >= cfg.compromise_failures:
                indices = [i for _, i in failures] + [index]
                user = event_user(events[index])
                who = f" for account '{user}'" if user else ""
                alerts.append(build_alert(
                    "login_success_after_failures", ip, stamp,
                    f"Login succeeded{who} from {ip} after {len(failures)} failed attempts "
                    f"within {cfg.compromise_window} minute(s).", indices, account=user))
                failures.clear()
    return alerts


def detect_off_hours_logins(events: list[Event], cfg: Config) -> list[Alert]:
    if cfg.work_start is None or cfg.work_end is None:
        return []
    start, end = cfg.work_start, cfg.work_end
    alerts = []
    for index, event in enumerate(events):
        stamp = event_time(event)
        if not (stamp and is_login_success(event)):
            continue
        hour = stamp.hour
        inside = (start <= hour < end) if start < end else (hour >= start or hour < end)
        if not inside:
            user, ip = event_user(event), event.get("src_ip")
            alerts.append(build_alert(
                "off_hours_login", ip, stamp,
                f"Successful login{f' for {user}' if user else ''} at {stamp:%H:%M} UTC, outside "
                f"{start:02d}:00-{end:02d}:00 UTC.", [index], account=user))
    return alerts


PRIV_STRONG_RE = re.compile(
    r"is not in the sudoers file|user NOT in sudoers|"
    r"add '\S+' to (?:shadow )?group '(?:sudo|wheel|admin|root)'|"
    r"added to (?:the )?group ['\"]?(?:sudo|wheel|admin)|"
    r"usermod\b.*-\w*G\s*\S*(?:sudo|wheel)|new group: name=(?:sudo|wheel)",
    re.IGNORECASE)
PRIV_WEAK_RE = re.compile(
    r"sudo:.*(?:authentication failure|incorrect password attempt)|"
    r"\bsu\b\S*:.*(?:FAILED SU|authentication failure)|FAILED su for",
    re.IGNORECASE)


def detect_privilege_escalation(events: list[Event], cfg: Config) -> list[Alert]:
    alerts: list[Alert] = []
    weak: dict[str, list[tuple[datetime, int]]] = defaultdict(list)
    for index, event in enumerate(events):
        kind = event_kind(event)
        if kind in NON_AUTH_KINDS:
            continue
        raw, stamp = str(event.get("raw", "")), event_time(event)
        user = event_user(event)
        if kind == "group_membership_change" or PRIV_STRONG_RE.search(raw):
            alerts.append(build_alert(
                "privilege_escalation", event.get("src_ip"), stamp,
                "Privileged-group change or sudoers violation: " + " ".join(raw.split())[:140],
                [index], title="Privilege change or sudoers violation", account=user))
        elif stamp and PRIV_WEAK_RE.search(raw):
            weak[user or event.get("src_ip") or "local"].append((stamp, index))
    for who, records in weak.items():
        for stamp, recent in sliding_window(records, _minutes(cfg.priv_window)):
            if len(recent) >= cfg.priv_threshold:
                alerts.append(build_alert(
                    "privilege_escalation", None, stamp,
                    f"{len(recent)} failed sudo/su attempts for '{who}' within "
                    f"{cfg.priv_window} minute(s).", [i for _, i in recent],
                    title=f"Repeated sudo/su failures ({who})", account=who))
                break
    return alerts


# -------------------------------------------------------------------- network
def detect_port_scans(events: list[Event], cfg: Config) -> list[Alert]:
    grouped: dict[str, list[tuple[datetime, int, int]]] = defaultdict(list)
    for index, event in enumerate(events):
        stamp, ip = event_time(event), event.get("src_ip")
        port = as_port(fields_of(event).get("dst_port"))
        if stamp and ip and port and is_packet_event(event):
            grouped[ip].append((stamp, port, index))
    alerts = []
    for ip, records in grouped.items():
        for stamp, recent, counts in distinct_window(records, _minutes(cfg.port_window),
                                                     key=lambda r: r[1]):
            if len(counts) >= cfg.port_threshold:
                ports = sorted(counts)
                alerts.append(build_alert(
                    "possible_port_scan", ip, stamp,
                    f"{ip} contacted {len(ports)} distinct destination ports within "
                    f"{cfg.port_window} minute(s).", [r[2] for r in recent],
                    destination_ports=ports[:50]))
                break
    return alerts


def detect_high_packet_rate(events: list[Event], cfg: Config) -> list[Alert]:
    grouped: dict[str, list[tuple[datetime, int]]] = defaultdict(list)
    for index, event in enumerate(events):
        stamp, ip = event_time(event), event.get("src_ip")
        if stamp and ip and is_packet_event(event):
            grouped[ip].append((stamp, index))
    alerts = []
    for ip, records in grouped.items():
        for stamp, recent in sliding_window(records, _minutes(cfg.rate_window)):
            if len(recent) >= cfg.rate_threshold:
                alerts.append(build_alert(
                    "high_packet_rate", ip, stamp,
                    f"{len(recent)} packets within {cfg.rate_window} minute(s).",
                    [i for _, i in recent]))
                break
    return alerts


def detect_traffic_spikes(events: list[Event], cfg: Config) -> list[Alert]:
    """Z-score of events per minute across the whole dataset."""
    members: dict[datetime, list[int]] = defaultdict(list)
    for index, event in enumerate(events):
        stamp = event_time(event)
        if stamp:
            members[stamp.replace(second=0, microsecond=0)].append(index)
    if len(members) < 2:
        return []
    first, last = min(members), max(members)
    span = int((last - first).total_seconds() // 60) + 1
    if span < cfg.zscore_min_buckets or span > 100_000:
        return []
    counts = [len(members.get(first + timedelta(minutes=k), ())) for k in range(span)]
    mean, deviation = statistics.fmean(counts), statistics.pstdev(counts)
    if deviation == 0:
        return []
    spikes = []
    for k, count in enumerate(counts):
        if count >= cfg.zscore_min_events:
            z = (count - mean) / deviation
            if z >= cfg.zscore_threshold:
                spikes.append((z, first + timedelta(minutes=k), count))
    alerts = []
    for z, minute, count in sorted(spikes, reverse=True)[:5]:
        indices = members[minute]
        top_ip, top_count = None, 0
        ips = Counter(events[i].get("src_ip") for i in indices if events[i].get("src_ip"))
        if ips:
            top_ip, top_count = ips.most_common(1)[0]
        dominant = top_ip if top_ip and top_count / count >= 0.5 else None
        alerts.append(build_alert(
            "traffic_spike", dominant, minute,
            f"{count} events in one minute versus a mean of {mean:.1f} per minute "
            f"(z-score {z:.1f}).", indices[:500], title=f"Traffic spike at {minute:%H:%M} UTC",
            z_score=round(z, 2)))
    return alerts


def suspicious_dns_name(name: str) -> bool:
    name = name.strip(".").lower()
    if not name:
        return False
    longest = max(name.split("."), key=len)
    if len(name) >= 100 or len(longest) >= 45:
        return True
    return len(longest) >= 24 and shannon_entropy(longest) >= 3.5


def detect_dns_tunnelling(events: list[Event], cfg: Config) -> list[Alert]:
    grouped: dict[str, list[tuple[datetime, int, str]]] = defaultdict(list)
    for index, event in enumerate(events):
        stamp, ip = event_time(event), event.get("src_ip")
        name = str(fields_of(event).get("dns_query") or "")
        if stamp and ip and name and suspicious_dns_name(name):
            grouped[ip].append((stamp, index, name))
    alerts = []
    for ip, records in grouped.items():
        for stamp, recent in sliding_window(records, _minutes(cfg.dns_window)):
            if len(recent) >= cfg.dns_threshold:
                names = [r[2] for r in recent]
                alerts.append(build_alert(
                    "dns_tunnelling", ip, stamp,
                    f"{len(recent)} unusually long or random-looking DNS names from {ip} "
                    f"within {cfg.dns_window} minute(s).", [r[1] for r in recent],
                    examples=names[:3]))
                break
    return alerts


# ------------------------------------------------------------------------ web
SUSPICIOUS_PATHS = (
    "/wp-admin", "/wp-login", "/wp-config.php", "/.env", "/.git", "/.aws", "/.ssh",
    "/.htaccess", "/.htpasswd", "/phpmyadmin", "/phpinfo.php", "/cgi-bin", "/xmlrpc.php",
    "/admin", "/server-status", "/actuator", "/manager/html", "/shell.php", "/backup.sql",
    "/web.config", "/config.php", "/id_rsa", "/boaform", "/vendor/phpunit",
)
TRAVERSAL_MARKERS = ("../", "..\\", "/etc/passwd", "/etc/shadow", "/proc/self",
                     "/windows/win.ini", "boot.ini")


SUSPICIOUS_PATH_RE = re.compile(
    "^(?:" + "|".join(re.escape(p) for p in sorted(SUSPICIOUS_PATHS, key=len, reverse=True))
    + ")(?=[/.?]|$)")


def _path_hits(uri: str) -> list[str]:
    decoded = _decode(uri)
    hits = [marker for marker in TRAVERSAL_MARKERS if marker in decoded]
    path = decoded.split("?", 1)[0].split("#", 1)[0]
    if "//" in path:
        path = re.sub(r"/{2,}", "/", path)
    match = SUSPICIOUS_PATH_RE.match(path)
    if match:
        hits.append(match.group(0))
    return hits


def detect_suspicious_http(events: list[Event], cfg: Config | None = None) -> list[Alert]:
    alerts = []
    for index, event in enumerate(events):
        uri = _http_target(event)
        if not uri and event_kind(event) != "http_request":
            continue
        hits = _path_hits(uri or str(event.get("raw", "")))
        if hits:
            alerts.append(build_alert(
                "suspicious_http_path", event.get("src_ip"), event.get("timestamp"),
                "Matched indicators: " + ", ".join(hits), [index], indicators=hits))
    return alerts


WEB_SIGNATURES: dict[str, re.Pattern[str]] = {
    "sql_injection": re.compile(
        r"union(?:\s|/\*.*?\*/)+(?:all\s+)?select|information_schema|"
        r"['\"]\s*(?:or|and)\s+['\"]?\w+['\"]?\s*=\s*['\"]?\w+|\b(?:or|and)\s+\d+\s*=\s*\d+|"
        r"sleep\s*\(\s*\d+|benchmark\s*\(|waitfor\s+delay|;\s*drop\s+table|xp_cmdshell|"
        r"extractvalue\s*\(|load_file\s*\(", re.I),
    "cross_site_scripting": re.compile(
        r"<\s*script|javascript\s*:|\bon(?:error|load|mouseover|focus)\s*=|<\s*img[^>]+src|"
        r"<\s*svg[^>]*on\w+\s*=|document\.cookie", re.I),
    "command_injection": re.compile(
        r"[;|&`]\s*(?:cat|ls|id|whoami|uname|wget|curl|nc|ncat|bash|sh|powershell|ping)\b|"
        r"\$\([^)]*\)|/bin/(?:ba)?sh|cmd\.exe|\|\|\s*\w+", re.I),
    "log4shell_exploit": re.compile(r"\$\{\s*(?:jndi|lower|upper|env)\s*:", re.I),
}


# One cheap pass that every signature trigger must pass; benign requests stop here.
WEB_GATE_RE = re.compile(
    r"[<>'\"`$]|\|\||union|select|sleep|benchmark|waitfor|drop|information_schema|load_file|"
    r"extractvalue|xp_cmd|javascript|\bon\w+\s*=|document\.|/bin/|cmd\.exe|\b(?:or|and)\s+\d|"
    r"[;|&]\s*(?:cat|ls|id|whoami|uname|wget|curl|nc|ncat|bash|sh|powershell|ping)\b", re.I)


def _signature_hits(text: str, only: tuple[str, ...] | None = None) -> list[tuple[str, str]]:
    return [(rule, match.group(0)) for rule, pattern in WEB_SIGNATURES.items()
            if (only is None or rule in only) and (match := pattern.search(text))]


def detect_web_attacks(events: list[Event], cfg: Config | None = None) -> list[Alert]:
    alerts = []
    for index, event in enumerate(events):
        if not _is_http(event):
            continue
        fields = fields_of(event)
        agent = str(fields.get("user_agent") or "")
        if fields.get("log_format") == "apache_combined":
            # The raw line only repeats the URI and User-Agent, so scan those directly.
            hits = []
            target = _decode(_http_target(event))
            if WEB_GATE_RE.search(target):
                hits = _signature_hits(target)
            if "${" in agent:
                hits += [h for h in _signature_hits(_decode(agent), ("log4shell_exploit",))
                         if h[0] not in {r for r, _ in hits}]
        else:
            text = _decode(" ".join((_http_target(event), str(event.get("raw", "")), agent)))
            hits = _signature_hits(text) if WEB_GATE_RE.search(text) else []
        for rule, matched in hits:
            alerts.append(build_alert(
                rule, event.get("src_ip"), event.get("timestamp"),
                f"Signature match: {matched[:60]!r}", [index], indicators=[matched[:60]]))
    return alerts


SCANNER_UA_RE = re.compile(
    r"sqlmap|nikto|nmap scripting engine|masscan|acunetix|nessus|openvas|dirbuster|gobuster|"
    r"wfuzz|ffuf|hydra|zgrab|nuclei|burpsuite|burp suite|wpscan|metasploit|havij|w3af",
    re.I)


def detect_scanner_agents(events: list[Event], cfg: Config | None = None) -> list[Alert]:
    alerts = []
    for index, event in enumerate(events):
        agent = str(fields_of(event).get("user_agent") or "")
        if not agent:
            if event_kind(event) != "http_request":
                continue
            agent = str(event.get("raw", ""))
        match = SCANNER_UA_RE.search(agent)
        if match:
            tool = match.group(0).lower()
            alerts.append(build_alert(
                "scanner_user_agent", event.get("src_ip"), event.get("timestamp"),
                f"User-Agent identifies the tool '{tool}'.", [index], tools=[tool]))
    return alerts


def detect_http_error_bursts(events: list[Event], cfg: Config) -> list[Alert]:
    grouped: dict[str, list[tuple[datetime, int]]] = defaultdict(list)
    for index, event in enumerate(events):
        stamp, ip, status = event_time(event), event.get("src_ip"), event_status(event)
        if stamp and ip and status is not None and 400 <= status < 500:
            grouped[ip].append((stamp, index))
    alerts = []
    for ip, records in grouped.items():
        for stamp, recent in sliding_window(records, _minutes(cfg.error_window)):
            if len(recent) >= cfg.error_threshold:
                alerts.append(build_alert(
                    "http_error_burst", ip, stamp,
                    f"{len(recent)} HTTP 4xx responses to {ip} within {cfg.error_window} "
                    "minute(s) - possible directory brute forcing.", [i for _, i in recent]))
                break
    return alerts


# --------------------------------------------------------------- intelligence
def detect_blocklisted(events: list[Event], cfg: Config) -> list[Alert]:
    if not cfg.blocklist:
        return []
    networks = parse_networks(cfg.blocklist)
    cache: dict[str, bool] = {}

    def listed(ip: str | None) -> bool:
        if not ip:
            return False
        if ip not in cache:
            address = ipaddress.ip_address(ip)
            cache[ip] = any(address in net for net in networks if net.version == address.version)
        return cache[ip]

    alerts = []
    for index, event in enumerate(events):
        for role in ("src_ip", "dst_ip"):
            ip = event.get(role)
            if listed(ip):
                alerts.append(build_alert(
                    "blocklisted_ip", ip, event.get("timestamp"),
                    f"{'Source' if role == 'src_ip' else 'Destination'} address {ip} is on the "
                    "supplied blocklist.", [index], matched_ip=ip, role=role))
                break
    return alerts


# -------------------------------------------------------------------- registry
DETECTORS: list[tuple[str, Callable[[list[Event], Config], list[Alert]]]] = [
    ("failed_logins", detect_failed_logins),
    ("password_spraying", detect_password_spraying),
    ("compromise_sequence", detect_compromise_sequence),
    ("off_hours_logins", detect_off_hours_logins),
    ("privilege_escalation", detect_privilege_escalation),
    ("port_scans", detect_port_scans),
    ("high_packet_rate", detect_high_packet_rate),
    ("traffic_spikes", detect_traffic_spikes),
    ("dns_tunnelling", detect_dns_tunnelling),
    ("suspicious_http", detect_suspicious_http),
    ("web_attacks", detect_web_attacks),
    ("scanner_agents", detect_scanner_agents),
    ("http_error_bursts", detect_http_error_bursts),
    ("blocklisted", detect_blocklisted),
]


def run_detections(events: list[Event], cfg: Config | None = None,
                   errors: list[dict[str, Any]] | None = None) -> list[Alert]:
    """Run every enabled detector. A crashing detector is reported, not fatal."""
    cfg = cfg or Config()
    alerts: list[Alert] = []
    for name, detector in DETECTORS:
        try:
            alerts.extend(detector(events, cfg))
        except Exception as exc:  # noqa: BLE001 - one bad rule must not stop the run
            if errors is not None:
                errors.append({"detector": name, "error": f"{type(exc).__name__}: {exc}"})
    if cfg.ml:
        from .anomaly import detect_ml_anomalies
        try:
            alerts.extend(detect_ml_anomalies(events, cfg, errors))
        except Exception as exc:  # noqa: BLE001
            if errors is not None:
                errors.append({"detector": "ml", "error": f"{type(exc).__name__}: {exc}"})
    disabled = set(cfg.disabled_rules)
    return [alert for alert in alerts if alert["rule"] not in disabled]
