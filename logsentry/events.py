"""The common event schema, field enrichment and event-type inference.

Every record, whatever its origin, becomes a dictionary with seven fields:
``timestamp``, ``src_ip``, ``dst_ip``, ``event_type``, ``raw``, ``fields`` and
``source``. Detection rules work only with this structure.
"""
from __future__ import annotations

import re
from datetime import datetime, timezone
from functools import lru_cache
from typing import Any

from .utils import to_datetime, to_text, valid_ip

FAILED_LOGIN_RE = re.compile(
    r"failed password|authentication failure|login failed|failed login|"
    r"an account failed to log on|login incorrect|bad password|wrong password|"
    r"invalid credentials",
    re.IGNORECASE,
)
SUCCESS_LOGIN_RE = re.compile(
    r"\bAccepted (?:password|publickey|keyboard-interactive(?:/pam)?|gssapi\S*) for\b|"
    r"login successful|successful login|logged in successfully|authentication succeeded",
    re.IGNORECASE,
)
INVALID_USER_RE = re.compile(r"\binvalid user\b", re.IGNORECASE)
HTTP_METHOD_RE = re.compile(r"\b(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s+(/\S*)")
FIREWALL_DENY_RE = re.compile(r"\b(?:DENY|DROP|REJECT|BLOCK(?:ED)?)\b")
FIREWALL_ALLOW_RE = re.compile(r"\b(?:ALLOW|ACCEPT|PASS)\b")
WINDOWS_ID_RE = re.compile(r"\bevent\s*_?\s*id\W{0,3}(\d{4})\b", re.IGNORECASE)
BIND_QUERY_RE = re.compile(r"\bquery:\s+(?P<name>\S+)\s+IN\b")
DNS_TEXT_RE = re.compile(r"\bDNS query\s+(?P<name>\S+)", re.IGNORECASE)
DST_PORT_RE = re.compile(r"\bDPT=(\d{1,5})\b")
SRC_PORT_RE = re.compile(r"\bSPT=(\d{1,5})\b|\bfrom\s+\S+\s+port\s+(\d{1,5})\b")
USER_PATTERNS = (
    re.compile(r"(?:Failed|Accepted) \S+ for (?:invalid user )?(?P<u>\S+) from", re.I),
    re.compile(r"\bInvalid user (?P<u>\S+)", re.I),
    re.compile(r"\bAccount Name:\s+(?P<u>[^\s-]\S*)"),
    re.compile(r"\buser(?:name)?[=:]\s*'?(?P<u>[\w.@\\$-]+)", re.I),
)

WINDOWS_EVENT_TYPES = {
    "4625": "failed_login",
    "4624": "login_success",
    "4740": "account_lockout",
    "4720": "account_created",
    "4728": "group_membership_change",
    "4732": "group_membership_change",
    "4756": "group_membership_change",
}
FAILED_KINDS = {"failed_login", "authentication_failure", "login_failed",
                "login_failure", "logon_failure", "auth_failure"}
SUCCESS_KINDS = {"login_success", "logon_success", "login_successful", "auth_success"}
NON_AUTH_KINDS = {"http_request", "dns_query", "firewall_deny", "firewall_allow", "tcp_packet",
                  "udp_packet", "packet"}
PACKET_KINDS = {"tcp_packet", "udp_packet", "packet", "firewall_deny", "firewall_allow"}
CAPTURE_EXTENSIONS = (".pcap", ".pcapng", ".cap")

# canonical field -> accepted column / key names (lower-case)
FIELD_ALIASES: dict[str, tuple[str, ...]] = {
    "user": ("user", "username", "user_name", "account", "account_name",
             "targetusername", "target_user_name", "usr"),
    "http_uri": ("http_uri", "uri", "url", "request_uri", "cs-uri-stem"),
    "http_method": ("http_method", "method", "cs-method"),
    "http_status": ("http_status", "status", "status_code", "response_code", "sc-status"),
    "user_agent": ("user_agent", "useragent", "http_user_agent", "ua", "cs(user-agent)"),
    "dst_port": ("dst_port", "dest_port", "destination_port", "dport", "dpt", "dstport"),
    "src_port": ("src_port", "source_port", "sport", "spt", "srcport"),
    "event_id": ("event_id", "eventid", "event_code"),
    "dns_query": ("dns_query", "qname", "query_name", "dns.qry.name", "dns_qry_name"),
}
SRC_IP_NAMES = ("src_ip", "source_ip", "src", "client_ip", "ip.src", "ipaddress",
                "source_network_address", "sourceaddress", "remote_ip", "remoteaddr")
DST_IP_NAMES = ("dst_ip", "destination_ip", "dst", "server_ip", "ip.dst")
TIME_NAMES = ("timestamp", "time", "@timestamp", "datetime", "date", "timecreated",
              "systemtime", "utctime")
RAW_NAMES = ("raw", "message", "log", "event", "request")
TYPE_NAMES = ("event_type", "type", "action")


def as_port(value: Any) -> int | None:
    try:
        port = int(str(value).strip())
    except (TypeError, ValueError):
        return None
    return port if 1 <= port <= 65535 else None


def infer_event_type(message: str, fields: dict[str, Any]) -> str:
    """Guess an event type from Windows event IDs or the message text."""
    event_id = str(fields.get("event_id") or "").strip()
    if not event_id:
        match = WINDOWS_ID_RE.search(message)
        event_id = match.group(1) if match else ""
    if event_id in WINDOWS_EVENT_TYPES:
        return WINDOWS_EVENT_TYPES[event_id]
    if FAILED_LOGIN_RE.search(message):
        return "failed_login"
    if SUCCESS_LOGIN_RE.search(message):
        return "login_success"
    if INVALID_USER_RE.search(message):
        return "invalid_user"
    if fields.get("dns_query") or BIND_QUERY_RE.search(message):
        return "dns_query"
    if "SRC=" in message:
        if FIREWALL_DENY_RE.search(message):
            return "firewall_deny"
        if FIREWALL_ALLOW_RE.search(message):
            return "firewall_allow"
    if HTTP_METHOD_RE.search(message):
        return "http_request"
    return "log_event"


def enrich_fields(fields: dict[str, Any] | None, message: str,
                  lookup: dict[str, Any] | None = None) -> dict[str, Any]:
    """Copy *fields* and add canonical keys (user, http_uri, dst_port ...).

    Existing canonical keys are never overwritten. *lookup* is an optional
    flattened, lower-cased view of a structured record used to find aliases.
    """
    out = dict(fields or {})
    if lookup is None:
        lookup = {str(k).lower().strip(): v for k, v in out.items()}
    for canonical, aliases in FIELD_ALIASES.items():
        if out.get(canonical) not in (None, ""):
            continue
        for alias in aliases:
            value = lookup.get(alias)
            if value in (None, "") or isinstance(value, (dict, list)):
                continue
            text = str(value).strip()
            if canonical == "http_status" and not re.fullmatch(r"\d{3}", text):
                continue
            if canonical in {"dst_port", "src_port"} and as_port(text) is None:
                continue
            if canonical == "user" and text in {"-", "?", "N/A"}:
                continue
            out[canonical] = text if canonical != "event_id" else text
            break
    if not out.get("user"):
        for pattern in USER_PATTERNS:
            match = pattern.search(message)
            if match:
                out["user"] = match.group("u").strip("'\"")
                break
    if not out.get("http_uri"):
        match = HTTP_METHOD_RE.search(message)
        if match:
            out.setdefault("http_method", match.group(1))
            out["http_uri"] = match.group(2)
    if not out.get("dst_port"):
        match = DST_PORT_RE.search(message)
        if match and as_port(match.group(1)):
            out["dst_port"] = match.group(1)
    if not out.get("src_port"):
        match = SRC_PORT_RE.search(message)
        port = (match.group(1) or match.group(2)) if match else None
        if port and as_port(port):
            out["src_port"] = port
    if not out.get("dns_query"):
        match = BIND_QUERY_RE.search(message) or DNS_TEXT_RE.search(message)
        if match:
            out["dns_query"] = match.group("name")
    return out


def make_event(timestamp: Any, src: Any, dst: Any, event_type: Any, raw: Any,
               fields: dict[str, Any] | None, source: str,
               lookup: dict[str, Any] | None = None, text_enrich: bool = True) -> dict[str, Any]:
    """Build one event in the common format.

    ``text_enrich=False`` skips the regex pass over the message; parsers whose
    format already yields every canonical field (such as Apache lines) use it.
    """
    message = str(raw or "").strip()
    enriched = enrich_fields(fields, message, lookup) if text_enrich else dict(fields or {})
    kind = str(event_type or "").strip().lower().replace(" ", "_")
    if kind in {"", "unknown", "none"}:
        kind = infer_event_type(message, enriched)
    return {
        "timestamp": to_text(to_datetime(timestamp)),
        "src_ip": valid_ip(src),
        "dst_ip": valid_ip(dst),
        "event_type": kind,
        "raw": message,
        "fields": enriched,
        "source": source,
    }


# ----------------------------------------------------------------- predicates
@lru_cache(maxsize=1_048_576)
def _cached_time(text: str):
    try:
        parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        return to_datetime(text)
    return parsed.replace(tzinfo=timezone.utc) if parsed.tzinfo is None else parsed.astimezone(timezone.utc)


def event_time(event: dict[str, Any]):
    """The event's UTC datetime (cached; timestamps are normalised by make_event)."""
    text = event.get("timestamp")
    return _cached_time(text) if text else None


def fields_of(event: dict[str, Any]) -> dict[str, Any]:
    value = event.get("fields")
    return value if isinstance(value, dict) else {}


def event_kind(event: dict[str, Any]) -> str:
    return str(event.get("event_type", "")).lower()


def event_user(event: dict[str, Any]) -> str | None:
    user = fields_of(event).get("user")
    return str(user) if user not in (None, "") else None


def event_status(event: dict[str, Any]) -> int | None:
    text = str(fields_of(event).get("http_status") or "").strip()
    return int(text) if re.fullmatch(r"\d{3}", text) else None


def is_failed_login(event: dict[str, Any]) -> bool:
    kind = event_kind(event)
    if kind in FAILED_KINDS:
        return True
    if kind in SUCCESS_KINDS or kind == "invalid_user" or kind in NON_AUTH_KINDS:
        return False
    return bool(FAILED_LOGIN_RE.search(str(event.get("raw", ""))))


def is_login_success(event: dict[str, Any]) -> bool:
    return event_kind(event) in SUCCESS_KINDS


def is_capture(event: dict[str, Any]) -> bool:
    return str(event.get("source", "")).lower().endswith(CAPTURE_EXTENSIONS)


def is_packet_event(event: dict[str, Any]) -> bool:
    return event_kind(event) in PACKET_KINDS or is_capture(event)
