"""Readers that turn text logs, CSV/JSON/JSONL and PCAP files into events."""
from __future__ import annotations

import csv
import json
import re
import shutil
import subprocess
from datetime import datetime, timedelta, timezone
from functools import lru_cache
from pathlib import Path
from typing import Any, Iterable

from .config import Config
from .events import (
    CAPTURE_EXTENSIONS, DST_IP_NAMES, RAW_NAMES, SRC_IP_NAMES, TIME_NAMES, TYPE_NAMES,
    make_event,
)
from .utils import first_value, valid_ip

STRUCTURED_EXTENSIONS = {".csv", ".json", ".jsonl", ".ndjson"}
SUPPORTED_EXTENSIONS = STRUCTURED_EXTENSIONS | set(CAPTURE_EXTENSIONS) | {".log", ".txt"}

Events = list[dict[str, Any]]
Errors = list[dict[str, Any]]

TIMESTAMP_RE = re.compile(
    r"\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?"
)
SYSLOG_RE = re.compile(
    r"^(?:<\d+>)?(?P<mon>Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\s+"
    r"(?P<day>\d{1,2})\s+(?P<time>\d{2}:\d{2}:\d{2})"
)
COMBINED_RE = re.compile(
    r'^(?P<ip>\S+) \S+ (?P<user>\S+) \[(?P<ts>[^\]]+)\] '
    r'"(?P<method>[A-Z]+) (?P<uri>\S+)(?: HTTP/[\d.]+)?" (?P<status>\d{3}) (?P<size>\S+)'
    r'(?: "(?P<referrer>[^"]*)" "(?P<agent>[^"]*)")?'
)
IPV4_RE = re.compile(r"(?<![\w.:])(?:\d{1,3}\.){3}\d{1,3}(?![\w:])|(?<![\w.:])(?:\d{1,3}\.){3}\d{1,3}(?=\.\s|\.$)")
IPV6_RE = re.compile(r"(?<![\w:])(?:[0-9a-fA-F]{1,4}:){2,7}[0-9a-fA-F]{0,4}(?![\w:])|(?<![\w:])::(?:[0-9a-fA-F]{1,4}:?)*(?![\w:])")
FROM_RE = re.compile(r"\b(?:from|rhost=)\s*(?P<ip>(?:\d{1,3}\.){3}\d{1,3}|[0-9a-fA-F:]{3,})", re.I)
SRC_RE = re.compile(r"\bSRC=(?P<ip>\S+)")
DST_RE = re.compile(r"\bDST=(?P<ip>\S+)")
_MONTHS = {m: i for i, m in enumerate(
    ("jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec"), 1)}


@lru_cache(maxsize=65_536)
def parse_clf_time(text: str) -> datetime | None:
    """Parse ``10/Nov/2026:09:00:00 +0000`` without relying on the locale."""
    match = re.fullmatch(
        r"(\d{1,2})/([A-Za-z]{3})/(\d{4}):(\d{2}):(\d{2}):(\d{2})(?: ([+-])(\d{2})(\d{2}))?",
        text.strip())
    if not match or match.group(2).lower() not in _MONTHS:
        return None
    day, mon, year, hh, mm, ss, sign, oh, om = match.groups()
    try:
        moment = datetime(int(year), _MONTHS[mon.lower()], int(day), int(hh), int(mm), int(ss),
                          tzinfo=timezone.utc)
    except ValueError:
        return None
    if sign:
        offset = timedelta(hours=int(oh), minutes=int(om))
        moment -= offset if sign == "+" else -offset
    return moment


def parse_syslog_time(month: str, day: str, clock: str, year: int | None = None,
                      now: datetime | None = None) -> datetime | None:
    """Syslog lines carry no year: assume *year*, or the current year (rolling back
    a year when that would put the event in the future). Times are read as UTC."""
    now = now or datetime.now(timezone.utc)
    use_year = year or now.year
    try:
        hour, minute, second = (int(part) for part in clock.split(":"))
        moment = datetime(use_year, _MONTHS[month.lower()], int(day), hour, minute, second,
                          tzinfo=timezone.utc)
        if year is None and moment > now + timedelta(days=1):
            moment = moment.replace(year=moment.year - 1)
    except (ValueError, KeyError):
        return None
    return moment


def extract_ips(line: str) -> list[str]:
    seen: dict[str, None] = {}
    for pattern in (IPV4_RE, IPV6_RE):
        for match in pattern.finditer(line):
            ip = valid_ip(match.group(0).rstrip("."))
            if ip:
                seen.setdefault(ip, None)
    ordered = sorted(seen, key=lambda ip: line.find(ip) if ip in line else len(line))
    return ordered


def parse_line(line: str, number: int, source: str, year: int | None = None) -> dict[str, Any]:
    """Convert one text log line into an event."""
    fields: dict[str, Any] = {"line_number": number}
    combined = COMBINED_RE.match(line)
    if combined:
        fields.update({
            "http_method": combined["method"], "http_uri": combined["uri"],
            "http_status": combined["status"], "log_format": "apache_combined",
        })
        if combined["agent"] not in (None, "", "-"):
            fields["user_agent"] = combined["agent"]
        if combined["user"] not in ("-", ""):
            fields["user"] = combined["user"]
        return make_event(parse_clf_time(combined["ts"]), combined["ip"], None,
                          "http_request", line, fields, source, text_enrich=False)

    stamp = TIMESTAMP_RE.search(line)
    timestamp: Any = stamp.group(0) if stamp else None
    if not stamp:
        syslog = SYSLOG_RE.match(line)
        if syslog:
            timestamp = parse_syslog_time(syslog["mon"], syslog["day"], syslog["time"], year)

    addresses = extract_ips(line)
    src_match, dst_match, from_match = SRC_RE.search(line), DST_RE.search(line), FROM_RE.search(line)
    src = None
    if src_match and valid_ip(src_match["ip"]):
        src = valid_ip(src_match["ip"])
    elif from_match and valid_ip(from_match["ip"]):
        src = valid_ip(from_match["ip"])
    elif addresses:
        src = addresses[0]
    dst = None
    if dst_match and valid_ip(dst_match["ip"]):
        dst = valid_ip(dst_match["ip"])
    else:
        dst = next((ip for ip in addresses if ip != src), None)
    return make_event(timestamp, src, dst, None, line, fields, source)


def parse_lines(lines: Iterable[str], source: str, year: int | None = None) -> Events:
    events: Events = []
    for number, line in enumerate(lines, start=1):
        line = line.rstrip("\r\n")
        if line.strip():
            events.append(parse_line(line, number, source, year))
    return events


def parse_text(path: Path, year: int | None = None) -> tuple[Events, Errors]:
    """Plain log files, read line by line so large files are not loaded at once."""
    try:
        with Path(path).open("r", encoding="utf-8", errors="replace") as handle:
            return parse_lines(handle, str(path), year), []
    except OSError as exc:
        return [], [{"file": str(path), "error": str(exc)}]


# --------------------------------------------------------------- structured
def flatten(row: dict[str, Any], _prefix: str = "", _depth: int = 0) -> dict[str, Any]:
    """Lower-cased view of a nested record: ``a.b.c`` and its last segment ``c``."""
    flat: dict[str, Any] = {}
    for key, value in row.items():
        name = f"{_prefix}{key}".lower().strip()
        if isinstance(value, dict) and _depth < 4:
            for sub_key, sub_value in flatten(value, f"{name}.", _depth + 1).items():
                flat[sub_key] = sub_value
                flat.setdefault(sub_key.rsplit(".", 1)[-1], sub_value)
        else:
            flat[name] = value
    return flat


def row_to_event(row: dict[str, Any], source: str) -> dict[str, Any]:
    """Convert one CSV/JSON record into an event."""
    flat = flatten(row)
    raw = first_value(flat, RAW_NAMES)
    if raw is None or isinstance(raw, (dict, list)):
        raw = json.dumps(row, ensure_ascii=False, default=str)
    return make_event(
        first_value(flat, TIME_NAMES), first_value(flat, SRC_IP_NAMES),
        first_value(flat, DST_IP_NAMES), first_value(flat, TYPE_NAMES),
        raw, row, source, lookup=flat,
    )


def parse_structured(path: Path) -> tuple[Events, Errors]:
    """CSV, JSON or JSON-lines: each record becomes one event."""
    errors: Errors = []
    records: list[Any] = []
    try:
        if Path(path).suffix.lower() == ".csv":
            with Path(path).open("r", encoding="utf-8-sig", errors="replace", newline="") as handle:
                reader = csv.DictReader(handle)
                if not reader.fieldnames:
                    return [], [{"file": str(path), "error": "CSV is missing a header row"}]
                records = list(reader)
        else:
            content = Path(path).read_text(encoding="utf-8", errors="replace")
            try:
                decoded = json.loads(content)
                records = decoded if isinstance(decoded, list) else [decoded]
            except json.JSONDecodeError:
                for number, line in enumerate(content.splitlines(), start=1):
                    if not line.strip():
                        continue
                    try:
                        records.append(json.loads(line))
                    except json.JSONDecodeError as exc:
                        errors.append({"file": str(path), "line": number, "error": str(exc)})
    except OSError as exc:
        return [], [{"file": str(path), "error": str(exc)}]

    events: Events = []
    for index, row in enumerate(records, start=1):
        if not isinstance(row, dict):
            errors.append({"file": str(path), "record": index,
                           "error": "Record must be a JSON object or CSV row"})
            continue
        events.append(row_to_event(row, str(path)))
    return events, errors


# --------------------------------------------------------------------- pcap
PCAP_FIELDS = [
    "frame.time_epoch", "ip.src", "ipv6.src", "ip.dst", "ipv6.dst", "tcp.srcport",
    "udp.srcport", "tcp.dstport", "udp.dstport", "tcp.flags", "frame.protocols",
    "frame.len", "dns.qry.name", "http.request.method", "http.host",
    "http.request.uri", "http.user_agent",
]


def parse_pcap(path: Path, packet_limit: int = 0, timeout: int = 180) -> tuple[Events, Errors]:
    """Extract packet metadata with TShark; payloads are not exported."""
    tshark = shutil.which("tshark")
    if not tshark:
        return [], [{"file": str(path), "error": "TShark is not installed or not available on PATH"}]
    command = [tshark, "-n", "-r", str(path), "-T", "fields"]
    for name in PCAP_FIELDS:
        command.extend(["-e", name])
    command.extend(["-E", "separator=\t", "-E", "quote=n", "-E", "occurrence=f"])
    if packet_limit:
        command.extend(["-c", str(packet_limit)])
    try:
        result = subprocess.run(command, capture_output=True, text=True, timeout=timeout, check=False)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return [], [{"file": str(path), "error": str(exc)}]
    if result.returncode:
        return [], [{"file": str(path), "error": result.stderr.strip() or "TShark exited unsuccessfully"}]
    return packets_to_events(result.stdout.splitlines(), str(path)), []


def packets_to_events(lines: Iterable[str], source: str) -> Events:
    """Convert TShark tab-separated field output into events (also used by tests)."""
    events: Events = []
    for number, line in enumerate(lines, start=1):
        values = line.split("\t")
        row = dict(zip(PCAP_FIELDS, values + [""] * (len(PCAP_FIELDS) - len(values))))
        method, uri, dns = row["http.request.method"], row["http.request.uri"], row["dns.qry.name"]
        protocols = row["frame.protocols"].lower()
        if method:
            kind, raw = "http_request", f"{method} {row['http.host']}{uri}"
        elif dns:
            kind, raw = "dns_query", f"DNS query {dns}"
        elif "tcp" in protocols:
            kind, raw = "tcp_packet", f"Packet protocols={row['frame.protocols']}"
        elif "udp" in protocols:
            kind, raw = "udp_packet", f"Packet protocols={row['frame.protocols']}"
        else:
            kind, raw = "packet", f"Packet protocols={row['frame.protocols']}"
        details = {
            "packet_number": number,
            "src_port": row["tcp.srcport"] or row["udp.srcport"],
            "dst_port": row["tcp.dstport"] or row["udp.dstport"],
            "tcp_flags": row["tcp.flags"], "protocols": row["frame.protocols"],
            "packet_length": row["frame.len"], "dns_query": dns,
            "http_method": method, "http_host": row["http.host"], "http_uri": uri,
            "user_agent": row["http.user_agent"],
        }
        events.append(make_event(
            row["frame.time_epoch"], row["ip.src"] or row["ipv6.src"],
            row["ip.dst"] or row["ipv6.dst"], kind, raw, details, source,
        ))
    return events


def parse_input(path: Path, cfg: Config | None = None) -> tuple[Events, Errors]:
    """Choose the right reader from the file extension."""
    cfg = cfg or Config()
    extension = Path(path).suffix.lower()
    if extension in CAPTURE_EXTENSIONS:
        return parse_pcap(path, cfg.packet_limit, cfg.pcap_timeout)
    if extension in STRUCTURED_EXTENSIONS:
        return parse_structured(path)
    return parse_text(path, cfg.syslog_year)
