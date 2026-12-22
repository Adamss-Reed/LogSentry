"""Command-line interface."""
from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path
from typing import Any

from . import __version__
from .config import Config, ConfigError, load_config_file, load_network_list, parse_work_hours
from .evaluation import evaluate_labels
from .html_report import write_html
from .notify import build_payload, send_webhook
from .parsers import SUPPORTED_EXTENSIONS, parse_input, parse_lines
from .pipeline import AnalysisResult, FileStat, analyse
from .privacy import anonymise
from .reporting import write_reports
from .rules import RULES
from .scoring import SEVERITY_ORDER, meets_severity
from .ui import Terminal, print_full_report, print_rules

EXIT_OK, EXIT_NO_INPUT, EXIT_FAIL_ON, EXIT_INTERRUPTED = 0, 1, 3, 130
SEVERITIES = sorted(SEVERITY_ORDER, key=SEVERITY_ORDER.get)


def positive_int(value: str) -> int:
    try:
        number = int(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("must be an integer") from exc
    if number < 1:
        raise argparse.ArgumentTypeError("must be greater than zero")
    return number


def positive_float(value: str) -> float:
    try:
        number = float(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("must be a number") from exc
    if number <= 0:
        raise argparse.ArgumentTypeError("must be greater than zero")
    return number


def rule_name(value: str) -> str:
    if value not in RULES:
        raise argparse.ArgumentTypeError(f"unknown rule {value!r}; see --list-rules")
    return value


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="logsentry",
        description="LogSentry: offline security-log and packet-capture triage. Reads text logs, "
                    "CSV, JSON/JSONL, PCAP/PCAPNG; applies transparent detection rules; scores "
                    "and ranks the alerts; writes JSON, CSV, text and HTML reports.",
        epilog="Examples:\n  logsentry samples/ssh_attack.log --year 2026\n"
               "  logsentry /var/log/auth.log /var/log/apache2/access.log -v\n"
               "  logsentry capture.pcap --packet-limit 50000 --fail-on high\n"
               "  cat auth.log | logsentry - --json\n\n"
               "Use only on data you own or are authorised to analyse.",
        formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("inputs", nargs="*", help="files or directories (.log .txt .csv .json .jsonl "
                        ".pcap .pcapng); use '-' to read a log from standard input")
    parser.add_argument("-o", "--output", type=Path, default=Path("reports/logsentry"),
                        help="output file prefix (default: reports/logsentry)")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    parser.add_argument("--list-rules", action="store_true", help="show every detection rule and exit")

    det = parser.add_argument_group("detection thresholds (defaults in brackets)")
    for flag, dest, typ, text in (
        ("--threshold", "threshold", positive_int, "failed logins that trigger an alert [5]"),
        ("--window", "window", positive_int, "failed-login window, minutes [5]"),
        ("--spray-users", "spray_users", positive_int, "distinct usernames for a spraying alert [5]"),
        ("--spray-window", "spray_window", positive_int, "spraying window, minutes [10]"),
        ("--compromise-failures", "compromise_failures", positive_int,
         "failures before a success counts as possible compromise [3]"),
        ("--compromise-window", "compromise_window", positive_int, "sequence window, minutes [10]"),
        ("--port-threshold", "port_threshold", positive_int, "distinct ports for a scan alert [10]"),
        ("--port-window", "port_window", positive_int, "port-scan window, minutes [2]"),
        ("--rate-threshold", "rate_threshold", positive_int, "packets from one source for a rate alert [100]"),
        ("--rate-window", "rate_window", positive_int, "packet-rate window, minutes [1]"),
        ("--error-threshold", "error_threshold", positive_int, "HTTP 4xx responses for a burst alert [20]"),
        ("--error-window", "error_window", positive_int, "HTTP error window, minutes [1]"),
        ("--zscore", "zscore_threshold", positive_float, "z-score for traffic-spike alerts [3.0]"),
        ("--dns-threshold", "dns_threshold", positive_int, "suspicious DNS names for a tunnelling alert [5]"),
        ("--priv-threshold", "priv_threshold", positive_int, "failed sudo/su attempts for an alert [3]"),
    ):
        det.add_argument(flag, dest=dest, type=typ, default=None, metavar="N", help=text)
    det.add_argument("--work-hours", metavar="HH-HH", default=None,
                     help="normal login hours in UTC, e.g. 06-22, or 'off' [06-22]")
    det.add_argument("--blocklist", type=Path, metavar="FILE", help="file of IPs/CIDRs to flag on sight")
    det.add_argument("--critical-assets", type=Path, metavar="FILE",
                     help="file of IPs/CIDRs whose alerts get a higher risk score")
    det.add_argument("--disable", action="append", type=rule_name, metavar="RULE",
                     help="turn a rule off (repeatable; see --list-rules)")
    det.add_argument("--ml", action="store_true", default=None,
                     help="enable the optional IsolationForest detector (needs scikit-learn)")
    det.add_argument("--config", type=Path, metavar="FILE", help="JSON file of settings (CLI flags win)")

    inp = parser.add_argument_group("input")
    inp.add_argument("--packet-limit", type=int, default=None, metavar="N", help="max packets per capture; 0 = no limit")
    inp.add_argument("--pcap-timeout", type=positive_int, default=None, metavar="SEC", help="TShark timeout [180]")
    inp.add_argument("--year", type=int, default=None, help="year for syslog lines, which carry none [current]")
    inp.add_argument("--labels", type=Path, help="labelled CSV for precision/recall evaluation")

    out = parser.add_argument_group("output")
    out.add_argument("--no-color", action="store_true", help="disable colours (also honours NO_COLOR)")
    out.add_argument("--no-banner", action="store_true", help="hide the banner")
    out.add_argument("-q", "--quiet", action="store_true", help="print a single summary line")
    out.add_argument("-v", "--verbose", action="store_true", help="show a detail card for each alert")
    out.add_argument("--top", type=positive_int, default=20, metavar="N", help="alerts to show in the table [20]")
    out.add_argument("--json", action="store_true", help="print results as JSON on stdout (no other output)")
    out.add_argument("--min-severity", choices=SEVERITIES, default=None, help="only report alerts at or above this level")
    out.add_argument("--no-html", action="store_true", help="do not write the HTML dashboard")
    out.add_argument("--no-reports", action="store_true", help="do not write any report files")
    out.add_argument("--anonymise", "--anonymize", action="store_true", dest="anonymise",
                     help="replace IPs and usernames with pseudonyms in report files")
    out.add_argument("--anonymise-salt", metavar="TEXT", help="fixed salt so pseudonyms repeat across runs")
    out.add_argument("--fail-on", choices=SEVERITIES, default=None,
                     help="exit with status 3 if any alert reaches this severity (for CI/scripts)")
    out.add_argument("--webhook", metavar="URL", help="POST a JSON summary of High/Critical alerts to this URL")
    out.add_argument("--webhook-min-severity", choices=SEVERITIES, default="high", help="severity that triggers the webhook [high]")
    return parser


def expand_inputs(names: list[str]) -> list[tuple[str, Path | None, str | None]]:
    """Return ``(display name, path, error)``; directories are searched recursively."""
    expanded: list[tuple[str, Path | None, str | None]] = []
    for name in names:
        if name == "-":
            expanded.append(("-", None, None))
            continue
        path = Path(name)
        if path.is_dir():
            found = sorted(p for p in path.rglob("*") if p.is_file() and p.suffix.lower() in SUPPORTED_EXTENSIONS)
            if not found:
                expanded.append((name, None, "Directory contains no supported log files"))
            expanded.extend((str(p), p, None) for p in found)
        elif path.is_file():
            expanded.append((name, path, None))
        else:
            expanded.append((name, None, "File does not exist or is not a regular file"))
    return expanded


def make_config(args: argparse.Namespace) -> tuple[Config, list[str]]:
    file_values = load_config_file(args.config) if args.config else {}
    names = ("threshold", "window", "spray_users", "spray_window", "compromise_failures",
             "compromise_window", "port_threshold", "port_window", "rate_threshold", "rate_window",
             "error_threshold", "error_window", "zscore_threshold", "dns_threshold", "priv_threshold",
             "packet_limit", "pcap_timeout", "ml")
    cli_values: dict[str, Any] = {n: getattr(args, n) for n in names}
    cli_values["syslog_year"] = args.year
    warnings: list[str] = []
    if args.work_hours is not None:
        cli_values["work_start"], cli_values["work_end"] = parse_work_hours(args.work_hours)
        # "off" yields (None, None); make it override the default explicitly
        cfg_pre = Config.build(file_values, {k: v for k, v in cli_values.items() if v is not None})
        if cli_values["work_start"] is None:
            cfg_pre.work_start = cfg_pre.work_end = None
    else:
        cfg_pre = Config.build(file_values, {k: v for k, v in cli_values.items() if v is not None})
    for attr, path in (("blocklist", args.blocklist), ("critical_assets", args.critical_assets)):
        if path:
            items, notes = load_network_list(path)
            getattr(cfg_pre, attr).extend(i for i in items if i not in getattr(cfg_pre, attr))
            warnings.extend(notes)
    if args.disable:
        cfg_pre.disabled_rules.extend(r for r in args.disable if r not in cfg_pre.disabled_rules)
    for rule in cfg_pre.disabled_rules:
        if rule not in RULES:
            raise ConfigError(f"unknown rule in disabled_rules: {rule!r}")
    return cfg_pre.validate(), warnings


def collect(args: argparse.Namespace, cfg: Config) -> AnalysisResult:
    result = AnalysisResult(cfg=cfg)
    started = time.perf_counter()
    for display, path, problem in expand_inputs(args.inputs):
        if problem:
            result.errors.append({"file": display, "error": problem})
            result.files.append(FileStat(display, 0, 1, 0.0, False))
            continue
        t0 = time.perf_counter()
        if path is None:  # standard input
            events, errors = parse_lines(sys.stdin, "<stdin>", cfg.syslog_year), []
        else:
            events, errors = parse_input(path, cfg)
        result.events.extend(events)
        result.errors.extend(errors)
        result.files.append(FileStat(display, len(events), len(errors), time.perf_counter() - t0, not errors or bool(events)))
    result.parse_seconds = time.perf_counter() - started
    return result


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    term = Terminal(color=False if args.no_color or args.json else None)

    if args.list_rules:
        print_rules(term)
        return EXIT_OK
    if not args.inputs and args.labels is None:
        parser.error("provide at least one input file or directory, or use --labels labelled.csv")
    if args.packet_limit is not None and args.packet_limit < 0:
        parser.error("--packet-limit cannot be negative")
    try:
        cfg, warnings = make_config(args)
    except ConfigError as exc:
        parser.error(str(exc))

    try:
        quiet_ui = args.json or args.quiet
        if not quiet_ui and not args.no_banner:
            term.banner()
        for note in warnings:
            if not args.json:
                term.warn(note)
        result = collect(args, cfg)

        t0 = time.perf_counter()
        result.alerts = analyse(result.events, cfg, result.errors)
        if args.min_severity:
            result.alerts = [a for a in result.alerts if meets_severity(a, args.min_severity)]
        result.detect_seconds = time.perf_counter() - t0
        if args.labels:
            result.evaluation = evaluate_labels(args.labels, cfg)

        if not args.no_reports:
            events, alerts = result.events, result.alerts
            if args.anonymise:
                events, alerts = anonymise(events, alerts, args.anonymise_salt)
            prefix = args.output
            result.outputs = write_reports(prefix, result, events, alerts)
            if not args.no_html:
                result.outputs.append(write_html(prefix, result, events, alerts))

        if args.webhook:
            payload = build_payload(result.alerts, args.webhook_min_severity)
            if payload:
                problem = send_webhook(args.webhook, payload)
                if problem and not args.json:
                    term.warn(problem)

        if args.json:
            counts = result.severity_counts
            print(json.dumps({
                "version": __version__,
                "summary": {"events": len(result.events), "alerts": len(result.alerts),
                            "parse_errors": len(result.errors), "by_severity": counts},
                "alerts": result.alerts, "errors": result.errors,
                "evaluation": result.evaluation,
            }, indent=2, ensure_ascii=False))
        elif args.quiet:
            counts = result.severity_counts
            print(f"{len(result.events)} events, {len(result.alerts)} alerts "
                  f"(critical {counts['critical']}, high {counts['high']}, medium {counts['medium']}, "
                  f"low {counts['low']}), {len(result.errors)} problems")
        else:
            print_full_report(term, result, args.top, args.verbose, banner=False)
    except KeyboardInterrupt:
        print("\nInterrupted.", file=sys.stderr)
        return EXIT_INTERRUPTED

    if not result.events and result.errors and not args.labels:
        return EXIT_NO_INPUT
    if args.fail_on and any(meets_severity(a, args.fail_on) for a in result.alerts):
        return EXIT_FAIL_ON
    return EXIT_OK


if __name__ == "__main__":
    raise SystemExit(main())
