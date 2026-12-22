"""Terminal user interface: banner, tables, severity badges and charts.

Pure standard library. Colours follow the ``NO_COLOR`` / ``FORCE_COLOR``
conventions, are disabled when output is piped, and box-drawing falls back to
ASCII on terminals that are not UTF-8.
"""
from __future__ import annotations

import os
import re
import shutil
import sys
from typing import Any, Sequence, TextIO

from . import __version__
from .pipeline import AnalysisResult
from .rules import RULES
from .scoring import SEVERITY_ORDER

ANSI_RE = re.compile(r"\x1b\[[0-9;]*m")
STYLES = {
    "bold": "1", "dim": "2", "red": "31", "green": "32", "yellow": "33", "blue": "34",
    "magenta": "35", "cyan": "36", "white": "97", "grey": "90",
    "b_red": "91", "b_green": "92", "b_yellow": "93", "b_cyan": "96",
    "bg_red": "41", "bg_yellow": "43", "bg_cyan": "46", "bg_blue": "44",
}
SEVERITY_STYLE = {
    "critical": ("bold", "white", "bg_red"),
    "high": ("bold", "b_red"),
    "medium": ("bold", "b_yellow"),
    "low": ("bold", "b_cyan"),
}
BOX_UNICODE = dict(h="─", v="│", tl="┌", tr="┐", bl="└", br="┘", lt="├", rt="┤", tt="┬", bt="┴", x="┼")
BOX_ASCII = dict(h="-", v="|", tl="+", tr="+", bl="+", br="+", lt="+", rt="+", tt="+", bt="+", x="+")


def visible_len(text: str) -> int:
    return len(ANSI_RE.sub("", text))


def auto_color(stream: TextIO) -> bool:
    if "NO_COLOR" in os.environ:
        return False
    if os.environ.get("FORCE_COLOR"):
        return True
    return bool(getattr(stream, "isatty", lambda: False)()) and os.environ.get("TERM") != "dumb"


class Terminal:
    def __init__(self, color: bool | None = None, stream: TextIO | None = None,
                 unicode_ok: bool | None = None, width: int | None = None):
        self.stream = stream or sys.stdout
        self.color = auto_color(self.stream) if color is None else color
        encoding = (getattr(self.stream, "encoding", None) or "").lower()
        self.unicode = ("utf" in encoding) if unicode_ok is None else unicode_ok
        self.width = width or min(max(shutil.get_terminal_size((100, 24)).columns, 72), 140)
        self.box = BOX_UNICODE if self.unicode else BOX_ASCII

    # ---------------------------------------------------------------- basics
    def paint(self, text: str, *styles: str) -> str:
        if not self.color or not styles:
            return text
        codes = ";".join(STYLES[s] for s in styles)
        return f"\x1b[{codes}m{text}\x1b[0m"

    def out(self, text: str = "") -> None:
        print(text, file=self.stream)

    def clip(self, text: str, limit: int) -> str:
        """Shorten *text* to *limit* characters, ending in ``...`` on non-UTF-8 terminals."""
        flat = " ".join(str(text).split())
        if len(flat) <= limit:
            return flat
        ellipsis = "…" if self.unicode else "..."
        return (flat[:max(limit - len(ellipsis), 0)] + ellipsis)[:max(limit, 0)]

    def sym(self, name: str) -> str:
        table = {"ok": ("✔", "OK"), "bad": ("✖", "X"), "dot": ("●", "*"), "warn": ("▲", "!"),
                 "arrow": ("➜", ">"), "block": ("█", "#"), "light": ("░", ".")}
        return table[name][0 if self.unicode else 1]

    def badge(self, severity: str) -> str:
        return self.paint(f" {severity.upper():<8}", *SEVERITY_STYLE[severity])

    def pad(self, text: str, width: int, align: str = "left") -> str:
        gap = max(width - visible_len(text), 0)
        return " " * gap + text if align == "right" else text + " " * gap

    # -------------------------------------------------------------- sections
    def banner(self) -> None:
        shield = ["  ▄▀▀▀▄  ", "  █ ◆ █  ", "  ▀▄▄▄▀  "] if self.unicode else ["  /^^^\\  ", "  | + |  ", "  \\___/  "]
        name = "L O G S E N T R Y"
        lines = [
            self.paint(shield[0], "b_cyan") + self.paint(name, "bold", "white") + "  " + self.paint(f"v{__version__}", "grey"),
            self.paint(shield[1], "b_cyan") + "Automated log & network-capture threat triage",
            self.paint(shield[2], "b_cyan") + self.paint("Offline · transparent rules · MITRE ATT&CK-mapped", "grey")
            if self.unicode else self.paint(shield[2], "b_cyan") + self.paint("Offline - transparent rules - MITRE ATT&CK-mapped", "grey"),
        ]
        self.out()
        for line in lines:
            self.out(line)
        self.out()

    def section(self, title: str) -> None:
        rule = self.box["h"] * max(self.width - len(title) - 4, 4)
        self.out()
        self.out(self.paint(f"{self.box['h']}{self.box['h']} ", "grey") + self.paint(title, "bold", "b_cyan")
                 + self.paint(f" {rule}", "grey"))

    def info(self, message: str) -> None:
        self.out(f"{self.paint(self.sym('arrow'), 'b_cyan')} {message}")

    def warn(self, message: str) -> None:
        self.out(f"{self.paint(self.sym('warn'), 'b_yellow')} {self.paint(message, 'b_yellow')}")

    def table(self, headers: Sequence[str], rows: Sequence[Sequence[Any]], widths: Sequence[int],
              aligns: Sequence[str] | None = None) -> None:
        """Render a box table. A cell is ``text`` or ``(text, *styles)``; ``text`` is clipped."""
        b, aligns = self.box, aligns or ["left"] * len(headers)

        def line(left: str, mid: str, right: str) -> str:
            return self.paint(left + mid.join(b["h"] * (w + 2) for w in widths) + right, "grey")

        def render(cells: Sequence[Any], header: bool = False) -> str:
            parts = []
            for cell, width, align in zip(cells, widths, aligns):
                text, styles = (cell, ()) if isinstance(cell, str) else (cell[0], tuple(cell[1:]))
                text = self.clip(text, width) if visible_len(text) > width else text
                if header:
                    styles = ("bold", "grey")
                parts.append(" " + self.pad(self.paint(text, *styles), width, align) + " ")
            sep = self.paint(b["v"], "grey")
            return sep + sep.join(parts) + sep

        self.out(line(b["tl"], b["tt"], b["tr"]))
        self.out(render(headers, header=True))
        self.out(line(b["lt"], b["x"], b["rt"]))
        for row in rows:
            self.out(render(row))
        self.out(line(b["bl"], b["bt"], b["br"]))

    def bar_chart(self, items: Sequence[tuple[str, int, tuple[str, ...]]], width: int = 32) -> None:
        peak = max((n for _, n, _ in items), default=0) or 1
        for label, count, styles in items:
            filled = round(width * count / peak) if count else 0
            bar = self.paint(self.sym("block") * filled, *styles) + self.paint(self.sym("light") * (width - filled), "grey")
            self.out(f"  {self.pad(label, 9)} {bar} {self.paint(str(count), 'bold')}")


# --------------------------------------------------------------------- report
def print_scan(term: Terminal, result: AnalysisResult) -> None:
    term.section("Scan")
    name_width = min(max((len(stat.path) for stat in result.files), default=20), term.width - 42)
    for stat in result.files:
        icon = term.paint(term.sym("ok"), "b_green") if stat.ok else term.paint(term.sym("bad"), "b_red")
        detail = f"{stat.events:>8,} events" + (f"  {stat.errors} problem(s)" if stat.errors else "")
        term.out(f"  {icon} {term.pad(term.clip(stat.path, name_width), name_width)}  "
                 f"{term.paint(detail, 'grey')}  {term.paint(f'{stat.seconds:.2f}s', 'grey')}")


def print_overview(term: Terminal, result: AnalysisResult) -> None:
    term.section("Overview")
    counts = result.severity_counts
    urgent = counts["critical"] + counts["high"]
    verdict = (term.paint(f"{urgent} urgent alert(s) need attention", "bold", "b_red") if urgent
               else term.paint("No critical or high alerts", "bold", "b_green"))
    term.out(f"  Events {term.paint(f'{len(result.events):,}', 'bold')}   "
             f"Alerts {term.paint(str(len(result.alerts)), 'bold')}   "
             f"Parse problems {term.paint(str(len(result.errors)), 'bold')}   "
             f"Speed {term.paint(f'{result.throughput:,.0f} ev/s', 'bold')}")
    term.out(f"  {verdict}")
    term.out()
    term.bar_chart([(name.upper(), counts[name], SEVERITY_STYLE[name])
                    for name in sorted(SEVERITY_ORDER, key=SEVERITY_ORDER.get, reverse=True)])


def print_alerts(term: Terminal, result: AnalysisResult, limit: int = 20, verbose: bool = False) -> None:
    term.section(f"Alerts ({len(result.alerts)})")
    if not result.alerts:
        term.out(f"  {term.paint(term.sym('ok'), 'b_green')} No alerts were generated by the configured rules.")
        return
    shown = result.alerts[:limit]
    rule_width = max(min(28, term.width - 35 - 16), 12)      # shrink the RULE column on narrow screens
    base_widths = [7, 5, 8, rule_width, 15]
    spare = term.width - (sum(base_widths) + 3 * 6 + 1)   # room left for a DETAILS column
    show_details = spare >= 16
    headers = ["ID", "SCORE", "SEVERITY", "RULE", "SOURCE"] + (["DETAILS"] if show_details else [])
    widths = base_widths + ([spare] if show_details else [])
    rows = []
    for alert in shown:
        row = [alert["id"], (str(alert["score"]), "bold"),
               (alert["severity"].upper(), *SEVERITY_STYLE[alert["severity"]]),
               alert["rule"], alert.get("src_ip") or "-"]
        if show_details:
            row.append((alert["description"], "grey"))
        rows.append(row)
    term.table(headers, rows, widths, ["left", "right", "left", "left", "left", "left"][:len(headers)])
    if len(result.alerts) > limit:
        term.out(term.paint(f"  ... {len(result.alerts) - limit} more alert(s); see the report files "
                            "or raise --top.", "grey"))
    if verbose:
        for alert in shown:
            print_alert_card(term, alert)


def print_alert_card(term: Terminal, alert: dict[str, Any]) -> None:
    term.out()
    score = f"score {alert['score']}"
    room = term.width - (2 + 9 + 1 + len(alert["id"]) + 1 + 2 + len(score))
    term.out(f"  {term.badge(alert['severity'])} {term.paint(alert['id'], 'bold')} "
             f"{term.paint(term.clip(alert['title'], max(room, 12)), 'bold', 'white')}  {term.paint(score, 'grey')}")
    wrap = term.width - 6
    term.out(f"     {term.clip(alert['description'], wrap)}")
    if alert.get("mitre"):
        term.out(f"     {term.paint('ATT&CK', 'grey')} {alert['mitre']['id']} {alert['mitre']['name']}")
    seen = f"{alert.get('first_seen') or '-'} to {alert.get('last_seen') or '-'}"
    term.out(f"     {term.paint('Seen  ', 'grey')} {seen}  ({len(alert['event_indices'])} event(s))")
    term.out(f"     {term.paint('Next  ', 'grey')} {term.clip(alert['recommendation'], wrap - 8)}")
    for line in alert.get("evidence", [])[:2]:
        term.out(f"     {term.paint(term.sym('dot'), 'grey')} {term.paint(term.clip(line, wrap - 4), 'dim')}")


def print_sources(term: Terminal, result: AnalysisResult) -> None:
    top = result.top_sources(5)
    if not top:
        return
    term.section("Top suspicious sources")
    rows = [[ip["ip"], (str(ip["max_score"]), "bold"), str(ip["alerts"]), ", ".join(ip["rules"])]
            for ip in top]
    term.table(["SOURCE", "MAX", "ALERTS", "RULES"], rows,
               [15, 5, 6, max(term.width - 45, 16)], ["left", "right", "right", "left"])


def print_types(term: Terminal, result: AnalysisResult) -> None:
    types = result.event_type_counts()
    if not types:
        return
    term.section("Event types")
    line = ""
    for name, count in list(types.items())[:12]:
        piece = f"{name} {term.paint(f'{count:,}', 'bold')}"
        if line and visible_len(line) + visible_len(piece) + 3 > term.width - 2:
            term.out("  " + line)
            line = ""
        line = f"{line}   {piece}" if line else piece
    if line:
        term.out("  " + line)


def print_problems(term: Terminal, result: AnalysisResult) -> None:
    if not result.errors:
        return
    term.section(f"Problems ({len(result.errors)})")
    for error in result.errors[:8]:
        where = error.get("file") or error.get("detector") or "-"
        term.out(f"  {term.paint(term.sym('warn'), 'b_yellow')} {term.clip(str(where), 40)}: "
                 f"{term.clip(str(error.get('error')), term.width - 50)}")
    if len(result.errors) > 8:
        term.out(term.paint(f"  ... {len(result.errors) - 8} more in the parse-errors report", "grey"))


def print_footer(term: Terminal, result: AnalysisResult) -> None:
    if result.outputs:
        term.section("Reports")
        for path in result.outputs:
            term.out(f"  {term.paint(term.sym('arrow'), 'b_cyan')} {path}")
    term.out()
    term.out(term.paint("  Alerts are leads for investigation, not proof of malicious activity.", "grey"))


def print_full_report(term: Terminal, result: AnalysisResult, top: int = 20, verbose: bool = False,
                      banner: bool = True) -> None:
    if banner:
        term.banner()
    print_scan(term, result)
    print_overview(term, result)
    print_alerts(term, result, top, verbose)
    print_sources(term, result)
    print_types(term, result)
    print_problems(term, result)
    print_footer(term, result)


def print_rules(term: Terminal) -> None:
    term.section(f"Detection rules ({len(RULES)})")
    if term.width >= 100:
        rows = [[name, info.category, f"{info.base_score}", info.mitre_id or "-", info.summary]
                for name, info in RULES.items()]
        term.table(["RULE", "CATEGORY", "BASE", "ATT&CK", "WHAT IT LOOKS FOR"], rows,
                   [28, 14, 4, 9, max(term.width - 72, 20)])
    else:
        rows = [[name, info.mitre_id or "-", info.summary] for name, info in RULES.items()]
        term.table(["RULE", "ATT&CK", "WHAT IT LOOKS FOR"], rows, [28, 9, max(term.width - 47, 12)])
