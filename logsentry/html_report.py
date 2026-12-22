"""Self-contained HTML dashboard (no external resources, all text escaped)."""
from __future__ import annotations

from collections import Counter
from datetime import datetime, timedelta, timezone
from html import escape
from pathlib import Path
from typing import Any

from . import __version__
from .pipeline import AnalysisResult
from .rules import RULES
from .scoring import SEVERITY_ORDER
from .utils import to_datetime

CSS = """
:root{--bg:#f6f7f9;--card:#fff;--text:#1b2430;--muted:#5d6b7a;--line:#dfe3e8;--accent:#1f6feb;
--critical:#b4232a;--high:#d9480f;--medium:#b7791f;--low:#2b7a9b}
@media (prefers-color-scheme:dark){:root{--bg:#0e1117;--card:#161b22;--text:#e6edf3;--muted:#8b98a7;
--line:#2a3340;--accent:#58a6ff;--critical:#ff6b6b;--high:#ff9f5a;--medium:#e3b341;--low:#56b6d6}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--text);
font:15px/1.5 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif}
main{max-width:1100px;margin:0 auto;padding:24px 16px 48px}
h1{margin:0;font-size:26px;letter-spacing:.5px}h2{font-size:17px;margin:32px 0 10px}
.sub{color:var(--muted);margin:4px 0 0}.grid{display:grid;gap:12px;
grid-template-columns:repeat(auto-fit,minmax(150px,1fr));margin-top:20px}
.card{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:14px 16px}
.kpi b{display:block;font-size:26px}.kpi span{color:var(--muted);font-size:13px}
.bar{display:flex;align-items:center;gap:10px;margin:6px 0}.bar label{width:80px;font-size:13px;
text-transform:uppercase;color:var(--muted)}.bar i{display:block;height:14px;border-radius:7px;min-width:3px}
.badge{display:inline-block;padding:1px 9px;border-radius:99px;font-size:12px;font-weight:700;color:#fff}
.critical{background:var(--critical)}.high{background:var(--high)}.medium{background:var(--medium)}
.low{background:var(--low)}table{width:100%;border-collapse:collapse;background:var(--card);
border:1px solid var(--line);border-radius:10px;overflow:hidden}th,td{padding:8px 10px;text-align:left;
border-bottom:1px solid var(--line);vertical-align:top;font-size:14px}th{color:var(--muted);font-size:12px;
text-transform:uppercase}.scroll{overflow-x:auto}code,pre{font-family:ui-monospace,Menlo,Consolas,monospace;
font-size:12.5px}pre{white-space:pre-wrap;word-break:break-all;background:var(--bg);border:1px solid var(--line);
border-radius:6px;padding:8px;margin:6px 0}details summary{cursor:pointer;color:var(--accent)}
footer{margin-top:36px;color:var(--muted);font-size:13px}svg text{fill:var(--muted);font-size:10px}
"""
COLOURS = {"critical": "var(--critical)", "high": "var(--high)",
           "medium": "var(--medium)", "low": "var(--low)"}


def _timeline(alerts: list[dict[str, Any]]) -> str:
    stamps = [to_datetime(a.get("first_seen")) for a in alerts]
    stamps = [s for s in stamps if s]
    if len(stamps) < 1:
        return "<p class='sub'>No timestamped alerts to chart.</p>"
    span = max(stamps) - min(stamps)
    if span <= timedelta(hours=3):
        step, label = timedelta(minutes=1), "%H:%M"
    elif span <= timedelta(days=3):
        step, label = timedelta(hours=1), "%d %H:00"
    else:
        step, label = timedelta(days=1), "%m-%d"
    origin = min(stamps).replace(second=0, microsecond=0)
    if step >= timedelta(hours=1):
        origin = origin.replace(minute=0)
    if step >= timedelta(days=1):
        origin = origin.replace(hour=0)
    buckets: Counter = Counter(int((s - origin) / step) for s in stamps)
    count = min(max(buckets) + 1, 120)
    peak = max(buckets.values())
    width, height, pad = 1000, 150, 24
    slot = (width - 2 * pad) / count
    bars = []
    for k in range(count):
        n = buckets.get(k, 0)
        h = (height - 2 * pad) * n / peak
        x = pad + k * slot
        bars.append(f"<rect x='{x:.1f}' y='{height - pad - h:.1f}' width='{max(slot - 2, 2):.1f}' "
                    f"height='{h:.1f}' rx='2' fill='var(--accent)'><title>{n} alert(s) at "
                    f"{escape((origin + k * step).strftime(label))}</title></rect>")
    axis = (f"<text x='{pad}' y='{height - 6}'>{escape(origin.strftime(label))}</text>"
            f"<text x='{width - pad}' y='{height - 6}' text-anchor='end'>"
            f"{escape((origin + (count - 1) * step).strftime(label))} UTC</text>")
    return (f"<svg viewBox='0 0 {width} {height}' role='img' aria-label='Alerts over time' "
            f"width='100%'>{''.join(bars)}{axis}</svg>")


def render_html(result: AnalysisResult, events: list[dict[str, Any]] | None = None,
                alerts: list[dict[str, Any]] | None = None) -> str:
    events = result.events if events is None else events
    alerts = result.alerts if alerts is None else alerts
    counts = Counter(a["severity"] for a in alerts)
    peak = max(counts.values(), default=1)
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")

    bars = "".join(
        f"<div class='bar'><label>{name}</label><i style='width:{max(counts[name] / peak * 60, 0.5) if counts[name] else 0.5}%;"
        f"background:{COLOURS[name]}'></i><b>{counts[name]}</b></div>"
        for name in sorted(SEVERITY_ORDER, key=SEVERITY_ORDER.get, reverse=True))

    sources: dict[str, dict[str, Any]] = {}
    for alert in alerts:
        if alert.get("src_ip"):
            entry = sources.setdefault(alert["src_ip"], {"n": 0, "score": 0})
            entry["n"] += 1
            entry["score"] = max(entry["score"], alert["score"])
    top = sorted(sources.items(), key=lambda kv: (-kv[1]["score"], -kv[1]["n"]))[:8]
    top_rows = "".join(f"<tr><td><code>{escape(ip)}</code></td><td>{v['n']}</td><td>{v['score']}</td></tr>"
                       for ip, v in top) or "<tr><td colspan='3'>None</td></tr>"

    rows = []
    for alert in alerts:
        mitre = (f"{escape(alert['mitre']['id'])} {escape(alert['mitre']['name'])}"
                 if alert.get("mitre") else "-")
        evidence = "".join(f"<pre>{escape(line)}</pre>" for line in alert.get("evidence", []))
        rows.append(
            f"<tr><td>{escape(alert['id'])}</td><td>{alert['score']}</td>"
            f"<td><span class='badge {escape(alert['severity'])}'>{escape(alert['severity'].upper())}</span></td>"
            f"<td><b>{escape(alert['title'])}</b><br>{escape(alert['description'])}"
            f"<details><summary>Details</summary><p><b>ATT&amp;CK:</b> {mitre}<br>"
            f"<b>Seen:</b> {escape(str(alert.get('first_seen') or '-'))} to "
            f"{escape(str(alert.get('last_seen') or '-'))} ({alert.get('occurrences', 1)} occurrence(s), "
            f"{len(alert['event_indices'])} event(s))<br><b>Next step:</b> {escape(alert['recommendation'])}</p>"
            f"{evidence}</details></td><td><code>{escape(str(alert.get('src_ip') or '-'))}</code></td></tr>")
    alert_table = ("<div class='scroll'><table><tr><th>ID</th><th>Score</th><th>Severity</th>"
                   "<th>Finding</th><th>Source</th></tr>" + "".join(rows) + "</table></div>"
                   if rows else "<p class='card'>No alerts were generated by the configured rules.</p>")

    triggered = Counter(a["rule"] for a in alerts)
    rule_rows = "".join(
        f"<tr><td>{escape(info.title)}</td><td>{escape(info.category)}</td>"
        f"<td>{triggered.get(name, 0)}</td></tr>" for name, info in RULES.items())
    errors = ("<div class='scroll'><table><tr><th>Source</th><th>Problem</th></tr>" + "".join(
        f"<tr><td>{escape(str(e.get('file') or e.get('detector') or '-'))}</td>"
        f"<td>{escape(str(e.get('error')))}</td></tr>" for e in result.errors) + "</table></div>"
        if result.errors else "<p class='sub'>No parsing or detector problems.</p>")

    kpis = [("Events", len(events)), ("Alerts", len(alerts)), ("Critical + High",
            counts["critical"] + counts["high"]), ("Parse errors", len(result.errors)),
            ("Events/sec", f"{result.throughput:,.0f}")]
    kpi_html = "".join(f"<div class='card kpi'><b>{escape(str(v))}</b><span>{escape(k)}</span></div>"
                       for k, v in kpis)
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; img-src data:">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>LogSentry report</title><style>{CSS}</style></head><body><main>
<h1>LogSentry report</h1>
<p class="sub">Generated {escape(now)} by LogSentry v{escape(__version__)} &middot; offline triage, not proof of compromise</p>
<div class="grid">{kpi_html}</div>
<h2>Severity</h2><div class="card">{bars}</div>
<h2>Alerts over time</h2><div class="card">{_timeline(alerts)}</div>
<h2>Top sources</h2><div class="scroll"><table><tr><th>Source IP</th><th>Alerts</th><th>Max score</th></tr>{top_rows}</table></div>
<h2>Alerts</h2>{alert_table}
<h2>Rule coverage</h2><div class="scroll"><table><tr><th>Rule</th><th>Category</th><th>Alerts</th></tr>{rule_rows}</table></div>
<h2>Parsing and detector problems</h2>{errors}
<footer>Reports may contain IP addresses and raw log lines. Review and sanitise before sharing. Only analyse data you own or are authorised to inspect.</footer>
</main></body></html>
"""


def write_html(prefix: Path, result: AnalysisResult, events=None, alerts=None) -> Path:
    target = Path(f"{prefix}_report.html")
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(render_html(result, events, alerts), encoding="utf-8")
    return target
