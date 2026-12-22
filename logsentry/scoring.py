"""Alert grouping, risk scoring (0-100) and ranking."""
from __future__ import annotations

import ipaddress
import math
from typing import Any

from .config import Config, parse_networks
from .events import event_time
from .rules import RULES
from .utils import to_text, truncate

SEVERITY_ORDER = {"low": 0, "medium": 1, "high": 2, "critical": 3}
SEVERITY_BANDS = (("critical", 80), ("high", 60), ("medium", 30), ("low", 0))
ASSET_MULTIPLIER = 1.15


def severity_for(score: int) -> str:
    for name, minimum in SEVERITY_BANDS:
        if score >= minimum:
            return name
    return "low"


def meets_severity(alert: dict[str, Any], minimum: str) -> bool:
    return SEVERITY_ORDER[alert["severity"]] >= SEVERITY_ORDER[minimum]


def group_alerts(alerts: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Merge alerts with the same rule and source so one noisy host is one alert."""
    merged: dict[tuple[str, str], dict[str, Any]] = {}
    for alert in alerts:
        key = (alert["rule"], alert.get("src_ip") or alert.get("account") or "unknown")
        current = merged.get(key)
        if current is None:
            first = dict(alert)
            first["occurrences"] = 1
            first["first_seen"] = first["last_seen"] = alert.get("timestamp")
            merged[key] = first
            continue
        current["occurrences"] += 1
        current["event_indices"] = sorted(set(current["event_indices"]) | set(alert["event_indices"]))
        stamps = [s for s in (current["first_seen"], alert.get("timestamp")) if s]
        if stamps:
            current["first_seen"] = min(stamps)
        stamps = [s for s in (current["last_seen"], alert.get("timestamp")) if s]
        if stamps:
            current["last_seen"] = max(stamps)
        for name, value in alert.items():
            if isinstance(value, list) and name != "event_indices":
                existing = current.setdefault(name, [])
                existing.extend(item for item in value if item not in existing)
    result = []
    for alert in merged.values():
        if alert["occurrences"] > 1:
            alert["description"] += f" (+{alert['occurrences'] - 1} more similar event(s))"
        if alert.get("indicators"):
            alert["description"] = "Matched indicators: " + ", ".join(alert["indicators"][:8]) \
                if alert["rule"] == "suspicious_http_path" else alert["description"]
        alert["timestamp"] = alert["first_seen"]
        result.append(alert)
    return result


def score_alert(alert: dict[str, Any], asset_hit: bool = False) -> int:
    """Combine behaviour severity, detector confidence, evidence volume and asset value."""
    info = RULES[alert["rule"]]
    evidence = len(alert["event_indices"])
    bonus = min(10, round(4 * math.log10(evidence + 1)))
    score = info.base_score * (0.6 + 0.4 * info.confidence) * (ASSET_MULTIPLIER if asset_hit else 1.0)
    return max(0, min(100, round(score + bonus)))


def finalise(alerts: list[dict[str, Any]], events: list[dict[str, Any]], cfg: Config) -> list[dict[str, Any]]:
    """Score, enrich with MITRE/recommendation/evidence, sort, and assign IDs."""
    assets = parse_networks(cfg.critical_assets)

    def is_asset(ip: str | None) -> bool:
        if not ip or not assets:
            return False
        address = ipaddress.ip_address(ip)
        return any(address in net for net in assets if net.version == address.version)

    for alert in alerts:
        info = RULES[alert["rule"]]
        touched = {alert.get("src_ip")}
        for index in alert["event_indices"][:50]:
            touched.add(events[index].get("dst_ip"))
        alert["asset_hit"] = any(is_asset(ip) for ip in touched)
        alert["score"] = score_alert(alert, alert["asset_hit"])
        alert["severity"] = severity_for(alert["score"])
        alert["confidence"] = info.confidence
        alert["category"] = info.category
        alert["mitre"] = ({"id": info.mitre_id, "name": info.mitre_name}
                          if info.mitre_id else None)
        alert["recommendation"] = info.recommendation
        seen: list[str] = []
        for index in alert["event_indices"]:
            raw = truncate(events[index].get("raw", ""), 240)
            if raw and raw not in seen:
                seen.append(raw)
            if len(seen) == 3:
                break
        alert["evidence"] = seen
        # Report the real span of the evidence, not just when the threshold was crossed.
        stamps = [t for i in alert["event_indices"][:20000] if (t := event_time(events[i]))]
        if stamps:
            alert["first_seen"], alert["last_seen"] = to_text(min(stamps)), to_text(max(stamps))
            alert["timestamp"] = alert["first_seen"]
    alerts.sort(key=lambda a: (-a["score"], a.get("first_seen") or "", a["rule"]))
    for number, alert in enumerate(alerts, start=1):
        alert["id"] = f"LS-{number:04d}"
    return alerts
