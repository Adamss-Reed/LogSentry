"""Glue code: detection -> grouping -> scoring, and the result container."""
from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .config import Config
from .rules import run_detections
from .scoring import SEVERITY_ORDER, finalise, group_alerts


@dataclass
class FileStat:
    path: str
    events: int = 0
    errors: int = 0
    seconds: float = 0.0
    ok: bool = True


@dataclass
class AnalysisResult:
    events: list[dict[str, Any]] = field(default_factory=list)
    alerts: list[dict[str, Any]] = field(default_factory=list)
    errors: list[dict[str, Any]] = field(default_factory=list)
    files: list[FileStat] = field(default_factory=list)
    cfg: Config = field(default_factory=Config)
    parse_seconds: float = 0.0
    detect_seconds: float = 0.0
    evaluation: dict[str, Any] | None = None
    outputs: list[Path] = field(default_factory=list)

    @property
    def severity_counts(self) -> dict[str, int]:
        counts = {name: 0 for name in SEVERITY_ORDER}
        for alert in self.alerts:
            counts[alert["severity"]] += 1
        return counts

    @property
    def throughput(self) -> float:
        total = self.parse_seconds + self.detect_seconds
        return len(self.events) / total if total > 0 else 0.0

    def event_type_counts(self) -> dict[str, int]:
        counts: dict[str, int] = {}
        for event in self.events:
            counts[event["event_type"]] = counts.get(event["event_type"], 0) + 1
        return dict(sorted(counts.items(), key=lambda item: (-item[1], item[0])))

    def top_sources(self, limit: int = 5) -> list[dict[str, Any]]:
        sources: dict[str, dict[str, Any]] = {}
        for alert in self.alerts:
            ip = alert.get("src_ip")
            if not ip:
                continue
            entry = sources.setdefault(ip, {"ip": ip, "alerts": 0, "max_score": 0, "rules": set()})
            entry["alerts"] += 1
            entry["max_score"] = max(entry["max_score"], alert["score"])
            entry["rules"].add(alert["rule"])
        ranked = sorted(sources.values(), key=lambda e: (-e["max_score"], -e["alerts"], e["ip"]))
        for entry in ranked:
            entry["rules"] = sorted(entry["rules"])
        return ranked[:limit]


def analyse(events: list[dict[str, Any]], cfg: Config | None = None,
            errors: list[dict[str, Any]] | None = None) -> list[dict[str, Any]]:
    """Run all detectors, merge duplicates, score and rank the alerts."""
    cfg = cfg or Config()
    raw = run_detections(events, cfg, errors)
    return finalise(group_alerts(raw), events, cfg)
