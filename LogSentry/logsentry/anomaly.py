"""Optional machine-learning detector (IsolationForest over per-IP features).

Requires ``scikit-learn``; install with ``pip install "logsentry[ml]"``. The
detector is skipped, with a note in the parse-error report, when it is missing
or when there are too few source addresses to be meaningful.
"""
from __future__ import annotations

from collections import defaultdict
from typing import Any

from .config import Config
from .events import as_port, event_status, event_time, event_user, fields_of, is_failed_login
from .rules import build_alert

MIN_SOURCES = 20
FEATURES = ("events", "failed_logins", "http_errors", "distinct_ports", "distinct_users", "events_per_minute")


def build_features(events: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    stats: dict[str, dict[str, Any]] = defaultdict(lambda: {
        "indices": [], "failed": 0, "errors": 0, "ports": set(), "users": set(), "times": []})
    for index, event in enumerate(events):
        ip = event.get("src_ip")
        if not ip:
            continue
        entry = stats[ip]
        entry["indices"].append(index)
        entry["failed"] += int(is_failed_login(event))
        status = event_status(event)
        entry["errors"] += int(status is not None and status >= 400)
        port = as_port(fields_of(event).get("dst_port"))
        if port:
            entry["ports"].add(port)
        user = event_user(event)
        if user:
            entry["users"].add(user)
        stamp = event_time(event)
        if stamp:
            entry["times"].append(stamp)
    return stats


def detect_ml_anomalies(events: list[dict[str, Any]], cfg: Config,
                        errors: list[dict[str, Any]] | None = None) -> list[dict[str, Any]]:
    try:
        from sklearn.ensemble import IsolationForest  # type: ignore
    except ImportError:
        if errors is not None:
            errors.append({"detector": "ml", "error": "scikit-learn is not installed; "
                           "run: pip install 'logsentry[ml]'"})
        return []
    stats = build_features(events)
    if len(stats) < MIN_SOURCES:
        if errors is not None:
            errors.append({"detector": "ml", "error": f"skipped: needs at least {MIN_SOURCES} "
                           f"source addresses, found {len(stats)}"})
        return []
    ips = sorted(stats)
    matrix = []
    for ip in ips:
        entry = stats[ip]
        times = sorted(entry["times"])
        minutes = max((times[-1] - times[0]).total_seconds() / 60, 1.0) if times else 1.0
        matrix.append([len(entry["indices"]), entry["failed"], entry["errors"],
                       len(entry["ports"]), len(entry["users"]), len(entry["indices"]) / minutes])
    model = IsolationForest(n_estimators=200, contamination="auto", random_state=42).fit(matrix)
    labels, scores = model.predict(matrix), model.decision_function(matrix)
    flagged = sorted((score, ip) for ip, label, score in zip(ips, labels, scores) if label == -1)[:5]
    alerts = []
    for score, ip in flagged:
        entry = stats[ip]
        stamp = min(entry["times"]) if entry["times"] else None
        alerts.append(build_alert(
            "ml_anomalous_source", ip, stamp,
            f"{ip} behaves unlike its peers (anomaly score {score:.3f}; "
            f"{len(entry['indices'])} events, {entry['failed']} failed logins, "
            f"{len(entry['ports'])} ports).", entry["indices"][:500]))
    return alerts
