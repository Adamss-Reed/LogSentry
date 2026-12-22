"""Optional webhook notifications for High/Critical alerts."""
from __future__ import annotations

import json
import urllib.error
import urllib.request
from typing import Any

from .scoring import meets_severity


def build_payload(alerts: list[dict[str, Any]], minimum: str = "high", limit: int = 10) -> dict[str, Any] | None:
    selected = [a for a in alerts if meets_severity(a, minimum)]
    if not selected:
        return None
    lines = [f"[{a['severity'].upper()} {a['score']}] {a['title']}" for a in selected[:limit]]
    summary = f"LogSentry: {len(selected)} alert(s) at or above {minimum}"
    return {
        "text": summary + "\n" + "\n".join(lines),   # Slack/Mattermost/Discord-compatible
        "summary": summary,
        "alerts": [{k: a[k] for k in ("id", "rule", "severity", "score", "title", "src_ip", "description")}
                   for a in selected[:limit]],
    }


def send_webhook(url: str, payload: dict[str, Any], timeout: int = 10) -> str | None:
    """POST *payload* as JSON. Returns an error message, or ``None`` on success."""
    if not url.lower().startswith(("http://", "https://")):
        return "webhook URL must start with http:// or https://"
    request = urllib.request.Request(
        url, data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json", "User-Agent": "LogSentry"}, method="POST")
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:  # noqa: S310
            return None if 200 <= response.status < 300 else f"webhook returned HTTP {response.status}"
    except (urllib.error.URLError, OSError, ValueError) as exc:
        return f"webhook failed: {exc}"
