"""Shared test helpers."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path

from logsentry.events import make_event

ROOT = Path(__file__).resolve().parents[1]
SAMPLES = ROOT / "samples"
T0 = datetime(2026, 11, 10, 9, 0, 0, tzinfo=timezone.utc)


def at(seconds: float = 0, base: datetime = T0) -> str:
    return (base + timedelta(seconds=seconds)).isoformat().replace("+00:00", "Z")


def ev(seconds, ip, kind=None, raw="", source="test.log", dst=None, **fields):
    return make_event(at(seconds), ip, dst, kind, raw, fields, source)
