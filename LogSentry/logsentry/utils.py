"""Small, dependency-free helpers shared by every LogSentry module."""
from __future__ import annotations

import ipaddress
import math
from collections import Counter
from datetime import datetime, timezone
from functools import lru_cache
from typing import Any, Iterable

# Unix timestamps below this value (1 Jan 2000) are not treated as epoch times,
# so compact dates such as "20261110" are not mistaken for seconds since 1970.
_MIN_EPOCH_SECONDS = 946_684_800


def to_datetime(value: Any) -> datetime | None:
    """Return a timezone-aware UTC datetime, or ``None`` when unparseable.

    Accepts ``datetime`` objects, Unix seconds or milliseconds, and ISO-8601
    text (a trailing ``Z`` is understood). Naive values are assumed to be UTC.
    """
    if isinstance(value, datetime):
        if value.tzinfo is None:
            return value.replace(tzinfo=timezone.utc)
        return value.astimezone(timezone.utc)
    if value is None:
        return None
    text = str(value).strip()
    return _parse_time_text(text) if text else None


@lru_cache(maxsize=200_000)
def _parse_time_text(text: str) -> datetime | None:
    try:
        number = float(text)
        if number >= 100_000_000_000:  # milliseconds
            number /= 1000
        if number >= _MIN_EPOCH_SECONDS:
            return datetime.fromtimestamp(number, timezone.utc)
    except (ValueError, OverflowError, OSError):
        pass
    try:
        parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def to_text(value: datetime | None) -> str | None:
    """Format a datetime as ISO-8601 UTC text ending in ``Z``."""
    return value.isoformat().replace("+00:00", "Z") if value else None


def valid_ip(value: Any) -> str | None:
    """Return the canonical form of an IPv4/IPv6 address, else ``None``."""
    if value is None:
        return None
    return _valid_ip_text(str(value))


@lru_cache(maxsize=131_072)
def _valid_ip_text(text: str) -> str | None:
    text = text.strip().strip("[]")
    if not text:
        return None
    try:
        return str(ipaddress.ip_address(text))
    except ValueError:
        return None


def first_value(row: dict[str, Any], names: Iterable[str]) -> Any:
    """Return the first non-empty value in *row* matching any of *names*.

    Keys are compared case-insensitively and ignoring surrounding whitespace.
    """
    normalized = {str(key).lower().strip(): value for key, value in row.items()}
    for name in names:
        value = normalized.get(name)
        if value is not None and str(value).strip() != "":
            return value
    return None


def shannon_entropy(text: str) -> float:
    """Shannon entropy in bits per character (0.0 for an empty string)."""
    if not text:
        return 0.0
    total = len(text)
    return -sum((n / total) * math.log2(n / total) for n in Counter(text).values())


def truncate(text: str, limit: int) -> str:
    """Shorten *text* to at most *limit* characters, adding an ellipsis."""
    text = " ".join(str(text).split())
    return text if len(text) <= limit else text[: max(limit - 1, 0)] + "…"
