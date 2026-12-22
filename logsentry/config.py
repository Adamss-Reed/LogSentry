"""Runtime configuration: defaults, config-file loading and validation."""
from __future__ import annotations

import ipaddress
import json
from dataclasses import dataclass, field, fields
from pathlib import Path
from typing import Any


class ConfigError(ValueError):
    """Raised when a configuration value or file is invalid."""


@dataclass
class Config:
    """All tunable detection thresholds and runtime options."""

    # Rule 1 - repeated failed logins
    threshold: int = 5
    window: int = 5
    # Password spraying / user enumeration
    spray_users: int = 5
    spray_window: int = 10
    # Failed logins followed by a success (possible compromise)
    compromise_failures: int = 3
    compromise_window: int = 10
    # Port scan
    port_threshold: int = 10
    port_window: int = 2
    # Packet rate
    rate_threshold: int = 100
    rate_window: int = 1
    # HTTP error bursts (directory brute forcing)
    error_threshold: int = 20
    error_window: int = 1
    # Statistical traffic spikes
    zscore_threshold: float = 3.0
    zscore_min_events: int = 50
    zscore_min_buckets: int = 10
    # DNS tunnelling
    dns_threshold: int = 5
    dns_window: int = 5
    # Privilege escalation
    priv_threshold: int = 3
    priv_window: int = 10
    # Off-hours logins (UTC hours, half-open range); None disables the rule
    work_start: int | None = 6
    work_end: int | None = 22
    # Input handling
    packet_limit: int = 0
    pcap_timeout: int = 180
    syslog_year: int | None = None
    # Intelligence lists (CIDR or single addresses)
    blocklist: list[str] = field(default_factory=list)
    critical_assets: list[str] = field(default_factory=list)
    disabled_rules: list[str] = field(default_factory=list)
    # Optional machine-learning detector (needs scikit-learn)
    ml: bool = False

    _POSITIVE = (
        "threshold", "window", "spray_users", "spray_window", "compromise_failures",
        "compromise_window", "port_threshold", "port_window", "rate_threshold",
        "rate_window", "error_threshold", "error_window", "zscore_min_events",
        "zscore_min_buckets", "dns_threshold", "dns_window", "priv_threshold",
        "priv_window", "pcap_timeout",
    )

    def validate(self) -> "Config":
        for name in self._POSITIVE:
            if int(getattr(self, name)) < 1:
                raise ConfigError(f"'{name}' must be greater than zero")
        if self.packet_limit < 0:
            raise ConfigError("'packet_limit' cannot be negative")
        if self.zscore_threshold <= 0:
            raise ConfigError("'zscore_threshold' must be greater than zero")
        for hour in (self.work_start, self.work_end):
            if hour is not None and not 0 <= hour <= 24:
                raise ConfigError("work hours must be between 0 and 24")
        for item in (*self.blocklist, *self.critical_assets):
            try:
                ipaddress.ip_network(item, strict=False)
            except ValueError as exc:
                raise ConfigError(f"invalid IP or CIDR range: {item!r}") from exc
        return self

    def update(self, values: dict[str, Any]) -> None:
        """Apply *values* over the current settings, coercing types."""
        known = {f.name: f for f in fields(self) if not f.name.startswith("_")}
        for key, value in values.items():
            if key == "work_hours":
                self.work_start, self.work_end = parse_work_hours(value)
                continue
            if key not in known:
                raise ConfigError(f"unknown configuration key: {key!r}")
            default = getattr(self, key)
            try:
                if isinstance(default, bool):
                    value = bool(value)
                elif isinstance(default, list):
                    if not isinstance(value, (list, tuple)):
                        raise TypeError("expected a list")
                    value = [str(item) for item in value]
                elif key in {"work_start", "work_end", "syslog_year"}:
                    value = None if value is None else int(value)
                elif isinstance(default, float):
                    value = float(value)
                else:
                    value = int(value)
            except (TypeError, ValueError) as exc:
                raise ConfigError(f"invalid value for {key!r}: {value!r}") from exc
            setattr(self, key, value)

    @classmethod
    def build(cls, file_values: dict[str, Any] | None = None,
              cli_values: dict[str, Any] | None = None) -> "Config":
        """Defaults, then config file, then command-line overrides."""
        config = cls()
        config.update(file_values or {})
        config.update({k: v for k, v in (cli_values or {}).items() if v is not None})
        return config.validate()


def parse_work_hours(value: Any) -> tuple[int | None, int | None]:
    """Parse ``"06-22"`` into ``(6, 22)``; ``"off"``/``None`` disables the rule."""
    if value is None or str(value).strip().lower() in {"", "off", "none", "disabled"}:
        return None, None
    try:
        start, end = str(value).split("-", 1)
        start_hour, end_hour = int(start), int(end)
    except ValueError as exc:
        raise ConfigError("work hours must look like 06-22 (UTC) or 'off'") from exc
    if not (0 <= start_hour <= 24 and 0 <= end_hour <= 24) or start_hour == end_hour:
        raise ConfigError("work hours must be between 0 and 24 and not equal")
    return start_hour, end_hour


def load_config_file(path: Path) -> dict[str, Any]:
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
    except OSError as exc:
        raise ConfigError(f"cannot read config file: {exc}") from exc
    except json.JSONDecodeError as exc:
        raise ConfigError(f"config file is not valid JSON: {exc}") from exc
    if not isinstance(data, dict):
        raise ConfigError("config file must contain a JSON object")
    return data


def load_network_list(path: Path) -> tuple[list[str], list[str]]:
    """Read IPs/CIDRs (one per line, ``#`` comments). Returns (items, warnings)."""
    items: list[str] = []
    warnings: list[str] = []
    try:
        lines = Path(path).read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError as exc:
        raise ConfigError(f"cannot read list file: {exc}") from exc
    for number, line in enumerate(lines, start=1):
        entry = line.split("#", 1)[0].strip()
        if not entry:
            continue
        try:
            ipaddress.ip_network(entry, strict=False)
        except ValueError:
            warnings.append(f"{path}:{number}: ignored invalid entry {entry!r}")
            continue
        items.append(entry)
    return items, warnings


def parse_networks(items: list[str]) -> list[ipaddress.IPv4Network | ipaddress.IPv6Network]:
    return [ipaddress.ip_network(item, strict=False) for item in items]
