"""LogSentry - offline security-log and packet-capture triage."""
from __future__ import annotations

__version__ = "2.0.0"

from .cli import main  # noqa: E402  (imported last to avoid a circular import)

__all__ = ["__version__", "main"]
