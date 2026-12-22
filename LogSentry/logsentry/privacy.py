"""Optional anonymisation of IP addresses and usernames in reports."""
from __future__ import annotations

import hashlib
import hmac
import re
import secrets
from typing import Any

from .utils import valid_ip

_IPV4 = re.compile(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w])")
_IPV6 = re.compile(r"(?<![\w:])(?:[0-9a-fA-F]{0,4}:){2,7}[0-9a-fA-F]{0,4}(?![\w:])")


class Anonymiser:
    """Replace IPs and known usernames with stable, salted pseudonyms.

    The same input maps to the same pseudonym within a run (so patterns stay
    visible), but cannot be reversed without the salt. Free-text usernames that
    never appeared in a structured ``user`` field cannot be detected.
    """

    def __init__(self, salt: str | None = None, users: set[str] | None = None):
        self.salt = (salt or secrets.token_hex(8)).encode()
        self._users = sorted((u for u in (users or set()) if len(u) >= 3), key=len, reverse=True)
        self._user_re = (re.compile(r"(?<![\w.-])(" + "|".join(map(re.escape, self._users)) + r")(?![\w.-])")
                         if self._users else None)

    def _tag(self, prefix: str, value: str) -> str:
        digest = hmac.new(self.salt, value.lower().encode(), hashlib.sha256).hexdigest()[:8]
        return f"{prefix}-{digest}"

    def scrub_text(self, text: str) -> str:
        def ip_sub(match: re.Match[str]) -> str:
            ip = valid_ip(match.group(0))
            return self._tag("ip", ip) if ip else match.group(0)

        text = _IPV6.sub(ip_sub, _IPV4.sub(ip_sub, text))
        if self._user_re:
            text = self._user_re.sub(lambda m: self._tag("user", m.group(1)), text)
        return text

    def scrub(self, value: Any) -> Any:
        if isinstance(value, str):
            return self.scrub_text(value)
        if isinstance(value, list):
            return [self.scrub(item) for item in value]
        if isinstance(value, dict):
            return {key: self.scrub(item) for key, item in value.items()}
        return value


def collect_users(events: list[dict[str, Any]]) -> set[str]:
    users = set()
    for event in events:
        fields = event.get("fields")
        user = fields.get("user") if isinstance(fields, dict) else None
        if user:
            users.add(str(user))
    return users


def anonymise(events: list[dict[str, Any]], alerts: list[dict[str, Any]],
              salt: str | None = None) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Return anonymised deep copies of *events* and *alerts*."""
    anon = Anonymiser(salt, collect_users(events))
    return anon.scrub(events), anon.scrub(alerts)
