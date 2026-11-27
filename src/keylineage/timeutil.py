"""Timestamp helpers.

CloudTrail event times are canonical UTC strings (``YYYY-MM-DDTHH:MM:SSZ``). Because the format is
fixed-width, canonical strings compare in time order, so the rest of the package compares them as
plain strings and only parses when it needs arithmetic.
"""

from __future__ import annotations

import re
from datetime import UTC, datetime

TS_FORMAT = "%Y-%m-%dT%H:%M:%SZ"
_CANONICAL = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")
_CLOUDTRAIL_STYLE = re.compile(
    r"^([A-Za-z]{3}) (\d{1,2}), (\d{4}), (\d{1,2}):(\d{2}):(\d{2}) (AM|PM)$"
)
_MONTHS = {
    name: i
    for i, name in enumerate(
        ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"], 1
    )
}


def is_canonical(text: object) -> bool:
    return isinstance(text, str) and bool(_CANONICAL.match(text))


def parse_ts(text: str) -> datetime:
    """Parse a canonical timestamp (``...Z`` or ``...+00:00``) into an aware UTC datetime."""
    value = text.strip()
    if value.endswith("+00:00"):
        value = value[:-6] + "Z"
    if not _CANONICAL.match(value):
        raise ValueError(f"not a UTC timestamp like 2026-03-06T06:00:00Z: {text!r}")
    return datetime.strptime(value, TS_FORMAT).replace(tzinfo=UTC)


def format_ts(moment: datetime) -> str:
    return moment.astimezone(UTC).strftime(TS_FORMAT)


def normalize_ts(text: str) -> str:
    return format_ts(parse_ts(text))


def parse_expiry(text: object) -> str | None:
    """Canonicalise an expiration, accepting ISO and CloudTrail style dates."""
    if not isinstance(text, str):
        return None
    if is_canonical(text):
        return text
    match = _CLOUDTRAIL_STYLE.match(text.strip())
    if not match:
        return None
    mon, day, year, hour, minute, second, ampm = match.groups()
    if mon not in _MONTHS:
        return None
    hour_24 = int(hour) % 12 + (12 if ampm == "PM" else 0)
    try:
        moment = datetime(
            int(year), _MONTHS[mon], int(day), hour_24, int(minute), int(second), tzinfo=UTC
        )
    except ValueError:
        return None
    return format_ts(moment)
