from __future__ import annotations

from datetime import UTC, datetime, timedelta

from .errors import ValidationError

DEFAULT_MAX_HORIZON = timedelta(days=365 * 5)


def require_utc(value: object, field: str) -> datetime:
    if not isinstance(value, datetime):
        raise ValidationError(f"{field} datetime")
    if value.tzinfo is None or value.utcoffset() != timedelta(0):
        raise ValidationError(f"{field} utc")
    return value


def require_seconds(value: object, field: str) -> datetime:
    stamp = require_utc(value, field)
    if stamp.microsecond != 0:
        raise ValidationError(f"{field} seconds")
    return stamp


def utc_now() -> datetime:
    return datetime.now(UTC).replace(microsecond=0)


def to_iso(value: datetime) -> str:
    stamp = require_seconds(value, "time")
    return stamp.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def from_iso(value: str) -> datetime:
    if type(value) is not str:
        raise ValidationError("time str")
    try:
        stamp = datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=UTC)
    except ValueError as exc:
        raise ValidationError("time format") from exc
    if stamp.strftime("%Y-%m-%dT%H:%M:%SZ") != value:
        raise ValidationError("time format")
    return stamp


def require_horizon(
    now: datetime,
    deadline: datetime,
    maximum: timedelta,
) -> None:
    start = require_seconds(now, "now")
    end = require_seconds(deadline, "deadline")
    if maximum <= timedelta(0):
        raise ValidationError("horizon")
    if end > start + maximum:
        raise ValidationError("horizon")


def require_monotonic(now: datetime, previous: datetime) -> None:
    current = require_seconds(now, "now")
    prior = require_seconds(previous, "previous")
    if current < prior:
        raise ValidationError("time order")


__all__ = [
    "DEFAULT_MAX_HORIZON",
    "from_iso",
    "require_horizon",
    "require_monotonic",
    "require_seconds",
    "require_utc",
    "to_iso",
    "utc_now",
]
