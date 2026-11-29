from __future__ import annotations

from datetime import UTC, datetime, timedelta, timezone

import pytest

from multisig_escrow.core import (
    ValidationError,
    from_iso,
    require_horizon,
    require_monotonic,
    require_seconds,
    require_utc,
    to_iso,
)


def test_utc_requires_timezone() -> None:
    with pytest.raises(ValidationError):
        require_utc(datetime(2026, 1, 1), "time")
    with pytest.raises(ValidationError):
        require_utc(datetime(2026, 1, 1, tzinfo=timezone(timedelta(hours=1))), "time")


def test_seconds_precision() -> None:
    with pytest.raises(ValidationError):
        require_seconds(datetime(2026, 1, 1, 0, 0, 1, 1, tzinfo=UTC), "time")


def test_iso_round_trip() -> None:
    stamp = datetime(2026, 1, 1, 12, 30, tzinfo=UTC)
    text = to_iso(stamp)
    assert text == "2026-01-01T12:30:00Z"
    assert from_iso(text) == stamp
    with pytest.raises(ValidationError):
        from_iso("2026-01-01 12:30:00")


def test_horizon_and_monotonic() -> None:
    now = datetime(2026, 1, 1, tzinfo=UTC)
    require_horizon(now, now + timedelta(days=1), timedelta(days=2))
    with pytest.raises(ValidationError):
        require_horizon(now, now + timedelta(days=3), timedelta(days=2))
    require_monotonic(now, now)
    with pytest.raises(ValidationError):
        require_monotonic(now, now + timedelta(seconds=1))


def test_time_rejects_wrong_types() -> None:
    with pytest.raises(ValidationError):
        require_utc("time", "time")
    with pytest.raises(ValidationError):
        from_iso(1)  # type: ignore[arg-type]
    with pytest.raises(ValidationError):
        require_horizon(
            datetime(2026, 1, 1, tzinfo=UTC),
            datetime(2026, 1, 2, tzinfo=UTC),
            timedelta(0),
        )
