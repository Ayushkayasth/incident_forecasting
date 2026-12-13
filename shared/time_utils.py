"""Shared Indian Standard Time (IST, UTC+05:30) helpers across Agents 1-8."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

IST = timezone(timedelta(hours=5, minutes=30), name="IST")


def now_ist() -> datetime:
    """Return current timezone-aware datetime in Indian Standard Time (UTC+05:30)."""
    return datetime.now(IST)


def to_ist(dt: datetime | None) -> datetime | None:
    """Convert a naive (assumed UTC) or aware datetime into IST (UTC+05:30)."""
    if dt is None:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc).astimezone(IST)
    return dt.astimezone(IST)


def to_utc(dt: datetime | None) -> datetime | None:
    """Normalize a datetime to UTC for consistent SQLite/PostgreSQL storage."""
    if dt is None:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)
