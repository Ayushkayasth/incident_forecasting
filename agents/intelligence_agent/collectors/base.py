"""Base collector abstractions with retries, rate limiting, and datetime parsing."""

from __future__ import annotations

import asyncio
import logging
import time
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

import httpx
from dateutil import parser as date_parser

from agents.intelligence_agent.config.settings import Settings
from shared.schemas.intelligence import RawCollectedItem
from shared.time_utils import to_ist

logger = logging.getLogger(__name__)


def parse_datetime_ist(value: str | None) -> datetime | None:
    """Parse an ISO-8601 or RFC-822/human date string into an IST (UTC+05:30) datetime."""
    if not value or not value.strip():
        return None
    cleaned = value.strip()
    try:
        dt = date_parser.isoparse(cleaned)
    except ValueError:
        dt = date_parser.parse(cleaned)
    return to_ist(dt)


def parse_datetime_utc(value: str | None) -> datetime | None:
    """Backward-compatible parser returning timezone-aware IST datetime."""
    return parse_datetime_ist(value)


@dataclass(slots=True)
class CollectorResult:
    """Standard return container for all collectors."""

    items: list[RawCollectedItem] = field(default_factory=list)
    next_watermark: str | None = None
    skipped_reason: str | None = None


class IntervalRateLimiter:
    """Simple async interval rate limiter enforcing minimum spacing between requests."""

    def __init__(self, min_interval_seconds: float) -> None:
        self.min_interval_seconds = max(0.0, min_interval_seconds)
        self._lock = asyncio.Lock()
        self._last_request_ts: float = 0.0

    async def wait(self) -> None:
        if self.min_interval_seconds <= 0:
            return
        async with self._lock:
            now = time.monotonic()
            elapsed = now - self._last_request_ts
            remaining = self.min_interval_seconds - elapsed
            if remaining > 0:
                await asyncio.sleep(remaining)
            self._last_request_ts = time.monotonic()


class BaseCollector(ABC):
    """Abstract base class for external threat intelligence collectors."""

    source_name: str = ""

    def __init__(
        self,
        settings: Settings,
        client: httpx.AsyncClient | None = None,
        rate_limiter: IntervalRateLimiter | None = None,
    ) -> None:
        self.settings = settings
        self._external_client = client
        self._rate_limiter = rate_limiter or IntervalRateLimiter(0.0)

    def _build_client(self) -> httpx.AsyncClient:
        return httpx.AsyncClient(
            timeout=self.settings.http_timeout_seconds,
            headers={"User-Agent": self.settings.user_agent},
            follow_redirects=True,
        )

    async def _request_response(
        self,
        url: str,
        *,
        params: dict[str, Any] | None = None,
        headers: dict[str, str] | None = None,
    ) -> httpx.Response:
        """Perform an HTTP GET with rate limiting and exponential-backoff retries."""
        owns_client = self._external_client is None
        client = self._external_client or self._build_client()
        try:
            last_exc: Exception | None = None
            attempts = self.settings.max_retries + 1
            for attempt in range(attempts):
                await self._rate_limiter.wait()
                try:
                    response = await client.get(url, params=params, headers=headers)
                    if response.status_code in (429, 500, 502, 503, 504):
                        retry_after = response.headers.get("Retry-After")
                        delay = (
                            float(retry_after)
                            if retry_after and retry_after.isdigit()
                            else min(2.0 ** attempt, 30.0)
                        )
                        if attempt < attempts - 1:
                            logger.warning(
                                "[%s] HTTP %s from %s; retrying in %.1fs",
                                self.source_name,
                                response.status_code,
                                url,
                                delay,
                            )
                            await asyncio.sleep(delay)
                            continue
                    response.raise_for_status()
                    return response
                except (httpx.TimeoutException, httpx.TransportError, httpx.HTTPStatusError) as exc:
                    last_exc = exc
                    if attempt < attempts - 1 and (
                        not isinstance(exc, httpx.HTTPStatusError)
                        or exc.response.status_code in (429, 500, 502, 503, 504)
                    ):
                        delay = min(2.0 ** attempt, 30.0)
                        logger.warning(
                            "[%s] Request error (%s); retrying in %.1fs",
                            self.source_name,
                            exc,
                            delay,
                        )
                        await asyncio.sleep(delay)
                        continue
                    raise
            if last_exc:
                raise last_exc
            raise RuntimeError(f"[{self.source_name}] Unexpected empty retry loop")
        finally:
            if owns_client:
                await client.aclose()

    async def _request_json(
        self,
        url: str,
        *,
        params: dict[str, Any] | None = None,
        headers: dict[str, str] | None = None,
    ) -> dict[str, Any]:
        """Perform an HTTP GET and decode JSON response."""
        response = await self._request_response(url, params=params, headers=headers)
        return response.json()

    async def _request_text(
        self,
        url: str,
        *,
        params: dict[str, Any] | None = None,
        headers: dict[str, str] | None = None,
    ) -> str:
        """Perform an HTTP GET and decode text response."""
        response = await self._request_response(url, params=params, headers=headers)
        return response.text

    @abstractmethod
    async def collect(
        self,
        watermark: str | None = None,
        context: dict[str, Any] | None = None,
    ) -> CollectorResult:
        """Fetch raw records from the external source."""
