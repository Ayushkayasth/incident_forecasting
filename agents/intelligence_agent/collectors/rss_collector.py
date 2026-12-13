"""Unstructured RSS/Atom collector for Substack, security news, Mastodon, Reddit, and vendor blogs."""

from __future__ import annotations

import hashlib
import logging
from datetime import datetime
from typing import Any
from urllib.parse import urlparse

import feedparser
import httpx

from agents.intelligence_agent.collectors.base import (
    BaseCollector,
    CollectorResult,
    IntervalRateLimiter,
    parse_datetime_ist,
)
from agents.intelligence_agent.collectors.osint_search import extract_feed_datetime_ist
from agents.intelligence_agent.config.settings import Settings
from agents.intelligence_agent.processors.text_utils import html_to_text_and_links
from shared.schemas.intelligence import (
    IntelligenceType,
    RawCollectedItem,
    SourceTrustTier,
)
from shared.time_utils import now_ist

logger = logging.getLogger(__name__)


def _entry_body_html(entry: Any) -> str:
    content_list = entry.get("content")
    if isinstance(content_list, list) and content_list:
        first = content_list[0]
        if isinstance(first, dict) and first.get("value"):
            return str(first["value"])
    if entry.get("summary"):
        return str(entry["summary"])
    if entry.get("description"):
        return str(entry["description"])
    return ""


class RSSCollector(BaseCollector):
    """Collects unstructured threat intelligence from RSS/Atom feeds (Substack, news, Mastodon, Reddit)."""

    source_name = "rss_osint"

    def __init__(
        self,
        settings: Settings,
        client: httpx.AsyncClient | None = None,
        rate_limiter: IntervalRateLimiter | None = None,
        feed_urls: list[str] | None = None,
    ) -> None:
        super().__init__(settings, client=client, rate_limiter=rate_limiter)
        self._feed_urls = feed_urls

    def _active_feeds(self) -> list[str]:
        feeds = self._feed_urls if self._feed_urls is not None else self.settings.rss_feeds
        return [u.strip() for u in feeds if u and u.strip().startswith(("http://", "https://"))]

    async def collect(
        self,
        watermark: str | None = None,
        context: dict[str, Any] | None = None,
    ) -> CollectorResult:
        feeds = self._active_feeds()
        if not feeds:
            return CollectorResult(
                skipped_reason="No RSS feeds configured (set INTELLIGENCE_RSS_FEEDS)."
            )

        watermark_dt = parse_datetime_ist(watermark) if watermark else None
        collected_at = now_ist()
        items: list[RawCollectedItem] = []
        newest_dt: datetime | None = watermark_dt
        failed_feeds: list[str] = []

        for feed_url in feeds:
            try:
                xml_text = await self._request_text(feed_url)
            except Exception as exc:
                logger.warning("[rss_osint] Failed fetching %s: %s", feed_url, exc)
                failed_feeds.append(feed_url)
                continue

            parsed = feedparser.parse(xml_text)
            feed_meta = parsed.get("feed") or {}
            feed_title = str(feed_meta.get("title") or urlparse(feed_url).netloc)
            host = (urlparse(feed_url).hostname or "").lower()
            is_authoritative = host.endswith(".gov")
            trust_tier = (
                SourceTrustTier.AUTHORITATIVE
                if is_authoritative
                else SourceTrustTier.OSINT_UNVERIFIED
            )
            intel_type = (
                IntelligenceType.ADVISORY
                if is_authoritative
                else IntelligenceType.EMERGING_SIGNAL
            )

            for entry in parsed.get("entries", [])[: self.settings.rss_max_entries_per_feed]:
                entry_link = str(entry.get("link") or feed_url).strip()
                if not entry_link.startswith(("http://", "https://")):
                    continue

                published_at = extract_feed_datetime_ist(entry)
                if watermark_dt and published_at and published_at <= watermark_dt:
                    continue

                raw_title = str(entry.get("title") or "").strip()
                body_html = _entry_body_html(entry)
                body_text, links = html_to_text_and_links(body_html, base_url=entry_link)
                title = raw_title or (body_text[:120] if body_text else entry_link)
                description = body_text or title

                raw_guid = str(entry.get("id") or entry.get("guid") or entry_link)
                source_id = hashlib.sha256(f"{feed_url}|{raw_guid}".encode("utf-8")).hexdigest()[:32]
                tags = [
                    str(tag.get("term")).strip()
                    for tag in (entry.get("tags") or [])
                    if isinstance(tag, dict) and tag.get("term")
                ]

                if published_at and (newest_dt is None or published_at > newest_dt):
                    newest_dt = published_at

                items.append(
                    RawCollectedItem(
                        source_name=self.source_name,
                        source_url=entry_link,
                        source_id=source_id,
                        source_trust_tier=trust_tier,
                        intelligence_type=intel_type,
                        title=title,
                        description=description,
                        published_at=published_at,
                        event_at=published_at,
                        updated_at=published_at,
                        collected_at=collected_at,
                        raw_payload={
                            "feed_url": feed_url,
                            "feed_title": feed_title,
                            "guid": raw_guid,
                            "title": raw_title,
                            "link": entry_link,
                            "published": entry.get("published"),
                            "author": entry.get("author"),
                            "tags": tags,
                            "summary_excerpt": description[:2000],
                        },
                        structured_hints={
                            "feed_url": feed_url,
                            "feed_title": feed_title,
                            "reference_urls": links[:20],
                            "tags": tags,
                        },
                    )
                )

        if not items and len(failed_feeds) == len(feeds):
            raise RuntimeError(f"All configured RSS feeds failed: {failed_feeds}")

        next_watermark = newest_dt.isoformat() if newest_dt else watermark
        return CollectorResult(items=items, next_watermark=next_watermark)
