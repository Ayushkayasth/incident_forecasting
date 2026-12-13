"""Shared free OSINT search helpers used by both DynamicOSINTCollector and AgentToolbox."""

from __future__ import annotations

import calendar
import logging
from datetime import datetime, timezone
from typing import Any
from urllib.parse import quote_plus

import feedparser
import httpx

from agents.intelligence_agent.collectors.base import parse_datetime_ist
from agents.intelligence_agent.processors.text_utils import html_to_text_and_links
from agents.intelligence_agent.processors.validator import sanitize_untrusted_text
from shared.time_utils import IST

logger = logging.getLogger(__name__)


def extract_feed_datetime_ist(entry: Any) -> datetime | None:
    """Extract publication or update timestamp from a feedparser entry in IST."""
    for key in ("published_parsed", "updated_parsed"):
        struct_time = entry.get(key)
        if struct_time:
            try:
                ts = calendar.timegm(struct_time)
                return datetime.fromtimestamp(ts, tz=timezone.utc).astimezone(IST)
            except (OverflowError, TypeError, ValueError):
                pass
    for key in ("published", "updated"):
        raw = entry.get(key)
        if raw:
            try:
                parsed = parse_datetime_ist(str(raw))
                if parsed:
                    return parsed
            except (TypeError, ValueError):
                pass
    return None


def _extract_feed_published_iso(entry: Any) -> str:
    """Extract normalized IST ISO-8601 timestamp string from a feedparser entry."""
    dt = extract_feed_datetime_ist(entry)
    return dt.isoformat() if dt else ""


async def search_rss_feed(
    client: httpx.AsyncClient,
    url: str,
    query: str,
    limit: int,
    source_label: str,
) -> dict[str, Any]:
    """Fetch and parse an RSS/Atom search endpoint into sanitized search results."""
    try:
        resp = await client.get(url)
        resp.raise_for_status()
        parsed = feedparser.parse(resp.text)
        results: list[dict[str, Any]] = []
        for entry in parsed.get("entries", [])[:limit]:
            summary_text, links = html_to_text_and_links(
                str(entry.get("summary") or entry.get("description") or "")
            )
            source_meta = entry.get("source")
            publisher_name = ""
            publisher_url = ""
            if isinstance(source_meta, dict):
                publisher_name = str(source_meta.get("title") or "").strip()
                publisher_url = str(source_meta.get("href") or "").strip()
            results.append(
                {
                    "title": sanitize_untrusted_text(str(entry.get("title") or ""), max_length=240),
                    "url": str(entry.get("link") or "").strip(),
                    "published": _extract_feed_published_iso(entry),
                    "snippet": sanitize_untrusted_text(summary_text, max_length=400),
                    "links": links[:8],
                    "publisher_name": publisher_name,
                    "publisher_url": publisher_url,
                }
            )
        return {"source": source_label, "query": query, "results": results}
    except Exception as exc:
        logger.warning("[%s] Search failed for %r: %s", source_label, query, exc)
        return {"source": source_label, "query": query, "error": str(exc), "results": []}


async def search_google_news(
    client: httpx.AsyncClient,
    query: str,
    limit: int = 6,
    *,
    max_age_days: int = 30,
) -> dict[str, Any]:
    """Dynamically search cybersecurity news, blogs, and articles via Google News RSS."""
    scoped_query = f"{query} when:{max_age_days}d" if max_age_days > 0 else query
    url = (
        "https://news.google.com/rss/search"
        f"?q={quote_plus(scoped_query)}&hl=en-US&gl=US&ceid=US:en"
    )
    return await search_rss_feed(client, url, query, limit, "google_news_rss")


async def search_reddit_posts(
    client: httpx.AsyncClient, query: str, limit: int = 6
) -> dict[str, Any]:
    """Dynamically search public Reddit posts across all subreddits via RSS."""
    url = f"https://www.reddit.com/search.rss?q={quote_plus(query)}&sort=new"
    return await search_rss_feed(client, url, query, limit, "reddit_search")


async def search_github_repos(
    client: httpx.AsyncClient,
    query: str,
    limit: int = 6,
    *,
    name_desc_only: bool = True,
) -> dict[str, Any]:
    """Dynamically search public GitHub repositories for PoCs and advisories."""
    scoped = f"{query} in:name,description" if name_desc_only else query
    url = (
        "https://api.github.com/search/repositories"
        f"?q={quote_plus(scoped)}&sort=updated&order=desc&per_page={limit}"
    )
    try:
        resp = await client.get(url, headers={"Accept": "application/vnd.github+json"})
        resp.raise_for_status()
        data = resp.json()
        repos = [
            {
                "full_name": str(repo.get("full_name") or ""),
                "url": str(repo.get("html_url") or ""),
                "description": sanitize_untrusted_text(
                    str(repo.get("description") or ""), max_length=300
                ),
                "stars": int(repo.get("stargazers_count") or 0),
                "updated_at": str(repo.get("updated_at") or ""),
            }
            for repo in (data.get("items") or [])[:limit]
        ]
        return {"source": "github_search", "query": query, "results": repos}
    except Exception as exc:
        logger.warning("[github_search] Search failed for %r: %s", query, exc)
        return {"source": "github_search", "query": query, "error": str(exc), "results": []}


async def search_mastodon_posts(
    client: httpx.AsyncClient, query: str, limit: int = 6
) -> dict[str, Any]:
    """Dynamically search InfoSec Mastodon (infosec.exchange) public posts."""
    url = (
        "https://infosec.exchange/api/v2/search"
        f"?q={quote_plus(query)}&type=statuses&limit={limit}"
    )
    try:
        resp = await client.get(url)
        resp.raise_for_status()
        data = resp.json()
        statuses = []
        for st in (data.get("statuses") or [])[:limit]:
            text, links = html_to_text_and_links(str(st.get("content") or ""))
            statuses.append(
                {
                    "url": str(st.get("url") or ""),
                    "created_at": str(st.get("created_at") or ""),
                    "author": str((st.get("account") or {}).get("acct") or ""),
                    "content": sanitize_untrusted_text(text, max_length=350),
                    "links": links[:5],
                }
            )
        return {"source": "mastodon_infosec", "query": query, "results": statuses}
    except Exception as exc:
        logger.warning("[mastodon_infosec] Search failed for %r: %s", query, exc)
        return {"source": "mastodon_infosec", "query": query, "error": str(exc), "results": []}
