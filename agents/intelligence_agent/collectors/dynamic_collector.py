"""Focused, reputation-scored dynamic OSINT collector across news, GitHub PoCs, Reddit, and Mastodon."""

from __future__ import annotations

import hashlib
import re
from datetime import datetime, timedelta
from typing import Any

import httpx

from agents.intelligence_agent.collectors.base import (
    BaseCollector,
    CollectorResult,
    IntervalRateLimiter,
    parse_datetime_ist,
)
from agents.intelligence_agent.collectors.osint_search import (
    search_github_repos,
    search_google_news,
    search_mastodon_posts,
    search_reddit_posts,
)
from agents.intelligence_agent.collectors.reputation import score_domain_reputation
from agents.intelligence_agent.config.settings import Settings
from shared.schemas.intelligence import (
    IntelligenceType,
    RawCollectedItem,
    SourceTrustTier,
)
from shared.time_utils import now_ist

_CVE_MENTION_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)
_SECURITY_TERMS = (
    "vulnerab",
    "exploit",
    "zero-day",
    "0-day",
    "ransomware",
    "malware",
    "backdoor",
    "remote code execution",
    "rce",
    "cisa",
    "advisory",
    "security patch",
    "poc",
    "trojan",
    "botnet",
    "phishing",
    "infostealer",
    "threat actor",
    "cybersecurity",
    "cyberattack",
    "privilege escalation",
    "auth bypass",
    "breach",
)


def _is_cyber_relevant(title: str, description: str, cve_hint: str | None) -> bool:
    """Return True if an OSINT hit actually discusses cybersecurity/vulnerabilities."""
    if cve_hint:
        return True
    blob = f"{title} {description}".lower()
    if _CVE_MENTION_RE.search(blob):
        return True
    return any(term in blob for term in _SECURITY_TERMS)


def _matches_topic(title: str, description: str, topic: str | None) -> bool:
    """Ensure hits match the analyst's explicit topic filter when a custom topic is given."""
    if not topic:
        return True
    blob = f"{title} {description}".lower()
    tokens = [t for t in re.split(r"\s+", topic.strip().lower()) if len(t) >= 2]
    return all(tok in blob for tok in tokens)


class DynamicOSINTCollector(BaseCollector):
    """Discovers news, GitHub PoCs, Reddit, and Mastodon signals for specific topics or priority CVEs."""

    source_name = "dynamic_osint"

    def __init__(
        self,
        settings: Settings,
        client: httpx.AsyncClient | None = None,
        rate_limiter: IntervalRateLimiter | None = None,
    ) -> None:
        super().__init__(
            settings,
            client=client,
            rate_limiter=rate_limiter or IntervalRateLimiter(0.5),
        )

    async def collect(
        self,
        watermark: str | None = None,
        context: dict[str, Any] | None = None,
    ) -> CollectorResult:
        ctx = context or {}
        explicit_topic = str(ctx.get("topic") or "").strip() or None
        trusted_only = (
            bool(ctx["trusted_only"])
            if ctx.get("trusted_only") is not None
            else self.settings.dynamic_osint_trusted_only
        )

        queries: list[tuple[str, str | None]] = []
        if explicit_topic:
            cve_match = _CVE_MENTION_RE.search(explicit_topic)
            queries.append((explicit_topic, cve_match.group(0).upper() if cve_match else None))
        else:
            priority_cves = [
                str(c).strip().upper()
                for c in (ctx.get("priority_cves") or [])[
                    : self.settings.dynamic_osint_max_priority_cves
                ]
                if str(c).strip()
            ]
            watch_queries = [q.strip() for q in self.settings.dynamic_watch_queries if q.strip()]
            queries = [(cve, cve) for cve in priority_cves]
            for q in watch_queries:
                if q.upper() not in {c.upper() for c in priority_cves}:
                    queries.append((q, None))

        if not queries:
            return CollectorResult(skipped_reason="No topic, watch queries, or priority CVEs provided.")

        limit = self.settings.dynamic_osint_results_per_query
        max_age_days = self.settings.dynamic_osint_max_age_days
        collected_at = now_ist()
        cutoff_dt = collected_at - timedelta(days=max_age_days)
        items: list[RawCollectedItem] = []

        owns_client = self._external_client is None
        client = self._external_client or self._build_client()
        try:
            for query, cve_hint in queries:
                await self._rate_limiter.wait()
                news_fetch_limit = min(25, limit * 4) if trusted_only else limit
                news_res = await search_google_news(
                    client, query, limit=news_fetch_limit, max_age_days=max_age_days
                )
                reddit_res = await search_reddit_posts(client, query, limit=limit)
                masto_res = await search_mastodon_posts(client, query, limit=limit)

                # Scope GitHub strictly to CVE IDs or explicit PoC/exploit queries to avoid random repos.
                ql = query.lower()
                if cve_hint or "cve-" in ql or "poc" in ql:
                    gh_res = await search_github_repos(client, query, limit=limit, name_desc_only=True)
                else:
                    gh_res = {"results": []}

                for channel, rows in (
                    ("google_news", news_res.get("results", [])),
                    ("github_poc", gh_res.get("results", [])),
                    ("reddit", reddit_res.get("results", [])),
                    ("mastodon", masto_res.get("results", [])),
                ):
                    channel_items = self._to_items(
                        channel=channel,
                        query=query,
                        cve_hint=cve_hint,
                        explicit_topic=explicit_topic,
                        trusted_only=trusted_only,
                        rows=rows,
                        collected_at=collected_at,
                        cutoff_dt=cutoff_dt,
                    )
                    items.extend(channel_items[:limit])
        finally:
            if owns_client:
                await client.aclose()

        return CollectorResult(items=items, next_watermark=collected_at.isoformat())

    def _to_items(
        self,
        *,
        channel: str,
        query: str,
        cve_hint: str | None,
        explicit_topic: str | None,
        trusted_only: bool,
        rows: list[dict[str, Any]],
        collected_at: datetime,
        cutoff_dt: datetime,
    ) -> list[RawCollectedItem]:
        out: list[RawCollectedItem] = []
        min_rep = self.settings.dynamic_osint_min_reputation

        for row in rows:
            url = str(row.get("url") or "").strip()
            if not url.startswith(("http://", "https://")):
                continue

            if channel == "github_poc":
                title = f"[GitHub] {row.get('full_name') or url}"
                desc = str(row.get("description") or title)
                pub_raw = row.get("updated_at")
            elif channel == "mastodon":
                author = row.get("author") or "infosec"
                content = str(row.get("content") or "").strip()
                title = f"[Mastodon @{author}] {content[:110] or url}"
                desc = content or title
                pub_raw = row.get("created_at")
            else:
                title = str(row.get("title") or url).strip()
                desc = str(row.get("snippet") or title).strip()
                pub_raw = row.get("published")

            published_at = None
            if pub_raw:
                try:
                    published_at = parse_datetime_ist(str(pub_raw))
                except (TypeError, ValueError):
                    published_at = None

            if published_at is None or published_at < cutoff_dt:
                continue
            if not _is_cyber_relevant(title, desc, cve_hint):
                continue
            if not _matches_topic(title, desc, explicit_topic):
                continue

            publisher_url = str(row.get("publisher_url") or "").strip() or url
            publisher_name = str(row.get("publisher_name") or "").strip() or None
            domain, rep_score, rep_tier = score_domain_reputation(publisher_url)

            if trusted_only and rep_score < min_rep:
                continue

            trust_tier = (
                SourceTrustTier.CURATED_COMMUNITY
                if rep_score >= 0.72
                else SourceTrustTier.OSINT_UNVERIFIED
            )

            source_id = hashlib.sha256(f"{channel}|{url}".encode("utf-8")).hexdigest()[:32]
            hints: dict[str, Any] = {
                "channel": channel,
                "matched_query": query,
                "topic": explicit_topic or query,
                "publisher_name": publisher_name or domain,
                "publisher_domain": domain,
                "reputation_score": rep_score,
                "reputation_tier": rep_tier,
                "reference_urls": list(row.get("links") or [])[:10],
            }
            if cve_hint:
                hints["cve_id"] = cve_hint

            out.append(
                RawCollectedItem(
                    source_name=self.source_name,
                    source_url=url,
                    source_id=source_id,
                    source_trust_tier=trust_tier,
                    intelligence_type=IntelligenceType.EMERGING_SIGNAL,
                    title=title,
                    description=desc,
                    published_at=published_at,
                    event_at=published_at,
                    updated_at=published_at,
                    collected_at=collected_at,
                    raw_payload={
                        "channel": channel,
                        "query": query,
                        "publisher_name": publisher_name or domain,
                        "publisher_domain": domain,
                        "reputation_score": rep_score,
                        "reputation_tier": rep_tier,
                        **row,
                    },
                    structured_hints=hints,
                )
            )
        return out
