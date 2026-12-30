"""Collector for FIRST Exploit Prediction Scoring System (EPSS) probabilities.

Supports fast daily bulk CSV.gz ingestion (covering 100% of collected CVEs in 1 HTTP request)
with automatic fallback to the batched FIRST JSON API.
"""

from __future__ import annotations

import csv
import gzip
import io
import logging
import re
from typing import Any

import httpx

from agents.intelligence_agent.collectors.base import (
    BaseCollector,
    CollectorResult,
    IntervalRateLimiter,
    parse_datetime_ist,
)
from agents.intelligence_agent.config.settings import Settings
from shared.schemas.intelligence import (
    IntelligenceType,
    RawCollectedItem,
    SourceTrustTier,
)
from shared.time_utils import now_ist

logger = logging.getLogger(__name__)

_SCORE_DATE_RE = re.compile(r"score_date:(\d{4}-\d{2}-\d{2})")


def parse_epss_bulk_csv(
    raw_bytes: bytes,
    *,
    target_cves: set[str] | None = None,
    top_n_fallback: int = 200,
) -> tuple[list[dict[str, Any]], str]:
    """Parse gzipped FIRST EPSS bulk CSV, filtering to `target_cves` (or top N if empty)."""
    if raw_bytes[:2] == b"\x1f\x8b":
        text = gzip.decompress(raw_bytes).decode("utf-8", errors="replace")
    else:
        text = raw_bytes.decode("utf-8", errors="replace")

    lines = text.splitlines()
    score_date_str = ""
    data_start = 0
    for idx, line in enumerate(lines[:5]):
        if line.startswith("#"):
            m = _SCORE_DATE_RE.search(line)
            if m:
                score_date_str = m.group(1)
            data_start = idx + 1
        else:
            break

    reader = csv.DictReader(io.StringIO("\n".join(lines[data_start:])))
    rows: list[dict[str, Any]] = []
    for row in reader:
        cve_id = str(row.get("cve") or "").strip().upper()
        if not cve_id:
            continue
        if target_cves and cve_id not in target_cves:
            continue
        try:
            epss_val = float(row["epss"])
            pct_val = float(row.get("percentile") or 0.0)
        except (KeyError, TypeError, ValueError):
            continue
        rows.append(
            {
                "cve": cve_id,
                "epss": epss_val,
                "percentile": pct_val,
                "date": score_date_str,
            }
        )

    if not target_cves and len(rows) > top_n_fallback:
        rows.sort(key=lambda r: r["epss"], reverse=True)
        rows = rows[:top_n_fallback]
    return rows, score_date_str


class EPSSCollector(BaseCollector):
    """Collects daily EPSS exploitation probabilities from FIRST.org (no API key required)."""

    source_name = "first_epss"

    def __init__(
        self,
        settings: Settings,
        client: httpx.AsyncClient | None = None,
        rate_limiter: IntervalRateLimiter | None = None,
    ) -> None:
        super().__init__(
            settings=settings,
            client=client,
            rate_limiter=rate_limiter or IntervalRateLimiter(0.25),
        )

    def _row_to_item(self, row: dict[str, Any], collected_at: Any) -> RawCollectedItem | None:
        cve_id = str(row.get("cve", "")).strip().upper()
        if not cve_id:
            return None
        epss_val = float(row["epss"])
        percentile_val = float(row["percentile"])
        score_date_str = str(row.get("date") or "")
        score_date = parse_datetime_ist(score_date_str)
        return RawCollectedItem(
            source_name=self.source_name,
            source_url=f"https://api.first.org/data/v1/epss?cve={cve_id}",
            source_id=cve_id,
            source_trust_tier=SourceTrustTier.AUTHORITATIVE,
            intelligence_type=IntelligenceType.EPSS_SCORE,
            title=f"EPSS {cve_id}: {epss_val:.4f} (p{percentile_val * 100:.1f})",
            description=(
                f"FIRST EPSS 30-day exploitation probability for {cve_id} is "
                f"{epss_val:.5f} (percentile {percentile_val:.5f}) as of {score_date_str}."
            ),
            published_at=score_date,
            event_at=score_date,
            updated_at=score_date,
            collected_at=collected_at,
            raw_payload=row,
            structured_hints={
                "cve_id": cve_id,
                "epss_score": epss_val,
                "epss_percentile": percentile_val,
                "score_date": score_date_str,
            },
        )

    async def _collect_bulk_csv(
        self, cve_ids: set[str], collected_at: Any
    ) -> tuple[list[RawCollectedItem], str | None]:
        own_client = self._external_client is None
        client = self._external_client or self._build_client()
        try:
            resp = await client.get(
                self.settings.epss_bulk_csv_url,
                follow_redirects=True,
                timeout=max(self.settings.http_timeout_seconds, 45.0),
            )
            resp.raise_for_status()
            rows, score_date_str = parse_epss_bulk_csv(
                resp.content,
                target_cves=cve_ids or None,
                top_n_fallback=200,
            )
            items = [
                item
                for row in rows
                if (item := self._row_to_item(row, collected_at)) is not None
            ]
            return items, (score_date_str or None)
        finally:
            if own_client:
                await client.aclose()

    async def collect(
        self,
        watermark: str | None = None,
        context: dict[str, Any] | None = None,
    ) -> CollectorResult:
        cve_list = sorted(
            {str(c).strip().upper() for c in (context or {}).get("cve_ids", []) if c}
        )
        cve_set = set(cve_list)
        collected_at = now_ist()

        # Prefer fast bulk daily CSV.gz when enabled (1 request covers 100% of known CVEs)
        if self.settings.epss_use_bulk_csv:
            try:
                items, score_date_str = await self._collect_bulk_csv(cve_set, collected_at)
                if items:
                    logger.info(
                        "[first_epss] Bulk CSV loaded %d CVE scores (score_date=%s)",
                        len(items),
                        score_date_str,
                    )
                    return CollectorResult(items=items, next_watermark=score_date_str or watermark)
            except Exception as exc:
                logger.warning(
                    "[first_epss] Bulk CSV fetch failed (%s); falling back to JSON API", exc
                )

        # Fallback: batched FIRST JSON API
        batches: list[list[str]] = []
        if cve_list:
            size = self.settings.epss_batch_size
            # Cap fallback batches so API rate limits stay polite
            capped = cve_list[: max(size * 20, 2000)]
            batches = [capped[i : i + size] for i in range(0, len(capped), size)]
        else:
            batches = [[]]

        items: list[RawCollectedItem] = []
        latest_date: str | None = None
        for batch in batches:
            params: dict[str, Any] = (
                {"cve": ",".join(batch)} if batch else {"order": "!epss", "limit": 100}
            )
            payload = await self._request_json(self.settings.epss_api_url, params=params)
            for row in payload.get("data", []):
                score_date_str = str(row.get("date") or "")
                if score_date_str and (not latest_date or score_date_str > latest_date):
                    latest_date = score_date_str
                item = self._row_to_item(row, collected_at)
                if item is not None:
                    items.append(item)

        return CollectorResult(items=items, next_watermark=latest_date or watermark)
