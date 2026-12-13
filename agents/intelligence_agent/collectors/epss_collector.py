"""Collector for FIRST Exploit Prediction Scoring System (EPSS) probabilities."""

from __future__ import annotations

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

    async def collect(
        self,
        watermark: str | None = None,
        context: dict[str, Any] | None = None,
    ) -> CollectorResult:
        cve_ids = sorted(
            {str(c).strip().upper() for c in (context or {}).get("cve_ids", []) if c}
        )
        batches: list[list[str]] = []
        if cve_ids:
            size = self.settings.epss_batch_size
            batches = [cve_ids[i : i + size] for i in range(0, len(cve_ids), size)]
        else:
            # Fallback when repository has no CVEs yet: fetch top 100 highest-EPSS CVEs.
            batches = [[]]

        items: list[RawCollectedItem] = []
        latest_date: str | None = None
        collected_at = now_ist()

        for batch in batches:
            params: dict[str, Any] = (
                {"cve": ",".join(batch)} if batch else {"order": "!epss", "limit": 100}
            )
            payload = await self._request_json(self.settings.epss_api_url, params=params)
            for row in payload.get("data", []):
                cve_id = str(row.get("cve", "")).strip().upper()
                if not cve_id:
                    continue
                epss_val = float(row["epss"])
                percentile_val = float(row["percentile"])
                score_date_str = str(row.get("date") or "")
                score_date = parse_datetime_ist(score_date_str)
                if score_date_str and (not latest_date or score_date_str > latest_date):
                    latest_date = score_date_str

                items.append(
                    RawCollectedItem(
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
                )

        return CollectorResult(items=items, next_watermark=latest_date or watermark)
