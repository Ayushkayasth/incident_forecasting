"""Collector for AlienVault Open Threat Exchange (OTX) threat pulses."""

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


class OTXCollector(BaseCollector):
    """Collects threat pulses, IOCs, malware families, and campaigns from AlienVault OTX."""

    source_name = "alienvault_otx"

    def __init__(
        self,
        settings: Settings,
        client: httpx.AsyncClient | None = None,
        rate_limiter: IntervalRateLimiter | None = None,
    ) -> None:
        super().__init__(
            settings=settings,
            client=client,
            rate_limiter=rate_limiter or IntervalRateLimiter(0.5),
        )

    async def collect(
        self,
        watermark: str | None = None,
        context: dict[str, Any] | None = None,
    ) -> CollectorResult:
        if not self.settings.otx_api_key:
            return CollectorResult(
                items=[],
                next_watermark=watermark,
                skipped_reason="INTELLIGENCE_OTX_API_KEY is not configured.",
            )

        headers = {"X-OTX-API-KEY": self.settings.otx_api_key}
        items: list[RawCollectedItem] = []
        latest_modified = parse_datetime_ist(watermark) if watermark else None
        next_url: str | None = self.settings.otx_api_url
        params: dict[str, Any] | None = {"limit": 50}
        if watermark:
            params["modified_since"] = watermark

        collected_at = now_ist()
        pages = 0

        while next_url and pages < self.settings.otx_max_pages_per_run:
            payload = await self._request_json(next_url, params=params, headers=headers)
            pages += 1
            params = None  # Subsequent `next` URLs already carry query parameters.

            for pulse in payload.get("results", []):
                pulse_id = str(pulse.get("id", "")).strip()
                if not pulse_id:
                    continue

                created_at = parse_datetime_ist(pulse.get("created"))
                modified_at = parse_datetime_ist(pulse.get("modified"))
                if modified_at and (latest_modified is None or modified_at > latest_modified):
                    latest_modified = modified_at

                indicators = [ind for ind in (pulse.get("indicators") or []) if isinstance(ind, dict)]
                malware_families = [
                    str(
                        m.get("display_name") or m.get("name") or m
                        if isinstance(m, dict)
                        else m
                    ).strip()
                    for m in (pulse.get("malware_families") or [])
                    if m
                ]
                attack_ids = [
                    str(a.get("id") or a if isinstance(a, dict) else a).strip()
                    for a in (pulse.get("attack_ids") or [])
                    if a
                ]

                intel_type = IntelligenceType.THREAT_CAMPAIGN
                if malware_families and not pulse.get("adversary"):
                    intel_type = IntelligenceType.MALWARE
                elif indicators and not malware_families and not pulse.get("adversary"):
                    intel_type = IntelligenceType.IOC

                items.append(
                    RawCollectedItem(
                        source_name=self.source_name,
                        source_url=f"https://otx.alienvault.com/pulse/{pulse_id}",
                        source_id=pulse_id,
                        source_trust_tier=SourceTrustTier.CURATED_COMMUNITY,
                        intelligence_type=intel_type,
                        title=str(pulse.get("name") or f"OTX Pulse {pulse_id}").strip(),
                        description=str(pulse.get("description") or "").strip(),
                        published_at=created_at,
                        event_at=created_at,
                        updated_at=modified_at,
                        collected_at=collected_at,
                        raw_payload=pulse,
                        structured_hints={
                            "adversary": pulse.get("adversary") or None,
                            "malware_families": malware_families,
                            "attack_ids": attack_ids,
                            "tags": pulse.get("tags") or [],
                            "targeted_countries": pulse.get("targeted_countries") or [],
                            "industries": pulse.get("industries") or [],
                            "references": pulse.get("references") or [],
                            "indicators": indicators,
                        },
                    )
                )

            next_url = payload.get("next")

        next_wm = latest_modified.isoformat() if latest_modified else watermark
        return CollectorResult(items=items, next_watermark=next_wm)
