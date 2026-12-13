"""Collector for the CISA Known Exploited Vulnerabilities (KEV) catalog."""

from __future__ import annotations

from typing import Any

import httpx

from agents.intelligence_agent.collectors.base import (
    BaseCollector,
    CollectorResult,
    parse_datetime_ist,
)
from agents.intelligence_agent.config.settings import Settings
from shared.schemas.intelligence import (
    IntelligenceType,
    RawCollectedItem,
    SourceTrustTier,
)
from shared.time_utils import now_ist


class KEVCollector(BaseCollector):
    """Collects confirmed actively exploited vulnerabilities from CISA KEV."""

    source_name = "cisa_kev"

    def __init__(self, settings: Settings, client: httpx.AsyncClient | None = None) -> None:
        super().__init__(settings=settings, client=client)

    async def collect(
        self,
        watermark: str | None = None,
        context: dict[str, Any] | None = None,
    ) -> CollectorResult:
        payload = await self._request_json(self.settings.kev_feed_url)
        catalog_version = str(payload.get("catalogVersion") or payload.get("dateReleased") or "")

        if watermark and catalog_version and watermark == catalog_version:
            return CollectorResult(items=[], next_watermark=catalog_version)

        collected_at = now_ist()
        vulnerabilities = payload.get("vulnerabilities", [])
        items: list[RawCollectedItem] = []

        for entry in vulnerabilities:
            cve_id = str(entry.get("cveID", "")).strip().upper()
            if not cve_id:
                continue

            vendor = str(entry.get("vendorProject", "")).strip()
            product = str(entry.get("product", "")).strip()
            vuln_name = str(entry.get("vulnerabilityName", "")).strip()
            short_desc = str(entry.get("shortDescription", "")).strip()
            date_added = parse_datetime_ist(entry.get("dateAdded"))
            due_date = parse_datetime_ist(entry.get("dueDate"))

            notes_urls = [
                part.strip()
                for part in str(entry.get("notes", "")).replace(";", " ").split()
                if part.strip().startswith(("http://", "https://"))
            ]

            items.append(
                RawCollectedItem(
                    source_name=self.source_name,
                    source_url="https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
                    source_id=cve_id,
                    source_trust_tier=SourceTrustTier.AUTHORITATIVE,
                    intelligence_type=IntelligenceType.EXPLOIT_EVIDENCE,
                    title=vuln_name or f"{cve_id} ({vendor} {product})".strip(),
                    description=short_desc,
                    published_at=date_added,
                    event_at=date_added,
                    updated_at=parse_datetime_ist(payload.get("dateReleased")) or date_added,
                    collected_at=collected_at,
                    raw_payload=entry,
                    structured_hints={
                        "cve_id": cve_id,
                        "vendor": vendor,
                        "product": product,
                        "required_action": entry.get("requiredAction"),
                        "due_date": due_date.isoformat() if due_date else None,
                        "date_added": date_added.isoformat() if date_added else None,
                        "known_ransomware_campaign_use": entry.get("knownRansomwareCampaignUse"),
                        "reference_urls": notes_urls,
                        "cwes": entry.get("cwes") or [],
                    },
                )
            )

        return CollectorResult(
            items=items,
            next_watermark=catalog_version or collected_at.isoformat(),
        )
