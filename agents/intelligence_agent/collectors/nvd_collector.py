"""Collector for the NIST National Vulnerability Database (NVD) API v2."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import logging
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


def _format_nvd_timestamp(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")


def _extract_cpe_matches(configurations: list[dict[str, Any]]) -> list[str]:
    uris: list[str] = []
    seen: set[str] = set()
    for config in configurations:
        for node in config.get("nodes", []):
            for match in node.get("cpeMatch", []):
                criteria = match.get("criteria")
                if criteria and criteria not in seen:
                    seen.add(criteria)
                    uris.append(criteria)
    return uris


class NVDCollector(BaseCollector):
    """Incrementally collects CVEs, CVSS metrics, CWEs, CPEs, and references from NVD v2."""

    source_name = "nist_nvd"

    def __init__(
        self,
        settings: Settings,
        client: httpx.AsyncClient | None = None,
        rate_limiter: IntervalRateLimiter | None = None,
    ) -> None:
        # NVD public limits: 5 req / 30s without key; 50 req / 30s with key.
        self._api_key = (settings.nvd_api_key or "").strip() or None
        default_interval = 0.7 if self._api_key else 6.2
        super().__init__(
            settings=settings,
            client=client,
            rate_limiter=rate_limiter or IntervalRateLimiter(default_interval),
        )

    async def collect(
        self,
        watermark: str | None = None,
        context: dict[str, Any] | None = None,
    ) -> CollectorResult:
        now = now_ist()
        start_dt = parse_datetime_ist(watermark) if watermark else None
        if start_dt is None:
            start_dt = now - timedelta(hours=self.settings.nvd_initial_lookback_hours)

        # NVD caps modification window queries at 120 days.
        max_window = timedelta(days=119)
        if now - start_dt > max_window:
            start_dt = now - max_window

        headers: dict[str, str] = {}
        if self._api_key:
            headers["apiKey"] = self._api_key

        items: list[RawCollectedItem] = []
        start_index = 0
        results_per_page = min(200, self.settings.nvd_max_results_per_run)
        latest_modified = start_dt

        while len(items) < self.settings.nvd_max_results_per_run:
            params = {
                "lastModStartDate": _format_nvd_timestamp(start_dt),
                "lastModEndDate": _format_nvd_timestamp(now),
                "startIndex": start_index,
                "resultsPerPage": results_per_page,
            }
            try:
                payload = await self._request_json(
                    self.settings.nvd_api_url,
                    params=params,
                    headers=headers or None,
                )
            except httpx.HTTPStatusError as exc:
                msg_hdr = str(exc.response.headers.get("message", "")).lower()
                if headers and exc.response.status_code in (403, 404) and "apikey" in msg_hdr:
                    logger.warning(
                        "[nist_nvd] Configured NVD API key was rejected (%s); falling back to public rate limit.",
                        exc.response.headers.get("message", exc.response.status_code),
                    )
                    headers = {}
                    self._api_key = None
                    self._rate_limiter = IntervalRateLimiter(6.2)
                    payload = await self._request_json(
                        self.settings.nvd_api_url,
                        params=params,
                        headers=None,
                    )
                else:
                    raise

            vulnerabilities = payload.get("vulnerabilities", [])
            if not vulnerabilities:
                break

            collected_at = now_ist()
            for wrapper in vulnerabilities:
                cve = wrapper.get("cve", {})
                cve_id = str(cve.get("id", "")).strip().upper()
                if not cve_id:
                    continue

                published_at = parse_datetime_ist(cve.get("published"))
                updated_at = parse_datetime_ist(cve.get("lastModified"))
                if updated_at and updated_at > latest_modified:
                    latest_modified = updated_at

                description = ""
                for desc in cve.get("descriptions", []):
                    if desc.get("lang") == "en":
                        description = str(desc.get("value", "")).strip()
                        break
                if not description and cve.get("descriptions"):
                    description = str(cve["descriptions"][0].get("value", "")).strip()

                metrics = cve.get("metrics", {})
                cvss_v3_score = None
                cvss_v3_vector = None
                cvss_v4_score = None
                cvss_severity = None

                for key in ("cvssMetricV31", "cvssMetricV30"):
                    metric_list = metrics.get(key) or []
                    if metric_list:
                        cvss_data = metric_list[0].get("cvssData", {})
                        cvss_v3_score = cvss_data.get("baseScore")
                        cvss_v3_vector = cvss_data.get("vectorString")
                        cvss_severity = cvss_data.get("baseSeverity") or metric_list[0].get(
                            "baseSeverity"
                        )
                        break

                v4_list = metrics.get("cvssMetricV40") or []
                if v4_list:
                    cvss_v4_score = v4_list[0].get("cvssData", {}).get("baseScore")
                    if not cvss_severity:
                        cvss_severity = v4_list[0].get("cvssData", {}).get("baseSeverity")

                cwe_ids: list[str] = []
                for weakness in cve.get("weaknesses", []):
                    for desc in weakness.get("description", []):
                        val = str(desc.get("value", "")).strip()
                        if val.startswith("CWE-") and val not in cwe_ids:
                            cwe_ids.append(val)

                cpe_uris = _extract_cpe_matches(cve.get("configurations", []))

                references = []
                has_poc = False
                has_patch = False
                for ref in cve.get("references", []):
                    url = str(ref.get("url", "")).strip()
                    tags = [str(t) for t in ref.get("tags", [])]
                    if any(t.lower() == "exploit" for t in tags):
                        has_poc = True
                    if any(t.lower() == "patch" for t in tags):
                        has_patch = True
                    if url:
                        references.append(
                            {
                                "url": url,
                                "source": ref.get("source"),
                                "tags": tags,
                            }
                        )

                items.append(
                    RawCollectedItem(
                        source_name=self.source_name,
                        source_url=f"https://nvd.nist.gov/vuln/detail/{cve_id}",
                        source_id=cve_id,
                        source_trust_tier=SourceTrustTier.AUTHORITATIVE,
                        intelligence_type=IntelligenceType.VULNERABILITY,
                        title=f"{cve_id} - {cvss_severity or 'UNSCORED'}",
                        description=description,
                        published_at=published_at,
                        event_at=published_at,
                        updated_at=updated_at,
                        collected_at=collected_at,
                        raw_payload=wrapper,
                        structured_hints={
                            "cve_id": cve_id,
                            "vuln_status": cve.get("vulnStatus"),
                            "cvss_v3_score": cvss_v3_score,
                            "cvss_v3_vector": cvss_v3_vector,
                            "cvss_v4_score": cvss_v4_score,
                            "cvss_severity": cvss_severity,
                            "cwe_ids": cwe_ids,
                            "cpe_uris": cpe_uris,
                            "has_poc_reference": has_poc,
                            "has_patch_reference": has_patch,
                            "references": references,
                        },
                    )
                )

            total_results = int(payload.get("totalResults", 0))
            start_index += len(vulnerabilities)
            if start_index >= total_results:
                break

        next_wm = (latest_modified + timedelta(milliseconds=1)).isoformat() if items else now.isoformat()
        return CollectorResult(items=items[: self.settings.nvd_max_results_per_run], next_watermark=next_wm)
