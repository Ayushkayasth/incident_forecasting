"""Tests for KEV, NVD, EPSS, and OTX collectors using MockTransport."""

from __future__ import annotations

import json

import httpx
import pytest

from agents.intelligence_agent.collectors import (
    EPSSCollector,
    KEVCollector,
    NVDCollector,
    OTXCollector,
)
from agents.intelligence_agent.collectors.base import IntervalRateLimiter
from agents.intelligence_agent.config.settings import Settings
from shared.schemas.intelligence import IntelligenceType


def _test_settings(**overrides) -> Settings:
    defaults = dict(
        database_url="sqlite:///:memory:",
        enable_scheduler=False,
        max_retries=2,
    )
    defaults.update(overrides)
    return Settings(**defaults)


@pytest.mark.asyncio
async def test_kev_collector_parses_and_skips_same_catalog_version() -> None:
    payload = {
        "catalogVersion": "2026.12.01",
        "dateReleased": "2026-12-01T12:00:00Z",
        "vulnerabilities": [
            {
                "cveID": "CVE-2024-1234",
                "vendorProject": "Acme",
                "product": "EdgeGateway",
                "vulnerabilityName": "Acme EdgeGateway RCE",
                "dateAdded": "2026-11-30",
                "shortDescription": "Remote code execution via crafted packet.",
                "requiredAction": "Apply vendor patch immediately.",
                "dueDate": "2026-12-21",
                "knownRansomwareCampaignUse": "Known",
                "notes": "https://vendor.example.com/advisory/123",
                "cwes": ["CWE-78"],
            }
        ],
    }

    transport = httpx.MockTransport(lambda req: httpx.Response(200, json=payload))
    async with httpx.AsyncClient(transport=transport) as client:
        collector = KEVCollector(_test_settings(), client=client)
        res = await collector.collect()
        assert len(res.items) == 1
        assert res.next_watermark == "2026.12.01"
        item = res.items[0]
        assert item.source_id == "CVE-2024-1234"
        assert item.intelligence_type == IntelligenceType.EXPLOIT_EVIDENCE
        assert item.structured_hints["known_ransomware_campaign_use"] == "Known"

        skipped = await collector.collect(watermark="2026.12.01")
        assert skipped.items == []
        assert skipped.next_watermark == "2026.12.01"


@pytest.mark.asyncio
async def test_nvd_collector_pagination_and_retry() -> None:
    calls = {"count": 0}

    def handler(request: httpx.Request) -> httpx.Response:
        calls["count"] += 1
        if calls["count"] == 1:
            return httpx.Response(429, headers={"Retry-After": "0"})
        start_index = int(request.url.params.get("startIndex", "0"))
        if start_index == 0:
            body = {
                "totalResults": 2,
                "vulnerabilities": [
                    {
                        "cve": {
                            "id": "CVE-2024-1234",
                            "published": "2026-11-28T10:00:00.000Z",
                            "lastModified": "2026-11-30T08:00:00.000Z",
                            "vulnStatus": "Analyzed",
                            "descriptions": [
                                {"lang": "en", "value": "Command injection in EdgeGateway."}
                            ],
                            "metrics": {
                                "cvssMetricV31": [
                                    {
                                        "cvssData": {
                                            "baseScore": 9.8,
                                            "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                                            "baseSeverity": "CRITICAL",
                                        }
                                    }
                                ]
                            },
                            "weaknesses": [
                                {"description": [{"lang": "en", "value": "CWE-78"}]}
                            ],
                            "configurations": [
                                {
                                    "nodes": [
                                        {
                                            "cpeMatch": [
                                                {
                                                    "criteria": "cpe:2.3:a:acme:edge_gateway:2.1:*:*:*:*:*:*:*"
                                                }
                                            ]
                                        }
                                    ]
                                }
                            ],
                            "references": [
                                {
                                    "url": "https://exploit.example.com/poc",
                                    "tags": ["Exploit"],
                                },
                                {
                                    "url": "https://vendor.example.com/patch",
                                    "tags": ["Patch"],
                                },
                            ],
                        }
                    }
                ],
            }
        else:
            body = {
                "totalResults": 2,
                "vulnerabilities": [
                    {
                        "cve": {
                            "id": "CVE-2024-5678",
                            "published": "2026-11-29T10:00:00.000Z",
                            "lastModified": "2026-11-30T09:00:00.000Z",
                            "descriptions": [{"lang": "en", "value": "Info leak."}],
                            "metrics": {},
                            "references": [],
                        }
                    }
                ],
            }
        return httpx.Response(200, json=body)

    transport = httpx.MockTransport(handler)
    async with httpx.AsyncClient(transport=transport) as client:
        collector = NVDCollector(
            _test_settings(nvd_max_results_per_run=10),
            client=client,
            rate_limiter=IntervalRateLimiter(0.0),
        )
        res = await collector.collect()
        assert calls["count"] == 3  # 1 retry + 2 pages
        assert len(res.items) == 2
        first = res.items[0]
        assert first.source_id == "CVE-2024-1234"
        assert first.structured_hints["cvss_v3_score"] == 9.8
        assert first.structured_hints["has_poc_reference"] is True
        assert first.structured_hints["has_patch_reference"] is True


@pytest.mark.asyncio
async def test_nvd_collector_falls_back_when_api_key_invalid() -> None:
    seen_headers: list[bool] = []

    def handler(request: httpx.Request) -> httpx.Response:
        has_key = "apiKey" in request.headers
        seen_headers.append(has_key)
        if has_key:
            return httpx.Response(404, headers={"message": "Invalid apiKey."})
        return httpx.Response(200, json={"totalResults": 0, "vulnerabilities": []})

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        collector = NVDCollector(
            _test_settings(nvd_api_key="unactivated-key"),
            client=client,
            rate_limiter=IntervalRateLimiter(0.0),
        )
        res = await collector.collect()
        assert res.items == []
        assert seen_headers == [True, False]


@pytest.mark.asyncio
async def test_epss_collector_batches_cves() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        cves = request.url.params.get("cve", "").split(",")
        return httpx.Response(
            200,
            json={
                "data": [
                    {"cve": cve, "epss": "0.87123", "percentile": "0.99210", "date": "2026-12-01"}
                    for cve in cves
                    if cve
                ]
            },
        )

    transport = httpx.MockTransport(handler)
    async with httpx.AsyncClient(transport=transport) as client:
        collector = EPSSCollector(
            _test_settings(epss_batch_size=1),
            client=client,
            rate_limiter=IntervalRateLimiter(0.0),
        )
        res = await collector.collect(context={"cve_ids": ["CVE-2024-1234", "CVE-2024-5678"]})
        assert len(res.items) == 2
        assert res.items[0].structured_hints["epss_score"] == pytest.approx(0.87123)
        assert res.next_watermark == "2026-12-01"


@pytest.mark.asyncio
async def test_otx_collector_skips_without_key_and_parses_with_key() -> None:
    collector_no_key = OTXCollector(_test_settings(otx_api_key=None))
    skipped = await collector_no_key.collect()
    assert skipped.skipped_reason is not None
    assert skipped.items == []

    pulse_payload = {
        "results": [
            {
                "id": "pulse-abc-123",
                "name": "APT-Example EdgeGateway Campaign",
                "description": "Exploiting CVE-2024-1234 via 198.51.100.42",
                "created": "2026-11-30T01:00:00Z",
                "modified": "2026-12-01T02:00:00Z",
                "adversary": "APT-Example",
                "malware_families": [{"display_name": "EdgeLoader"}, "CobaltStrike"],
                "attack_ids": [{"id": "T1190"}, "T1059"],
                "indicators": [
                    {"type": "IPv4", "indicator": "198.51.100.42"},
                    {"type": "CVE", "indicator": "CVE-2024-1234"},
                ],
                "references": ["https://intel.example.com/report"],
            }
        ],
        "next": None,
    }
    transport = httpx.MockTransport(
        lambda req: httpx.Response(200, text=json.dumps(pulse_payload))
    )
    async with httpx.AsyncClient(transport=transport) as client:
        collector = OTXCollector(
            _test_settings(otx_api_key="dummy-key"),
            client=client,
            rate_limiter=IntervalRateLimiter(0.0),
        )
        res = await collector.collect()
        assert res.skipped_reason is None
        assert len(res.items) == 1
        assert res.items[0].intelligence_type == IntelligenceType.THREAT_CAMPAIGN
        assert res.items[0].structured_hints["adversary"] == "APT-Example"
