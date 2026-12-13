"""End-to-end tests for ingestion pipeline, deduplication, history, and FastAPI routes."""

from __future__ import annotations

import csv
import io

import httpx
import pytest
from fastapi.testclient import TestClient

from agents.intelligence_agent.api import create_app
from agents.intelligence_agent.collectors import (
    EPSSCollector,
    KEVCollector,
    NVDCollector,
    OTXCollector,
)
from agents.intelligence_agent.collectors.base import IntervalRateLimiter
from agents.intelligence_agent.config.settings import Settings
from agents.intelligence_agent.database import create_db_engine, get_session_factory, init_db
from agents.intelligence_agent.pipeline import IngestionPipeline
from shared.schemas.intelligence import CollectionRunStatus, VerificationStatus


def _build_test_app():
    state = {"nvd_score": 9.8, "kev_version": "2026.12.01"}

    def kev_handler(req: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={
                "catalogVersion": state["kev_version"],
                "dateReleased": "2026-12-01T00:00:00Z",
                "vulnerabilities": [
                    {
                        "cveID": "CVE-2024-1234",
                        "vendorProject": "Acme",
                        "product": "EdgeGateway",
                        "vulnerabilityName": "Acme EdgeGateway RCE",
                        "dateAdded": "2026-11-30",
                        "shortDescription": "Actively exploited RCE.",
                        "requiredAction": "Patch immediately",
                        "dueDate": "2026-12-21",
                        "knownRansomwareCampaignUse": "Known",
                    }
                ],
            },
        )

    def nvd_handler(req: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={
                "totalResults": 1,
                "vulnerabilities": [
                    {
                        "cve": {
                            "id": "CVE-2024-1234",
                            "published": "2026-11-28T10:00:00.000Z",
                            "lastModified": "2026-11-30T10:00:00.000Z",
                            "descriptions": [{"lang": "en", "value": "RCE in EdgeGateway."}],
                            "metrics": {
                                "cvssMetricV31": [
                                    {
                                        "cvssData": {
                                            "baseScore": state["nvd_score"],
                                            "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                                            "baseSeverity": "CRITICAL",
                                        }
                                    }
                                ]
                            },
                            "references": [],
                        }
                    }
                ],
            },
        )

    def epss_handler(req: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={
                "data": [
                    {
                        "cve": "CVE-2024-1234",
                        "epss": "0.94100",
                        "percentile": "0.99800",
                        "date": "2026-12-01",
                    }
                ]
            },
        )

    def otx_handler(req: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={
                "results": [
                    {
                        "id": "pulse-999",
                        "name": "EdgeGateway Exploitation Wave",
                        "description": "Tracking CVE-2024-1234",
                        "created": "2026-11-30T05:00:00Z",
                        "modified": "2026-12-01T05:00:00Z",
                        "adversary": "VoltExample",
                        "malware_families": [{"display_name": "GateBot"}],
                        "attack_ids": [{"id": "T1190"}],
                        "indicators": [{"type": "CVE", "indicator": "CVE-2024-1234"}],
                    }
                ],
                "next": None,
            },
        )

    settings = Settings(
        database_url="sqlite:///:memory:",
        otx_api_key="test-otx-key",
        enable_scheduler=False,
    )
    engine = create_db_engine(settings.database_url)
    init_db(engine)
    session_factory = get_session_factory(engine)

    collectors = {
        "cisa_kev": KEVCollector(
            settings, client=httpx.AsyncClient(transport=httpx.MockTransport(kev_handler))
        ),
        "nist_nvd": NVDCollector(
            settings,
            client=httpx.AsyncClient(transport=httpx.MockTransport(nvd_handler)),
            rate_limiter=IntervalRateLimiter(0.0),
        ),
        "first_epss": EPSSCollector(
            settings,
            client=httpx.AsyncClient(transport=httpx.MockTransport(epss_handler)),
            rate_limiter=IntervalRateLimiter(0.0),
        ),
        "alienvault_otx": OTXCollector(
            settings,
            client=httpx.AsyncClient(transport=httpx.MockTransport(otx_handler)),
            rate_limiter=IntervalRateLimiter(0.0),
        ),
    }

    pipeline = IngestionPipeline(settings, session_factory, collectors=collectors)
    app = create_app(settings=settings, pipeline=pipeline)
    return app, state


def test_end_to_end_pipeline_dedup_history_and_correlation_api() -> None:
    app, state = _build_test_app()
    with TestClient(app) as client:
        # 1. Trigger full collection across all 4 sources
        resp = client.post("/api/v1/intelligence/collect")
        assert resp.status_code == 200
        runs = resp.json()
        assert len(runs) == 4
        assert all(r["status"] == CollectionRunStatus.SUCCEEDED.value for r in runs)
        assert all(r["records_created"] == 1 for r in runs)

        # 2. Check /health and /records filtering
        health = client.get("/health").json()
        assert health["stats"]["total_records"] == 4
        assert health["stats"]["total_raw_snapshots"] == 4

        records_resp = client.get("/api/v1/intelligence/records?cve_id=CVE-2024-1234").json()
        assert records_resp["total"] == 4
        nvd_rec = next(
            r for r in records_resp["items"] if r["source_name"] == "nist_nvd"
        )
        assert nvd_rec["verification_status"] == VerificationStatus.CORROBORATED.value
        assert set(nvd_rec["corroborating_sources"]) == {
            "alienvault_otx",
            "cisa_kev",
            "first_epss",
        }

        # 3. Check unified CVE correlation endpoint
        cve_view = client.get("/api/v1/intelligence/cves/CVE-2024-1234").json()
        assert cve_view["independent_source_count"] == 4
        assert cve_view["is_kev"] is True
        assert cve_view["cvss_v3_score"] == pytest.approx(9.8)
        assert cve_view["epss_score"] == pytest.approx(0.941)
        assert "VoltExample" in cve_view["threat_actors"]
        assert "GateBot" in cve_view["malware_families"]

        # 4. Re-running NVD with identical data should produce unchanged=1 and version=1
        repeat_run = client.post("/api/v1/intelligence/collect/nist_nvd").json()
        assert repeat_run["records_unchanged"] == 1
        assert repeat_run["records_updated"] == 0

        # 5. Updating upstream NVD data should create version 2 and preserve version 1 history
        state["nvd_score"] = 9.9
        update_run = client.post("/api/v1/intelligence/collect/nist_nvd").json()
        assert update_run["records_updated"] == 1

        history = client.get(
            f"/api/v1/intelligence/records/{nvd_rec['record_id']}/history"
        ).json()
        assert len(history["versions"]) == 2
        assert history["versions"][0]["version"] == 1
        assert history["versions"][0]["record"]["vulnerability_metrics"]["cvss_v3_score"] == 9.8
        assert history["versions"][1]["version"] == 2
        assert history["versions"][1]["record"]["vulnerability_metrics"]["cvss_v3_score"] == 9.9


@pytest.mark.asyncio
async def test_chunked_batch_ingestion_over_100_items(tmp_path) -> None:
    vulns = [
        {
            "cveID": f"CVE-2025-{1000 + i:04d}",
            "vendorProject": "Acme",
            "product": f"Service{i}",
            "vulnerabilityName": f"Acme Service{i} Vuln",
            "dateAdded": "2026-12-01",
            "shortDescription": f"Actively exploited issue {i}.",
            "requiredAction": "Apply patch",
            "dueDate": "2026-12-21",
            "knownRansomwareCampaignUse": "Unknown",
        }
        for i in range(150)
    ]
    state = {"version": "2026.12.01"}

    def kev_handler(req: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={
                "catalogVersion": state["version"],
                "dateReleased": "2026-12-01T00:00:00Z",
                "vulnerabilities": vulns,
            },
        )

    db_path = tmp_path / "batch.db"
    engine = create_db_engine(f"sqlite:///{db_path}")
    init_db(engine)
    session_factory = get_session_factory(engine)
    settings = Settings(database_url=f"sqlite:///{db_path}", request_min_interval_seconds=0.0)
    client = httpx.AsyncClient(transport=httpx.MockTransport(kev_handler))
    pipeline = IngestionPipeline(
        settings=settings,
        session_factory=session_factory,
        collectors={"cisa_kev": KEVCollector(settings, client=client)},
    )

    try:
        first = await pipeline.run_source("cisa_kev")
        assert first.status == CollectionRunStatus.SUCCEEDED
        assert first.records_created == 150

        state["version"] = "2026.12.02"
        vulns[0]["shortDescription"] = "Updated exploitation details."
        second = await pipeline.run_source("cisa_kev", force_full=True)
        assert second.status == CollectionRunStatus.SUCCEEDED
        assert second.records_updated == 1
        assert second.records_unchanged == 149
    finally:
        await client.aclose()
        engine.dispose()


def test_csv_export_endpoint_and_dashboard_button() -> None:
    app, _ = _build_test_app()
    with TestClient(app) as client:
        assert client.post("/api/v1/intelligence/collect/cisa_kev").status_code == 200
        assert client.post("/api/v1/intelligence/collect/nist_nvd").status_code == 200

        dash = client.get("/dashboard")
        assert dash.status_code == 200
        assert "rec-export-csv-btn" in dash.text

        resp_all = client.get("/api/v1/intelligence/records/export.csv")
        assert resp_all.status_code == 200
        assert "text/csv" in resp_all.headers["content-type"]
        rows_all = list(csv.DictReader(io.StringIO(resp_all.text.lstrip("\ufeff"))))
        assert len(rows_all) == 2
        assert rows_all[0]["collected_at_ist"].endswith("IST")

        resp_kev = client.get("/api/v1/intelligence/records/export.csv?source_name=cisa_kev")
        assert resp_kev.status_code == 200
        rows_kev = list(csv.DictReader(io.StringIO(resp_kev.text.lstrip("\ufeff"))))
        assert len(rows_kev) == 1
        assert rows_kev[0]["source_name"] == "cisa_kev"
        assert rows_kev[0]["cve_id"] == "CVE-2024-1234"
        assert rows_kev[0]["is_kev"] == "True"

        assert client.get("/healthz").json() == {"status": "ok"}
        render_probe = client.get("/health", headers={"User-Agent": "Render/1.0"})
        assert render_probe.status_code == 200
        assert render_probe.json()["status"] == "ok"
