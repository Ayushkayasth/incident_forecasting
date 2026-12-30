"""Tests for Agent 3 (Vulnerability Exploitation Forecasting) and Bulk EPSS history."""

from __future__ import annotations

import asyncio
import csv
from datetime import timedelta
import gzip
import io
import json
from uuid import uuid4

import httpx
from fastapi.testclient import TestClient

from agents.activity_forecasting_agent.database.models import ThreatActivityForecastORM
from agents.intelligence_agent.agent import AgentToolbox, InvestigationAgent, OpenAICompatibleLLMClient
from agents.intelligence_agent.api import create_app
from agents.intelligence_agent.collectors.epss_collector import EPSSCollector, parse_epss_bulk_csv
from agents.intelligence_agent.config.settings import Settings
from agents.intelligence_agent.database import (
    IntelligenceRepository,
    create_db_engine,
    get_session_factory,
    init_db,
)
from agents.intelligence_agent.pipeline import IngestionPipeline
from agents.vuln_forecasting_agent.database.repository import VulnForecastRepository
from agents.vuln_forecasting_agent.engine.feature_builder import (
    classify_edge_exposure,
    classify_exploit_maturity,
)
from shared.schemas.intelligence import (
    EntityType,
    ExtractedEntity,
    IntelligenceType,
    NormalizedIntelligenceRecord,
    Provenance,
    SourceTrustTier,
    VerificationStatus,
    VulnerabilityMetrics,
)
from shared.time_utils import now_ist, to_utc


def _make_cve_rec(
    *,
    source_name: str,
    source_id: str,
    cve_id: str,
    title: str,
    published_at,
    cvss_v3: float | None = 8.8,
    cvss_vec: str | None = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
    epss: float | None = 0.08,
    is_kev: bool = False,
    kev_date_added=None,
    has_poc: bool = False,
    cwe_ids: list[str] | None = None,
    entities: list[ExtractedEntity] | None = None,
    verif: VerificationStatus = VerificationStatus.UNVERIFIED,
    trust_tier: SourceTrustTier = SourceTrustTier.AUTHORITATIVE,
) -> NormalizedIntelligenceRecord:
    return NormalizedIntelligenceRecord(
        record_id=str(uuid4()),
        source_name=source_name,
        source_url=f"https://example.com/{source_id}",
        source_id=source_id,
        intelligence_type=IntelligenceType.EXPLOIT_EVIDENCE if is_kev else IntelligenceType.VULNERABILITY,
        title=title,
        description=title,
        entities=entities
        or [ExtractedEntity(entity_type=EntityType.CVE, value=cve_id, normalized_value=cve_id)],
        vulnerability_metrics=VulnerabilityMetrics(
            cve_id=cve_id,
            cvss_v3_score=cvss_v3,
            cvss_v3_vector=cvss_vec,
            epss_score=epss,
            epss_percentile=0.9 if epss and epss > 0.5 else 0.5,
            is_kev=is_kev,
            kev_date_added=kev_date_added,
            has_poc_reference=has_poc,
            cwe_ids=cwe_ids or [],
        ),
        provenance=Provenance(
            source_name=source_name,
            source_url=f"https://example.com/{source_id}",
            source_id=source_id,
            source_trust_tier=trust_tier,
            published_at=published_at,
            event_at=published_at,
            collected_at=published_at,
            raw_snapshot_id=str(uuid4()),
            content_hash=f"hash-{source_id}",
            is_untrusted_text=False,
        ),
        confidence=0.9 if trust_tier == SourceTrustTier.AUTHORITATIVE else 0.6,
        verification_status=verif,
    )


def test_bulk_epss_csv_parsing_and_history_deltas() -> None:
    sample_csv = (
        "#model_version:v2026.01.01,score_date:2026-12-29\n"
        "cve,epss,percentile\n"
        "CVE-2026-11111,0.45123,0.97123\n"
        "CVE-2026-22222,0.00210,0.42000\n"
        "CVE-2026-33333,0.89000,0.99800\n"
    )
    gz = gzip.compress(sample_csv.encode("utf-8"))
    rows, score_date = parse_epss_bulk_csv(gz, target_cves={"CVE-2026-11111", "CVE-2026-33333"})
    assert score_date == "2026-12-29"
    assert {r["cve"] for r in rows} == {"CVE-2026-11111", "CVE-2026-33333"}

    # Async bulk collector test with mock HTTP transport
    settings = Settings(database_url="sqlite:///:memory:", enable_scheduler=False, epss_use_bulk_csv=True)
    transport = httpx.MockTransport(lambda req: httpx.Response(200, content=gz))
    collector = EPSSCollector(settings, client=httpx.AsyncClient(transport=transport))
    res = asyncio.run(collector.collect(context={"cve_ids": ["CVE-2026-11111"]}))
    assert len(res.items) == 1
    assert res.items[0].structured_hints["epss_score"] == 0.45123
    assert res.next_watermark == "2026-12-29"

    # History delta calculation
    engine = create_db_engine(settings.database_url)
    init_db(engine)
    sf = get_session_factory(engine)
    now = now_ist()
    d_now = now.strftime("%Y-%m-%d")
    d_10 = (now - timedelta(days=10)).strftime("%Y-%m-%d")
    with sf() as db:
        irepo = IntelligenceRepository(db)
        inserted = irepo.upsert_epss_history_batch(
            [
                {"cve_id": "CVE-2026-11111", "score_date": d_10, "epss_score": 0.10, "epss_percentile": 0.7},
                {"cve_id": "CVE-2026-11111", "score_date": d_now, "epss_score": 0.35, "epss_percentile": 0.95},
            ]
        )
        assert inserted == 2
        # Duplicate day insert is idempotent
        assert irepo.upsert_epss_history_batch(
            [{"cve_id": "CVE-2026-11111", "score_date": d_now, "epss_score": 0.35, "epss_percentile": 0.95}]
        ) == 0
        db.commit()
        deltas = VulnForecastRepository(db).get_epss_deltas(as_of=now)
        assert round(deltas["CVE-2026-11111"]["delta_7d"], 4) == 0.25


def test_exploit_maturity_and_edge_exposure_classification() -> None:
    assert classify_edge_exposure("Fortinet FortiOS SSL-VPN auth bypass") == "vpn_firewall"
    assert classify_edge_exposure("Microsoft Exchange Server RCE") == "mail_collab"
    assert classify_edge_exposure("Siemens SCADA PLC overflow") == "ot_ics"
    assert classify_edge_exposure("Apache Tomcat path traversal") == "web_server_cms"
    assert classify_edge_exposure("Generic helper library bug") == "library_other"

    assert classify_exploit_maturity(
        is_kev=False, has_poc_ref=False, github_poc_count=0,
        verif_status="unverified", title_desc_blob="Low severity typo", source_names={"nist_nvd"}
    ) == 0
    assert classify_exploit_maturity(
        is_kev=False, has_poc_ref=False, github_poc_count=1,
        verif_status="unverified", title_desc_blob="[GitHub] user/CVE-2026-1", source_names={"dynamic_osint"}
    ) == 1
    assert classify_exploit_maturity(
        is_kev=False, has_poc_ref=True, github_poc_count=0,
        verif_status="unverified", title_desc_blob="NVD entry", source_names={"nist_nvd"}
    ) == 2
    assert classify_exploit_maturity(
        is_kev=False, has_poc_ref=False, github_poc_count=0,
        verif_status="corroborated", title_desc_blob="Metasploit module released in the wild", source_names={"rss_osint"}
    ) == 3


def test_agent3_fusion_queues_lookahead_backtest_and_auth() -> None:
    settings = Settings(
        database_url="sqlite:///:memory:",
        enable_scheduler=False,
        api_auth_token="secret-token",
    )
    engine = create_db_engine(settings.database_url)
    init_db(engine)
    sf = get_session_factory(engine)
    now = now_ist()
    cutoff = now - timedelta(days=5)

    with sf() as db:
        irepo = IntelligenceRepository(db)
        # CVE A: High-risk VPN bug at cutoff (not KEV yet at cutoff), added to KEV at cutoff + 2d!
        cve_a_v1 = _make_cve_rec(
            source_name="nist_nvd",
            source_id="a-v1",
            cve_id="CVE-2026-10001",
            title="Fortinet FortiOS SSL-VPN working exploit proof-of-concept",
            published_at=cutoff - timedelta(days=2),
            cvss_v3=9.8,
            epss=0.45,
            is_kev=False,
            has_poc=True,
            entities=[
                ExtractedEntity(entity_type=EntityType.CVE, value="CVE-2026-10001", normalized_value="CVE-2026-10001"),
                ExtractedEntity(entity_type=EntityType.VENDOR, value="Fortinet", normalized_value="fortinet"),
            ],
        )
        irepo.upsert_record(cve_a_v1, {"v": 1})
        # CVE A later added to CISA KEV strictly AFTER cutoff -> future label y=1
        cve_a_kev = _make_cve_rec(
            source_name="cisa_kev",
            source_id="a-kev",
            cve_id="CVE-2026-10001",
            title="Fortinet FortiOS KEV",
            published_at=cutoff + timedelta(days=2),
            is_kev=True,
            kev_date_added=cutoff + timedelta(days=2),
            verif=VerificationStatus.CONFIRMED_EXPLOITED,
        )
        irepo.upsert_record(cve_a_kev, {"kev": True})

        # CVE B: Borderline high-CVSS bug with missing EPSS & unverified chatter -> Verify-First queue
        cve_b = _make_cve_rec(
            source_name="rss_osint",
            source_id="b-1",
            cve_id="CVE-2026-20002",
            title="Zero-day RCE exploit chatter around AcmeBox appliance",
            published_at=cutoff - timedelta(days=1),
            cvss_v3=8.1,
            epss=None,
            is_kev=False,
            verif=VerificationStatus.UNVERIFIED,
            trust_tier=SourceTrustTier.OSINT_UNVERIFIED,
        )
        irepo.upsert_record(cve_b, {"b": 1})

        # CVE C: Low-severity library bug (not exploited)
        cve_c = _make_cve_rec(
            source_name="nist_nvd",
            source_id="c-1",
            cve_id="CVE-2026-30003",
            title="Minor text formatting issue in helper library",
            published_at=cutoff - timedelta(days=3),
            cvss_v3=3.1,
            cvss_vec="CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:U/C:N/I:L/A:N",
            epss=0.002,
            is_kev=False,
        )
        irepo.upsert_record(cve_c, {"c": 1})

        # Agent 2 surging forecast for vendor:fortinet strictly on/before cutoff
        db.add(
            ThreatActivityForecastORM(
                forecast_id=str(uuid4()),
                run_id="a2-run-1",
                as_of=to_utc(cutoff - timedelta(hours=2)),
                horizon_days=7,
                is_latest=True,
                node_id="n-fortinet",
                entity_type="vendor",
                canonical_name="fortinet",
                display_name="Fortinet",
                forecast_score=0.82,
                graph_centrality=0.75,
                kev_count_7d=2,
                trend_label="surge",
                linked_actors=["APT29"],
                linked_malware=["LockBit"],
            )
        )
        db.commit()

    pipeline = IngestionPipeline(settings, sf, collectors={})
    app = create_app(settings=settings, pipeline=pipeline)
    headers = {"Authorization": "Bearer secret-token"}

    with TestClient(app) as client:
        assert client.get("/api/v1/vuln-forecasts/health").status_code == 200
        # Unauthenticated POST must be blocked
        assert client.post("/api/v1/vuln-forecasts/run").status_code == 401

        # Historical look-ahead-free run as of `cutoff` must NOT see CVE-2026-10001 as already KEV
        r_hist = client.post(
            "/api/v1/vuln-forecasts/run",
            params={"as_of": cutoff.isoformat(), "horizon_days": 14, "persist_live": True},
            headers=headers,
        )
        assert r_hist.status_code == 200
        assert r_hist.json()["cves_scored"] == 3

        detail_a = client.get("/api/v1/vuln-forecasts/forecasts/CVE-2026-10001").json()
        assert detail_a["forecast"]["is_already_kev"] is False  # zero look-ahead leakage!
        assert detail_a["forecast"]["agent2_max_surge_score"] == 0.82
        assert detail_a["forecast"]["edge_exposure_class"] == "vpn_firewall"
        assert detail_a["forecast"]["queue_type"] == "patch_now"
        assert "APT29" in detail_a["forecast"]["linked_actors"]

        detail_b = client.get("/api/v1/vuln-forecasts/forecasts/CVE-2026-20002").json()
        assert detail_b["forecast"]["queue_type"] == "verify_first"
        assert detail_b["forecast"]["needs_agent1_investigation"] is True

        detail_c = client.get("/api/v1/vuln-forecasts/forecasts/CVE-2026-30003").json()
        assert detail_c["forecast"]["queue_type"] == "monitor"
        assert detail_a["forecast"]["exploit_probability"] > detail_c["forecast"]["exploit_probability"]

        # Rolling ablation ladder backtest catches CVE-2026-10001 2.0 days early!
        bt = client.post(
            "/api/v1/vuln-forecasts/backtest",
            json={"as_of_dates": [cutoff.isoformat()], "horizon_days": 7, "label_mode": "kev_only"},
            headers=headers,
        )
        assert bt.status_code == 200
        bt_data = bt.json()
        assert bt_data["total_evaluated"] == 3
        assert bt_data["positive_count"] == 1
        models_map = {m["model_name"]: m for m in bt_data["ablation"]}
        assert set(models_map.keys()) == {
            "cvss_only",
            "epss_only",
            "cvss_plus_epss",
            "agent1_features",
            "agent1_plus_agent2_fusion",
        }
        assert models_map["agent1_plus_agent2_fusion"]["pr_auc"] == 1.0
        assert models_map["agent1_plus_agent2_fusion"]["median_kev_lead_days"] is not None

        # CSV export works
        csv_resp = client.get("/api/v1/vuln-forecasts/forecasts/export.csv")
        assert csv_resp.status_code == 200
        csv_rows = list(csv.DictReader(io.StringIO(csv_resp.text.lstrip("\ufeff"))))
        assert len(csv_rows) == 3
        assert csv_rows[0]["as_of_ist"].endswith("IST")


def test_agent3_autonomous_escalation_and_budget() -> None:
    calls = {"n": 0}

    def llm_handler(req: httpx.Request) -> httpx.Response:
        del req
        calls["n"] += 1
        return httpx.Response(
            200,
            json={
                "model": "qwen/qwen3.5-9b",
                "usage": {"total_tokens": 300},
                "choices": [
                    {
                        "message": {
                            "content": json.dumps(
                                {
                                    "summary": "Verified chatter for CVE-2026-88888.",
                                    "findings": ["No Metasploit module yet."],
                                    "recommended_verification_status": "corroborated",
                                    "recommended_confidence": 0.7,
                                    "extracted_entities": [],
                                    "evidence_urls": [],
                                    "requires_human_approval": True,
                                }
                            )
                        }
                    }
                ],
            },
        )

    settings = Settings(
        database_url="sqlite:///:memory:",
        enable_scheduler=False,
        llm_api_key="test-key",
        llm_min_interval_seconds=0.0,
        auto_investigate_max_per_day=1,
    )
    engine = create_db_engine(settings.database_url)
    init_db(engine)
    sf = get_session_factory(engine)
    now = now_ist()

    with sf() as db:
        irepo = IntelligenceRepository(db)
        irepo.upsert_record(
            _make_cve_rec(
                source_name="rss_osint",
                source_id="esc-1",
                cve_id="CVE-2026-88888",
                title="RCE exploit rumor for AcmeEdge",
                published_at=now - timedelta(hours=4),
                cvss_v3=8.6,
                epss=None,
                is_kev=False,
                verif=VerificationStatus.UNVERIFIED,
                trust_tier=SourceTrustTier.OSINT_UNVERIFIED,
            ),
            {"id": 1},
        )
        db.commit()

    llm_client = OpenAICompatibleLLMClient(
        settings, client=httpx.AsyncClient(transport=httpx.MockTransport(llm_handler))
    )
    pipeline = IngestionPipeline(settings, sf, collectors={})
    investigator = InvestigationAgent(
        settings, sf, llm_client, toolbox=AgentToolbox(settings, sf, pipeline=pipeline)
    )
    app = create_app(settings=settings, pipeline=pipeline, investigator=investigator)

    with TestClient(app) as client:
        assert client.post("/api/v1/vuln-forecasts/run").status_code == 200
        res1 = asyncio.run(app.state.vuln_analyzer.run_autonomous_escalation_cycle())
        assert res1["status"] == "completed"
        assert res1["cve_id"] == "CVE-2026-88888"
        assert calls["n"] == 1

        # 2nd cycle must skip due to daily cap / 24h dedup
        res2 = asyncio.run(app.state.vuln_analyzer.run_autonomous_escalation_cycle())
        assert res2["status"] in {"no_op", "skipped"}
        assert calls["n"] == 1

        escs = client.get("/api/v1/vuln-forecasts/escalations").json()
        assert len(escs) == 1
        assert escs[0]["cve_id"] == "CVE-2026-88888"
