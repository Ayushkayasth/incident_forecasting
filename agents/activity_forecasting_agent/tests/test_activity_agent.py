"""Tests for Agent 2 (Threat Correlation & External Activity Forecasting)."""

from __future__ import annotations

import csv
from datetime import timedelta
import io
import json
from uuid import uuid4

import httpx
from fastapi.testclient import TestClient

from agents.activity_forecasting_agent.engine.canonicalizer import canonicalize_entity
from agents.intelligence_agent.agent import AgentToolbox, InvestigationAgent, OpenAICompatibleLLMClient
from agents.intelligence_agent.api import create_app
from agents.intelligence_agent.config.settings import Settings
from agents.intelligence_agent.database import (
    IntelligenceRepository,
    create_db_engine,
    get_session_factory,
    init_db,
)
from agents.intelligence_agent.pipeline import IngestionPipeline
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
from shared.time_utils import now_ist


def _make_record(
    *,
    source_name: str,
    source_id: str,
    title: str,
    published_at,
    cve_id: str | None = None,
    entities: list[ExtractedEntity] | None = None,
    is_kev: bool = False,
    epss_score: float | None = None,
    trust_tier: SourceTrustTier = SourceTrustTier.AUTHORITATIVE,
    verif: VerificationStatus = VerificationStatus.UNVERIFIED,
) -> NormalizedIntelligenceRecord:
    rec_id = str(uuid4())
    return NormalizedIntelligenceRecord(
        record_id=rec_id,
        source_name=source_name,
        source_url=f"https://example.com/{source_id}",
        source_id=source_id,
        intelligence_type=IntelligenceType.THREAT_CAMPAIGN if not cve_id else IntelligenceType.VULNERABILITY,
        title=title,
        description=title,
        entities=entities or [],
        vulnerability_metrics=VulnerabilityMetrics(
            cve_id=cve_id,
            is_kev=is_kev,
            epss_score=epss_score,
        )
        if (cve_id or is_kev or epss_score is not None)
        else None,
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
        confidence=0.85,
        verification_status=verif,
    )


def test_canonicalizer_merges_mitre_suffix_and_cpe() -> None:
    actor = canonicalize_entity(
        {"entity_type": "threat_actor", "value": "Cobalt Strike - S0154", "normalized_value": "cobalt strike - s0154"}
    )
    assert actor == [("threat_actor", "cobalt strike", "Cobalt Strike")]

    cpe = canonicalize_entity(
        {
            "entity_type": "cpe",
            "value": "cpe:2.3:a:fortinet:fortios:7.2:*:*:*:*:*:*:*",
            "normalized_value": "cpe:2.3:a:fortinet:fortios:7.2:*:*:*:*:*:*:*",
        }
    )
    assert ("vendor", "fortinet", "Fortinet") in cpe
    assert ("product", "fortinet:fortios", "fortinet:fortios") in cpe


def test_agent2_correlation_surge_forecasting_and_lookahead_guard() -> None:
    settings = Settings(database_url="sqlite:///:memory:", enable_scheduler=False)
    engine = create_db_engine(settings.database_url)
    init_db(engine)
    session_factory = get_session_factory(engine)

    now = now_ist()
    with session_factory() as db:
        repo = IntelligenceRepository(db)
        # 1. Baseline 20 days ago: 1 historical mention for Fortinet/Emperador
        old_rec = _make_record(
            source_name="nist_nvd",
            source_id="old-1",
            title="Old Fortinet issue",
            published_at=now - timedelta(days=20),
            cve_id="CVE-2026-10001",
            entities=[
                ExtractedEntity(entity_type=EntityType.CVE, value="CVE-2026-10001", normalized_value="CVE-2026-10001"),
                ExtractedEntity(entity_type=EntityType.VENDOR, value="Fortinet", normalized_value="fortinet"),
                ExtractedEntity(entity_type=EntityType.PRODUCT, value="FortiOS", normalized_value="fortios", vendor="fortinet", product="fortios"),
            ],
        )
        repo.upsert_record(old_rec, {"id": "old-1"})

        # 2. Recent 4 days: 5 surging reports linking Emperador -> LockBit -> Fortinet -> CVE-2026-99999 + pre-CVE OSINT
        for idx in range(5):
            src = ["cisa_kev", "alienvault_otx", "rss_osint", "dynamic_osint", "nist_nvd"][idx]
            cve = None if src == "rss_osint" else f"CVE-2026-9999{idx % 2}"
            rec = _make_record(
                source_name=src,
                source_id=f"surge-{idx}",
                title=f"Emperador LockBit campaign targeting Fortinet FortiOS #{idx}",
                published_at=now - timedelta(hours=idx * 10 + 1),
                cve_id=cve,
                is_kev=(src == "cisa_kev"),
                epss_score=0.82 if cve else None,
                entities=[
                    ExtractedEntity(entity_type=EntityType.THREAT_ACTOR, value="Emperador", normalized_value="emperador"),
                    ExtractedEntity(entity_type=EntityType.MALWARE, value="LockBit", normalized_value="lockbit"),
                    ExtractedEntity(entity_type=EntityType.PRODUCT, value="FortiOS", normalized_value="fortios", vendor="fortinet", product="fortios"),
                    ExtractedEntity(entity_type=EntityType.ATTACK_TECHNIQUE, value="T1190", normalized_value="T1190"),
                ]
                + (
                    [ExtractedEntity(entity_type=EntityType.CVE, value=cve, normalized_value=cve)]
                    if cve
                    else []
                ),
                verif=VerificationStatus.CONFIRMED_EXPLOITED if src == "cisa_kev" else VerificationStatus.CORROBORATED,
            )
            repo.upsert_record(rec, {"id": f"surge-{idx}"})

        # 3. Future record (+5 days) must NOT leak when as_of = now
        future_rec = _make_record(
            source_name="nist_nvd",
            source_id="future-1",
            title="Future actor FuturePhantom",
            published_at=now + timedelta(days=5),
            cve_id="CVE-2026-77777",
            entities=[
                ExtractedEntity(entity_type=EntityType.THREAT_ACTOR, value="FuturePhantom", normalized_value="futurephantom"),
            ],
        )
        repo.upsert_record(future_rec, {"id": "future-1"})
        db.commit()

    pipeline = IngestionPipeline(settings, session_factory, collectors={})
    app = create_app(settings=settings, pipeline=pipeline)

    with TestClient(app) as client:
        run_resp = client.post("/api/v1/activity/run", params={"as_of": now.isoformat()})
        assert run_resp.status_code == 200
        run_data = run_resp.json()
        assert run_data["status"] == "succeeded"
        assert run_data["records_analyzed"] == 6  # future-1 excluded
        assert run_data["nodes_upserted"] >= 6
        assert run_data["edges_upserted"] >= 4
        assert run_data["clusters_detected"] >= 1
        assert run_data["surge_count"] >= 1

        # Verify forecasts API & trend labels
        forecasts = client.get("/api/v1/activity/forecasts").json()
        names = {f["canonical_name"]: f for f in forecasts["items"]}
        assert "futurephantom" not in names
        assert "fortinet:fortios" in names
        assert names["fortinet:fortios"]["trend_label"] == "surge"
        assert names["emperador"]["trend_label"] == "surge"
        assert names["emperador"]["poisson_z_score"] > 2.0

        # Verify graph neighborhood API
        graph = client.get(
            "/api/v1/activity/graph/node",
            params={"entity_type": "threat_actor", "name": "emperador"},
        ).json()
        assert graph["center"]["canonical_name"] == "emperador"
        neighbor_names = {n["canonical_name"] for n in graph["neighbors"]}
        assert "lockbit" in neighbor_names
        assert "fortinet:fortios" in neighbor_names

        # Verify clusters include pre-CVE signal flag
        clusters = client.get("/api/v1/activity/clusters").json()
        assert any(c["has_pre_cve_signals"] for c in clusters)

        # Verify CSV export
        csv_resp = client.get("/api/v1/activity/forecasts/export.csv")
        assert csv_resp.status_code == 200
        rows = list(csv.DictReader(io.StringIO(csv_resp.text.lstrip("\ufeff"))))
        assert len(rows) == forecasts["total"]
        assert rows[0]["as_of_ist"].endswith("IST")

        # Verify UI dashboard includes Agent 2 tab
        dash = client.get("/dashboard")
        assert dash.status_code == 200
        assert "activity-tab" in dash.text


def test_agent2_autonomous_campaign_brief_caching_and_auto_escalation() -> None:
    llm_calls = {"briefs": 0, "inv": 0}

    def llm_handler(req: httpx.Request) -> httpx.Response:
        body = json.loads(req.content.decode("utf-8"))
        sys_msg = body["messages"][0]["content"]
        if "synthes" in sys_msg.lower() or "campaign hypothesis" in sys_msg.lower():
            llm_calls["briefs"] += 1
            return httpx.Response(
                200,
                json={
                    "model": "qwen/qwen3.5-9b",
                    "usage": {"total_tokens": 320},
                    "choices": [
                        {
                            "message": {
                                "content": json.dumps(
                                    {
                                        "hypothesis": "Unverified ransomware surge targeting AcmeVPN needs authoritative KEV/vendor confirmation.",
                                        "likely_attack_pattern": "VPN Edge Exploitation",
                                        "alias_candidates": ["AcmeGate"],
                                        "recommended_focus": "Verify CVE-2026-88888 advisory status.",
                                        "confidence": 0.78,
                                    }
                                )
                            }
                        }
                    ],
                },
            )
        llm_calls["inv"] += 1
        return httpx.Response(
            200,
            json={
                "model": "qwen/qwen3.5-9b",
                "usage": {"total_tokens": 250},
                "choices": [
                    {
                        "message": {
                            "content": json.dumps(
                                {
                                    "summary": "Verified AcmeVPN chatter in OTX and news; awaiting vendor patch.",
                                    "findings": ["Confirmed spike across 2 OSINT posts."],
                                    "recommended_verification_status": "corroborated",
                                    "recommended_confidence": 0.75,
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
        auto_investigate_max_per_day=3,
    )
    engine = create_db_engine(settings.database_url)
    init_db(engine)
    session_factory = get_session_factory(engine)

    now = now_ist()
    with session_factory() as db:
        repo = IntelligenceRepository(db)
        for idx in range(4):
            rec = _make_record(
                source_name="dynamic_osint",
                source_id=f"unc-{idx}",
                title=f"Zero-day chatter around AcmeVPN appliance #{idx}",
                published_at=now - timedelta(hours=idx * 4 + 1),
                entities=[
                    ExtractedEntity(entity_type=EntityType.PRODUCT, value="AcmeVPN", normalized_value="acmevpn", vendor="acme", product="acmevpn"),
                    ExtractedEntity(entity_type=EntityType.MALWARE, value="GhostLoader", normalized_value="ghostloader"),
                ],
                trust_tier=SourceTrustTier.OSINT_UNVERIFIED,
                verif=VerificationStatus.UNVERIFIED,
            )
            repo.upsert_record(rec, {"id": f"unc-{idx}"})
        db.commit()

    llm_client = OpenAICompatibleLLMClient(
        settings, client=httpx.AsyncClient(transport=httpx.MockTransport(llm_handler))
    )
    pipeline = IngestionPipeline(settings, session_factory, collectors={})
    investigator = InvestigationAgent(
        settings, session_factory, llm_client, toolbox=AgentToolbox(settings, session_factory, pipeline=pipeline)
    )
    app = create_app(settings=settings, pipeline=pipeline, investigator=investigator)

    with TestClient(app) as client:
        assert client.post("/api/v1/activity/run").status_code == 200

        # 1st call generates brief via LLM; 2nd call hits 24h cache (0 extra LLM calls)
        b1 = client.post("/api/v1/activity/brief", json={})
        assert b1.status_code == 200
        assert b1.json()["likely_attack_pattern"] == "VPN Edge Exploitation"
        b2 = client.post("/api/v1/activity/brief", json={})
        assert b2.status_code == 200
        assert llm_calls["briefs"] == 1

        # Autonomous agentic cycle escalates uncertain surge to Agent 1 once (24h dedup prevents repeats)
        import asyncio

        res1 = asyncio.run(app.state.activity_analyzer.run_autonomous_agentic_cycle())
        assert res1["escalated"] is not None
        assert res1["escalated"]["status"] == "needs_review"
        assert llm_calls["inv"] == 1

        # Next cycle advances to a different surging target (never repeats the same target within 24h)
        res2 = asyncio.run(app.state.activity_analyzer.run_autonomous_agentic_cycle())
        assert res2["escalated"] is not None
        assert res2["escalated"]["target"] != res1["escalated"]["target"]
        assert llm_calls["inv"] == 2

        # 3rd cycle covers the 3rd entity and hits daily cap=3; 4th cycle must be a no-op
        res3 = asyncio.run(app.state.activity_analyzer.run_autonomous_agentic_cycle())
        assert res3["escalated"] is not None
        res4 = asyncio.run(app.state.activity_analyzer.run_autonomous_agentic_cycle())
        assert res4["escalated"] is None
        assert llm_calls["inv"] == 3


def test_aliases_ioc_clustering_and_dedupe_and_vendor_product_edge() -> None:
    # Built-in aliases merge threat actors, malware, and vendor corporate suffixes
    assert canonicalize_entity({"entity_type": "threat_actor", "value": "Cozy Bear"}) == [
        ("threat_actor", "apt29", "APT29")
    ]
    assert canonicalize_entity({"entity_type": "threat_actor", "value": "Midnight Blizzard"}) == [
        ("threat_actor", "apt29", "APT29")
    ]
    assert canonicalize_entity({"entity_type": "malware", "value": "LockBit 3.0"}) == [
        ("malware", "lockbit", "LockBit")
    ]
    assert canonicalize_entity({"entity_type": "vendor", "value": "Fortinet Inc."}) == [
        ("vendor", "fortinet", "Fortinet")
    ]
    # Private IPs and mis-extracted software version numbers are dropped; public IPs are canonicalized
    assert canonicalize_entity({"entity_type": "ip", "value": "127.0.0.1"}, include_iocs=True) == []
    assert canonicalize_entity({"entity_type": "ip", "value": "198.51.100.42"}, include_iocs=True) == []  # TEST-NET-2
    assert canonicalize_entity({"entity_type": "ip", "value": "2.0.0.20"}, include_iocs=True) == []  # version string
    assert canonicalize_entity({"entity_type": "ip", "value": "17.0.21.0"}, include_iocs=True) == []  # version string
    assert canonicalize_entity({"entity_type": "ip", "value": "45.33.32.156"}, include_iocs=True) == [
        ("ip", "45.33.32.156", "45.33.32.156")
    ]

    settings = Settings(database_url="sqlite:///:memory:", enable_scheduler=False)
    engine = create_db_engine(settings.database_url)
    init_db(engine)
    session_factory = get_session_factory(engine)
    now = now_ist()

    with session_factory() as db:
        repo = IntelligenceRepository(db)
        # Two differently named actors share the exact same public C2 IP -> should cluster together
        repo.upsert_record(
            _make_record(
                source_name="alienvault_otx",
                source_id="ioc-1",
                title="Critical zero-day exploit campaign AlphaX",
                published_at=now - timedelta(hours=12),
                entities=[
                    ExtractedEntity(entity_type=EntityType.THREAT_ACTOR, value="AlphaX", normalized_value="alphax"),
                    ExtractedEntity(entity_type=EntityType.IP, value="185.220.101.1", normalized_value="185.220.101.1"),
                    ExtractedEntity(entity_type=EntityType.PRODUCT, value="EdgeGW", normalized_value="edgegw", vendor="acme", product="edgegw"),
                ],
                trust_tier=SourceTrustTier.CURATED_COMMUNITY,
            ),
            {"id": "ioc-1"},
        )
        repo.upsert_record(
            _make_record(
                source_name="rss_osint",
                source_id="ioc-2",
                title="Critical zero-day exploit campaign BetaY",
                published_at=now - timedelta(hours=8),
                entities=[
                    ExtractedEntity(entity_type=EntityType.THREAT_ACTOR, value="BetaY", normalized_value="betay"),
                    ExtractedEntity(entity_type=EntityType.IP, value="185.220.101.1", normalized_value="185.220.101.1"),
                ],
                trust_tier=SourceTrustTier.CURATED_COMMUNITY,
            ),
            {"id": "ioc-2"},
        )
        # Syndicated near-duplicate headline across two sources
        for idx, src in enumerate(["rss_osint", "dynamic_osint"]):
            repo.upsert_record(
                _make_record(
                    source_name=src,
                    source_id=f"dup-{idx}",
                    title="DupVendor router breach hits hospitals",
                    published_at=now - timedelta(hours=idx + 1),
                    entities=[
                        ExtractedEntity(entity_type=EntityType.VENDOR, value="DupVendor", normalized_value="dupvendor"),
                    ],
                    trust_tier=SourceTrustTier.OSINT_UNVERIFIED,
                ),
                {"id": f"dup-{idx}"},
            )
        db.commit()

    pipeline = IngestionPipeline(settings, session_factory, collectors={})
    app = create_app(settings=settings, pipeline=pipeline)
    with TestClient(app) as client:
        assert client.get("/api/v1/activity/health").status_code == 200
        assert client.post("/api/v1/activity/run").status_code == 200

        # Both AlphaX and BetaY must be correlated into ONE community cluster via shared C2 IP
        clusters = client.get("/api/v1/activity/clusters").json()
        merged = [c for c in clusters if "AlphaX" in c["threat_actors"] and "BetaY" in c["threat_actors"]]
        assert len(merged) == 1

        # (vendor, product) produces edge exists
        vendor_view = client.get(
            "/api/v1/activity/graph/node",
            params={"entity_type": "vendor", "name": "acme"},
        ).json()
        assert any(e["relation_type"] == "produces" and e["target_label"] == "acme:edgegw" for e in vendor_view["edges"])

        # Syndicated duplicate headlines collapse in deduped_count_7d
        forecasts = client.get("/api/v1/activity/forecasts", params={"search": "dupvendor"}).json()["items"]
        assert len(forecasts) == 1
        assert forecasts[0]["count_7d"] == 2
        assert forecasts[0]["deduped_count_7d"] == 1

        # Wildcard characters in node lookup must not accidentally match unrelated nodes
        assert client.get(
            "/api/v1/activity/graph/node",
            params={"entity_type": "vendor", "name": "%"},
        ).status_code == 404


def test_strict_lookahead_record_versions_and_non_destructive_backtest() -> None:
    settings = Settings(database_url="sqlite:///:memory:", enable_scheduler=False)
    engine = create_db_engine(settings.database_url)
    init_db(engine)
    session_factory = get_session_factory(engine)
    now = now_ist()
    cutoff = now - timedelta(days=3)

    with session_factory() as db:
        repo = IntelligenceRepository(db)
        # V1 collected at cutoff - 1d: NOT KEV, unverified
        v1 = _make_record(
            source_name="nist_nvd",
            source_id="leak-test-1",
            title="LeakCheck flaw discovered",
            published_at=cutoff - timedelta(days=1),
            cve_id="CVE-2026-55555",
            is_kev=False,
            verif=VerificationStatus.UNVERIFIED,
            entities=[
                ExtractedEntity(entity_type=EntityType.VENDOR, value="LeakCorp", normalized_value="leakcorp"),
                ExtractedEntity(entity_type=EntityType.CVE, value="CVE-2026-55555", normalized_value="CVE-2026-55555"),
            ],
        )
        repo.upsert_record(v1, {"v": 1})
        # Historical baseline + recent records so forecasts & backtest have data
        for d in [22, 16, 10, 4, 2]:
            rec = _make_record(
                source_name="nist_nvd",
                source_id=f"bt-rec-{d}",
                title=f"LeakCorp advisory day {d}",
                published_at=now - timedelta(days=d),
                cve_id=f"CVE-2026-400{d:02d}",
                entities=[
                    ExtractedEntity(entity_type=EntityType.VENDOR, value="LeakCorp", normalized_value="leakcorp"),
                ],
            )
            repo.upsert_record(rec, {"d": d})
        db.commit()

        # V2 updated AFTER cutoff (now): becomes KEV & confirmed_exploited
        v2 = v1.model_copy(
            update={
                "vulnerability_metrics": VulnerabilityMetrics(cve_id="CVE-2026-55555", is_kev=True, epss_score=0.95),
                "verification_status": VerificationStatus.CONFIRMED_EXPLOITED,
                "provenance": v1.provenance.model_copy(
                    update={"collected_at": now, "content_hash": "hash-leak-test-v2"}
                ),
            }
        )
        repo.upsert_record(v2, {"v": 2})
        db.commit()

    pipeline = IngestionPipeline(settings, session_factory, collectors={})
    app = create_app(settings=settings, pipeline=pipeline)
    with TestClient(app) as client:
        # 1. Live run sees V2 KEV
        live_run = client.post("/api/v1/activity/run").json()
        assert live_run["persisted_to_live_graph"] is True
        live_node = client.get(
            "/api/v1/activity/graph/node",
            params={"entity_type": "vendor", "name": "leakcorp"},
        ).json()
        assert live_node["center"]["kev_count"] == 1

        # 2. Strict look-ahead query directly on repository must NOT see V2 KEV as of `cutoff`
        from agents.activity_forecasting_agent.database.repository import ActivityRepository

        with session_factory() as db:
            arepo = ActivityRepository(db)
            recs, _ = arepo.load_analysis_dataset(as_of=cutoff, lookback_days=60, strict_lookahead=True)
            leak_rec = next(r for r in recs if r["cve_id"] == "CVE-2026-55555")
            assert leak_rec["vulnerability_metrics"]["is_kev"] is False
            assert leak_rec["verification_status"] == "unverified"

        # 3. Historical run against populated live DB preserves live graph (persisted_to_live_graph=False)
        hist_run = client.post("/api/v1/activity/run", params={"as_of": cutoff.isoformat()}).json()
        assert hist_run["status"] == "succeeded"
        assert hist_run["persisted_to_live_graph"] is False
        # Live node still has KEV count == 1!
        live_node_after = client.get(
            "/api/v1/activity/graph/node",
            params={"entity_type": "vendor", "name": "leakcorp"},
        ).json()
        assert live_node_after["center"]["kev_count"] == 1

        # 4. Backtest endpoint computes calibration & evaluation metrics without touching live graph
        bt = client.post(
            "/api/v1/activity/backtest",
            json={"as_of_dates": [cutoff.isoformat()], "horizon_days": 3, "lookback_days": 60},
        )
        assert bt.status_code == 200
        bt_data = bt.json()
        assert bt_data["total_evaluated"] >= 1
        assert "mae" in bt_data and "brier_score" in bt_data and "coverage_80pct" in bt_data
        assert len(client.get("/api/v1/activity/backtests").json()) == 1


def test_horizon_scaling_alias_review_and_unified_token_budget() -> None:
    def llm_handler(req: httpx.Request) -> httpx.Response:
        body = json.loads(req.content.decode("utf-8"))
        sys_msg = body["messages"][0]["content"]
        if "campaign hypothesis" in sys_msg.lower():
            return httpx.Response(
                200,
                json={
                    "model": "qwen/qwen3.5-9b",
                    "usage": {"total_tokens": 1000},
                    "choices": [
                        {
                            "message": {
                                "content": json.dumps(
                                    {
                                        "hypothesis": "Test brief consuming almost entire daily budget.",
                                        "likely_attack_pattern": "Edge RCE",
                                        "alias_candidates": ["ShadowBox"],
                                        "recommended_focus": "Check advisories.",
                                        "confidence": 0.7,
                                    }
                                )
                            }
                        }
                    ],
                },
            )
        raise AssertionError("Escalation must NOT fire when brief exhausted daily token budget!")

    settings = Settings(
        database_url="sqlite:///:memory:",
        enable_scheduler=False,
        llm_api_key="test-key",
        llm_min_interval_seconds=0.0,
        auto_investigate_max_per_day=5,
        auto_investigate_max_tokens_per_day=1000,
    )
    engine = create_db_engine(settings.database_url)
    init_db(engine)
    session_factory = get_session_factory(engine)
    now = now_ist()

    with session_factory() as db:
        repo = IntelligenceRepository(db)
        for idx in range(4):
            repo.upsert_record(
                _make_record(
                    source_name="dynamic_osint",
                    source_id=f"bud-{idx}",
                    title=f"GhostBox zero-day rumor #{idx}",
                    published_at=now - timedelta(hours=idx * 3 + 1),
                    entities=[
                        ExtractedEntity(entity_type=EntityType.MALWARE, value="GhostBox", normalized_value="ghostbox"),
                    ],
                    trust_tier=SourceTrustTier.OSINT_UNVERIFIED,
                ),
                {"idx": idx},
            )
        db.commit()

    llm_client = OpenAICompatibleLLMClient(
        settings, client=httpx.AsyncClient(transport=httpx.MockTransport(llm_handler))
    )
    pipeline = IngestionPipeline(settings, session_factory, collectors={})
    investigator = InvestigationAgent(
        settings, session_factory, llm_client, toolbox=AgentToolbox(settings, session_factory, pipeline=pipeline)
    )
    app = create_app(settings=settings, pipeline=pipeline, investigator=investigator)

    with TestClient(app) as client:
        # Horizon scaling: 14-day forecast projects ~2x the 7-day forecast
        client.post("/api/v1/activity/run", params={"horizon_days": 7})
        f7 = client.get("/api/v1/activity/forecasts").json()["items"][0]
        client.post("/api/v1/activity/run", params={"horizon_days": 14})
        f14 = client.get("/api/v1/activity/forecasts").json()["items"][0]
        assert f14["predicted_next_7d_count"] > f7["predicted_next_7d_count"] * 1.8
        assert f14["predicted_upper_80"] >= f14["predicted_next_7d_count"] >= f14["predicted_lower_80"]

        # Create brief via autonomous cycle -> brief tokens (1000) exhausts cap (1000), blocking escalation in same cycle
        import asyncio

        cycle = asyncio.run(app.state.activity_analyzer.run_autonomous_agentic_cycle())
        assert cycle["brief"] is not None
        assert cycle["escalated"] is None
        assert cycle["tokens_today_after"] >= 1000

        # Candidate alias saved as unapproved for human review
        aliases = client.get("/api/v1/activity/aliases", params={"approved_only": False}).json()
        assert len(aliases) == 1
        assert aliases[0]["alias_name"] == "shadowbox"
        assert aliases[0]["approved"] is False

        # Approve alias via review endpoint
        reviewed = client.post(
            f"/api/v1/activity/aliases/{aliases[0]['alias_id']}/review",
            json={"approved": True},
        )
        assert reviewed.status_code == 200
        assert reviewed.json()["approved"] is True

        # Next autonomous cycle sees brief_tokens_today >= 950 (still under 1000, Wait: test cap exceeded explicitly)
        with session_factory() as db:
            from agents.activity_forecasting_agent.database.repository import ActivityRepository
            from shared.schemas.activity import ThreatCampaignBrief

            arepo = ActivityRepository(db)
            arepo.save_campaign_brief(
                ThreatCampaignBrief(
                    brief_id=str(uuid4()),
                    target_key="manual:cap-filler",
                    title="Cap filler",
                    hypothesis="fills budget",
                    tokens_used=200,
                    created_at=now_ist(),
                )
            )
            db.commit()

        cycle2 = asyncio.run(app.state.activity_analyzer.run_autonomous_agentic_cycle())
        assert cycle2["brief"] is None
        assert cycle2["escalated"] is None
        assert cycle2["status"] == "no_op"
