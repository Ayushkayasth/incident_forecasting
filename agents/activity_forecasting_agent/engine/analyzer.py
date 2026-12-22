"""Orchestrator for Agent 2 (Threat Correlation & External Threat Activity Forecasting)."""

from __future__ import annotations

import asyncio
from datetime import datetime
import json
import logging
import time
from typing import TYPE_CHECKING, Any
from uuid import uuid4

from sqlalchemy.orm import Session, sessionmaker

from agents.activity_forecasting_agent.database.repository import ActivityRepository
from agents.activity_forecasting_agent.engine.correlator import build_graph_and_clusters
from agents.activity_forecasting_agent.engine.forecaster import compute_activity_forecasts
from agents.intelligence_agent.database.repository import IntelligenceRepository
from agents.intelligence_agent.processors.text_utils import parse_json_object
from shared.schemas.activity import ActivityAnalysisRunSummary, ThreatCampaignBrief
from shared.schemas.intelligence import InvestigationReport, InvestigationRequest
from shared.time_utils import now_ist, to_ist

if TYPE_CHECKING:
    from agents.intelligence_agent.agent.investigator import InvestigationAgent

logger = logging.getLogger(__name__)

_CAMPAIGN_BRIEF_SYSTEM_PROMPT = """You are Agent 2 (Threat Correlation & External Activity Forecasting) in a proactive cybersecurity framework.
Given correlated graph signals, ATT&CK techniques, linked CVEs, and statistical surge numbers, synthesize a concise analytical campaign hypothesis.

Return ONLY valid JSON with this exact schema:
{
  "hypothesis": "2-3 sentence evidence-backed explanation of why this campaign or entity is surging and what threat activity is expected over the next 7 days.",
  "likely_attack_pattern": "Short label e.g. Edge VPN exploitation / Ransomware loader / Opportunistic scanning",
  "alias_candidates": ["optional related actor/malware/product names seen in the context"],
  "recommended_focus": "Concrete next check for Agent 1 or Agent 3 (e.g. monitor CISA KEV or check specific product patch)",
  "confidence": 0.72
}"""


class ThreatActivityAnalyzer:
    """Runs look-ahead-free graph correlation, campaign clustering, 7-day forecasting, and agentic reasoning."""

    def __init__(
        self,
        session_factory: sessionmaker[Session],
        investigator: InvestigationAgent | None = None,
    ) -> None:
        self.session_factory = session_factory
        self.investigator = investigator

    def _run_sync(
        self,
        *,
        as_of: datetime | None = None,
        horizon_days: int = 7,
        lookback_days: int = 90,
    ) -> ActivityAnalysisRunSummary:
        t0 = time.perf_counter()
        ref_time = to_ist(as_of) or now_ist()

        with self.session_factory() as session:
            repo = ActivityRepository(session)
            run_id = repo.start_run(as_of=ref_time, horizon_days=horizon_days)
            session.commit()

        try:
            with self.session_factory() as session:
                repo = ActivityRepository(session)
                records, entities_by_rec = repo.load_analysis_dataset(
                    as_of=ref_time, lookback_days=lookback_days
                )
                node_rows, edge_rows, cluster_rows, node_stats = build_graph_and_clusters(
                    records, entities_by_rec, as_of=ref_time
                )
                forecasts, surge_count, elevated_count = compute_activity_forecasts(
                    node_stats,
                    edge_rows,
                    run_id=run_id,
                    as_of=ref_time,
                    horizon_days=horizon_days,
                )
                repo.replace_graph_and_store_forecasts(
                    run_id=run_id,
                    as_of=ref_time,
                    horizon_days=horizon_days,
                    nodes=node_rows,
                    edges=edge_rows,
                    clusters=cluster_rows,
                    forecasts=forecasts,
                )
                summary = repo.finish_run(
                    run_id,
                    status="succeeded",
                    records_analyzed=len(records),
                    nodes_upserted=len(node_rows),
                    edges_upserted=len(edge_rows),
                    clusters_detected=len(cluster_rows),
                    forecasts_generated=len(forecasts),
                    surge_count=surge_count,
                    elevated_count=elevated_count,
                    duration_seconds=round(time.perf_counter() - t0, 3),
                )
                session.commit()
                return summary
        except Exception as exc:
            logger.exception("[agent2] Correlation & activity forecasting failed: %s", exc)
            with self.session_factory() as session:
                repo = ActivityRepository(session)
                summary = repo.finish_run(
                    run_id,
                    status="failed",
                    duration_seconds=round(time.perf_counter() - t0, 3),
                    error_message=str(exc),
                )
                session.commit()
                return summary

    async def run(
        self,
        *,
        as_of: datetime | None = None,
        horizon_days: int = 7,
        lookback_days: int = 90,
    ) -> ActivityAnalysisRunSummary:
        """Execute Agent 2 analysis off the asyncio event loop."""
        return await asyncio.to_thread(
            self._run_sync,
            as_of=as_of,
            horizon_days=horizon_days,
            lookback_days=lookback_days,
        )

    async def escalate_uncertainty_to_agent1(
        self,
        *,
        entity_type: str,
        canonical_name: str,
        allow_web_fetch: bool = True,
        requester: str = "agent2_activity_forecaster",
    ) -> InvestigationReport:
        """Ask Agent 1 to investigate a surging high-uncertainty entity from Agent 2."""
        if self.investigator is None:
            raise RuntimeError("Agent 1 InvestigationAgent is not wired to Agent 2.")

        with self.session_factory() as session:
            repo = ActivityRepository(session)
            neighborhood = repo.get_node_neighborhood(entity_type, canonical_name)

        linked_cves = ", ".join((neighborhood.linked_cves if neighborhood else [])[:5])
        cve_id = neighborhood.linked_cves[0] if neighborhood and neighborhood.linked_cves else None
        goal = (
            f"Agent 2 detected elevated/surging external threat activity for {entity_type} '{canonical_name}'"
            + (f" (linked CVEs: {linked_cves})" if linked_cves else "")
            + ". Verify whether active exploitation, PoCs, or authoritative vendor advisories confirm this threat."
        )
        req = InvestigationRequest(
            goal=goal,
            cve_id=cve_id,
            requester=requester,
            allow_web_fetch=allow_web_fetch,
            max_steps=4,
            max_tool_calls=6,
        )
        return await self.investigator.investigate(req)

    async def synthesize_campaign_brief(
        self,
        *,
        cluster_key: str | None = None,
        entity_type: str | None = None,
        canonical_name: str | None = None,
        force_refresh: bool = False,
    ) -> ThreatCampaignBrief:
        """Generate (or return cached 24h) LLM threat hypothesis for a cluster or surging entity."""
        if self.investigator is None or not self.investigator.llm_client.is_configured:
            raise RuntimeError("LLM API key is not configured for Agent 2 campaign synthesis.")

        context_payload: dict[str, Any] = {}
        target_key = ""
        title = ""

        with self.session_factory() as session:
            repo = ActivityRepository(session)
            if entity_type and canonical_name:
                target_key = f"{entity_type.strip().lower()}:{canonical_name.strip().lower()}"
                title = f"Threat Hypothesis: {canonical_name}"
                view = repo.get_node_neighborhood(entity_type, canonical_name, limit=15)
                if view is None:
                    raise ValueError(f"Graph node not found for {target_key}")
                forecasts, _ = repo.list_forecasts(
                    entity_type=entity_type, search=canonical_name, limit=5
                )
                context_payload = {
                    "target": view.center.model_dump(mode="json"),
                    "forecast": forecasts[0].model_dump(mode="json") if forecasts else None,
                    "neighbors": [
                        {"type": n.entity_type, "name": n.display_name, "records": n.record_count}
                        for n in view.neighbors[:12]
                    ],
                    "edges": [
                        f"{e.source_label} --[{e.relation_type}]--> {e.target_label} (w={e.weight})"
                        for e in view.edges[:15]
                    ],
                    "sample_records": view.sample_records[:6],
                }
            else:
                clusters = repo.list_clusters(limit=25)
                chosen = (
                    next((c for c in clusters if c.cluster_key == cluster_key), None)
                    if cluster_key
                    else (next((c for c in clusters if c.has_pre_cve_signals), None) or (clusters[0] if clusters else None))
                )
                if chosen is None:
                    raise ValueError("No threat clusters available yet. Run Agent 2 analysis first.")
                target_key = f"cluster:{chosen.cluster_key}"
                title = chosen.title
                view = repo.get_node_neighborhood(
                    chosen.primary_entity_type, chosen.primary_entity, limit=15
                )
                context_payload = {
                    "cluster": chosen.model_dump(mode="json"),
                    "sample_records": view.sample_records[:6] if view else [],
                }

            if not force_refresh:
                cached = repo.get_recent_brief(target_key, max_age_hours=24)
                if cached is not None:
                    return cached

        llm_resp = await self.investigator.llm_client.chat(
            [
                {"role": "system", "content": _CAMPAIGN_BRIEF_SYSTEM_PROMPT},
                {"role": "user", "content": json.dumps(context_payload, default=str)[:7000]},
            ],
            json_mode=True,
            max_tokens=500,
        )
        parsed = parse_json_object(llm_resp.content)
        try:
            conf = max(0.0, min(1.0, float(parsed.get("confidence", 0.65))))
        except (TypeError, ValueError):
            conf = 0.65

        brief = ThreatCampaignBrief(
            brief_id=str(uuid4()),
            target_key=target_key,
            title=title,
            hypothesis=str(
                parsed.get("hypothesis") or llm_resp.content or "Elevated threat activity observed."
            ).strip(),
            likely_attack_pattern=str(parsed.get("likely_attack_pattern") or "").strip(),
            alias_candidates=[
                str(a).strip() for a in (parsed.get("alias_candidates") or []) if str(a).strip()
            ][:8],
            recommended_focus=str(parsed.get("recommended_focus") or "").strip(),
            confidence=conf,
            model_used=llm_resp.model or self.investigator.settings.llm_model,
            tokens_used=int(llm_resp.total_tokens or 0),
            created_at=now_ist(),
        )
        with self.session_factory() as session:
            repo = ActivityRepository(session)
            saved = repo.save_campaign_brief(brief)
            session.commit()
            return saved

    async def run_autonomous_agentic_cycle(self) -> dict[str, Any]:
        """Autonomously generate 1 cached campaign brief and escalate 1 uncertain surge within daily budget."""
        if self.investigator is None or not self.investigator.llm_client.is_configured:
            return {"status": "skipped", "reason": "LLM is not configured."}

        cfg = self.investigator.settings
        with self.session_factory() as session:
            intel_repo = IntelligenceRepository(session)
            act_repo = ActivityRepository(session)
            runs_today, tokens_today = intel_repo.get_daily_auto_investigation_usage()
            clusters = act_repo.list_clusters(limit=10)
            uncertain_cand = act_repo.find_next_uncertain_surge(lookback_hours=24)

            uncached_cluster = None
            for cl in sorted(clusters, key=lambda c: (c.has_pre_cve_signals, c.cluster_score), reverse=True):
                if act_repo.get_recent_brief(f"cluster:{cl.cluster_key}", max_age_hours=24) is None:
                    uncached_cluster = cl
                    break

        out: dict[str, Any] = {"brief": None, "escalated": None}

        if uncached_cluster is not None and tokens_today < cfg.auto_investigate_max_tokens_per_day:
            try:
                brief = await self.synthesize_campaign_brief(cluster_key=uncached_cluster.cluster_key)
                out["brief"] = {"target_key": brief.target_key, "tokens_used": brief.tokens_used}
            except Exception as exc:
                logger.warning("[agent2] Campaign brief synthesis skipped: %s", exc)

        if (
            uncertain_cand is not None
            and cfg.auto_investigate_enabled
            and runs_today < cfg.auto_investigate_max_per_day
            and tokens_today < cfg.auto_investigate_max_tokens_per_day
        ):
            try:
                report = await self.escalate_uncertainty_to_agent1(
                    entity_type=uncertain_cand.entity_type,
                    canonical_name=uncertain_cand.canonical_name,
                    allow_web_fetch=True,
                    requester="agent2_auto_escalator",
                )
                out["escalated"] = {
                    "target": f"{uncertain_cand.entity_type}:{uncertain_cand.canonical_name}",
                    "investigation_id": report.investigation_id,
                    "status": report.status.value,
                    "tokens_used": report.total_tokens,
                }
            except Exception as exc:
                logger.warning("[agent2] Auto-escalation to Agent 1 failed: %s", exc)

        out["status"] = "completed" if (out["brief"] or out["escalated"]) else "no_op"
        return out
