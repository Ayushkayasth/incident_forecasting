"""Orchestrator for Agent 2 (Threat Correlation & External Threat Activity Forecasting)."""

from __future__ import annotations

import asyncio
from datetime import datetime
import json
import logging
import threading
import time
from typing import TYPE_CHECKING, Any
from uuid import uuid4

from sqlalchemy.orm import Session, sessionmaker

from agents.activity_forecasting_agent.database.repository import ActivityRepository
from agents.activity_forecasting_agent.engine.backtester import run_activity_backtest
from agents.activity_forecasting_agent.engine.correlator import build_graph_and_clusters
from agents.activity_forecasting_agent.engine.forecaster import compute_activity_forecasts
from agents.intelligence_agent.config.settings import Settings
from agents.intelligence_agent.database.repository import IntelligenceRepository
from agents.intelligence_agent.processors.text_utils import parse_json_object
from shared.schemas.activity import (
    ActivityAnalysisRunSummary,
    ActivityBacktestReport,
    ThreatCampaignBrief,
)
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
    """Runs look-ahead-free graph correlation, community clustering, forecasting, backtesting, and agentic reasoning."""

    def __init__(
        self,
        session_factory: sessionmaker[Session],
        investigator: InvestigationAgent | None = None,
        settings: Settings | None = None,
    ) -> None:
        self.session_factory = session_factory
        self.investigator = investigator
        self.settings = settings or (investigator.settings if investigator is not None else None)
        self._run_lock = threading.Lock()

    def _run_sync(
        self,
        *,
        as_of: datetime | None = None,
        horizon_days: int = 7,
        lookback_days: int | None = None,
        persist_graph: bool | None = None,
        strict_lookahead: bool = True,
    ) -> ActivityAnalysisRunSummary:
        t0 = time.perf_counter()
        ref_time = to_ist(as_of) or now_ist()
        # Live runs (as_of=None) already reflect exact current state in intelligence_records/extracted_entities;
        # avoid downloading tens of MB of record_versions JSON blobs on every live refresh.
        effective_lookahead = bool(strict_lookahead) if as_of is not None else False
        cfg = self.settings
        eff_lookback = lookback_days if lookback_days is not None else (cfg.activity_default_lookback_days if cfg else 90)

        # Serialize concurrent runs so DELETE+INSERT graph swaps can never race
        if not self._run_lock.acquire(blocking=True, timeout=60):
            return ActivityAnalysisRunSummary(
                run_id=str(uuid4()),
                status="skipped_locked",
                as_of=ref_time,
                horizon_days=horizon_days,
                error_message="Another Agent 2 analysis run is already in progress.",
                persisted_to_live_graph=False,
                strict_lookahead=strict_lookahead,
            )

        try:
            with self.session_factory() as session:
                repo = ActivityRepository(session)
                run_id = repo.start_run(as_of=ref_time, horizon_days=horizon_days)
                session.commit()

            try:
                with self.session_factory() as session:
                    repo = ActivityRepository(session)
                    repo.sync_escalation_outcomes()
                    alias_map = repo.get_approved_alias_map()
                    records, entities_by_rec = repo.load_analysis_dataset(
                        as_of=ref_time,
                        lookback_days=eff_lookback,
                        strict_lookahead=effective_lookahead,
                    )
                    observed_prior_days = repo.compute_observed_prior_days(as_of=ref_time)
                    feedback_map = repo.get_entity_feedback_map(as_of=ref_time)

                    node_rows, edge_rows, cluster_rows, node_stats = build_graph_and_clusters(
                        records,
                        entities_by_rec,
                        as_of=ref_time,
                        alias_map=alias_map,
                        max_graph_nodes=(cfg.activity_max_graph_nodes if cfg else 2500),
                        max_graph_edges=(cfg.activity_max_graph_edges if cfg else 5000),
                        max_clusters=(cfg.activity_max_clusters if cfg else 100),
                        edge_decay_half_life_days=(cfg.activity_edge_decay_half_life_days if cfg else 21.0),
                        enable_ioc_nodes=(cfg.activity_enable_ioc_nodes if cfg else True),
                        max_iocs_per_record=(cfg.activity_max_iocs_per_record if cfg else 6),
                    )
                    forecasts, surge_count, elevated_count = compute_activity_forecasts(
                        node_stats,
                        edge_rows,
                        run_id=run_id,
                        as_of=ref_time,
                        horizon_days=horizon_days,
                        observed_prior_days=observed_prior_days,
                        max_forecasts=(cfg.activity_max_forecasts_per_run if cfg else 500),
                        surge_z_threshold=(cfg.activity_surge_z_threshold if cfg else 2.0),
                        surge_velocity_threshold=(cfg.activity_surge_velocity_threshold if cfg else 2.2),
                        surge_score_threshold=(cfg.activity_surge_score_threshold if cfg else 0.52),
                        overdispersion=(cfg.activity_overdispersion if cfg else 0.08),
                        feedback_by_entity=feedback_map,
                    )

                    # Preserve the live graph during historical backtest runs if a live graph already exists
                    if persist_graph is not None:
                        should_persist_live = persist_graph
                    else:
                        should_persist_live = (as_of is None) or (not repo.has_live_graph())

                    if should_persist_live:
                        repo.replace_graph_and_store_forecasts(
                            run_id=run_id,
                            as_of=ref_time,
                            horizon_days=horizon_days,
                            nodes=node_rows,
                            edges=edge_rows,
                            clusters=cluster_rows,
                            forecasts=forecasts,
                        )
                    else:
                        repo.store_graph_snapshot_and_forecasts(
                            run_id=run_id,
                            as_of=ref_time,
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
                    summary.persisted_to_live_graph = should_persist_live
                    summary.strict_lookahead = effective_lookahead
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
                    summary.persisted_to_live_graph = False
                    summary.strict_lookahead = strict_lookahead
                    session.commit()
                    return summary
        finally:
            self._run_lock.release()

    async def run(
        self,
        *,
        as_of: datetime | None = None,
        horizon_days: int = 7,
        lookback_days: int | None = None,
        persist_graph: bool | None = None,
        strict_lookahead: bool = True,
    ) -> ActivityAnalysisRunSummary:
        """Execute Agent 2 analysis off the asyncio event loop."""
        return await asyncio.to_thread(
            self._run_sync,
            as_of=as_of,
            horizon_days=horizon_days,
            lookback_days=lookback_days,
            persist_graph=persist_graph,
            strict_lookahead=strict_lookahead,
        )

    async def backtest(
        self,
        *,
        as_of_dates: list[datetime] | None = None,
        horizon_days: int = 7,
        lookback_days: int | None = None,
        max_cutoffs: int = 4,
    ) -> ActivityBacktestReport:
        """Run look-ahead-free historical backtesting off the asyncio event loop."""
        cfg = self.settings
        eff_lookback = lookback_days if lookback_days is not None else (cfg.activity_default_lookback_days if cfg else 90)
        return await asyncio.to_thread(
            run_activity_backtest,
            self.session_factory,
            as_of_dates=as_of_dates,
            horizon_days=horizon_days,
            lookback_days=eff_lookback,
            max_cutoffs=max_cutoffs,
            settings=cfg,
        )

    async def escalate_uncertainty_to_agent1(
        self,
        *,
        entity_type: str,
        canonical_name: str,
        allow_web_fetch: bool = True,
        requester: str = "agent2_activity_forecaster",
    ) -> InvestigationReport:
        """Ask Agent 1 to investigate a surging high-uncertainty entity and record structured linkage."""
        if self.investigator is None:
            raise RuntimeError("Agent 1 InvestigationAgent is not wired to Agent 2.")

        with self.session_factory() as session:
            repo = ActivityRepository(session)
            neighborhood = repo.get_node_neighborhood(entity_type, canonical_name)
            summary = repo.get_summary()
            last_run_id = (summary.get("last_run") or {}).get("run_id")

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
        report = await self.investigator.investigate(req)

        with self.session_factory() as session:
            repo = ActivityRepository(session)
            repo.record_escalation(
                run_id=last_run_id,
                entity_type=entity_type,
                canonical_name=canonical_name,
                investigation_id=report.investigation_id,
                status=report.status.value,
                outcome_summary=(report.summary or "")[:500],
            )
            session.commit()
        return report

    async def synthesize_campaign_brief(
        self,
        *,
        cluster_key: str | None = None,
        entity_type: str | None = None,
        canonical_name: str | None = None,
        force_refresh: bool = False,
    ) -> ThreatCampaignBrief:
        """Generate (or return cached) LLM threat hypothesis and store proposed aliases for human review."""
        if self.investigator is None or not self.investigator.llm_client.is_configured:
            raise RuntimeError("LLM API key is not configured for Agent 2 campaign synthesis.")

        cache_hours = self.settings.activity_brief_cache_hours if self.settings else 24
        context_payload: dict[str, Any] = {}
        target_key = ""
        title = ""
        alias_entity_type = ""
        alias_canonical = ""
        alias_display = ""

        with self.session_factory() as session:
            repo = ActivityRepository(session)
            if entity_type and canonical_name:
                alias_entity_type = entity_type.strip().lower()
                alias_canonical = canonical_name.strip().lower()
                alias_display = canonical_name.strip()
                target_key = f"{alias_entity_type}:{alias_canonical}"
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
                    else (
                        next((c for c in clusters if c.has_pre_cve_signals), None)
                        or (clusters[0] if clusters else None)
                    )
                )
                if chosen is None:
                    raise ValueError("No threat clusters available yet. Run Agent 2 analysis first.")
                alias_entity_type = chosen.primary_entity_type
                alias_canonical = chosen.primary_entity
                alias_display = chosen.primary_entity
                target_key = f"cluster:{chosen.cluster_key}"
                title = chosen.title
                view = repo.get_node_neighborhood(
                    chosen.primary_entity_type, chosen.primary_entity, limit=15
                )
                if view is not None:
                    alias_display = view.center.display_name
                context_payload = {
                    "cluster": chosen.model_dump(mode="json"),
                    "sample_records": view.sample_records[:6] if view else [],
                }

            if not force_refresh:
                cached = repo.get_recent_brief(target_key, max_age_hours=cache_hours)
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

        alias_candidates = [
            str(a).strip() for a in (parsed.get("alias_candidates") or []) if str(a).strip()
        ][:8]

        brief = ThreatCampaignBrief(
            brief_id=str(uuid4()),
            target_key=target_key,
            title=title,
            hypothesis=str(
                parsed.get("hypothesis") or llm_resp.content or "Elevated threat activity observed."
            ).strip(),
            likely_attack_pattern=str(parsed.get("likely_attack_pattern") or "").strip(),
            alias_candidates=alias_candidates,
            recommended_focus=str(parsed.get("recommended_focus") or "").strip(),
            confidence=conf,
            model_used=llm_resp.model or self.investigator.settings.llm_model,
            tokens_used=int(llm_resp.total_tokens or 0),
            created_at=now_ist(),
        )
        with self.session_factory() as session:
            repo = ActivityRepository(session)
            saved = repo.save_campaign_brief(brief)
            if alias_candidates and alias_entity_type and alias_canonical:
                repo.save_alias_candidates(
                    entity_type=alias_entity_type,
                    canonical_name=alias_canonical,
                    display_name=alias_display or alias_canonical,
                    candidates=alias_candidates,
                )
            session.commit()
            return saved

    async def run_autonomous_agentic_cycle(self) -> dict[str, Any]:
        """Autonomously generate 1 cached campaign brief and escalate 1 uncertain surge within unified daily budget."""
        if self.investigator is None or not self.investigator.llm_client.is_configured:
            return {"status": "skipped", "reason": "LLM is not configured."}

        cfg = self.investigator.settings
        cache_hours = cfg.activity_brief_cache_hours
        with self.session_factory() as session:
            intel_repo = IntelligenceRepository(session)
            act_repo = ActivityRepository(session)
            runs_today, inv_tokens_today = intel_repo.get_daily_auto_investigation_usage()
            brief_tokens_today = act_repo.get_daily_brief_tokens_used()
            tokens_today = inv_tokens_today + brief_tokens_today
            clusters = act_repo.list_clusters(limit=10)
            uncertain_cand = act_repo.find_next_uncertain_surge(lookback_hours=24)

            uncached_cluster = None
            for cl in sorted(
                clusters, key=lambda c: (c.has_pre_cve_signals, c.cluster_score), reverse=True
            ):
                if act_repo.get_recent_brief(f"cluster:{cl.cluster_key}", max_age_hours=cache_hours) is None:
                    uncached_cluster = cl
                    break

        out: dict[str, Any] = {
            "brief": None,
            "escalated": None,
            "tokens_today_before": tokens_today,
        }

        if uncached_cluster is not None and tokens_today < cfg.auto_investigate_max_tokens_per_day:
            try:
                brief = await self.synthesize_campaign_brief(cluster_key=uncached_cluster.cluster_key)
                tokens_today += int(brief.tokens_used or 0)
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
                tokens_today += int(report.total_tokens or 0)
                out["escalated"] = {
                    "target": f"{uncertain_cand.entity_type}:{uncertain_cand.canonical_name}",
                    "investigation_id": report.investigation_id,
                    "status": report.status.value,
                    "tokens_used": report.total_tokens,
                }
            except Exception as exc:
                logger.warning("[agent2] Auto-escalation to Agent 1 failed: %s", exc)

        out["tokens_today_after"] = tokens_today
        out["status"] = "completed" if (out["brief"] or out["escalated"]) else "no_op"
        return out
