"""Orchestrator for Agent 2 (Threat Correlation & External Threat Activity Forecasting)."""

from __future__ import annotations

import asyncio
from datetime import datetime
import logging
import time
from typing import TYPE_CHECKING

from sqlalchemy.orm import Session, sessionmaker

from agents.activity_forecasting_agent.database.repository import ActivityRepository
from agents.activity_forecasting_agent.engine.correlator import build_graph_and_clusters
from agents.activity_forecasting_agent.engine.forecaster import compute_activity_forecasts
from shared.schemas.activity import ActivityAnalysisRunSummary
from shared.schemas.intelligence import InvestigationReport, InvestigationRequest
from shared.time_utils import now_ist, to_ist

if TYPE_CHECKING:
    from agents.intelligence_agent.agent.investigator import InvestigationAgent

logger = logging.getLogger(__name__)


class ThreatActivityAnalyzer:
    """Runs look-ahead-free graph correlation, campaign clustering, and 7-day activity forecasting."""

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
            requester="agent2_activity_forecaster",
            allow_web_fetch=allow_web_fetch,
            max_steps=4,
            max_tool_calls=6,
        )
        return await self.investigator.investigate(req)
