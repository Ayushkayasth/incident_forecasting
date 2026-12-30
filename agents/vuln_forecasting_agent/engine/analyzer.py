"""Orchestrator for Agent 3 (Vulnerability Exploitation Forecasting)."""

from __future__ import annotations

import asyncio
from datetime import datetime
import logging
import threading
import time
from typing import TYPE_CHECKING, Any
from uuid import uuid4

from sqlalchemy.orm import Session, sessionmaker

from agents.activity_forecasting_agent.database.repository import ActivityRepository
from agents.intelligence_agent.config.settings import Settings
from agents.intelligence_agent.database.repository import IntelligenceRepository
from agents.vuln_forecasting_agent.database.repository import VulnForecastRepository
from agents.vuln_forecasting_agent.engine.evaluator import run_vuln_backtest
from agents.vuln_forecasting_agent.engine.feature_builder import build_cve_feature_vectors
from agents.vuln_forecasting_agent.engine.models import MODEL_VERSION, build_vuln_forecast
from shared.schemas.intelligence import InvestigationReport, InvestigationRequest
from shared.schemas.vuln_forecast import (
    VulnBacktestReport,
    VulnForecastRunSummary,
    VulnPriorityTier,
    VulnQueueType,
)
from shared.time_utils import now_ist, to_ist

if TYPE_CHECKING:
    from agents.intelligence_agent.agent.investigator import InvestigationAgent

logger = logging.getLogger(__name__)


class VulnExploitationAnalyzer:
    """Runs look-ahead-free per-CVE exploitation forecasting, ablation backtests, and Agent 1 escalation."""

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
        horizon_days: int = 14,
        lookback_days: int = 180,
        persist_live: bool | None = None,
        strict_lookahead: bool = True,
    ) -> VulnForecastRunSummary:
        t0 = time.perf_counter()
        ref_time = to_ist(as_of) or now_ist()
        # Live runs (as_of=None) skip record_versions JSON blobs to keep DB reads fast & egress tiny
        effective_lookahead = bool(strict_lookahead) if as_of is not None else False
        should_mark_latest = (as_of is None) if persist_live is None else persist_live
        max_cves = self.settings.vuln_forecast_max_cves if self.settings else 2000

        if not self._run_lock.acquire(blocking=True, timeout=60):
            return VulnForecastRunSummary(
                run_id=str(uuid4()),
                status="skipped_locked",
                as_of=ref_time,
                horizon_days=horizon_days,
                model_version=MODEL_VERSION,
                persisted_to_live=False,
                strict_lookahead=effective_lookahead,
                error_message="Another Agent 3 forecast run is already in progress.",
            )

        try:
            with self.session_factory() as session:
                repo = VulnForecastRepository(session)
                run_id = repo.start_run(
                    as_of=ref_time, horizon_days=horizon_days, model_version=MODEL_VERSION
                )
                session.commit()

            try:
                with self.session_factory() as session:
                    repo = VulnForecastRepository(session)
                    repo.sync_escalation_outcomes()
                    alias_map = ActivityRepository(session).get_approved_alias_map()
                    recs, ents = repo.load_cve_records(
                        as_of=ref_time,
                        lookback_days=lookback_days,
                        strict_lookahead=effective_lookahead,
                    )
                    epss_deltas = repo.get_epss_deltas(as_of=ref_time)
                    a2_fc, a2_cl = repo.load_agent2_signals(as_of=ref_time, live=(as_of is None))
                    fb_map = repo.get_cve_feedback_map(as_of=ref_time)
                    kev_set = repo.load_known_kev_cves(
                        as_of=ref_time, strict_lookahead=effective_lookahead
                    )

                    vectors = build_cve_feature_vectors(
                        recs,
                        ents,
                        as_of=ref_time,
                        epss_deltas=epss_deltas,
                        agent2_forecasts=a2_fc,
                        agent2_clusters_by_cve=a2_cl,
                        feedback_by_cve=fb_map,
                        alias_map=alias_map,
                        known_kev_cves=kev_set,
                        max_cves=max_cves,
                    )
                    forecasts = [
                        build_vuln_forecast(
                            fv, horizon_days=horizon_days, feedback_status=fb_map.get(fv.cve_id)
                        )
                        for fv in vectors
                    ]
                    forecasts.sort(
                        key=lambda f: (f.exploit_probability, f.cvss_effective), reverse=True
                    )
                    features_by_cve = {v.cve_id: v.model_dump(mode="json") for v in vectors}

                    repo.store_forecasts(
                        run_id=run_id,
                        as_of=ref_time,
                        forecasts=forecasts,
                        features_by_cve=features_by_cve,
                        mark_latest=should_mark_latest,
                    )
                    patch_now = sum(1 for f in forecasts if f.queue_type == VulnQueueType.PATCH_NOW)
                    verify_first = sum(1 for f in forecasts if f.queue_type == VulnQueueType.VERIFY_FIRST)
                    crit = sum(1 for f in forecasts if f.priority_tier == VulnPriorityTier.CRITICAL)
                    high = sum(1 for f in forecasts if f.priority_tier == VulnPriorityTier.HIGH)

                    summary = repo.finish_run(
                        run_id,
                        status="succeeded",
                        cves_scored=len(forecasts),
                        patch_now_count=patch_now,
                        verify_first_count=verify_first,
                        critical_count=crit,
                        high_count=high,
                        duration_seconds=round(time.perf_counter() - t0, 3),
                    )
                    summary.persisted_to_live = should_mark_latest
                    summary.strict_lookahead = effective_lookahead
                    session.commit()
                    return summary
            except Exception as exc:
                logger.exception("[agent3] Vulnerability forecasting failed: %s", exc)
                with self.session_factory() as session:
                    repo = VulnForecastRepository(session)
                    summary = repo.finish_run(
                        run_id,
                        status="failed",
                        duration_seconds=round(time.perf_counter() - t0, 3),
                        error_message=str(exc),
                    )
                    summary.persisted_to_live = False
                    summary.strict_lookahead = effective_lookahead
                    session.commit()
                    return summary
        finally:
            self._run_lock.release()

    async def run(
        self,
        *,
        as_of: datetime | None = None,
        horizon_days: int = 14,
        lookback_days: int = 180,
        persist_live: bool | None = None,
        strict_lookahead: bool = True,
    ) -> VulnForecastRunSummary:
        return await asyncio.to_thread(
            self._run_sync,
            as_of=as_of,
            horizon_days=horizon_days,
            lookback_days=lookback_days,
            persist_live=persist_live,
            strict_lookahead=strict_lookahead,
        )

    async def backtest(
        self,
        *,
        as_of_dates: list[datetime] | None = None,
        horizon_days: int = 14,
        max_cutoffs: int = 3,
        label_mode: str = "kev_only",
    ) -> VulnBacktestReport:
        max_cves = self.settings.vuln_forecast_max_cves if self.settings else 2000
        return await asyncio.to_thread(
            run_vuln_backtest,
            self.session_factory,
            as_of_dates=as_of_dates,
            horizon_days=horizon_days,
            max_cutoffs=max_cutoffs,
            label_mode=label_mode,
            max_cves=max_cves,
        )

    async def escalate_cve_to_agent1(
        self,
        *,
        cve_id: str,
        allow_web_fetch: bool = True,
        requester: str = "agent3_vuln_forecaster",
    ) -> InvestigationReport:
        if self.investigator is None:
            raise RuntimeError("Agent 1 InvestigationAgent is not wired to Agent 3.")
        norm_cve = cve_id.strip().upper()
        with self.session_factory() as session:
            repo = VulnForecastRepository(session)
            summary = repo.get_summary()
            last_run_id = (summary.get("last_run") or {}).get("run_id")

        req = InvestigationRequest(
            goal=(
                f"Agent 3 flagged borderline high-impact vulnerability {norm_cve} in Verify-First queue. "
                "Check for working GitHub PoCs, Metasploit/Nuclei modules, vendor advisories, or active exploitation."
            ),
            cve_id=norm_cve,
            requester=requester,
            allow_web_fetch=allow_web_fetch,
            max_steps=4,
            max_tool_calls=6,
        )
        report = await self.investigator.investigate(req)
        with self.session_factory() as session:
            repo = VulnForecastRepository(session)
            repo.record_escalation(
                run_id=last_run_id,
                cve_id=norm_cve,
                investigation_id=report.investigation_id,
                status=report.status.value,
                outcome_summary=(report.summary or "")[:500],
            )
            session.commit()
        return report

    async def run_autonomous_escalation_cycle(self) -> dict[str, Any]:
        """Autonomously escalate at most 1 borderline CVE respecting the shared daily LLM budget."""
        if self.investigator is None or not self.investigator.llm_client.is_configured:
            return {"status": "skipped", "reason": "LLM is not configured."}
        cfg = self.investigator.settings
        if not cfg.auto_investigate_enabled:
            return {"status": "skipped", "reason": "Auto-investigation disabled."}

        with self.session_factory() as session:
            intel_repo = IntelligenceRepository(session)
            act_repo = ActivityRepository(session)
            vuln_repo = VulnForecastRepository(session)
            runs_today, inv_tokens = intel_repo.get_daily_auto_investigation_usage()
            brief_tokens = act_repo.get_daily_brief_tokens_used()
            tokens_today = inv_tokens + brief_tokens
            cand = vuln_repo.find_next_borderline_cve(lookback_hours=24)

        if cand is None:
            return {"status": "no_op", "reason": "No new borderline CVEs in Verify-First queue."}
        if runs_today >= cfg.auto_investigate_max_per_day or tokens_today >= cfg.auto_investigate_max_tokens_per_day:
            return {"status": "skipped", "reason": "Daily unified LLM budget reached."}

        report = await self.escalate_cve_to_agent1(
            cve_id=cand.cve_id, allow_web_fetch=True, requester="agent3_auto_escalator"
        )
        return {
            "status": "completed",
            "cve_id": cand.cve_id,
            "investigation_id": report.investigation_id,
            "investigation_status": report.status.value,
            "tokens_used": report.total_tokens,
        }
