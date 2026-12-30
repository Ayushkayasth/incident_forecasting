"""APScheduler integration for continuous periodic intelligence collection."""

from __future__ import annotations

import logging
from typing import TYPE_CHECKING

from apscheduler.schedulers.asyncio import AsyncIOScheduler
from apscheduler.triggers.interval import IntervalTrigger

from agents.intelligence_agent.config.settings import Settings
from agents.intelligence_agent.pipeline import IngestionPipeline

if TYPE_CHECKING:
    from agents.activity_forecasting_agent.engine.analyzer import ThreatActivityAnalyzer
    from agents.intelligence_agent.agent.auto_investigator import AutoInvestigator
    from agents.vuln_forecasting_agent.engine.analyzer import VulnExploitationAnalyzer

logger = logging.getLogger(__name__)


class CollectionScheduler:
    """Manages periodic background collection, auto-investigation, Agent 2, and Agent 3 jobs."""

    def __init__(
        self,
        settings: Settings,
        pipeline: IngestionPipeline,
        auto_investigator: AutoInvestigator | None = None,
        activity_analyzer: ThreatActivityAnalyzer | None = None,
        vuln_analyzer: VulnExploitationAnalyzer | None = None,
    ) -> None:
        self.settings = settings
        self.pipeline = pipeline
        self.auto_investigator = auto_investigator
        self.activity_analyzer = activity_analyzer
        self.vuln_analyzer = vuln_analyzer
        self._scheduler = AsyncIOScheduler(timezone="Asia/Kolkata")
        self._started = False

    def start(self) -> None:
        if self._started:
            return

        intervals = {
            "cisa_kev": self.settings.kev_interval_minutes,
            "nist_nvd": self.settings.nvd_interval_minutes,
            "first_epss": self.settings.epss_interval_minutes,
            "alienvault_otx": self.settings.otx_interval_minutes,
            "rss_osint": self.settings.rss_interval_minutes,
            "dynamic_osint": self.settings.dynamic_osint_interval_minutes,
        }

        for source_name, minutes in intervals.items():
            if source_name not in self.pipeline.collectors:
                continue
            self._scheduler.add_job(
                self._run_job,
                trigger=IntervalTrigger(minutes=minutes),
                args=[source_name],
                id=f"collect_{source_name}",
                replace_existing=True,
                max_instances=1,
                coalesce=True,
            )

        if self.auto_investigator is not None and self.settings.auto_investigate_enabled:
            self._scheduler.add_job(
                self._run_auto_investigate,
                trigger=IntervalTrigger(minutes=self.settings.auto_investigate_interval_minutes),
                id="auto_investigate",
                replace_existing=True,
                max_instances=1,
                coalesce=True,
            )

        if self.activity_analyzer is not None and self.settings.activity_enabled:
            self._scheduler.add_job(
                self._run_activity_analysis,
                trigger=IntervalTrigger(minutes=self.settings.activity_interval_minutes),
                id="agent2_activity_analysis",
                replace_existing=True,
                max_instances=1,
                coalesce=True,
            )

        if self.vuln_analyzer is not None and self.settings.vuln_forecast_enabled:
            self._scheduler.add_job(
                self._run_vuln_forecast,
                trigger=IntervalTrigger(minutes=self.settings.vuln_forecast_interval_minutes),
                id="agent3_vuln_forecast",
                replace_existing=True,
                max_instances=1,
                coalesce=True,
            )

        self._scheduler.start()
        self._started = True
        logger.info("CollectionScheduler started with jobs: %s", list(intervals.keys()))

    def shutdown(self) -> None:
        if self._started:
            self._scheduler.shutdown(wait=False)
            self._started = False
            logger.info("CollectionScheduler stopped")

    @property
    def is_running(self) -> bool:
        return self._started and self._scheduler.running

    async def _run_job(self, source_name: str) -> None:
        logger.info("Scheduled collection starting for %s", source_name)
        await self.pipeline.run_source(source_name)

    async def _run_auto_investigate(self) -> None:
        if self.auto_investigator is None:
            return
        logger.info("Scheduled budget-capped auto-investigation check starting")
        await self.auto_investigator.run_once()

    async def _run_activity_analysis(self) -> None:
        if self.activity_analyzer is None:
            return
        logger.info("Scheduled Agent 2 threat correlation & activity forecasting starting")
        await self.activity_analyzer.run()
        await self.activity_analyzer.run_autonomous_agentic_cycle()

    async def _run_vuln_forecast(self) -> None:
        if self.vuln_analyzer is None:
            return
        logger.info("Scheduled Agent 3 vulnerability exploitation forecasting starting")
        await self.vuln_analyzer.run()
        await self.vuln_analyzer.run_autonomous_escalation_cycle()
