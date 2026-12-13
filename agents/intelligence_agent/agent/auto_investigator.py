"""Budget-capped background auto-investigator protecting OpenRouter credits."""

from __future__ import annotations

import logging
from typing import Any

from sqlalchemy.orm import Session, sessionmaker

from agents.intelligence_agent.agent.investigator import InvestigationAgent
from agents.intelligence_agent.config.settings import Settings
from agents.intelligence_agent.database.repository import IntelligenceRepository

logger = logging.getLogger(__name__)


class AutoInvestigator:
    """Selectively runs bounded investigations on top unverified signals within strict daily caps."""

    def __init__(
        self,
        settings: Settings,
        session_factory: sessionmaker[Session],
        investigator: InvestigationAgent,
    ) -> None:
        self.settings = settings
        self.session_factory = session_factory
        self.investigator = investigator

    async def run_once(self) -> dict[str, Any]:
        """Investigate at most one high-priority uninvestigated candidate if daily budget allows."""
        if not self.settings.auto_investigate_enabled:
            return {"status": "skipped", "reason": "Auto-investigation is disabled."}
        if not self.investigator.llm_client.is_configured:
            return {"status": "skipped", "reason": "LLM API key is not configured."}
        if self.settings.auto_investigate_max_per_day <= 0:
            return {"status": "skipped", "reason": "Daily auto-investigation limit is 0."}

        with self.session_factory() as session:
            repo = IntelligenceRepository(session)
            runs_today, tokens_today = repo.get_daily_auto_investigation_usage()
            if runs_today >= self.settings.auto_investigate_max_per_day:
                return {
                    "status": "skipped",
                    "reason": "Daily auto-investigation run cap reached.",
                    "runs_today": runs_today,
                    "tokens_today": tokens_today,
                }
            if tokens_today >= self.settings.auto_investigate_max_tokens_per_day:
                return {
                    "status": "skipped",
                    "reason": "Daily auto-investigation token budget reached.",
                    "runs_today": runs_today,
                    "tokens_today": tokens_today,
                }
            candidate = repo.find_next_auto_investigation_candidate(
                max_steps=self.settings.auto_investigate_max_steps,
                max_tool_calls=self.settings.auto_investigate_max_tool_calls,
            )

        if candidate is None:
            return {
                "status": "skipped",
                "reason": "No new high-priority uninvestigated candidates.",
                "runs_today": runs_today,
                "tokens_today": tokens_today,
            }

        logger.info(
            "[auto_watcher] Starting budget-capped investigation (run %d/%d today, tokens %d/%d): %s",
            runs_today + 1,
            self.settings.auto_investigate_max_per_day,
            tokens_today,
            self.settings.auto_investigate_max_tokens_per_day,
            candidate.cve_id or candidate.record_id,
        )
        report = await self.investigator.investigate(candidate)
        return {
            "status": "completed",
            "investigation_id": report.investigation_id,
            "investigation_status": report.status.value,
            "cve_id": report.cve_id,
            "record_id": report.record_id,
            "tokens_used": report.total_tokens,
            "runs_today": runs_today + 1,
            "tokens_today": tokens_today + report.total_tokens,
        }
