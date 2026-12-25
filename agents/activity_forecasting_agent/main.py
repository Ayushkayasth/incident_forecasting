"""Standalone CLI entrypoint for Agent 2 (Threat Correlation & External Activity Forecasting)."""

from __future__ import annotations

import argparse
import asyncio
from datetime import datetime
import json
import logging

from agents.activity_forecasting_agent.database.repository import ActivityRepository
from agents.activity_forecasting_agent.engine import ThreatActivityAnalyzer
from agents.intelligence_agent.agent import (
    AgentToolbox,
    InvestigationAgent,
    OpenAICompatibleLLMClient,
)
from agents.intelligence_agent.config import get_settings
from agents.intelligence_agent.database import create_db_engine, get_session_factory, init_db
from agents.intelligence_agent.pipeline import IngestionPipeline


def _build_analyzer(*, with_llm: bool = False) -> tuple[ThreatActivityAnalyzer, object]:
    settings = get_settings()
    engine = create_db_engine(settings.database_url)
    init_db(engine)
    session_factory = get_session_factory(engine)
    investigator = None
    if with_llm:
        llm_client = OpenAICompatibleLLMClient(settings)
        pipeline = IngestionPipeline(settings, session_factory, llm_client=llm_client)
        toolbox = AgentToolbox(settings, session_factory, pipeline=pipeline)
        investigator = InvestigationAgent(settings, session_factory, llm_client, toolbox=toolbox)
    return ThreatActivityAnalyzer(session_factory, investigator=investigator, settings=settings), session_factory


def main() -> None:
    settings = get_settings()
    logging.basicConfig(
        level=getattr(logging, settings.log_level.upper(), logging.INFO),
        format="%(asctime)s %(levelname)s [%(name)s] %(message)s",
    )

    parser = argparse.ArgumentParser(description="Agent 2: Threat Activity Forecasting CLI")
    subparsers = parser.add_subparsers(dest="command", required=True)

    run_parser = subparsers.add_parser("run", help="Run correlation and forecasting once")
    run_parser.add_argument("--as-of", default=None, help="Optional ISO timestamp cutoff")
    run_parser.add_argument("--horizon-days", type=int, default=7)
    run_parser.add_argument("--lookback-days", type=int, default=None)
    run_parser.add_argument("--no-persist-live", action="store_true")

    bt_parser = subparsers.add_parser("backtest", help="Run look-ahead-free historical backtesting")
    bt_parser.add_argument("--horizon-days", type=int, default=7)
    bt_parser.add_argument("--lookback-days", type=int, default=None)
    bt_parser.add_argument("--max-cutoffs", type=int, default=4)

    subparsers.add_parser("summary", help="Print current Agent 2 summary telemetry")
    subparsers.add_parser("brief", help="Generate/return cached campaign brief for top cluster")

    args = parser.parse_args()
    if args.command == "run":
        analyzer, _ = _build_analyzer()
        as_of = datetime.fromisoformat(args.as_of) if args.as_of else None
        persist = False if args.no_persist_live else None
        summary = asyncio.run(
            analyzer.run(
                as_of=as_of,
                horizon_days=args.horizon_days,
                lookback_days=args.lookback_days,
                persist_graph=persist,
            )
        )
        print(json.dumps(summary.model_dump(mode="json"), indent=2))
    elif args.command == "backtest":
        analyzer, _ = _build_analyzer()
        report = asyncio.run(
            analyzer.backtest(
                horizon_days=args.horizon_days,
                lookback_days=args.lookback_days,
                max_cutoffs=args.max_cutoffs,
            )
        )
        print(json.dumps(report.model_dump(mode="json"), indent=2))
    elif args.command == "summary":
        _, session_factory = _build_analyzer()
        with session_factory() as session:
            print(json.dumps(ActivityRepository(session).get_summary(), indent=2))
    elif args.command == "brief":
        analyzer, _ = _build_analyzer(with_llm=True)
        brief = asyncio.run(analyzer.synthesize_campaign_brief())
        print(json.dumps(brief.model_dump(mode="json"), indent=2))


if __name__ == "__main__":
    main()
