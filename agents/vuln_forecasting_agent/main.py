"""Standalone CLI entrypoint for Agent 3 (Vulnerability Exploitation Forecasting)."""

from __future__ import annotations

import argparse
import asyncio
from datetime import datetime
import json
import logging

from agents.intelligence_agent.config import get_settings
from agents.intelligence_agent.database import create_db_engine, get_session_factory, init_db
from agents.vuln_forecasting_agent.database.repository import VulnForecastRepository
from agents.vuln_forecasting_agent.engine import VulnExploitationAnalyzer


def _build_analyzer() -> tuple[VulnExploitationAnalyzer, object]:
    settings = get_settings()
    engine = create_db_engine(settings.database_url)
    init_db(engine)
    session_factory = get_session_factory(engine)
    return VulnExploitationAnalyzer(session_factory, settings=settings), session_factory


def main() -> None:
    settings = get_settings()
    logging.basicConfig(
        level=getattr(logging, settings.log_level.upper(), logging.INFO),
        format="%(asctime)s %(levelname)s [%(name)s] %(message)s",
    )

    parser = argparse.ArgumentParser(description="Agent 3: Vulnerability Exploitation Forecasting CLI")
    sub = parser.add_subparsers(dest="command", required=True)

    run_p = sub.add_parser("run", help="Run per-CVE exploitation risk forecasting once")
    run_p.add_argument("--as-of", default=None)
    run_p.add_argument("--horizon-days", type=int, default=14)
    run_p.add_argument("--lookback-days", type=int, default=180)

    bt_p = sub.add_parser("backtest", help="Run rolling ablation ladder backtest")
    bt_p.add_argument("--horizon-days", type=int, default=14)
    bt_p.add_argument("--max-cutoffs", type=int, default=3)
    bt_p.add_argument("--label-mode", default="kev_only", choices=["kev_only", "kev_or_verified"])

    sub.add_parser("summary", help="Print latest Agent 3 summary telemetry")

    args = parser.parse_args()
    if args.command == "run":
        analyzer, _ = _build_analyzer()
        as_of = datetime.fromisoformat(args.as_of) if args.as_of else None
        res = asyncio.run(
            analyzer.run(as_of=as_of, horizon_days=args.horizon_days, lookback_days=args.lookback_days)
        )
        print(json.dumps(res.model_dump(mode="json"), indent=2))
    elif args.command == "backtest":
        analyzer, _ = _build_analyzer()
        res = asyncio.run(
            analyzer.backtest(
                horizon_days=args.horizon_days,
                max_cutoffs=args.max_cutoffs,
                label_mode=args.label_mode,
            )
        )
        print(json.dumps(res.model_dump(mode="json"), indent=2))
    elif args.command == "summary":
        _, sf = _build_analyzer()
        with sf() as session:
            print(json.dumps(VulnForecastRepository(session).get_summary(), indent=2))


if __name__ == "__main__":
    main()
