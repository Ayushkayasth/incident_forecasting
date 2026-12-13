"""CLI and ASGI entrypoint for Agent 1 (Intelligence Collection Agent)."""

from __future__ import annotations

import argparse
import asyncio
import json
import logging

import uvicorn

from agents.intelligence_agent.agent import (
    AgentToolbox,
    AutoInvestigator,
    InvestigationAgent,
    OpenAICompatibleLLMClient,
)
from agents.intelligence_agent.api import create_app
from agents.intelligence_agent.config import get_settings
from agents.intelligence_agent.database import create_db_engine, get_session_factory, init_db
from agents.intelligence_agent.pipeline import IngestionPipeline
from shared.schemas.intelligence import InvestigationRequest


def _configure_logging(level: str) -> None:
    logging.basicConfig(
        level=getattr(logging, level.upper(), logging.INFO),
        format="%(asctime)s %(levelname)s [%(name)s] %(message)s",
    )


async def _run_cli_collection(
    source: str, force_full: bool, topic: str | None = None, all_sites: bool = False
) -> None:
    settings = get_settings()
    engine = create_db_engine(settings.database_url)
    init_db(engine)
    session_factory = get_session_factory(engine)
    pipeline = IngestionPipeline(settings, session_factory)

    if source == "all":
        summaries = await pipeline.run_all(force_full=force_full)
        print(json.dumps([s.model_dump(mode="json") for s in summaries], indent=2))
    else:
        extra: dict[str, object] = {}
        if topic:
            extra["topic"] = topic
        if all_sites:
            extra["trusted_only"] = False
        summary = await pipeline.run_source(
            source, force_full=force_full, extra_context=extra or None
        )
        print(json.dumps(summary.model_dump(mode="json"), indent=2))


async def _run_cli_investigation(goal: str, cve_id: str | None, record_id: str | None) -> None:
    settings = get_settings()
    engine = create_db_engine(settings.database_url)
    init_db(engine)
    session_factory = get_session_factory(engine)
    llm_client = OpenAICompatibleLLMClient(settings)
    pipeline = IngestionPipeline(settings, session_factory, llm_client=llm_client)
    toolbox = AgentToolbox(settings, session_factory, pipeline=pipeline)
    agent = InvestigationAgent(settings, session_factory, llm_client, toolbox=toolbox)
    report = await agent.investigate(
        InvestigationRequest(goal=goal, cve_id=cve_id, record_id=record_id, requester="cli")
    )
    print(json.dumps(report.model_dump(mode="json"), indent=2))


async def _run_cli_auto_investigate() -> None:
    settings = get_settings()
    engine = create_db_engine(settings.database_url)
    init_db(engine)
    session_factory = get_session_factory(engine)
    llm_client = OpenAICompatibleLLMClient(settings)
    pipeline = IngestionPipeline(settings, session_factory, llm_client=llm_client)
    toolbox = AgentToolbox(settings, session_factory, pipeline=pipeline)
    agent = InvestigationAgent(settings, session_factory, llm_client, toolbox=toolbox)
    auto = AutoInvestigator(settings, session_factory, agent)
    result = await auto.run_once()
    print(json.dumps(result, indent=2))


def main() -> None:
    settings = get_settings()
    _configure_logging(settings.log_level)

    parser = argparse.ArgumentParser(description="Agent 1: Intelligence Collection Agent")
    subparsers = parser.add_subparsers(dest="command", required=True)

    serve_parser = subparsers.add_parser("serve", help="Start FastAPI server and scheduler")
    serve_parser.add_argument("--host", default="127.0.0.1")
    serve_parser.add_argument("--port", type=int, default=8001)

    collect_parser = subparsers.add_parser("collect", help="Run one-shot collection")
    collect_parser.add_argument(
        "--source",
        default="all",
        choices=[
            "all",
            "cisa_kev",
            "nist_nvd",
            "first_epss",
            "alienvault_otx",
            "rss_osint",
            "dynamic_osint",
        ],
    )
    collect_parser.add_argument("--force-full", action="store_true")
    collect_parser.add_argument(
        "--topic",
        default=None,
        help="Optional focus topic for dynamic_osint (e.g. ransomware, Fortinet, CVE-2026-87887)",
    )
    collect_parser.add_argument(
        "--all-sites",
        action="store_true",
        help="Include unlisted/unknown websites (lower reputation score) for dynamic_osint",
    )

    inv_parser = subparsers.add_parser(
        "investigate", help="Run an agentic threat investigation using configured LLM"
    )
    inv_parser.add_argument("goal", help="Investigation question or verification goal")
    inv_parser.add_argument("--cve-id", default=None)
    inv_parser.add_argument("--record-id", default=None)

    subparsers.add_parser(
        "auto-investigate",
        help="Run one budget-capped background auto-investigation check",
    )

    args = parser.parse_args()
    if args.command == "serve":
        app = create_app(settings)
        uvicorn.run(app, host=args.host, port=args.port)
    elif args.command == "collect":
        asyncio.run(
            _run_cli_collection(
                args.source, args.force_full, topic=args.topic, all_sites=args.all_sites
            )
        )
    elif args.command == "investigate":
        asyncio.run(_run_cli_investigation(args.goal, args.cve_id, args.record_id))
    elif args.command == "auto-investigate":
        asyncio.run(_run_cli_auto_investigate())


if __name__ == "__main__":
    main()
