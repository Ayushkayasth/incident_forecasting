"""FastAPI router serving the Virtual Multi-Agent Command Center UI and live agent registry API."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from fastapi import APIRouter, FastAPI, Request
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles

from agents.activity_forecasting_agent.database.repository import ActivityRepository
from agents.intelligence_agent.database.repository import IntelligenceRepository
from agents.vuln_forecasting_agent.database.repository import VulnForecastRepository
from ui.registry import build_default_agent_registry

UI_DIR = Path(__file__).resolve().parent
TEMPLATES_DIR = UI_DIR / "templates"
STATIC_DIR = UI_DIR / "static"

ui_router = APIRouter(tags=["ui"])


@ui_router.get("/", include_in_schema=False)
def root_redirect() -> RedirectResponse:
    return RedirectResponse(url="/dashboard")


@ui_router.get("/dashboard", response_class=HTMLResponse, include_in_schema=False)
def dashboard_page() -> HTMLResponse:
    html_path = TEMPLATES_DIR / "dashboard.html"
    return HTMLResponse(content=html_path.read_text(encoding="utf-8"))


@ui_router.get("/api/v1/system/agents")
def list_system_agents(request: Request) -> dict[str, Any]:
    """Return all registered framework agents with live telemetry for active agents."""
    registry = list(getattr(request.app.state, "agent_registry", None) or build_default_agent_registry())

    with request.app.state.session_factory() as session:
        repo = IntelligenceRepository(session)
        stats = repo.get_stats()
        runs_today, tokens_today = repo.get_daily_auto_investigation_usage()
        investigations = repo.list_investigations(limit=100)
        pending_reviews = len(investigations)
        needs_review = sum(1 for inv in investigations if inv.status.value == "needs_review")
        activity_summary = ActivityRepository(session).get_summary()
        vuln_summary = VulnForecastRepository(session).get_summary()

    cfg = request.app.state.settings
    investigator = request.app.state.investigator

    enriched = []
    for agent in registry:
        item = agent.model_dump()
        if agent.id == "intelligence_agent":
            item["status"] = "online"
            item["metrics"] = {
                "total_records": stats["total_records"],
                "total_raw_snapshots": stats["total_raw_snapshots"],
                "records_by_source": stats["records_by_source"],
                "records_by_verification_status": stats["records_by_verification_status"],
                "sources": request.app.state.pipeline.available_sources(),
                "scheduler_running": request.app.state.scheduler.is_running,
                "llm_model": cfg.llm_model,
                "llm_configured": investigator.llm_client.is_configured,
                "runs_today": runs_today,
                "max_runs_per_day": cfg.auto_investigate_max_per_day,
                "tokens_today": tokens_today,
                "max_tokens_per_day": cfg.auto_investigate_max_tokens_per_day,
                "investigations_total": pending_reviews,
                "needs_review_count": needs_review,
            }
        elif agent.id == "activity_forecasting_agent":
            item["status"] = "online"
            item["metrics"] = activity_summary
        elif agent.id == "vuln_forecasting_agent":
            item["status"] = "online"
            item["metrics"] = vuln_summary
        enriched.append(item)

    return {
        "framework": "Proactive Cybersecurity Multi-Agent Framework",
        "total_agents": len(enriched),
        "online_agents": sum(1 for a in enriched if a["status"] == "online"),
        "auth_required": bool((cfg.api_auth_token or "").strip()),
        "agents": enriched,
    }


def mount_ui(app: FastAPI) -> None:
    """Mount static assets and register dashboard + agent-registry routes on the FastAPI app."""
    if STATIC_DIR.exists():
        app.mount("/ui/static", StaticFiles(directory=str(STATIC_DIR)), name="ui-static")
    if not hasattr(app.state, "agent_registry"):
        app.state.agent_registry = build_default_agent_registry()
    app.include_router(ui_router)
