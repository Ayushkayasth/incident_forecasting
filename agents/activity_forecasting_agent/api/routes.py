"""FastAPI router for Agent 2 (Threat Correlation & External Activity Forecasting)."""

from __future__ import annotations

import csv
from datetime import datetime
import io
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.responses import StreamingResponse
from pydantic import BaseModel

from agents.activity_forecasting_agent.database.repository import ActivityRepository
from agents.activity_forecasting_agent.engine.analyzer import ThreatActivityAnalyzer
from shared.auth import format_ist_csv, require_api_auth, safe_csv_cell
from shared.schemas.activity import (
    ActivityAnalysisRunSummary,
    CampaignBriefRequest,
    NodeNeighborhoodView,
    ThreatActivityForecast,
    ThreatCampaignBrief,
    ThreatClusterSummary,
    ThreatTrendLabel,
    UncertaintyEscalationRequest,
)
from shared.schemas.intelligence import InvestigationReport

activity_router = APIRouter(prefix="/api/v1/activity", tags=["activity-forecasting"])


class ForecastsPageResponse(BaseModel):
    total: int
    limit: int
    offset: int
    items: list[ThreatActivityForecast]


def _get_analyzer(request: Request) -> ThreatActivityAnalyzer:
    return request.app.state.activity_analyzer


def _get_activity_repo(request: Request):
    session_factory = request.app.state.session_factory
    with session_factory() as session:
        yield ActivityRepository(session)


@activity_router.get("/summary")
def get_activity_summary(
    repo: ActivityRepository = Depends(_get_activity_repo),
) -> dict[str, Any]:
    """Return Agent 2 knowledge graph, cluster, and latest forecast summary telemetry."""
    return repo.get_summary()


@activity_router.post(
    "/run",
    response_model=ActivityAnalysisRunSummary,
    dependencies=[Depends(require_api_auth)],
)
async def trigger_activity_run(
    as_of: datetime | None = Query(
        default=None,
        description="Optional ISO timestamp cutoff for look-ahead-free historical backtesting.",
    ),
    horizon_days: int = Query(default=7, ge=1, le=30),
    lookback_days: int = Query(default=90, ge=14, le=365),
    analyzer: ThreatActivityAnalyzer = Depends(_get_analyzer),
) -> ActivityAnalysisRunSummary:
    """Rebuild the temporal threat graph, detect clusters, and compute 7-day activity forecasts."""
    return await analyzer.run(
        as_of=as_of,
        horizon_days=horizon_days,
        lookback_days=lookback_days,
    )


@activity_router.get("/forecasts", response_model=ForecastsPageResponse)
def list_activity_forecasts(
    entity_type: str | None = None,
    trend_label: ThreatTrendLabel | None = None,
    min_score: float = Query(default=0.0, ge=0.0, le=1.0),
    needs_investigation_only: bool = False,
    search: str | None = None,
    limit: int = Query(default=50, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    repo: ActivityRepository = Depends(_get_activity_repo),
) -> ForecastsPageResponse:
    items, total = repo.list_forecasts(
        entity_type=entity_type,
        trend_label=trend_label,
        min_score=min_score,
        needs_investigation_only=needs_investigation_only,
        search=search,
        limit=limit,
        offset=offset,
    )
    return ForecastsPageResponse(total=total, limit=limit, offset=offset, items=items)


_FORECAST_CSV_HEADERS = [
    "forecast_id",
    "as_of_ist",
    "horizon_days",
    "entity_type",
    "canonical_name",
    "display_name",
    "trend_label",
    "forecast_score",
    "predicted_next_7d_count",
    "count_24h",
    "count_7d",
    "count_30d",
    "distinct_sources_7d",
    "kev_count_7d",
    "high_epss_count_7d",
    "baseline_daily_rate",
    "recent_daily_rate",
    "velocity_ratio",
    "poisson_z_score",
    "trend_slope",
    "graph_centrality",
    "uncertainty",
    "needs_agent1_investigation",
    "linked_cves",
    "linked_actors",
    "linked_malware",
    "rationale",
]


@activity_router.get("/forecasts/export.csv")
def export_forecasts_csv(
    request: Request,
    entity_type: str | None = None,
    trend_label: ThreatTrendLabel | None = None,
    min_score: float = Query(default=0.0, ge=0.0, le=1.0),
    needs_investigation_only: bool = False,
    search: str | None = None,
    limit: int = Query(default=500, ge=1, le=5000),
) -> StreamingResponse:
    """Export Agent 2 external threat-activity forecasts as a CSV spreadsheet."""
    with request.app.state.session_factory() as session:
        repo = ActivityRepository(session)
        items, _ = repo.list_forecasts(
            entity_type=entity_type,
            trend_label=trend_label,
            min_score=min_score,
            needs_investigation_only=needs_investigation_only,
            search=search,
            limit=limit,
            offset=0,
        )

    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(_FORECAST_CSV_HEADERS)
    for item in items:
        raw_row = [
            item.forecast_id,
            format_ist_csv(item.as_of),
            item.horizon_days,
            item.entity_type,
            item.canonical_name,
            item.display_name,
            item.trend_label.value,
            f"{item.forecast_score:.4f}",
            f"{item.predicted_next_7d_count:.2f}",
            item.count_24h,
            item.count_7d,
            item.count_30d,
            item.distinct_sources_7d,
            item.kev_count_7d,
            item.high_epss_count_7d,
            f"{item.baseline_daily_rate:.3f}",
            f"{item.recent_daily_rate:.3f}",
            f"{item.velocity_ratio:.3f}",
            f"{item.poisson_z_score:.3f}",
            f"{item.trend_slope:.3f}",
            f"{item.graph_centrality:.3f}",
            f"{item.uncertainty:.3f}",
            item.needs_agent1_investigation,
            "; ".join(item.linked_cves),
            "; ".join(item.linked_actors),
            "; ".join(item.linked_malware),
            item.rationale,
        ]
        writer.writerow([safe_csv_cell(v) for v in raw_row])

    csv_bytes = ("\ufeff" + buf.getvalue()).encode("utf-8")
    return StreamingResponse(
        iter([csv_bytes]),
        media_type="text/csv; charset=utf-8",
        headers={
            "Content-Disposition": 'attachment; filename="agent2_threat_activity_forecasts_ist.csv"'
        },
    )


@activity_router.get("/clusters", response_model=list[ThreatClusterSummary])
def list_clusters(
    pre_cve_only: bool = False,
    limit: int = Query(default=30, ge=1, le=200),
    repo: ActivityRepository = Depends(_get_activity_repo),
) -> list[ThreatClusterSummary]:
    return repo.list_clusters(pre_cve_only=pre_cve_only, limit=limit)


@activity_router.get("/graph/node", response_model=NodeNeighborhoodView)
def get_graph_node(
    entity_type: str = Query(..., description="Entity type: vendor, product, threat_actor, malware, cwe, cve, attack_technique"),
    name: str = Query(..., description="Canonical or display entity name"),
    limit: int = Query(default=30, ge=1, le=100),
    repo: ActivityRepository = Depends(_get_activity_repo),
) -> NodeNeighborhoodView:
    view = repo.get_node_neighborhood(entity_type, name, limit=limit)
    if view is None:
        raise HTTPException(
            status_code=404,
            detail=f"Graph node not found for {entity_type!r}:{name!r}. Run POST /api/v1/activity/run first.",
        )
    return view


@activity_router.post(
    "/escalate",
    response_model=InvestigationReport,
    dependencies=[Depends(require_api_auth)],
)
async def escalate_uncertainty(
    payload: UncertaintyEscalationRequest,
    analyzer: ThreatActivityAnalyzer = Depends(_get_analyzer),
) -> InvestigationReport:
    """Closed-loop Agent 2 -> Agent 1 escalation to investigate a surging high-uncertainty entity."""
    if analyzer.investigator is None or not analyzer.investigator.llm_client.is_configured:
        raise HTTPException(
            status_code=503,
            detail="Agent 1 InvestigationAgent LLM key is not configured.",
        )
    return await analyzer.escalate_uncertainty_to_agent1(
        entity_type=payload.entity_type,
        canonical_name=payload.canonical_name,
        allow_web_fetch=payload.allow_web_fetch,
    )


@activity_router.get("/briefs", response_model=list[ThreatCampaignBrief])
def list_campaign_briefs(
    limit: int = Query(default=15, ge=1, le=50),
    repo: ActivityRepository = Depends(_get_activity_repo),
) -> list[ThreatCampaignBrief]:
    return repo.list_campaign_briefs(limit=limit)


@activity_router.post(
    "/brief",
    response_model=ThreatCampaignBrief,
    dependencies=[Depends(require_api_auth)],
)
async def create_campaign_brief(
    payload: CampaignBriefRequest,
    force_refresh: bool = False,
    analyzer: ThreatActivityAnalyzer = Depends(_get_analyzer),
) -> ThreatCampaignBrief:
    """Synthesize (or return 24h cached) LLM campaign hypothesis for a cluster or entity."""
    if analyzer.investigator is None or not analyzer.investigator.llm_client.is_configured:
        raise HTTPException(
            status_code=503,
            detail="LLM API key is not configured.",
        )
    try:
        return await analyzer.synthesize_campaign_brief(
            cluster_key=payload.cluster_key,
            entity_type=payload.entity_type,
            canonical_name=payload.canonical_name,
            force_refresh=force_refresh,
        )
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
