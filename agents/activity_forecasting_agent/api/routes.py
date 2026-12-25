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
    ActivityBacktestReport,
    ActivityBacktestRequest,
    ActivityEscalationSummary,
    CampaignBriefRequest,
    EntityAliasCreateRequest,
    EntityAliasReviewRequest,
    EntityAliasSummary,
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


@activity_router.get("/health")
def get_activity_health() -> dict[str, str]:
    """Lightweight liveness probe for Agent 2 with zero database roundtrips."""
    return {"status": "ok", "agent": "activity_forecasting_agent"}


@activity_router.get("/summary")
def get_activity_summary(
    repo: ActivityRepository = Depends(_get_activity_repo),
) -> dict[str, Any]:
    """Return Agent 2 knowledge graph, cluster, alias, escalation, and latest forecast telemetry."""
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
    persist_graph: bool | None = Query(
        default=None,
        description="Explicitly control whether to overwrite the live graph. Defaults to true for live runs or empty DBs.",
    ),
    strict_lookahead: bool = Query(
        default=True,
        description="Reconstruct historical record states from record_versions observed on or before as_of.",
    ),
    analyzer: ThreatActivityAnalyzer = Depends(_get_analyzer),
) -> ActivityAnalysisRunSummary:
    """Rebuild the temporal threat graph, detect community clusters, and compute horizon-aware activity forecasts."""
    return await analyzer.run(
        as_of=as_of,
        horizon_days=horizon_days,
        lookback_days=lookback_days,
        persist_graph=persist_graph,
        strict_lookahead=strict_lookahead,
    )


@activity_router.post(
    "/backtest",
    response_model=ActivityBacktestReport,
    dependencies=[Depends(require_api_auth)],
)
async def trigger_activity_backtest(
    payload: ActivityBacktestRequest,
    analyzer: ThreatActivityAnalyzer = Depends(_get_analyzer),
) -> ActivityBacktestReport:
    """Run non-destructive look-ahead-free historical backtesting and calibration scoring."""
    return await analyzer.backtest(
        as_of_dates=payload.as_of_dates,
        horizon_days=payload.horizon_days,
        lookback_days=payload.lookback_days,
        max_cutoffs=payload.max_cutoffs,
    )


@activity_router.get("/backtests", response_model=list[ActivityBacktestReport])
def list_activity_backtests(
    limit: int = Query(default=20, ge=1, le=100),
    repo: ActivityRepository = Depends(_get_activity_repo),
) -> list[ActivityBacktestReport]:
    return repo.list_backtest_reports(limit=limit)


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
    "predicted_lower_80",
    "predicted_upper_80",
    "count_24h",
    "count_7d",
    "deduped_count_7d",
    "count_30d",
    "observed_baseline_days",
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
            f"{item.predicted_lower_80:.2f}",
            f"{item.predicted_upper_80:.2f}",
            item.count_24h,
            item.count_7d,
            item.deduped_count_7d,
            item.count_30d,
            f"{item.observed_baseline_days:.1f}",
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
    entity_type: str = Query(
        ...,
        description="Entity type: vendor, product, threat_actor, malware, campaign, cwe, cve, attack_technique, ip, domain, hash",
    ),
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


@activity_router.get("/escalations", response_model=list[ActivityEscalationSummary])
def list_escalations(
    limit: int = Query(default=50, ge=1, le=200),
    repo: ActivityRepository = Depends(_get_activity_repo),
) -> list[ActivityEscalationSummary]:
    return repo.list_escalations(limit=limit)


@activity_router.get("/aliases", response_model=list[EntityAliasSummary])
def list_aliases(
    approved_only: bool | None = None,
    entity_type: str | None = None,
    limit: int = Query(default=200, ge=1, le=500),
    repo: ActivityRepository = Depends(_get_activity_repo),
) -> list[EntityAliasSummary]:
    return repo.list_aliases(approved_only=approved_only, entity_type=entity_type, limit=limit)


@activity_router.post(
    "/aliases",
    response_model=EntityAliasSummary,
    dependencies=[Depends(require_api_auth)],
)
def create_alias(
    payload: EntityAliasCreateRequest,
    request: Request,
) -> EntityAliasSummary:
    with request.app.state.session_factory() as session:
        repo = ActivityRepository(session)
        saved = repo.upsert_alias(
            entity_type=payload.entity_type,
            alias_name=payload.alias_name,
            canonical_name=payload.canonical_name,
            display_name=payload.display_name,
            source="supervisor",
            approved=payload.approved,
        )
        session.commit()
        return saved


@activity_router.post(
    "/aliases/{alias_id}/review",
    response_model=EntityAliasSummary,
    dependencies=[Depends(require_api_auth)],
)
def review_alias(
    alias_id: str,
    payload: EntityAliasReviewRequest,
    request: Request,
) -> EntityAliasSummary:
    with request.app.state.session_factory() as session:
        repo = ActivityRepository(session)
        updated = repo.review_alias(alias_id, approved=payload.approved)
        if updated is None:
            raise HTTPException(status_code=404, detail=f"Alias {alias_id!r} not found")
        session.commit()
        return updated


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
    """Synthesize (or return cached) LLM campaign hypothesis for a cluster or entity."""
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
