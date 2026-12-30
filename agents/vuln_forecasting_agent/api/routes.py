"""FastAPI router for Agent 3 (Vulnerability Exploitation Forecasting)."""

from __future__ import annotations

import csv
from datetime import datetime
import io
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.responses import StreamingResponse
from pydantic import BaseModel

from agents.vuln_forecasting_agent.database.repository import VulnForecastRepository
from agents.vuln_forecasting_agent.engine.analyzer import VulnExploitationAnalyzer
from shared.auth import format_ist_csv, require_api_auth, safe_csv_cell
from shared.schemas.intelligence import InvestigationReport
from shared.schemas.vuln_forecast import (
    VulnBacktestReport,
    VulnBacktestRequest,
    VulnEscalationRequest,
    VulnEscalationSummary,
    VulnExploitationForecast,
    VulnForecastRunSummary,
    VulnPriorityTier,
    VulnQueueType,
)

vuln_router = APIRouter(prefix="/api/v1/vuln-forecasts", tags=["vuln-forecasting"])


class VulnForecastsPageResponse(BaseModel):
    total: int
    limit: int
    offset: int
    items: list[VulnExploitationForecast]


class VulnDetailResponse(BaseModel):
    forecast: VulnExploitationForecast
    features: dict[str, Any]


def _get_analyzer(request: Request) -> VulnExploitationAnalyzer:
    return request.app.state.vuln_analyzer


def _get_repo(request: Request):
    with request.app.state.session_factory() as session:
        yield VulnForecastRepository(session)


@vuln_router.get("/health")
def get_vuln_health() -> dict[str, str]:
    """Lightweight zero-DB liveness probe for Agent 3."""
    return {"status": "ok", "agent": "vuln_forecasting_agent"}


@vuln_router.get("/summary")
def get_vuln_summary(repo: VulnForecastRepository = Depends(_get_repo)) -> dict[str, Any]:
    return repo.get_summary()


@vuln_router.post(
    "/run",
    response_model=VulnForecastRunSummary,
    dependencies=[Depends(require_api_auth)],
)
async def trigger_vuln_run(
    as_of: datetime | None = Query(default=None),
    horizon_days: int = Query(default=14, ge=1, le=90),
    lookback_days: int = Query(default=180, ge=14, le=730),
    persist_live: bool | None = Query(default=None),
    strict_lookahead: bool = Query(default=True),
    analyzer: VulnExploitationAnalyzer = Depends(_get_analyzer),
) -> VulnForecastRunSummary:
    return await analyzer.run(
        as_of=as_of,
        horizon_days=horizon_days,
        lookback_days=lookback_days,
        persist_live=persist_live,
        strict_lookahead=strict_lookahead,
    )


@vuln_router.post(
    "/backtest",
    response_model=VulnBacktestReport,
    dependencies=[Depends(require_api_auth)],
)
async def trigger_vuln_backtest(
    payload: VulnBacktestRequest,
    analyzer: VulnExploitationAnalyzer = Depends(_get_analyzer),
) -> VulnBacktestReport:
    return await analyzer.backtest(
        as_of_dates=payload.as_of_dates,
        horizon_days=payload.horizon_days,
        max_cutoffs=payload.max_cutoffs,
        label_mode=payload.label_mode,
    )


@vuln_router.get("/backtests", response_model=list[VulnBacktestReport])
def list_vuln_backtests(
    limit: int = Query(default=20, ge=1, le=100),
    repo: VulnForecastRepository = Depends(_get_repo),
) -> list[VulnBacktestReport]:
    return repo.list_backtest_reports(limit=limit)


@vuln_router.get("/forecasts", response_model=VulnForecastsPageResponse)
def list_vuln_forecasts(
    priority_tier: VulnPriorityTier | None = None,
    queue_type: VulnQueueType | None = None,
    min_prob: float = Query(default=0.0, ge=0.0, le=1.0),
    exclude_kev: bool = False,
    needs_investigation_only: bool = False,
    search: str | None = None,
    limit: int = Query(default=50, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    repo: VulnForecastRepository = Depends(_get_repo),
) -> VulnForecastsPageResponse:
    items, total = repo.list_forecasts(
        priority_tier=priority_tier,
        queue_type=queue_type,
        min_prob=min_prob,
        exclude_kev=exclude_kev,
        needs_investigation_only=needs_investigation_only,
        search=search,
        limit=limit,
        offset=offset,
    )
    return VulnForecastsPageResponse(total=total, limit=limit, offset=offset, items=items)


_CSV_HEADERS = [
    "forecast_id",
    "as_of_ist",
    "horizon_days",
    "cve_id",
    "model_version",
    "priority_tier",
    "queue_type",
    "exploit_probability",
    "epss_baseline_prob",
    "delta_vs_epss",
    "cvss_effective",
    "exploit_maturity_tier",
    "edge_exposure_class",
    "uncertainty",
    "is_already_kev",
    "needs_agent1_investigation",
    "agent2_max_surge_score",
    "top_drivers",
    "linked_vendors",
    "linked_products",
    "linked_actors",
    "linked_malware",
    "rationale",
]


@vuln_router.get("/forecasts/export.csv")
def export_vuln_forecasts_csv(
    request: Request,
    priority_tier: VulnPriorityTier | None = None,
    queue_type: VulnQueueType | None = None,
    min_prob: float = Query(default=0.0, ge=0.0, le=1.0),
    exclude_kev: bool = False,
    needs_investigation_only: bool = False,
    search: str | None = None,
    limit: int = Query(default=1000, ge=1, le=10000),
) -> StreamingResponse:
    with request.app.state.session_factory() as session:
        repo = VulnForecastRepository(session)
        items, _ = repo.list_forecasts(
            priority_tier=priority_tier,
            queue_type=queue_type,
            min_prob=min_prob,
            exclude_kev=exclude_kev,
            needs_investigation_only=needs_investigation_only,
            search=search,
            limit=limit,
            offset=0,
        )
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(_CSV_HEADERS)
    for item in items:
        row = [
            item.forecast_id,
            format_ist_csv(item.as_of),
            item.horizon_days,
            item.cve_id,
            item.model_version,
            item.priority_tier.value,
            item.queue_type.value,
            f"{item.exploit_probability:.4f}",
            "" if item.epss_baseline_prob is None else f"{item.epss_baseline_prob:.5f}",
            f"{item.delta_vs_epss:+.4f}",
            f"{item.cvss_effective:.1f}",
            item.exploit_maturity_tier,
            item.edge_exposure_class,
            f"{item.uncertainty:.3f}",
            item.is_already_kev,
            item.needs_agent1_investigation,
            f"{item.agent2_max_surge_score:.4f}",
            "; ".join(item.top_drivers),
            "; ".join(item.linked_vendors),
            "; ".join(item.linked_products),
            "; ".join(item.linked_actors),
            "; ".join(item.linked_malware),
            item.rationale,
        ]
        writer.writerow([safe_csv_cell(v) for v in row])
    csv_bytes = ("\ufeff" + buf.getvalue()).encode("utf-8")
    return StreamingResponse(
        iter([csv_bytes]),
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="agent3_cve_exploit_forecasts_ist.csv"'},
    )


@vuln_router.get("/forecasts/{cve_id}", response_model=VulnDetailResponse)
def get_vuln_forecast_detail(
    cve_id: str,
    repo: VulnForecastRepository = Depends(_get_repo),
) -> VulnDetailResponse:
    res = repo.get_forecast_by_cve(cve_id)
    if res is None:
        raise HTTPException(
            status_code=404,
            detail=f"Forecast not found for {cve_id!r}. Run POST /api/v1/vuln-forecasts/run first.",
        )
    return VulnDetailResponse(forecast=res[0], features=res[1])


@vuln_router.post(
    "/escalate",
    response_model=InvestigationReport,
    dependencies=[Depends(require_api_auth)],
)
async def escalate_vuln_cve(
    payload: VulnEscalationRequest,
    analyzer: VulnExploitationAnalyzer = Depends(_get_analyzer),
) -> InvestigationReport:
    if analyzer.investigator is None or not analyzer.investigator.llm_client.is_configured:
        raise HTTPException(status_code=503, detail="Agent 1 InvestigationAgent LLM key is not configured.")
    return await analyzer.escalate_cve_to_agent1(
        cve_id=payload.cve_id, allow_web_fetch=payload.allow_web_fetch
    )


@vuln_router.get("/escalations", response_model=list[VulnEscalationSummary])
def list_vuln_escalations(
    limit: int = Query(default=50, ge=1, le=200),
    repo: VulnForecastRepository = Depends(_get_repo),
) -> list[VulnEscalationSummary]:
    return repo.list_escalations(limit=limit)
