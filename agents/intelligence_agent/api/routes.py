"""FastAPI application and endpoints for Agent 1 (Intelligence Collection Agent)."""

from __future__ import annotations

from contextlib import asynccontextmanager
import csv
from datetime import datetime
import hmac
import io
from typing import Any

from fastapi import (
    APIRouter,
    BackgroundTasks,
    Depends,
    FastAPI,
    HTTPException,
    Query,
    Request,
    Response,
)
from fastapi.responses import StreamingResponse
from pydantic import BaseModel

from agents.activity_forecasting_agent.api import activity_router
from agents.activity_forecasting_agent.engine import ThreatActivityAnalyzer
from agents.vuln_forecasting_agent.api import vuln_router
from agents.vuln_forecasting_agent.engine import VulnExploitationAnalyzer
from agents.intelligence_agent.agent import (
    AgentToolbox,
    AutoInvestigator,
    InvestigationAgent,
    LLMConfigurationError,
    OpenAICompatibleLLMClient,
)
from agents.intelligence_agent.config.settings import Settings, get_settings
from agents.intelligence_agent.database import (
    IntelligenceRepository,
    create_db_engine,
    get_session_factory,
    init_db,
)
from agents.intelligence_agent.pipeline import IngestionPipeline
from agents.intelligence_agent.scheduler import CollectionScheduler
from ui.router import mount_ui
from shared.time_utils import to_ist
from shared.schemas.intelligence import (
    CVECorrelationView,
    CollectionRunSummary,
    IntelligenceQueryFilters,
    IntelligenceType,
    InvestigationReport,
    InvestigationRequest,
    InvestigationStatus,
    NormalizedIntelligenceRecord,
    RecordVerificationRequest,
    SupervisorReviewRequest,
    VerificationStatus,
)

router = APIRouter(prefix="/api/v1/intelligence", tags=["intelligence"])


class RecordsPageResponse(BaseModel):
    total: int
    limit: int
    offset: int
    items: list[NormalizedIntelligenceRecord]


class RecordHistoryResponse(BaseModel):
    record_id: str
    versions: list[dict[str, Any]]


def _get_pipeline(request: Request) -> IngestionPipeline:
    return request.app.state.pipeline


def _get_investigator(request: Request) -> InvestigationAgent:
    return request.app.state.investigator


def _get_auto_investigator(request: Request) -> AutoInvestigator:
    return request.app.state.auto_investigator


def _get_activity_analyzer(request: Request) -> ThreatActivityAnalyzer:
    return request.app.state.activity_analyzer


def _get_repo(request: Request):
    session_factory = request.app.state.session_factory
    with session_factory() as session:
        yield IntelligenceRepository(session)


def _require_auth_if_configured(request: Request) -> None:
    """Enforce Bearer / X-API-Key authentication on mutating routes when api_auth_token is set."""
    expected = (request.app.state.settings.api_auth_token or "").strip()
    if not expected:
        return

    auth_header = request.headers.get("Authorization", "")
    bearer = auth_header[7:].strip() if auth_header.lower().startswith("bearer ") else ""
    api_key = request.headers.get("X-API-Key", "").strip()
    supplied = bearer or api_key
    if not supplied or not hmac.compare_digest(supplied, expected):
        raise HTTPException(
            status_code=401,
            detail="Invalid or missing API token (set Authorization: Bearer <token> or X-API-Key).",
        )


@router.get("/records", response_model=RecordsPageResponse)
def list_records(
    intelligence_type: IntelligenceType | None = None,
    source_name: str | None = None,
    cve_id: str | None = None,
    verification_status: VerificationStatus | None = None,
    since: datetime | None = None,
    until: datetime | None = None,
    search: str | None = None,
    limit: int = Query(default=50, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    repo: IntelligenceRepository = Depends(_get_repo),
) -> RecordsPageResponse:
    filters = IntelligenceQueryFilters(
        intelligence_type=intelligence_type,
        source_name=source_name,
        cve_id=cve_id,
        verification_status=verification_status,
        since=since,
        until=until,
        search=search,
        limit=limit,
        offset=offset,
    )
    items, total = repo.query_records(filters)
    return RecordsPageResponse(total=total, limit=limit, offset=offset, items=items)


def _safe_csv_cell(value: Any) -> str:
    """Serialize a CSV field while neutralizing spreadsheet formula injection."""
    if value is None:
        return ""
    text = str(value)
    if text.startswith(("=", "+", "-", "@", "\t", "\r")):
        return "'" + text
    return text


def _format_ist_csv(dt: datetime | None) -> str:
    ist = to_ist(dt)
    if ist is None:
        return ""
    return ist.strftime("%Y-%m-%d %H:%M:%S IST")


_CSV_HEADERS = [
    "record_id",
    "cve_id",
    "source_name",
    "intelligence_type",
    "verification_status",
    "confidence",
    "title",
    "cvss_v3_score",
    "cvss_severity",
    "epss_score",
    "epss_percentile",
    "is_kev",
    "kev_ransomware_use",
    "cwe_ids",
    "vendors",
    "products",
    "threat_actors",
    "malware_families",
    "corroborating_sources",
    "published_at_ist",
    "collected_at_ist",
    "source_url",
    "description",
]


def _record_to_csv_row(rec: NormalizedIntelligenceRecord) -> list[str]:
    vm = rec.vulnerability_metrics
    cve_id = vm.cve_id if vm and vm.cve_id else next(
        (e.normalized_value for e in rec.entities if e.entity_type.value == "cve"), ""
    )
    vendors = sorted({e.vendor or e.normalized_value for e in rec.entities if e.entity_type.value == "vendor"} | {e.vendor for e in rec.entities if e.vendor})
    products = sorted({f"{e.vendor}:{e.product}" if e.vendor and e.product else (e.product or e.normalized_value) for e in rec.entities if e.entity_type.value == "product"})
    actors = sorted({e.value for e in rec.entities if e.entity_type.value == "threat_actor"})
    malware = sorted({e.value for e in rec.entities if e.entity_type.value == "malware"})
    cwes = sorted(set((vm.cwe_ids if vm else []) + [e.normalized_value for e in rec.entities if e.entity_type.value == "cwe"]))

    raw_row = [
        rec.record_id,
        cve_id,
        rec.source_name,
        rec.intelligence_type.value,
        rec.verification_status.value,
        f"{rec.confidence:.2f}",
        rec.title,
        vm.cvss_v3_score if vm and vm.cvss_v3_score is not None else "",
        vm.cvss_severity if vm and vm.cvss_severity else "",
        vm.epss_score if vm and vm.epss_score is not None else "",
        vm.epss_percentile if vm and vm.epss_percentile is not None else "",
        vm.is_kev if vm else "",
        vm.kev_ransomware_use if vm and vm.kev_ransomware_use else "",
        "; ".join(cwes),
        "; ".join(vendors),
        "; ".join(products),
        "; ".join(actors),
        "; ".join(malware),
        "; ".join(rec.corroborating_sources),
        _format_ist_csv(rec.provenance.published_at),
        _format_ist_csv(rec.provenance.collected_at),
        rec.source_url,
        rec.description,
    ]
    return [_safe_csv_cell(v) for v in raw_row]


@router.get("/records/export.csv")
def export_records_csv(
    request: Request,
    intelligence_type: IntelligenceType | None = None,
    source_name: str | None = None,
    cve_id: str | None = None,
    verification_status: VerificationStatus | None = None,
    since: datetime | None = None,
    until: datetime | None = None,
    search: str | None = None,
    max_rows: int = Query(default=25000, ge=1, le=50000),
) -> StreamingResponse:
    """Download matching vulnerability & threat intelligence records as a CSV spreadsheet."""
    filters = IntelligenceQueryFilters(
        intelligence_type=intelligence_type,
        source_name=source_name,
        cve_id=cve_id,
        verification_status=verification_status,
        since=since,
        until=until,
        search=search,
    )

    def _csv_stream():
        buf = io.StringIO()
        writer = csv.writer(buf)
        writer.writerow(_CSV_HEADERS)
        yield "\ufeff" + buf.getvalue()
        buf.seek(0)
        buf.truncate(0)

        with request.app.state.session_factory() as session:
            repo = IntelligenceRepository(session)
            records = repo.iter_records_for_export(filters, max_rows=max_rows)
            for rec in records:
                writer.writerow(_record_to_csv_row(rec))
                yield buf.getvalue()
                buf.seek(0)
                buf.truncate(0)

    return StreamingResponse(
        _csv_stream(),
        media_type="text/csv; charset=utf-8",
        headers={
            "Content-Disposition": 'attachment; filename="agent1_vulnerabilities_ist.csv"'
        },
    )


@router.get("/records/{record_id}", response_model=NormalizedIntelligenceRecord)
def get_record(
    record_id: str,
    repo: IntelligenceRepository = Depends(_get_repo),
) -> NormalizedIntelligenceRecord:
    record = repo.get_record(record_id)
    if record is None:
        raise HTTPException(status_code=404, detail=f"Record {record_id!r} not found")
    return record


@router.get("/records/{record_id}/history", response_model=RecordHistoryResponse)
def get_record_history(
    record_id: str,
    repo: IntelligenceRepository = Depends(_get_repo),
) -> RecordHistoryResponse:
    record = repo.get_record(record_id)
    if record is None:
        raise HTTPException(status_code=404, detail=f"Record {record_id!r} not found")
    versions = repo.get_record_history(record_id)
    return RecordHistoryResponse(record_id=record_id, versions=versions)


@router.post(
    "/records/{record_id}/verify",
    response_model=NormalizedIntelligenceRecord,
    dependencies=[Depends(_require_auth_if_configured)],
)
def verify_record(
    record_id: str,
    payload: RecordVerificationRequest,
    repo: IntelligenceRepository = Depends(_get_repo),
) -> NormalizedIntelligenceRecord:
    updated = repo.verify_record(record_id, payload)
    if updated is None:
        raise HTTPException(status_code=404, detail=f"Record {record_id!r} not found")
    repo.session.commit()
    return updated


@router.get("/cves/{cve_id}", response_model=CVECorrelationView)
def get_cve_correlation(
    cve_id: str,
    repo: IntelligenceRepository = Depends(_get_repo),
) -> CVECorrelationView:
    view = repo.get_cve_correlation(cve_id)
    if view is None:
        raise HTTPException(status_code=404, detail=f"No intelligence found for {cve_id!r}")
    return view


@router.post(
    "/collect",
    response_model=list[CollectionRunSummary],
    dependencies=[Depends(_require_auth_if_configured)],
)
async def trigger_collect_all(
    force_full: bool = False,
    pipeline: IngestionPipeline = Depends(_get_pipeline),
) -> list[CollectionRunSummary]:
    return await pipeline.run_all(force_full=force_full)


@router.post(
    "/collect/{source_name}",
    response_model=CollectionRunSummary,
    dependencies=[Depends(_require_auth_if_configured)],
)
async def trigger_collect_source(
    source_name: str,
    force_full: bool = False,
    topic: str | None = Query(
        default=None,
        description="Optional focus topic for dynamic_osint (e.g. 'ransomware', 'Fortinet', 'CVE-2026-87887').",
    ),
    trusted_only: bool | None = Query(
        default=None,
        description="Optional override for dynamic_osint: keep only reputable cybersecurity publishers.",
    ),
    pipeline: IngestionPipeline = Depends(_get_pipeline),
) -> CollectionRunSummary:
    if source_name not in pipeline.available_sources():
        raise HTTPException(
            status_code=404,
            detail=f"Unknown source {source_name!r}. Available: {pipeline.available_sources()}",
        )
    extra_context: dict[str, Any] = {}
    if topic and topic.strip():
        extra_context["topic"] = topic.strip()
    if trusted_only is not None:
        extra_context["trusted_only"] = trusted_only
    return await pipeline.run_source(
        source_name, force_full=force_full, extra_context=extra_context or None
    )


@router.get("/runs", response_model=list[CollectionRunSummary])
def list_runs(
    source_name: str | None = None,
    limit: int = Query(default=25, ge=1, le=200),
    repo: IntelligenceRepository = Depends(_get_repo),
) -> list[CollectionRunSummary]:
    return repo.list_collection_runs(source_name=source_name, limit=limit)


@router.post(
    "/investigate",
    response_model=InvestigationReport,
    dependencies=[Depends(_require_auth_if_configured)],
)
async def trigger_investigation(
    payload: InvestigationRequest,
    investigator: InvestigationAgent = Depends(_get_investigator),
) -> InvestigationReport:
    if not investigator.llm_client.is_configured:
        raise HTTPException(
            status_code=503,
            detail="LLM API key is not configured. Set INTELLIGENCE_LLM_API_KEY in .env.",
        )
    try:
        return await investigator.investigate(payload)
    except LLMConfigurationError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc


@router.get("/investigations", response_model=list[InvestigationReport])
def list_investigations(
    status: InvestigationStatus | None = None,
    limit: int = Query(default=25, ge=1, le=200),
    repo: IntelligenceRepository = Depends(_get_repo),
) -> list[InvestigationReport]:
    return repo.list_investigations(status=status, limit=limit)


@router.get("/investigations/{investigation_id}", response_model=InvestigationReport)
def get_investigation(
    investigation_id: str,
    repo: IntelligenceRepository = Depends(_get_repo),
) -> InvestigationReport:
    report = repo.get_investigation(investigation_id)
    if report is None:
        raise HTTPException(status_code=404, detail=f"Investigation {investigation_id!r} not found")
    return report


@router.post(
    "/investigations/{investigation_id}/review",
    response_model=InvestigationReport,
    dependencies=[Depends(_require_auth_if_configured)],
)
def review_investigation(
    investigation_id: str,
    review: SupervisorReviewRequest,
    repo: IntelligenceRepository = Depends(_get_repo),
) -> InvestigationReport:
    report = repo.review_investigation(investigation_id, review)
    if report is None:
        raise HTTPException(status_code=404, detail=f"Investigation {investigation_id!r} not found")
    repo.session.commit()
    return report


@router.post(
    "/auto-investigate",
    dependencies=[Depends(_require_auth_if_configured)],
)
async def trigger_auto_investigate(
    auto_investigator: AutoInvestigator = Depends(_get_auto_investigator),
) -> dict[str, Any]:
    return await auto_investigator.run_once()


async def _run_cron_cycle(
    pipeline: IngestionPipeline,
    auto_investigator: AutoInvestigator,
    activity_analyzer: ThreatActivityAnalyzer | None = None,
) -> dict[str, Any]:
    summaries = await pipeline.run_all()
    auto_result = await auto_investigator.run_once()
    activity_summary = None
    activity_agentic = None
    activity_skipped_reason = None
    if activity_analyzer is not None:
        cfg = activity_analyzer.settings
        min_interval = cfg.activity_cron_min_interval_minutes if cfg else 360
        with activity_analyzer.session_factory() as session:
            from agents.activity_forecasting_agent.database.repository import ActivityRepository

            age_min = ActivityRepository(session).get_last_succeeded_run_age_minutes()
        if age_min is not None and age_min < min_interval:
            activity_skipped_reason = (
                f"Skipped Agent 2 to conserve DB egress (last succeeded run {age_min:.0f}m ago < {min_interval}m interval)."
            )
        else:
            activity_summary = await activity_analyzer.run()
            activity_agentic = await activity_analyzer.run_autonomous_agentic_cycle()
    return {
        "status": "completed",
        "collection_runs": [s.model_dump(mode="json") for s in summaries],
        "auto_investigate": auto_result,
        "activity_analysis": activity_summary.model_dump(mode="json") if activity_summary else None,
        "activity_agentic": activity_agentic,
        "activity_skipped_reason": activity_skipped_reason,
    }


@router.post(
    "/cron/tick",
    dependencies=[Depends(_require_auth_if_configured)],
)
async def trigger_cron_tick(
    background_tasks: BackgroundTasks,
    response: Response,
    background: bool = Query(
        default=False,
        description="Set true for external cron callers (e.g. GitHub Actions) to return immediately.",
    ),
    pipeline: IngestionPipeline = Depends(_get_pipeline),
    auto_investigator: AutoInvestigator = Depends(_get_auto_investigator),
    activity_analyzer: ThreatActivityAnalyzer = Depends(_get_activity_analyzer),
) -> dict[str, Any]:
    """Run all scheduled collectors, budget-capped auto-investigation, and Agent 2 correlation/forecasting."""
    if background:
        background_tasks.add_task(
            _run_cron_cycle, pipeline, auto_investigator, activity_analyzer
        )
        response.status_code = 202
        return {"status": "accepted", "mode": "background"}
    return await _run_cron_cycle(pipeline, auto_investigator, activity_analyzer)


def create_app(
    settings: Settings | None = None,
    pipeline: IngestionPipeline | None = None,
    investigator: InvestigationAgent | None = None,
) -> FastAPI:
    """Create and wire the FastAPI application for Agent 1."""
    cfg = settings or get_settings()
    cfg.ensure_sqlite_dir()

    if pipeline is not None:
        session_factory = pipeline.session_factory
        active_pipeline = pipeline
    else:
        engine = create_db_engine(cfg.database_url)
        init_db(engine)
        session_factory = get_session_factory(engine)
        active_pipeline = IngestionPipeline(cfg, session_factory)

    if investigator is not None:
        active_investigator = investigator
    else:
        llm_client = OpenAICompatibleLLMClient(cfg)
        toolbox = AgentToolbox(cfg, session_factory, pipeline=active_pipeline)
        active_investigator = InvestigationAgent(cfg, session_factory, llm_client, toolbox=toolbox)

    active_auto_investigator = AutoInvestigator(cfg, session_factory, active_investigator)
    active_activity_analyzer = ThreatActivityAnalyzer(
        session_factory, investigator=active_investigator, settings=cfg
    )
    active_vuln_analyzer = VulnExploitationAnalyzer(
        session_factory, investigator=active_investigator, settings=cfg
    )
    scheduler = CollectionScheduler(
        cfg,
        active_pipeline,
        auto_investigator=active_auto_investigator,
        activity_analyzer=active_activity_analyzer,
        vuln_analyzer=active_vuln_analyzer,
    )

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        if cfg.enable_scheduler:
            scheduler.start()
        try:
            yield
        finally:
            scheduler.shutdown()

    app = FastAPI(
        title=cfg.app_name,
        version=cfg.app_version,
        description=(
            "Intelligence Collection Agent API providing normalized, provenance-tracked "
            "threat intelligence to downstream forecasting and planning agents."
        ),
        lifespan=lifespan,
    )
    app.state.settings = cfg
    app.state.session_factory = session_factory
    app.state.pipeline = active_pipeline
    app.state.investigator = active_investigator
    app.state.auto_investigator = active_auto_investigator
    app.state.activity_analyzer = active_activity_analyzer
    app.state.vuln_analyzer = active_vuln_analyzer
    app.state.scheduler = scheduler

    @app.get("/healthz", tags=["system"])
    def healthz() -> dict[str, str]:
        """Instant liveness check with zero database roundtrips for cloud probes."""
        return {"status": "ok"}

    @app.get("/health", tags=["system"])
    def health(request: Request, light: bool = False) -> dict[str, Any]:
        ua = (request.headers.get("user-agent") or "").lower()
        if light or ua.startswith("render/"):
            return {
                "status": "ok",
                "agent": cfg.app_name,
                "version": cfg.app_version,
            }
        with request.app.state.session_factory() as session:
            repo = IntelligenceRepository(session)
            stats = repo.get_stats()
            recent_runs = repo.list_collection_runs(limit=10)
            runs_today, tokens_today = repo.get_daily_auto_investigation_usage()
        return {
            "status": "ok",
            "agent": cfg.app_name,
            "version": cfg.app_version,
            "scheduler_running": request.app.state.scheduler.is_running,
            "sources": request.app.state.pipeline.available_sources(),
            "llm_model": cfg.llm_model,
            "llm_configured": request.app.state.investigator.llm_client.is_configured,
            "auth_required": bool((cfg.api_auth_token or "").strip()),
            "auto_investigate_budget": {
                "enabled": cfg.auto_investigate_enabled,
                "runs_today": runs_today,
                "max_runs_per_day": cfg.auto_investigate_max_per_day,
                "tokens_today": tokens_today,
                "max_tokens_per_day": cfg.auto_investigate_max_tokens_per_day,
            },
            "stats": stats,
            "recent_runs": [r.model_dump(mode="json") for r in recent_runs],
        }

    app.include_router(router)
    app.include_router(activity_router)
    app.include_router(vuln_router)
    mount_ui(app)
    return app
