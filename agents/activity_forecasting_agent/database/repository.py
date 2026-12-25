"""Repository layer for Agent 2 (Threat Correlation & External Activity Forecasting)."""

from __future__ import annotations

from datetime import datetime, timedelta
from typing import Any
from uuid import uuid4

from sqlalchemy import delete, func, insert, or_, select, update
from sqlalchemy.orm import Session

from agents.activity_forecasting_agent.database.models import (
    ActivityAnalysisRunORM,
    ActivityBacktestRunORM,
    ActivityEscalationORM,
    EntityAliasORM,
    ThreatActivityForecastORM,
    ThreatCampaignBriefORM,
    ThreatClusterORM,
    ThreatGraphEdgeORM,
    ThreatGraphNodeORM,
    ThreatGraphSnapshotORM,
)
from agents.intelligence_agent.database.models import (
    ExtractedEntityORM,
    IntelligenceRecordORM,
    InvestigationORM,
    RecordVersionORM,
)
from shared.schemas.activity import (
    ActivityAnalysisRunSummary,
    ActivityBacktestReport,
    ActivityEscalationSummary,
    EntityAliasSummary,
    GraphEdgeSummary,
    GraphNodeSummary,
    NodeNeighborhoodView,
    ThreatActivityForecast,
    ThreatCampaignBrief,
    ThreatClusterSummary,
    ThreatTrendLabel,
)
from shared.time_utils import now_ist, to_ist, to_utc


class ActivityRepository:
    """Encapsulates all Agent 2 reads, graph persistence, and forecast queries."""

    def __init__(self, session: Session) -> None:
        self.session = session

    @staticmethod
    def _exec_insert_chunks(session: Session, model: Any, rows: list[dict[str, Any]], chunk_size: int = 80) -> None:
        for idx in range(0, len(rows), chunk_size):
            session.execute(insert(model).values(rows[idx : idx + chunk_size]))

    def load_analysis_dataset(
        self,
        *,
        as_of: datetime,
        lookback_days: int = 90,
        strict_lookahead: bool = True,
    ) -> tuple[list[dict[str, Any]], dict[str, list[dict[str, Any]]]]:
        """Load look-ahead-free record projections and entities known on or before `as_of`.

        When `strict_lookahead=True`, reconstructs each record's state (CVE, metrics, KEV,
        EPSS, verification_status, entities) from the latest `RecordVersionORM` row whose
        `observed_at <= as_of`, preventing post-`as_of` updates from leaking backwards.
        """
        as_of_utc = to_utc(as_of)
        cutoff_utc = to_utc(as_of - timedelta(days=lookback_days))
        effective_ts = func.coalesce(
            IntelligenceRecordORM.published_at,
            IntelligenceRecordORM.event_at,
            IntelligenceRecordORM.collected_at,
        )

        rec_rows = self.session.execute(
            select(
                IntelligenceRecordORM.record_id,
                IntelligenceRecordORM.source_name,
                IntelligenceRecordORM.source_trust_tier,
                IntelligenceRecordORM.intelligence_type,
                IntelligenceRecordORM.cve_id,
                IntelligenceRecordORM.title,
                IntelligenceRecordORM.published_at,
                IntelligenceRecordORM.event_at,
                IntelligenceRecordORM.collected_at,
                IntelligenceRecordORM.verification_status,
                IntelligenceRecordORM.confidence,
                IntelligenceRecordORM.vulnerability_metrics,
            ).where(
                effective_ts <= as_of_utc,
                effective_ts >= cutoff_utc,
            )
        ).all()

        if not rec_rows:
            return [], {}

        record_ids = [row.record_id for row in rec_rows]

        # Fetch historical version snapshots when strict look-ahead protection is enabled
        latest_version_by_rec: dict[str, dict[str, Any]] = {}
        recs_with_any_version: set[str] = set()
        chunk_size = 500
        if strict_lookahead:
            for idx in range(0, len(record_ids), chunk_size):
                chunk = record_ids[idx : idx + chunk_size]
                # 1. Identify records that have any version history (no JSON fetched!)
                has_ver_rows = self.session.execute(
                    select(RecordVersionORM.record_id)
                    .where(RecordVersionORM.record_id.in_(chunk))
                    .distinct()
                ).scalars().all()
                recs_with_any_version.update(has_ver_rows)
                if not has_ver_rows:
                    continue
                # 2. Compute MAX(version) <= as_of in SQL, then fetch only that single JSON payload per record
                max_ver_subq = (
                    select(
                        RecordVersionORM.record_id.label("rid"),
                        func.max(RecordVersionORM.version).label("max_ver"),
                    )
                    .where(
                        RecordVersionORM.record_id.in_(has_ver_rows),
                        RecordVersionORM.observed_at <= as_of_utc,
                    )
                    .group_by(RecordVersionORM.record_id)
                    .subquery()
                )
                ver_rows = self.session.execute(
                    select(
                        RecordVersionORM.record_id,
                        RecordVersionORM.normalized_payload,
                    ).join(
                        max_ver_subq,
                        (RecordVersionORM.record_id == max_ver_subq.c.rid)
                        & (RecordVersionORM.version == max_ver_subq.c.max_ver),
                    )
                ).all()
                for vrow in ver_rows:
                    latest_version_by_rec[vrow.record_id] = vrow.normalized_payload or {}

        records: list[dict[str, Any]] = []
        entities_by_rec: dict[str, list[dict[str, Any]]] = {}
        fallback_ent_rec_ids: list[str] = []

        for row in rec_rows:
            obs_dt = row.published_at or row.event_at or row.collected_at
            obs_ist = to_ist(obs_dt) or now_ist()

            if strict_lookahead:
                payload = latest_version_by_rec.get(row.record_id)
                if payload is not None:
                    vm = payload.get("vulnerability_metrics") or {}
                    cve_id = vm.get("cve_id") or row.cve_id
                    if not cve_id:
                        for ent in payload.get("entities") or []:
                            if str(ent.get("entity_type") or "").lower() == "cve":
                                cve_id = ent.get("normalized_value") or ent.get("value")
                                break
                    prov = payload.get("provenance") or {}
                    records.append(
                        {
                            "record_id": row.record_id,
                            "source_name": payload.get("source_name") or row.source_name,
                            "source_trust_tier": prov.get("source_trust_tier") or row.source_trust_tier,
                            "intelligence_type": payload.get("intelligence_type") or row.intelligence_type,
                            "cve_id": cve_id,
                            "title": payload.get("title") or row.title,
                            "observed_at": obs_ist,
                            "verification_status": payload.get("verification_status") or row.verification_status,
                            "confidence": float(payload.get("confidence", row.confidence) or 0.5),
                            "vulnerability_metrics": vm,
                        }
                    )
                    ents_raw = payload.get("entities") or []
                    if ents_raw:
                        entities_by_rec[row.record_id] = [
                            {
                                "entity_type": ent.get("entity_type"),
                                "value": ent.get("value"),
                                "normalized_value": ent.get("normalized_value"),
                                "vendor": ent.get("vendor"),
                                "product": ent.get("product"),
                            }
                            for ent in ents_raw
                        ]
                    continue

                if row.record_id in recs_with_any_version:
                    # Record has version history, all observed strictly after `as_of` -> exclude!
                    continue

                # Legacy row without any RecordVersionORM entry: guard on collected_at
                coll_utc = to_utc(row.collected_at)
                if coll_utc is not None and coll_utc > as_of_utc:
                    continue

            records.append(
                {
                    "record_id": row.record_id,
                    "source_name": row.source_name,
                    "source_trust_tier": row.source_trust_tier,
                    "intelligence_type": row.intelligence_type,
                    "cve_id": row.cve_id,
                    "title": row.title,
                    "observed_at": obs_ist,
                    "verification_status": row.verification_status,
                    "confidence": float(row.confidence or 0.5),
                    "vulnerability_metrics": row.vulnerability_metrics or {},
                }
            )
            fallback_ent_rec_ids.append(row.record_id)

        for idx in range(0, len(fallback_ent_rec_ids), chunk_size):
            chunk = fallback_ent_rec_ids[idx : idx + chunk_size]
            ent_rows = self.session.execute(
                select(
                    ExtractedEntityORM.record_id,
                    ExtractedEntityORM.entity_type,
                    ExtractedEntityORM.value,
                    ExtractedEntityORM.normalized_value,
                    ExtractedEntityORM.vendor,
                    ExtractedEntityORM.product,
                ).where(ExtractedEntityORM.record_id.in_(chunk))
            ).all()
            for erow in ent_rows:
                entities_by_rec.setdefault(erow.record_id, []).append(
                    {
                        "entity_type": erow.entity_type,
                        "value": erow.value,
                        "normalized_value": erow.normalized_value,
                        "vendor": erow.vendor,
                        "product": erow.product,
                    }
                )

        return records, entities_by_rec

    def compute_observed_prior_days(self, *, as_of: datetime) -> float:
        """Estimate effective collection coverage in [as_of - 30d, as_of - 7d) via SQL aggregation (1 row)."""
        t_start = to_utc(as_of - timedelta(days=30))
        t_end = to_utc(as_of - timedelta(days=7))
        effective_ts = func.coalesce(
            IntelligenceRecordORM.published_at,
            IntelligenceRecordORM.event_at,
            IntelligenceRecordORM.collected_at,
        )
        row = self.session.execute(
            select(
                func.min(effective_ts),
                func.count(func.distinct(func.date(effective_ts))),
            ).where(effective_ts >= t_start, effective_ts < t_end)
        ).one()
        earliest_raw, distinct_days = row[0], int(row[1] or 0)
        if earliest_raw is None:
            return 23.0
        earliest = to_utc(earliest_raw)
        span_days = max(1.0, (t_end - earliest).total_seconds() / 86400.0)
        return round(min(23.0, max(1.0, max(float(distinct_days), span_days))), 2)

    def get_last_succeeded_run_age_minutes(self) -> float | None:
        """Return minutes since the last succeeded Agent 2 run, or None if none exist."""
        last_completed = self.session.scalar(
            select(ActivityAnalysisRunORM.completed_at)
            .where(ActivityAnalysisRunORM.status == "succeeded")
            .order_by(ActivityAnalysisRunORM.completed_at.desc())
            .limit(1)
        )
        if last_completed is None:
            return None
        delta = to_utc(now_ist()) - to_utc(last_completed)
        return max(0.0, delta.total_seconds() / 60.0)

    def get_data_time_range(self) -> tuple[datetime | None, datetime | None]:
        """Return earliest and latest effective timestamps across intelligence records."""
        effective_ts = func.coalesce(
            IntelligenceRecordORM.published_at,
            IntelligenceRecordORM.event_at,
            IntelligenceRecordORM.collected_at,
        )
        row = self.session.execute(
            select(func.min(effective_ts), func.max(effective_ts))
        ).one()
        return to_ist(row[0]), to_ist(row[1])

    def has_live_graph(self) -> bool:
        return bool(self.session.scalar(select(func.count(ThreatGraphNodeORM.node_id))) or 0)

    def store_graph_snapshot_and_forecasts(
        self,
        *,
        run_id: str,
        as_of: datetime,
        nodes: list[dict[str, Any]],
        edges: list[dict[str, Any]],
        clusters: list[dict[str, Any]],
        forecasts: list[dict[str, Any]],
    ) -> None:
        """Persist a non-destructive historical snapshot without touching live graph/latest forecasts."""
        snap = ThreatGraphSnapshotORM(
            snapshot_id=str(uuid4()),
            run_id=run_id,
            as_of=to_utc(as_of),
            node_count=len(nodes),
            edge_count=len(edges),
            cluster_count=len(clusters),
            summary_payload={
                "top_nodes": [
                    {"entity_type": n["entity_type"], "canonical_name": n["canonical_name"], "weighted_score": n["weighted_score"]}
                    for n in nodes[:25]
                ],
                "top_clusters": [
                    {"cluster_key": c["cluster_key"], "title": c["title"], "cluster_score": c["cluster_score"]}
                    for c in clusters[:15]
                ],
            },
            created_at=to_utc(now_ist()),
        )
        self.session.add(snap)
        if forecasts:
            hist_forecasts = [{**f, "is_latest": False} for f in forecasts]
            self._exec_insert_chunks(
                self.session, ThreatActivityForecastORM, hist_forecasts, chunk_size=60
            )
        self.session.flush()

    def start_run(self, *, as_of: datetime, horizon_days: int) -> str:
        run_id = str(uuid4())
        orm = ActivityAnalysisRunORM(
            run_id=run_id,
            status="running",
            as_of=to_utc(as_of),
            horizon_days=horizon_days,
            started_at=to_utc(now_ist()),
        )
        self.session.add(orm)
        self.session.flush()
        return run_id

    def finish_run(
        self,
        run_id: str,
        *,
        status: str,
        records_analyzed: int = 0,
        nodes_upserted: int = 0,
        edges_upserted: int = 0,
        clusters_detected: int = 0,
        forecasts_generated: int = 0,
        surge_count: int = 0,
        elevated_count: int = 0,
        duration_seconds: float = 0.0,
        error_message: str | None = None,
    ) -> ActivityAnalysisRunSummary:
        orm = self.session.get(ActivityAnalysisRunORM, run_id)
        if orm is None:
            raise ValueError(f"Unknown activity run {run_id}")
        orm.status = status
        orm.records_analyzed = records_analyzed
        orm.nodes_upserted = nodes_upserted
        orm.edges_upserted = edges_upserted
        orm.clusters_detected = clusters_detected
        orm.forecasts_generated = forecasts_generated
        orm.surge_count = surge_count
        orm.elevated_count = elevated_count
        orm.duration_seconds = duration_seconds
        orm.completed_at = to_utc(now_ist())
        orm.error_message = error_message
        self.session.flush()
        return self._run_to_schema(orm)

    def replace_graph_and_store_forecasts(
        self,
        *,
        run_id: str,
        as_of: datetime,
        horizon_days: int,
        nodes: list[dict[str, Any]],
        edges: list[dict[str, Any]],
        clusters: list[dict[str, Any]],
        forecasts: list[dict[str, Any]],
    ) -> None:
        """Persist refreshed graph snapshot, clusters, and timestamped forecasts."""
        # Replace current materialized graph & clusters atomically inside transaction
        self.session.execute(delete(ThreatGraphEdgeORM))
        self.session.execute(delete(ThreatGraphNodeORM))
        self.session.execute(delete(ThreatClusterORM))
        # Retain at most one historical forecast snapshot per IST calendar day (prevents runaway table growth)
        day_start_utc = to_utc(to_ist(as_of).replace(hour=0, minute=0, second=0, microsecond=0))
        self.session.execute(
            delete(ThreatActivityForecastORM).where(
                ThreatActivityForecastORM.is_latest.is_(False),
                ThreatActivityForecastORM.as_of >= day_start_utc,
            )
        )
        self.session.execute(
            update(ThreatActivityForecastORM)
            .where(ThreatActivityForecastORM.is_latest.is_(True))
            .values(is_latest=False)
        )

        if nodes:
            self._exec_insert_chunks(self.session, ThreatGraphNodeORM, nodes, chunk_size=80)
        if edges:
            self._exec_insert_chunks(self.session, ThreatGraphEdgeORM, edges, chunk_size=80)
        if clusters:
            self._exec_insert_chunks(self.session, ThreatClusterORM, clusters, chunk_size=60)
        if forecasts:
            self._exec_insert_chunks(
                self.session, ThreatActivityForecastORM, forecasts, chunk_size=60
            )
        self.session.flush()

    def get_summary(self) -> dict[str, Any]:
        node_count = int(self.session.scalar(select(func.count(ThreatGraphNodeORM.node_id))) or 0)
        edge_count = int(self.session.scalar(select(func.count(ThreatGraphEdgeORM.edge_id))) or 0)
        cluster_count = int(
            self.session.scalar(select(func.count(ThreatClusterORM.cluster_id))) or 0
        )
        pre_cve_clusters = int(
            self.session.scalar(
                select(func.count(ThreatClusterORM.cluster_id)).where(
                    ThreatClusterORM.has_pre_cve_signals.is_(True)
                )
            )
            or 0
        )
        by_trend = dict(
            self.session.execute(
                select(
                    ThreatActivityForecastORM.trend_label,
                    func.count(ThreatActivityForecastORM.forecast_id),
                )
                .where(ThreatActivityForecastORM.is_latest.is_(True))
                .group_by(ThreatActivityForecastORM.trend_label)
            ).all()
        )
        uncertain_count = int(
            self.session.scalar(
                select(func.count(ThreatActivityForecastORM.forecast_id)).where(
                    ThreatActivityForecastORM.is_latest.is_(True),
                    ThreatActivityForecastORM.needs_agent1_investigation.is_(True),
                )
            )
            or 0
        )
        latest_run = self.session.scalar(
            select(ActivityAnalysisRunORM).order_by(ActivityAnalysisRunORM.started_at.desc()).limit(1)
        )
        brief_count = int(
            self.session.scalar(select(func.count(ThreatCampaignBriefORM.brief_id))) or 0
        )
        approved_aliases = int(
            self.session.scalar(
                select(func.count(EntityAliasORM.alias_id)).where(EntityAliasORM.approved.is_(True))
            )
            or 0
        )
        candidate_aliases = int(
            self.session.scalar(
                select(func.count(EntityAliasORM.alias_id)).where(EntityAliasORM.approved.is_(False))
            )
            or 0
        )
        escalations_count = int(
            self.session.scalar(select(func.count(ActivityEscalationORM.escalation_id))) or 0
        )
        backtests_count = int(
            self.session.scalar(select(func.count(ActivityBacktestRunORM.backtest_id))) or 0
        )
        brief_tokens_today = self.get_daily_brief_tokens_used()
        return {
            "total_nodes": node_count,
            "total_edges": edge_count,
            "total_clusters": cluster_count,
            "pre_cve_clusters": pre_cve_clusters,
            "latest_forecasts_total": sum(int(v) for v in by_trend.values()),
            "forecasts_by_trend": {str(k): int(v) for k, v in by_trend.items()},
            "uncertain_surges": uncertain_count,
            "ai_briefs_count": brief_count,
            "brief_tokens_today": brief_tokens_today,
            "approved_aliases_count": approved_aliases,
            "candidate_aliases_count": candidate_aliases,
            "escalations_count": escalations_count,
            "backtests_count": backtests_count,
            "last_run": self._run_to_schema(latest_run).model_dump(mode="json")
            if latest_run
            else None,
        }

    def get_daily_brief_tokens_used(self) -> int:
        """Return total LLM tokens spent on Agent 2 campaign briefs since start of today (IST)."""
        now = now_ist()
        day_start = now.replace(hour=0, minute=0, second=0, microsecond=0)
        total = self.session.scalar(
            select(func.coalesce(func.sum(ThreatCampaignBriefORM.tokens_used), 0)).where(
                ThreatCampaignBriefORM.created_at >= to_utc(day_start)
            )
        )
        return int(total or 0)

    def get_approved_alias_map(self) -> dict[tuple[str, str], tuple[str, str]]:
        """Return {(entity_type, alias_name): (canonical_name, display_name)} for approved aliases."""
        rows = self.session.scalars(
            select(EntityAliasORM).where(EntityAliasORM.approved.is_(True))
        ).all()
        return {
            (r.entity_type.lower(), r.alias_name.lower()): (r.canonical_name.lower(), r.display_name)
            for r in rows
        }

    def list_aliases(
        self, *, approved_only: bool | None = None, entity_type: str | None = None, limit: int = 200
    ) -> list[EntityAliasSummary]:
        stmt = select(EntityAliasORM)
        if approved_only is True:
            stmt = stmt.where(EntityAliasORM.approved.is_(True))
        elif approved_only is False:
            stmt = stmt.where(EntityAliasORM.approved.is_(False))
        if entity_type:
            stmt = stmt.where(EntityAliasORM.entity_type == entity_type.strip().lower())
        rows = self.session.scalars(
            stmt.order_by(EntityAliasORM.approved.desc(), EntityAliasORM.created_at.desc()).limit(limit)
        ).all()
        return [self._alias_to_schema(r) for r in rows]

    def upsert_alias(
        self,
        *,
        entity_type: str,
        alias_name: str,
        canonical_name: str,
        display_name: str | None = None,
        source: str = "supervisor",
        approved: bool = True,
    ) -> EntityAliasSummary:
        etype = entity_type.strip().lower()
        aname = alias_name.strip().lower()
        cname = canonical_name.strip().lower()
        dname = (display_name or canonical_name).strip()
        existing = self.session.scalar(
            select(EntityAliasORM).where(
                EntityAliasORM.entity_type == etype,
                EntityAliasORM.alias_name == aname,
            )
        )
        if existing is not None:
            existing.canonical_name = cname[:256]
            existing.display_name = dname[:256]
            existing.source = source[:32]
            existing.approved = approved
            self.session.flush()
            return self._alias_to_schema(existing)
        orm = EntityAliasORM(
            alias_id=str(uuid4()),
            entity_type=etype[:32],
            alias_name=aname[:256],
            canonical_name=cname[:256],
            display_name=dname[:256],
            source=source[:32],
            approved=approved,
            created_at=to_utc(now_ist()),
        )
        self.session.add(orm)
        self.session.flush()
        return self._alias_to_schema(orm)

    def review_alias(self, alias_id: str, *, approved: bool) -> EntityAliasSummary | None:
        orm = self.session.get(EntityAliasORM, alias_id)
        if orm is None:
            return None
        orm.approved = approved
        self.session.flush()
        return self._alias_to_schema(orm)

    def save_alias_candidates(
        self, *, entity_type: str, canonical_name: str, display_name: str, candidates: list[str]
    ) -> int:
        """Persist LLM-proposed aliases as unapproved candidates for human review."""
        etype = entity_type.strip().lower()
        cname = canonical_name.strip().lower()
        if etype not in {"threat_actor", "malware", "vendor", "product", "campaign"}:
            return 0
        added = 0
        for raw in candidates[:8]:
            aname = str(raw).strip().lower()
            if not aname or len(aname) < 2 or aname == cname:
                continue
            existing = self.session.scalar(
                select(EntityAliasORM).where(
                    EntityAliasORM.entity_type == etype,
                    EntityAliasORM.alias_name == aname,
                )
            )
            if existing is not None:
                continue
            self.session.add(
                EntityAliasORM(
                    alias_id=str(uuid4()),
                    entity_type=etype[:32],
                    alias_name=aname[:256],
                    canonical_name=cname[:256],
                    display_name=display_name[:256],
                    source="llm_candidate",
                    approved=False,
                    created_at=to_utc(now_ist()),
                )
            )
            added += 1
        if added:
            self.session.flush()
        return added

    def record_escalation(
        self,
        *,
        run_id: str | None,
        entity_type: str,
        canonical_name: str,
        investigation_id: str,
        status: str = "escalated",
        outcome_summary: str = "",
    ) -> ActivityEscalationSummary:
        orm = ActivityEscalationORM(
            escalation_id=str(uuid4()),
            run_id=run_id,
            entity_type=entity_type.strip().lower()[:32],
            canonical_name=canonical_name.strip().lower()[:256],
            investigation_id=investigation_id,
            status=status[:32],
            outcome_summary=outcome_summary,
            created_at=to_utc(now_ist()),
            updated_at=to_utc(now_ist()),
        )
        self.session.add(orm)
        self.session.flush()
        return self._escalation_to_schema(orm)

    def sync_escalation_outcomes(self) -> int:
        """Pull Agent 1 investigation statuses & supervisor decisions into ActivityEscalationORM."""
        open_rows = self.session.scalars(
            select(ActivityEscalationORM).where(
                ActivityEscalationORM.status.in_(["escalated", "needs_review", "pending"])
            )
        ).all()
        if not open_rows:
            return 0
        inv_ids = [r.investigation_id for r in open_rows]
        inv_map = {
            inv.investigation_id: inv
            for inv in self.session.scalars(
                select(InvestigationORM).where(InvestigationORM.investigation_id.in_(inv_ids))
            ).all()
        }
        updated = 0
        for row in open_rows:
            inv = inv_map.get(row.investigation_id)
            if inv is None:
                continue
            new_status = row.status
            summary = row.outcome_summary
            if inv.status == "rejected":
                new_status = "rejected"
                summary = (inv.supervisor_notes or inv.summary or "Rejected by supervisor")[:500]
            elif inv.status in {"approved", "completed"}:
                new_status = "resolved"
                summary = (inv.summary or "Verified by Agent 1")[:500]
            elif inv.status == "failed":
                new_status = "failed"
                summary = (inv.error_message or "Investigation failed")[:500]
            if new_status != row.status or summary != row.outcome_summary:
                row.status = new_status
                row.outcome_summary = summary
                row.updated_at = to_utc(now_ist())
                updated += 1
        if updated:
            self.session.flush()
        return updated

    def get_entity_feedback_map(
        self, *, as_of: datetime, lookback_days: int = 14
    ) -> dict[tuple[str, str], str]:
        """Return latest Agent 1 supervisor outcome ('resolved'|'rejected') per entity."""
        cutoff = to_utc(as_of - timedelta(days=lookback_days))
        as_of_utc = to_utc(as_of)
        rows = self.session.scalars(
            select(ActivityEscalationORM)
            .where(
                ActivityEscalationORM.status.in_(["resolved", "rejected"]),
                ActivityEscalationORM.created_at >= cutoff,
                ActivityEscalationORM.created_at <= as_of_utc,
            )
            .order_by(ActivityEscalationORM.created_at.desc())
        ).all()
        out: dict[tuple[str, str], str] = {}
        for r in rows:
            key = (r.entity_type.lower(), r.canonical_name.lower())
            if key not in out:
                out[key] = r.status
        return out

    def list_escalations(self, *, limit: int = 50) -> list[ActivityEscalationSummary]:
        rows = self.session.scalars(
            select(ActivityEscalationORM)
            .order_by(ActivityEscalationORM.created_at.desc())
            .limit(limit)
        ).all()
        return [self._escalation_to_schema(r) for r in rows]

    def save_backtest_report(self, report: ActivityBacktestReport) -> ActivityBacktestReport:
        orm = ActivityBacktestRunORM(
            backtest_id=report.backtest_id,
            as_of_dates=[to_utc(dt).isoformat() for dt in report.as_of_dates],
            horizon_days=report.horizon_days,
            lookback_days=report.lookback_days,
            total_evaluated=report.total_evaluated,
            surge_precision=report.surge_precision,
            surge_recall=report.surge_recall,
            surge_f1=report.surge_f1,
            mae=report.mae,
            rmse=report.rmse,
            brier_score=report.brier_score,
            coverage_80pct=report.coverage_80pct,
            mean_baseline_mae=report.mean_baseline_mae,
            skill_vs_baseline=report.skill_vs_baseline,
            details=report.per_cutoff,
            created_at=to_utc(report.created_at),
        )
        self.session.add(orm)
        self.session.flush()
        return self._backtest_to_schema(orm)

    def list_backtest_reports(self, *, limit: int = 20) -> list[ActivityBacktestReport]:
        rows = self.session.scalars(
            select(ActivityBacktestRunORM)
            .order_by(ActivityBacktestRunORM.created_at.desc())
            .limit(limit)
        ).all()
        return [self._backtest_to_schema(r) for r in rows]

    def get_recent_brief(
        self, target_key: str, *, max_age_hours: int = 24
    ) -> ThreatCampaignBrief | None:
        cutoff = to_utc(now_ist() - timedelta(hours=max_age_hours))
        orm = self.session.scalar(
            select(ThreatCampaignBriefORM)
            .where(
                ThreatCampaignBriefORM.target_key == target_key,
                ThreatCampaignBriefORM.created_at >= cutoff,
            )
            .order_by(ThreatCampaignBriefORM.created_at.desc())
            .limit(1)
        )
        return self._brief_to_schema(orm) if orm else None

    def save_campaign_brief(self, brief: ThreatCampaignBrief) -> ThreatCampaignBrief:
        orm = ThreatCampaignBriefORM(
            brief_id=brief.brief_id,
            target_key=brief.target_key[:256],
            title=brief.title[:512],
            hypothesis=brief.hypothesis,
            likely_attack_pattern=brief.likely_attack_pattern[:256],
            alias_candidates=brief.alias_candidates,
            recommended_focus=brief.recommended_focus,
            confidence=brief.confidence,
            model_used=brief.model_used[:128],
            tokens_used=brief.tokens_used,
            created_at=to_utc(brief.created_at),
        )
        self.session.add(orm)
        self.session.flush()
        return self._brief_to_schema(orm)

    def list_campaign_briefs(self, *, limit: int = 20) -> list[ThreatCampaignBrief]:
        rows = self.session.scalars(
            select(ThreatCampaignBriefORM)
            .order_by(ThreatCampaignBriefORM.created_at.desc())
            .limit(limit)
        ).all()
        return [self._brief_to_schema(r) for r in rows]

    def find_next_uncertain_surge(self, *, lookback_hours: int = 24) -> ThreatActivityForecast | None:
        """Pick the highest-scoring uncertain surge not already escalated to Agent 1 in the last `lookback_hours`."""
        candidates, _ = self.list_forecasts(needs_investigation_only=True, limit=25)
        if not candidates:
            return None
        cutoff = to_utc(now_ist() - timedelta(hours=lookback_hours))
        # Structured lookup first
        esc_rows = self.session.execute(
            select(ActivityEscalationORM.entity_type, ActivityEscalationORM.canonical_name).where(
                ActivityEscalationORM.created_at >= cutoff
            )
        ).all()
        recent_structured = {(r[0].lower(), r[1].lower()) for r in esc_rows}
        # Legacy fallback for investigations created before ActivityEscalationORM existed
        recent_goals = self.session.scalars(
            select(InvestigationORM.goal).where(InvestigationORM.created_at >= cutoff)
        ).all()
        recent_blob = "\n".join(recent_goals).lower()
        for cand in candidates:
            if (cand.entity_type.lower(), cand.canonical_name.lower()) in recent_structured:
                continue
            marker = f"{cand.entity_type} '{cand.canonical_name}'".lower()
            if marker not in recent_blob:
                return cand
        return None

    def list_forecasts(
        self,
        *,
        entity_type: str | None = None,
        trend_label: ThreatTrendLabel | None = None,
        min_score: float = 0.0,
        needs_investigation_only: bool = False,
        search: str | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> tuple[list[ThreatActivityForecast], int]:
        stmt = select(ThreatActivityForecastORM).where(ThreatActivityForecastORM.is_latest.is_(True))
        count_stmt = select(func.count(ThreatActivityForecastORM.forecast_id)).where(
            ThreatActivityForecastORM.is_latest.is_(True)
        )

        conditions = []
        if entity_type:
            conditions.append(ThreatActivityForecastORM.entity_type == entity_type.strip().lower())
        if trend_label:
            conditions.append(ThreatActivityForecastORM.trend_label == trend_label.value)
        if min_score > 0:
            conditions.append(ThreatActivityForecastORM.forecast_score >= min_score)
        if needs_investigation_only:
            conditions.append(ThreatActivityForecastORM.needs_agent1_investigation.is_(True))
        if search and search.strip():
            pattern = f"%{search.strip()}%"
            conditions.append(
                or_(
                    ThreatActivityForecastORM.display_name.ilike(pattern),
                    ThreatActivityForecastORM.canonical_name.ilike(pattern),
                    ThreatActivityForecastORM.rationale.ilike(pattern),
                )
            )

        if conditions:
            stmt = stmt.where(*conditions)
            count_stmt = count_stmt.where(*conditions)

        total = int(self.session.scalar(count_stmt) or 0)
        rows = self.session.scalars(
            stmt.order_by(
                ThreatActivityForecastORM.forecast_score.desc(),
                ThreatActivityForecastORM.count_7d.desc(),
            )
            .offset(offset)
            .limit(limit)
        ).all()
        return [self._forecast_to_schema(r) for r in rows], total

    def list_clusters(
        self, *, pre_cve_only: bool = False, limit: int = 30
    ) -> list[ThreatClusterSummary]:
        stmt = select(ThreatClusterORM)
        if pre_cve_only:
            stmt = stmt.where(ThreatClusterORM.has_pre_cve_signals.is_(True))
        rows = self.session.scalars(
            stmt.order_by(ThreatClusterORM.cluster_score.desc(), ThreatClusterORM.record_count.desc())
            .limit(limit)
        ).all()
        return [self._cluster_to_schema(r) for r in rows]

    def get_node_neighborhood(
        self, entity_type: str, canonical_name: str, *, limit: int = 30
    ) -> NodeNeighborhoodView | None:
        norm_type = entity_type.strip().lower()
        raw_name = canonical_name.strip()
        norm_name = raw_name.lower()
        # Deterministic exact lookup first (canonical_name) to avoid wildcard/duplicate collisions
        center = self.session.scalars(
            select(ThreatGraphNodeORM)
            .where(
                ThreatGraphNodeORM.entity_type == norm_type,
                ThreatGraphNodeORM.canonical_name.in_([norm_name, raw_name.upper()]),
            )
            .order_by(ThreatGraphNodeORM.weighted_score.desc())
            .limit(1)
        ).first()
        if center is None:
            center = self.session.scalars(
                select(ThreatGraphNodeORM)
                .where(
                    ThreatGraphNodeORM.entity_type == norm_type,
                    func.lower(ThreatGraphNodeORM.display_name) == norm_name,
                )
                .order_by(ThreatGraphNodeORM.weighted_score.desc())
                .limit(1)
            ).first()
        if center is None:
            return None

        candidate_edges = self.session.scalars(
            select(ThreatGraphEdgeORM)
            .where(
                or_(
                    ThreatGraphEdgeORM.source_node_id == center.node_id,
                    ThreatGraphEdgeORM.target_node_id == center.node_id,
                )
            )
            .order_by(ThreatGraphEdgeORM.weight.desc(), ThreatGraphEdgeORM.record_count.desc())
            .limit(max(limit * 5, 150))
        ).all()

        # Select a type-balanced neighborhood so heavy ATT&CK edges don't crowd out actors/CVEs/products/IOCs
        from collections import defaultdict

        type_order = [
            "threat_actor",
            "malware",
            "campaign",
            "cve",
            "product",
            "vendor",
            "cwe",
            "ip",
            "domain",
            "hash",
            "url",
            "attack_technique",
        ]
        by_neighbor_type: dict[str, list[ThreatGraphEdgeORM]] = defaultdict(list)
        for e in candidate_edges:
            n_type = e.target_type if e.source_node_id == center.node_id else e.source_type
            by_neighbor_type[n_type].append(e)

        selected_edges: list[ThreatGraphEdgeORM] = []
        selected_ids: set[str] = set()
        # First pass: guarantee top 4 of every distinct non-technique neighbor type and top 6 techniques
        for n_type in type_order + [t for t in by_neighbor_type if t not in type_order]:
            quota = 6 if n_type == "attack_technique" else 4
            for e in by_neighbor_type.get(n_type, [])[:quota]:
                if len(selected_edges) >= limit:
                    break
                if e.edge_id not in selected_ids:
                    selected_edges.append(e)
                    selected_ids.add(e.edge_id)
            if len(selected_edges) >= limit:
                break

        # Second pass: fill any remaining slots by overall edge weight
        if len(selected_edges) < limit:
            for e in candidate_edges:
                if len(selected_edges) >= limit:
                    break
                if e.edge_id not in selected_ids:
                    selected_edges.append(e)
                    selected_ids.add(e.edge_id)

        edges = sorted(selected_edges, key=lambda e: (e.weight, e.record_count), reverse=True)

        neighbor_ids = {
            e.target_node_id if e.source_node_id == center.node_id else e.source_node_id
            for e in edges
        }
        neighbors = (
            self.session.scalars(
                select(ThreatGraphNodeORM).where(ThreatGraphNodeORM.node_id.in_(list(neighbor_ids)))
            ).all()
            if neighbor_ids
            else []
        )

        linked_cves = sorted(
            {
                n.display_name
                for n in neighbors
                if n.entity_type == "cve"
            }
        )

        sample_ids = list(center.sample_record_ids or [])[:8]
        sample_records: list[dict[str, str | None]] = []
        if sample_ids:
            recs = self.session.execute(
                select(
                    IntelligenceRecordORM.record_id,
                    IntelligenceRecordORM.source_name,
                    IntelligenceRecordORM.title,
                    IntelligenceRecordORM.verification_status,
                    IntelligenceRecordORM.cve_id,
                    IntelligenceRecordORM.source_url,
                ).where(IntelligenceRecordORM.record_id.in_(sample_ids))
            ).all()
            for r in recs:
                sample_records.append(
                    {
                        "record_id": r.record_id,
                        "source_name": r.source_name,
                        "title": r.title,
                        "verification_status": r.verification_status,
                        "cve_id": r.cve_id,
                        "source_url": r.source_url,
                    }
                )

        return NodeNeighborhoodView(
            center=self._node_to_schema(center),
            neighbors=[self._node_to_schema(n) for n in neighbors],
            edges=[self._edge_to_schema(e) for e in edges],
            linked_cves=linked_cves,
            sample_records=sample_records,
        )

    @staticmethod
    def _node_to_schema(orm: ThreatGraphNodeORM) -> GraphNodeSummary:
        return GraphNodeSummary(
            node_id=orm.node_id,
            entity_type=orm.entity_type,
            canonical_name=orm.canonical_name,
            display_name=orm.display_name,
            aliases=list(orm.aliases or []),
            record_count=orm.record_count,
            source_count=orm.source_count,
            kev_count=orm.kev_count,
            weighted_score=orm.weighted_score,
            first_seen_at=to_ist(orm.first_seen_at),
            last_seen_at=to_ist(orm.last_seen_at),
        )

    @staticmethod
    def _edge_to_schema(orm: ThreatGraphEdgeORM) -> GraphEdgeSummary:
        return GraphEdgeSummary(
            edge_id=orm.edge_id,
            source_node_id=orm.source_node_id,
            source_label=orm.source_label,
            source_type=orm.source_type,
            target_node_id=orm.target_node_id,
            target_label=orm.target_label,
            target_type=orm.target_type,
            relation_type=orm.relation_type,
            weight=orm.weight,
            record_count=orm.record_count,
            first_seen_at=to_ist(orm.first_seen_at),
            last_seen_at=to_ist(orm.last_seen_at),
        )

    @staticmethod
    def _cluster_to_schema(orm: ThreatClusterORM) -> ThreatClusterSummary:
        return ThreatClusterSummary(
            cluster_id=orm.cluster_id,
            cluster_key=orm.cluster_key,
            title=orm.title,
            primary_entity_type=orm.primary_entity_type,
            primary_entity=orm.primary_entity,
            record_count=orm.record_count,
            source_count=orm.source_count,
            sources=list(orm.sources or []),
            cve_ids=list(orm.cve_ids or []),
            threat_actors=list(orm.threat_actors or []),
            malware_families=list(orm.malware_families or []),
            attack_techniques=list(orm.attack_techniques or []),
            products=list(orm.products or []),
            has_pre_cve_signals=orm.has_pre_cve_signals,
            cluster_score=orm.cluster_score,
            first_seen_at=to_ist(orm.first_seen_at),
            last_seen_at=to_ist(orm.last_seen_at),
        )

    @staticmethod
    def _forecast_to_schema(orm: ThreatActivityForecastORM) -> ThreatActivityForecast:
        return ThreatActivityForecast(
            forecast_id=orm.forecast_id,
            as_of=to_ist(orm.as_of) or now_ist(),
            horizon_days=orm.horizon_days,
            node_id=orm.node_id,
            entity_type=orm.entity_type,
            canonical_name=orm.canonical_name,
            display_name=orm.display_name,
            count_24h=orm.count_24h,
            count_7d=orm.count_7d,
            count_30d=orm.count_30d,
            distinct_sources_7d=orm.distinct_sources_7d,
            kev_count_7d=orm.kev_count_7d,
            high_epss_count_7d=orm.high_epss_count_7d,
            baseline_daily_rate=orm.baseline_daily_rate,
            recent_daily_rate=orm.recent_daily_rate,
            velocity_ratio=orm.velocity_ratio,
            poisson_z_score=orm.poisson_z_score,
            trend_slope=orm.trend_slope,
            graph_centrality=orm.graph_centrality,
            forecast_score=orm.forecast_score,
            predicted_next_7d_count=orm.predicted_next_7d_count,
            predicted_lower_80=float(getattr(orm, "predicted_lower_80", 0.0) or 0.0),
            predicted_upper_80=float(getattr(orm, "predicted_upper_80", 0.0) or 0.0),
            deduped_count_7d=int(getattr(orm, "deduped_count_7d", 0) or 0),
            observed_baseline_days=float(getattr(orm, "observed_baseline_days", 23.0) or 23.0),
            trend_label=ThreatTrendLabel(orm.trend_label),
            uncertainty=orm.uncertainty,
            needs_agent1_investigation=orm.needs_agent1_investigation,
            rationale=orm.rationale,
            linked_cves=list(orm.linked_cves or []),
            linked_actors=list(orm.linked_actors or []),
            linked_malware=list(orm.linked_malware or []),
        )

    @staticmethod
    def _run_to_schema(orm: ActivityAnalysisRunORM) -> ActivityAnalysisRunSummary:
        return ActivityAnalysisRunSummary(
            run_id=orm.run_id,
            status=orm.status,
            as_of=to_ist(orm.as_of) or now_ist(),
            horizon_days=orm.horizon_days,
            records_analyzed=orm.records_analyzed,
            nodes_upserted=orm.nodes_upserted,
            edges_upserted=orm.edges_upserted,
            clusters_detected=orm.clusters_detected,
            forecasts_generated=orm.forecasts_generated,
            surge_count=orm.surge_count,
            elevated_count=orm.elevated_count,
            duration_seconds=orm.duration_seconds,
            error_message=orm.error_message,
        )

    @staticmethod
    def _brief_to_schema(orm: ThreatCampaignBriefORM) -> ThreatCampaignBrief:
        return ThreatCampaignBrief(
            brief_id=orm.brief_id,
            target_key=orm.target_key,
            title=orm.title,
            hypothesis=orm.hypothesis,
            likely_attack_pattern=orm.likely_attack_pattern,
            alias_candidates=list(orm.alias_candidates or []),
            recommended_focus=orm.recommended_focus,
            confidence=orm.confidence,
            model_used=orm.model_used,
            tokens_used=orm.tokens_used,
            created_at=to_ist(orm.created_at) or now_ist(),
        )

    @staticmethod
    def _alias_to_schema(orm: EntityAliasORM) -> EntityAliasSummary:
        return EntityAliasSummary(
            alias_id=orm.alias_id,
            entity_type=orm.entity_type,
            alias_name=orm.alias_name,
            canonical_name=orm.canonical_name,
            display_name=orm.display_name,
            source=orm.source,
            approved=orm.approved,
            created_at=to_ist(orm.created_at) or now_ist(),
        )

    @staticmethod
    def _escalation_to_schema(orm: ActivityEscalationORM) -> ActivityEscalationSummary:
        return ActivityEscalationSummary(
            escalation_id=orm.escalation_id,
            run_id=orm.run_id,
            entity_type=orm.entity_type,
            canonical_name=orm.canonical_name,
            investigation_id=orm.investigation_id,
            status=orm.status,
            outcome_summary=orm.outcome_summary,
            created_at=to_ist(orm.created_at) or now_ist(),
            updated_at=to_ist(orm.updated_at),
        )

    @staticmethod
    def _backtest_to_schema(orm: ActivityBacktestRunORM) -> ActivityBacktestReport:
        parsed_dates: list[datetime] = []
        for raw in orm.as_of_dates or []:
            try:
                parsed_dates.append(to_ist(datetime.fromisoformat(str(raw))) or now_ist())
            except ValueError:
                continue
        return ActivityBacktestReport(
            backtest_id=orm.backtest_id,
            as_of_dates=parsed_dates,
            horizon_days=orm.horizon_days,
            lookback_days=orm.lookback_days,
            total_evaluated=orm.total_evaluated,
            surge_precision=orm.surge_precision,
            surge_recall=orm.surge_recall,
            surge_f1=orm.surge_f1,
            mae=orm.mae,
            rmse=orm.rmse,
            brier_score=orm.brier_score,
            coverage_80pct=orm.coverage_80pct,
            mean_baseline_mae=orm.mean_baseline_mae,
            skill_vs_baseline=orm.skill_vs_baseline,
            per_cutoff=list(orm.details or []),
            created_at=to_ist(orm.created_at) or now_ist(),
        )
