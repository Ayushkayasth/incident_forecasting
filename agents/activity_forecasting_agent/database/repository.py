"""Repository layer for Agent 2 (Threat Correlation & External Activity Forecasting)."""

from __future__ import annotations

from datetime import datetime, timedelta
from typing import Any
from uuid import uuid4

from sqlalchemy import delete, func, insert, or_, select, update
from sqlalchemy.orm import Session

from agents.activity_forecasting_agent.database.models import (
    ActivityAnalysisRunORM,
    ThreatActivityForecastORM,
    ThreatCampaignBriefORM,
    ThreatClusterORM,
    ThreatGraphEdgeORM,
    ThreatGraphNodeORM,
)
from agents.intelligence_agent.database.models import (
    ExtractedEntityORM,
    IntelligenceRecordORM,
    InvestigationORM,
)
from shared.schemas.activity import (
    ActivityAnalysisRunSummary,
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
        self, *, as_of: datetime, lookback_days: int = 90
    ) -> tuple[list[dict[str, Any]], dict[str, list[dict[str, Any]]]]:
        """Load look-ahead-free record projections and entities up to `as_of` in minimal SQL roundtrips."""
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

        records: list[dict[str, Any]] = []
        record_ids: list[str] = []
        for row in rec_rows:
            obs_dt = row.published_at or row.event_at or row.collected_at
            obs_ist = to_ist(obs_dt) or now_ist()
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
            record_ids.append(row.record_id)

        entities_by_rec: dict[str, list[dict[str, Any]]] = {}
        chunk_size = 500
        for idx in range(0, len(record_ids), chunk_size):
            chunk = record_ids[idx : idx + chunk_size]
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
        return {
            "total_nodes": node_count,
            "total_edges": edge_count,
            "total_clusters": cluster_count,
            "pre_cve_clusters": pre_cve_clusters,
            "latest_forecasts_total": sum(int(v) for v in by_trend.values()),
            "forecasts_by_trend": {str(k): int(v) for k, v in by_trend.items()},
            "uncertain_surges": uncertain_count,
            "ai_briefs_count": brief_count,
            "last_run": self._run_to_schema(latest_run).model_dump(mode="json")
            if latest_run
            else None,
        }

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
        """Pick the highest-scoring uncertain surge not already escalated to Agent 1 in the last 24h."""
        candidates, _ = self.list_forecasts(needs_investigation_only=True, limit=25)
        if not candidates:
            return None
        cutoff = to_utc(now_ist() - timedelta(hours=lookback_hours))
        recent_goals = self.session.scalars(
            select(InvestigationORM.goal).where(InvestigationORM.created_at >= cutoff)
        ).all()
        recent_blob = "\n".join(recent_goals).lower()
        for cand in candidates:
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
        norm_name = canonical_name.strip().lower()
        center = self.session.scalar(
            select(ThreatGraphNodeORM).where(
                ThreatGraphNodeORM.entity_type == norm_type,
                or_(
                    ThreatGraphNodeORM.canonical_name == norm_name,
                    ThreatGraphNodeORM.canonical_name == canonical_name.strip().upper(),
                    ThreatGraphNodeORM.display_name.ilike(canonical_name.strip()),
                ),
            )
        )
        if center is None:
            return None

        edges = self.session.scalars(
            select(ThreatGraphEdgeORM)
            .where(
                or_(
                    ThreatGraphEdgeORM.source_node_id == center.node_id,
                    ThreatGraphEdgeORM.target_node_id == center.node_id,
                )
            )
            .order_by(ThreatGraphEdgeORM.weight.desc(), ThreatGraphEdgeORM.record_count.desc())
            .limit(limit)
        ).all()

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
