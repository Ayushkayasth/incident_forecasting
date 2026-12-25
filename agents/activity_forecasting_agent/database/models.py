"""SQLAlchemy ORM models for Agent 2 (Threat Correlation & External Activity Forecasting)."""

from __future__ import annotations

from datetime import datetime
from typing import Any

from sqlalchemy import Boolean, DateTime, Float, Index, Integer, JSON, String, Text, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column

from agents.intelligence_agent.database.models import Base, utcnow


class ThreatGraphNodeORM(Base):
    """Canonical cybersecurity entity node in the temporal threat knowledge graph."""

    __tablename__ = "threat_graph_nodes"
    __table_args__ = (
        UniqueConstraint("entity_type", "canonical_name", name="uq_graph_node_type_name"),
        Index("ix_graph_node_type_score", "entity_type", "weighted_score"),
    )

    node_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    entity_type: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    canonical_name: Mapped[str] = mapped_column(String(256), nullable=False, index=True)
    display_name: Mapped[str] = mapped_column(String(256), nullable=False)
    aliases: Mapped[list[str]] = mapped_column(JSON, nullable=False, default=list)
    record_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    source_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    kev_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    weighted_score: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    sample_record_ids: Mapped[list[str]] = mapped_column(JSON, nullable=False, default=list)
    first_seen_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_seen_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class ThreatGraphEdgeORM(Base):
    """Typed, timestamped relationship between canonical threat graph nodes."""

    __tablename__ = "threat_graph_edges"
    __table_args__ = (
        UniqueConstraint(
            "source_node_id", "relation_type", "target_node_id", name="uq_graph_edge_triple"
        ),
        Index("ix_graph_edge_src", "source_node_id", "weight"),
        Index("ix_graph_edge_tgt", "target_node_id", "weight"),
    )

    edge_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    source_node_id: Mapped[str] = mapped_column(String(64), nullable=False)
    source_label: Mapped[str] = mapped_column(String(256), nullable=False)
    source_type: Mapped[str] = mapped_column(String(32), nullable=False)
    target_node_id: Mapped[str] = mapped_column(String(64), nullable=False)
    target_label: Mapped[str] = mapped_column(String(256), nullable=False)
    target_type: Mapped[str] = mapped_column(String(32), nullable=False)
    relation_type: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    weight: Mapped[float] = mapped_column(Float, nullable=False, default=1.0)
    record_count: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    first_seen_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_seen_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class ThreatClusterORM(Base):
    """Multi-source campaign or pre-CVE emerging threat cluster."""

    __tablename__ = "threat_clusters"

    cluster_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    cluster_key: Mapped[str] = mapped_column(String(256), nullable=False, unique=True)
    title: Mapped[str] = mapped_column(String(512), nullable=False)
    primary_entity_type: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    primary_entity: Mapped[str] = mapped_column(String(256), nullable=False)
    record_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    source_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    sources: Mapped[list[str]] = mapped_column(JSON, nullable=False, default=list)
    cve_ids: Mapped[list[str]] = mapped_column(JSON, nullable=False, default=list)
    threat_actors: Mapped[list[str]] = mapped_column(JSON, nullable=False, default=list)
    malware_families: Mapped[list[str]] = mapped_column(JSON, nullable=False, default=list)
    attack_techniques: Mapped[list[str]] = mapped_column(JSON, nullable=False, default=list)
    products: Mapped[list[str]] = mapped_column(JSON, nullable=False, default=list)
    has_pre_cve_signals: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    cluster_score: Mapped[float] = mapped_column(Float, nullable=False, default=0.0, index=True)
    first_seen_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_seen_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class ThreatActivityForecastORM(Base):
    """Look-ahead-free 7-day external threat activity forecast snapshot per entity."""

    __tablename__ = "threat_activity_forecasts"
    __table_args__ = (
        Index("ix_activity_forecast_latest", "is_latest", "forecast_score"),
        Index("ix_activity_forecast_entity", "entity_type", "canonical_name", "as_of"),
    )

    forecast_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    run_id: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    as_of: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, index=True)
    horizon_days: Mapped[int] = mapped_column(Integer, nullable=False, default=7)
    is_latest: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)

    node_id: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    entity_type: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    canonical_name: Mapped[str] = mapped_column(String(256), nullable=False)
    display_name: Mapped[str] = mapped_column(String(256), nullable=False)

    count_24h: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    count_7d: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    count_30d: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    distinct_sources_7d: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    kev_count_7d: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    high_epss_count_7d: Mapped[int] = mapped_column(Integer, nullable=False, default=0)

    baseline_daily_rate: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    recent_daily_rate: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    velocity_ratio: Mapped[float] = mapped_column(Float, nullable=False, default=1.0)
    poisson_z_score: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    trend_slope: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    graph_centrality: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)

    forecast_score: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    predicted_next_7d_count: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    predicted_lower_80: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    predicted_upper_80: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    deduped_count_7d: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    observed_baseline_days: Mapped[float] = mapped_column(Float, nullable=False, default=23.0)
    trend_label: Mapped[str] = mapped_column(String(32), nullable=False, default="stable", index=True)
    uncertainty: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    needs_agent1_investigation: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    rationale: Mapped[str] = mapped_column(Text, nullable=False, default="")

    linked_cves: Mapped[list[str]] = mapped_column(JSON, nullable=False, default=list)
    linked_actors: Mapped[list[str]] = mapped_column(JSON, nullable=False, default=list)
    linked_malware: Mapped[list[str]] = mapped_column(JSON, nullable=False, default=list)


class ActivityAnalysisRunORM(Base):
    """Audit log of Agent 2 correlation and threat-activity forecasting runs."""

    __tablename__ = "activity_analysis_runs"

    run_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    status: Mapped[str] = mapped_column(String(32), nullable=False, default="running", index=True)
    as_of: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    horizon_days: Mapped[int] = mapped_column(Integer, nullable=False, default=7)
    records_analyzed: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    nodes_upserted: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    edges_upserted: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    clusters_detected: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    forecasts_generated: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    surge_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    elevated_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    duration_seconds: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    started_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    error_message: Mapped[str | None] = mapped_column(Text, nullable=True)


class ThreatCampaignBriefORM(Base):
    """Cached LLM-synthesized campaign hypothesis and alias analysis for top surges/clusters."""

    __tablename__ = "threat_campaign_briefs"

    brief_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    target_key: Mapped[str] = mapped_column(String(256), nullable=False, index=True)
    title: Mapped[str] = mapped_column(String(512), nullable=False)
    hypothesis: Mapped[str] = mapped_column(Text, nullable=False)
    likely_attack_pattern: Mapped[str] = mapped_column(String(256), nullable=False, default="")
    alias_candidates: Mapped[list[str]] = mapped_column(JSON, nullable=False, default=list)
    recommended_focus: Mapped[str] = mapped_column(Text, nullable=False, default="")
    confidence: Mapped[float] = mapped_column(Float, nullable=False, default=0.6)
    model_used: Mapped[str] = mapped_column(String(128), nullable=False, default="")
    tokens_used: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False, index=True)


class ThreatGraphSnapshotORM(Base):
    """Immutable historical snapshot summary stored when running as_of backtests."""

    __tablename__ = "threat_graph_snapshots"

    snapshot_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    run_id: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    as_of: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, index=True)
    node_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    edge_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    cluster_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    summary_payload: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False, default=dict)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)


class EntityAliasORM(Base):
    """Approved and candidate entity aliases for cross-source canonical resolution."""

    __tablename__ = "entity_aliases"
    __table_args__ = (
        UniqueConstraint("entity_type", "alias_name", name="uq_entity_alias_type_name"),
    )

    alias_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    entity_type: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    alias_name: Mapped[str] = mapped_column(String(256), nullable=False, index=True)
    canonical_name: Mapped[str] = mapped_column(String(256), nullable=False)
    display_name: Mapped[str] = mapped_column(String(256), nullable=False)
    source: Mapped[str] = mapped_column(String(32), nullable=False, default="supervisor")
    approved: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False, index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)


class ActivityEscalationORM(Base):
    """Structured link between Agent 2 uncertain surges and Agent 1 investigations."""

    __tablename__ = "activity_escalations"
    __table_args__ = (
        Index("ix_activity_esc_entity", "entity_type", "canonical_name", "created_at"),
    )

    escalation_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    run_id: Mapped[str | None] = mapped_column(String(64), nullable=True, index=True)
    entity_type: Mapped[str] = mapped_column(String(32), nullable=False)
    canonical_name: Mapped[str] = mapped_column(String(256), nullable=False)
    investigation_id: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    status: Mapped[str] = mapped_column(String(32), nullable=False, default="escalated", index=True)
    outcome_summary: Mapped[str] = mapped_column(Text, nullable=False, default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    updated_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class ActivityBacktestRunORM(Base):
    """Persisted look-ahead-free evaluation and calibration metrics for Agent 2."""

    __tablename__ = "activity_backtest_runs"

    backtest_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    as_of_dates: Mapped[list[str]] = mapped_column(JSON, nullable=False, default=list)
    horizon_days: Mapped[int] = mapped_column(Integer, nullable=False, default=7)
    lookback_days: Mapped[int] = mapped_column(Integer, nullable=False, default=90)
    total_evaluated: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    surge_precision: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    surge_recall: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    surge_f1: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    mae: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    rmse: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    brier_score: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    coverage_80pct: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    mean_baseline_mae: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    skill_vs_baseline: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    details: Mapped[list[dict[str, Any]]] = mapped_column(JSON, nullable=False, default=list)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False, index=True)

