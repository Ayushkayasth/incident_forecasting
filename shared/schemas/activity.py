"""Canonical schemas shared across Agent 2 (Threat Correlation & External Activity Forecasting)."""

from __future__ import annotations

from datetime import datetime
from enum import Enum

from pydantic import BaseModel, Field


class ThreatTrendLabel(str, Enum):
    SURGE = "surge"
    ELEVATED = "elevated"
    STABLE = "stable"
    DECLINING = "declining"


class GraphNodeSummary(BaseModel):
    node_id: str
    entity_type: str
    canonical_name: str
    display_name: str
    aliases: list[str] = Field(default_factory=list)
    record_count: int = 0
    source_count: int = 0
    kev_count: int = 0
    weighted_score: float = 0.0
    first_seen_at: datetime | None = None
    last_seen_at: datetime | None = None


class GraphEdgeSummary(BaseModel):
    edge_id: str
    source_node_id: str
    source_label: str
    source_type: str
    target_node_id: str
    target_label: str
    target_type: str
    relation_type: str
    weight: float = 1.0
    record_count: int = 1
    first_seen_at: datetime | None = None
    last_seen_at: datetime | None = None


class NodeNeighborhoodView(BaseModel):
    center: GraphNodeSummary
    neighbors: list[GraphNodeSummary] = Field(default_factory=list)
    edges: list[GraphEdgeSummary] = Field(default_factory=list)
    linked_cves: list[str] = Field(default_factory=list)
    sample_records: list[dict[str, str | None]] = Field(default_factory=list)


class ThreatClusterSummary(BaseModel):
    cluster_id: str
    cluster_key: str
    title: str
    primary_entity_type: str
    primary_entity: str
    record_count: int
    source_count: int
    sources: list[str] = Field(default_factory=list)
    cve_ids: list[str] = Field(default_factory=list)
    threat_actors: list[str] = Field(default_factory=list)
    malware_families: list[str] = Field(default_factory=list)
    attack_techniques: list[str] = Field(default_factory=list)
    products: list[str] = Field(default_factory=list)
    has_pre_cve_signals: bool = False
    cluster_score: float = 0.0
    first_seen_at: datetime | None = None
    last_seen_at: datetime | None = None


class ThreatActivityForecast(BaseModel):
    forecast_id: str
    as_of: datetime
    horizon_days: int = 7
    node_id: str
    entity_type: str
    canonical_name: str
    display_name: str
    count_24h: int = 0
    count_7d: int = 0
    count_30d: int = 0
    distinct_sources_7d: int = 0
    kev_count_7d: int = 0
    high_epss_count_7d: int = 0
    baseline_daily_rate: float = 0.0
    recent_daily_rate: float = 0.0
    velocity_ratio: float = 1.0
    poisson_z_score: float = 0.0
    trend_slope: float = 0.0
    graph_centrality: float = 0.0
    forecast_score: float = 0.0
    predicted_next_7d_count: float = 0.0
    trend_label: ThreatTrendLabel = ThreatTrendLabel.STABLE
    uncertainty: float = 0.0
    needs_agent1_investigation: bool = False
    rationale: str = ""
    linked_cves: list[str] = Field(default_factory=list)
    linked_actors: list[str] = Field(default_factory=list)
    linked_malware: list[str] = Field(default_factory=list)


class ActivityAnalysisRunSummary(BaseModel):
    run_id: str
    status: str
    as_of: datetime
    horizon_days: int = 7
    records_analyzed: int = 0
    nodes_upserted: int = 0
    edges_upserted: int = 0
    clusters_detected: int = 0
    forecasts_generated: int = 0
    surge_count: int = 0
    elevated_count: int = 0
    duration_seconds: float = 0.0
    error_message: str | None = None


class UncertaintyEscalationRequest(BaseModel):
    entity_type: str
    canonical_name: str
    allow_web_fetch: bool = True


class ThreatCampaignBrief(BaseModel):
    brief_id: str
    target_key: str
    title: str
    hypothesis: str
    likely_attack_pattern: str = ""
    alias_candidates: list[str] = Field(default_factory=list)
    recommended_focus: str = ""
    confidence: float = 0.6
    model_used: str = ""
    tokens_used: int = 0
    created_at: datetime


class CampaignBriefRequest(BaseModel):
    cluster_key: str | None = None
    entity_type: str | None = None
    canonical_name: str | None = None

