"""Canonical Pydantic schemas shared across Agent 3 (Vulnerability Exploitation Forecasting)."""

from __future__ import annotations

from datetime import datetime
from enum import Enum

from pydantic import BaseModel, Field


class VulnPriorityTier(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


class VulnQueueType(str, Enum):
    PATCH_NOW = "patch_now"
    VERIFY_FIRST = "verify_first"
    MONITOR = "monitor"


class VulnFeatureVector(BaseModel):
    """Look-ahead-free point-in-time feature vector for a single CVE."""

    cve_id: str
    as_of: datetime
    # 1. Static NVD traits
    cvss_v3_score: float | None = None
    cvss_v4_score: float | None = None
    cvss_effective: float = 0.0
    attack_vector_network: bool = False
    low_complexity: bool = False
    no_privs_required: bool = False
    no_user_interaction: bool = False
    edge_exposure_class: str = "library_other"
    cve_age_days: float = 0.0
    cwe_ids: list[str] = Field(default_factory=list)
    vendors: list[str] = Field(default_factory=list)
    products: list[str] = Field(default_factory=list)
    # 2. EPSS level & momentum
    epss_score: float | None = None
    epss_percentile: float | None = None
    delta_epss_7d: float = 0.0
    delta_epss_30d: float = 0.0
    # 3. Agent 1 exploit maturity & OSINT evidence
    is_already_kev: bool = False
    exploit_maturity_tier: int = Field(default=0, ge=0, le=3)
    github_poc_count: int = 0
    otx_pulse_count: int = 0
    osint_mentions_7d: int = 0
    corroborating_sources: int = 1
    avg_source_trust: float = 0.5
    agent1_verified: bool = False
    # 4. Agent 2 threat graph & surge fusion
    agent2_max_surge_score: float = 0.0
    agent2_avg_surge_score: float = 0.0
    agent2_max_pagerank: float = 0.0
    agent2_linked_actors: list[str] = Field(default_factory=list)
    agent2_linked_malware: list[str] = Field(default_factory=list)
    agent2_linked_kev_neighbors: int = 0
    agent2_has_pre_cve_cluster: bool = False
    # 5. Uncertainty & data quality
    missing_cvss: bool = True
    missing_epss: bool = True
    source_disagreement: bool = False


class VulnExploitationForecast(BaseModel):
    forecast_id: str
    as_of: datetime
    horizon_days: int = 14
    cve_id: str
    model_version: str = "agent3_v1_fusion"
    exploit_probability: float = Field(ge=0.0, le=1.0)
    epss_baseline_prob: float | None = None
    delta_vs_epss: float = 0.0
    cvss_effective: float = 0.0
    exploit_maturity_tier: int = 0
    edge_exposure_class: str = "library_other"
    priority_tier: VulnPriorityTier = VulnPriorityTier.LOW
    queue_type: VulnQueueType = VulnQueueType.MONITOR
    uncertainty: float = Field(default=0.5, ge=0.0, le=1.0)
    needs_agent1_investigation: bool = False
    is_already_kev: bool = False
    agent2_max_surge_score: float = 0.0
    top_drivers: list[str] = Field(default_factory=list)
    rationale: str = ""
    linked_vendors: list[str] = Field(default_factory=list)
    linked_products: list[str] = Field(default_factory=list)
    linked_actors: list[str] = Field(default_factory=list)
    linked_malware: list[str] = Field(default_factory=list)


class VulnForecastRunSummary(BaseModel):
    run_id: str
    status: str
    as_of: datetime
    horizon_days: int = 14
    model_version: str = "agent3_v1_fusion"
    cves_scored: int = 0
    patch_now_count: int = 0
    verify_first_count: int = 0
    critical_count: int = 0
    high_count: int = 0
    duration_seconds: float = 0.0
    persisted_to_live: bool = True
    strict_lookahead: bool = False
    error_message: str | None = None


class VulnAblationModelMetrics(BaseModel):
    model_name: str
    pr_auc: float = 0.0
    roc_auc: float = 0.0
    brier_score: float = 0.0
    precision_at_25: float = 0.0
    recall_at_25: float = 0.0
    median_kev_lead_days: float | None = None
    mean_kev_lead_days: float | None = None


class VulnBacktestRequest(BaseModel):
    as_of_dates: list[datetime] | None = None
    horizon_days: int = Field(default=14, ge=1, le=90)
    max_cutoffs: int = Field(default=3, ge=1, le=12)
    label_mode: str = Field(default="kev_only", pattern="^(kev_only|kev_or_verified)$")


class VulnBacktestReport(BaseModel):
    backtest_id: str
    as_of_dates: list[datetime] = Field(default_factory=list)
    horizon_days: int = 14
    label_mode: str = "kev_only"
    total_evaluated: int = 0
    positive_count: int = 0
    ablation: list[VulnAblationModelMetrics] = Field(default_factory=list)
    calibration_bins: list[dict[str, float | int]] = Field(default_factory=list)
    created_at: datetime


class VulnEscalationRequest(BaseModel):
    cve_id: str
    allow_web_fetch: bool = True


class VulnEscalationSummary(BaseModel):
    escalation_id: str
    run_id: str | None = None
    cve_id: str
    investigation_id: str
    status: str = "escalated"
    outcome_summary: str = ""
    created_at: datetime
    updated_at: datetime | None = None
