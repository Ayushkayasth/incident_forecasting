"""SQLAlchemy ORM models for Agent 3 (Vulnerability Exploitation Forecasting)."""

from __future__ import annotations

from datetime import datetime
from typing import Any

from sqlalchemy import Boolean, DateTime, Float, Index, Integer, JSON, String, Text
from sqlalchemy.orm import Mapped, mapped_column

from agents.intelligence_agent.database.models import Base, utcnow


class VulnExploitationForecastORM(Base):
    """Per-CVE exploitation probability forecast snapshot (keeps 1 daily snapshot + latest)."""

    __tablename__ = "vuln_exploitation_forecasts"
    __table_args__ = (
        Index("ix_vuln_fc_latest_prob", "is_latest", "exploit_probability"),
        Index("ix_vuln_fc_cve_asof", "cve_id", "as_of"),
        Index("ix_vuln_fc_queue", "is_latest", "queue_type"),
    )

    forecast_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    run_id: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    as_of: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, index=True)
    horizon_days: Mapped[int] = mapped_column(Integer, nullable=False, default=14)
    is_latest: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)

    cve_id: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    model_version: Mapped[str] = mapped_column(String(64), nullable=False, default="agent3_v1_fusion")
    exploit_probability: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    epss_baseline_prob: Mapped[float | None] = mapped_column(Float, nullable=True)
    delta_vs_epss: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    cvss_effective: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    exploit_maturity_tier: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    edge_exposure_class: Mapped[str] = mapped_column(String(64), nullable=False, default="library_other")

    priority_tier: Mapped[str] = mapped_column(String(32), nullable=False, default="low", index=True)
    queue_type: Mapped[str] = mapped_column(String(32), nullable=False, default="monitor", index=True)
    uncertainty: Mapped[float] = mapped_column(Float, nullable=False, default=0.5)
    needs_agent1_investigation: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    is_already_kev: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    agent2_max_surge_score: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)

    top_drivers: Mapped[list[str]] = mapped_column(JSON, nullable=False, default=list)
    rationale: Mapped[str] = mapped_column(Text, nullable=False, default="")
    linked_vendors: Mapped[list[str]] = mapped_column(JSON, nullable=False, default=list)
    linked_products: Mapped[list[str]] = mapped_column(JSON, nullable=False, default=list)
    linked_actors: Mapped[list[str]] = mapped_column(JSON, nullable=False, default=list)
    linked_malware: Mapped[list[str]] = mapped_column(JSON, nullable=False, default=list)
    features_json: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False, default=dict)


class VulnForecastRunORM(Base):
    """Audit log of Agent 3 vulnerability exploitation forecasting runs."""

    __tablename__ = "vuln_forecast_runs"

    run_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    status: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    as_of: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    horizon_days: Mapped[int] = mapped_column(Integer, nullable=False, default=14)
    model_version: Mapped[str] = mapped_column(String(64), nullable=False, default="agent3_v1_fusion")
    cves_scored: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    patch_now_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    verify_first_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    critical_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    high_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    duration_seconds: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    started_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    error_message: Mapped[str | None] = mapped_column(Text, nullable=True)


class VulnBacktestRunORM(Base):
    """Persisted rolling ablation & calibration evaluation reports for Agent 3."""

    __tablename__ = "vuln_backtest_runs"

    backtest_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    as_of_dates: Mapped[list[str]] = mapped_column(JSON, nullable=False, default=list)
    horizon_days: Mapped[int] = mapped_column(Integer, nullable=False, default=14)
    label_mode: Mapped[str] = mapped_column(String(32), nullable=False, default="kev_only")
    total_evaluated: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    positive_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    ablation_json: Mapped[list[dict[str, Any]]] = mapped_column(JSON, nullable=False, default=list)
    calibration_bins: Mapped[list[dict[str, Any]]] = mapped_column(JSON, nullable=False, default=list)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False, index=True)


class VulnEscalationORM(Base):
    """Structured link between Agent 3 borderline CVEs and Agent 1 investigations."""

    __tablename__ = "vuln_escalations"
    __table_args__ = (Index("ix_vuln_esc_cve_created", "cve_id", "created_at"),)

    escalation_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    run_id: Mapped[str | None] = mapped_column(String(64), nullable=True, index=True)
    cve_id: Mapped[str] = mapped_column(String(32), nullable=False)
    investigation_id: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    status: Mapped[str] = mapped_column(String(32), nullable=False, default="escalated", index=True)
    outcome_summary: Mapped[str] = mapped_column(Text, nullable=False, default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    updated_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
