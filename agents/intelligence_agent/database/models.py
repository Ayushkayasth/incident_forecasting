"""SQLAlchemy ORM models for the Intelligence Collection Agent."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from sqlalchemy import (
    Boolean,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    JSON,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship


def utcnow() -> datetime:
    """Return current UTC timestamp for consistent SQLite/PostgreSQL storage."""
    return datetime.now(timezone.utc)


class Base(DeclarativeBase):
    pass


class RawSnapshotORM(Base):
    """Immutable archive of raw external payloads for traceability and audit."""

    __tablename__ = "raw_snapshots"

    snapshot_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    source_name: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    source_id: Mapped[str] = mapped_column(String(256), nullable=False, index=True)
    content_hash: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    raw_payload: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False)
    collected_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, nullable=False
    )


class IntelligenceRecordORM(Base):
    """Current normalized state of an intelligence record."""

    __tablename__ = "intelligence_records"
    __table_args__ = (
        UniqueConstraint("source_name", "source_id", name="uq_source_name_id"),
        Index("ix_intel_type_published", "intelligence_type", "published_at"),
        Index("ix_intel_source_collected", "source_name", "collected_at"),
    )

    record_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    source_name: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    source_url: Mapped[str] = mapped_column(String(1024), nullable=False)
    source_id: Mapped[str] = mapped_column(String(256), nullable=False)
    source_trust_tier: Mapped[str] = mapped_column(String(32), nullable=False)
    intelligence_type: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    cve_id: Mapped[str | None] = mapped_column(String(32), nullable=True, index=True)

    title: Mapped[str] = mapped_column(String(512), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False, default="")

    published_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True, index=True
    )
    event_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    collected_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, nullable=False, index=True
    )
    updated_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    raw_snapshot_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("raw_snapshots.snapshot_id"), nullable=False
    )
    content_hash: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    is_untrusted_text: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)

    vulnerability_metrics: Mapped[dict[str, Any] | None] = mapped_column(JSON, nullable=True)
    evidence: Mapped[list[dict[str, Any]]] = mapped_column(JSON, nullable=False, default=list)
    confidence: Mapped[float] = mapped_column(Float, nullable=False, default=0.5)
    verification_status: Mapped[str] = mapped_column(
        String(32), nullable=False, default="unverified", index=True
    )
    corroborating_sources: Mapped[list[str]] = mapped_column(
        JSON, nullable=False, default=list
    )
    version: Mapped[int] = mapped_column(Integer, nullable=False, default=1)

    entities: Mapped[list[ExtractedEntityORM]] = relationship(
        "ExtractedEntityORM",
        back_populates="record",
        cascade="all, delete-orphan",
        lazy="selectin",
    )


class RecordVersionORM(Base):
    """Append-only history of record versions to support look-ahead-free evaluation."""

    __tablename__ = "record_versions"
    __table_args__ = (
        UniqueConstraint("record_id", "version", name="uq_record_version"),
        Index("ix_record_versions_observed", "record_id", "observed_at"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    record_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("intelligence_records.record_id", ondelete="CASCADE"), nullable=False
    )
    version: Mapped[int] = mapped_column(Integer, nullable=False)
    content_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    raw_snapshot_id: Mapped[str] = mapped_column(String(64), nullable=False)
    observed_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, nullable=False
    )
    normalized_payload: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False)


class ExtractedEntityORM(Base):
    """Indexed cybersecurity entities extracted from intelligence records."""

    __tablename__ = "extracted_entities"
    __table_args__ = (
        Index("ix_entity_type_norm", "entity_type", "normalized_value"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    record_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("intelligence_records.record_id", ondelete="CASCADE"), nullable=False, index=True
    )
    entity_type: Mapped[str] = mapped_column(String(32), nullable=False)
    value: Mapped[str] = mapped_column(String(512), nullable=False)
    normalized_value: Mapped[str] = mapped_column(String(512), nullable=False)
    vendor: Mapped[str | None] = mapped_column(String(256), nullable=True)
    product: Mapped[str | None] = mapped_column(String(256), nullable=True)
    version: Mapped[str | None] = mapped_column(String(128), nullable=True)
    confidence: Mapped[float] = mapped_column(Float, nullable=False, default=1.0)
    extractor: Mapped[str] = mapped_column(String(64), nullable=False, default="deterministic")

    record: Mapped[IntelligenceRecordORM] = relationship(
        "IntelligenceRecordORM", back_populates="entities"
    )


class CollectionRunORM(Base):
    """Audit log of collector runs and processing metrics."""

    __tablename__ = "collection_runs"

    run_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    source_name: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    status: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    started_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, nullable=False, index=True
    )
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    records_fetched: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    records_created: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    records_updated: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    records_unchanged: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    records_failed: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    watermark_before: Mapped[str | None] = mapped_column(String(256), nullable=True)
    watermark_after: Mapped[str | None] = mapped_column(String(256), nullable=True)
    error_message: Mapped[str | None] = mapped_column(Text, nullable=True)


class SourceWatermarkORM(Base):
    """Persistent incremental polling cursor per external source."""

    __tablename__ = "source_watermarks"

    source_name: Mapped[str] = mapped_column(String(64), primary_key=True)
    watermark: Mapped[str] = mapped_column(String(256), nullable=False)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, nullable=False
    )


class InvestigationORM(Base):
    """Persisted multi-step agent investigation and supervisor review record."""

    __tablename__ = "investigations"

    investigation_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    goal: Mapped[str] = mapped_column(Text, nullable=False)
    requester: Mapped[str] = mapped_column(String(64), nullable=False, default="manual")
    record_id: Mapped[str | None] = mapped_column(String(64), nullable=True, index=True)
    cve_id: Mapped[str | None] = mapped_column(String(32), nullable=True, index=True)
    status: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    summary: Mapped[str] = mapped_column(Text, nullable=False)
    findings: Mapped[list[str]] = mapped_column(JSON, nullable=False, default=list)
    recommended_verification_status: Mapped[str] = mapped_column(
        String(32), nullable=False, default="unverified"
    )
    recommended_confidence: Mapped[float] = mapped_column(Float, nullable=False, default=0.5)
    extracted_entities: Mapped[list[dict[str, Any]]] = mapped_column(
        JSON, nullable=False, default=list
    )
    evidence_urls: Mapped[list[str]] = mapped_column(JSON, nullable=False, default=list)
    requires_human_approval: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    supervisor_notes: Mapped[str | None] = mapped_column(Text, nullable=True)
    reviewed_by: Mapped[str | None] = mapped_column(String(128), nullable=True)
    reviewed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    steps_taken: Mapped[list[dict[str, Any]]] = mapped_column(JSON, nullable=False, default=list)
    model_used: Mapped[str] = mapped_column(String(128), nullable=False, default="")
    total_tokens: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, nullable=False, index=True
    )
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class EPSSHistoryORM(Base):
    """Compact daily EPSS time-series table powering velocity (delta_epss_7d/30d) for Agent 3."""

    __tablename__ = "epss_history"
    __table_args__ = (
        UniqueConstraint("cve_id", "score_date", name="uq_epss_history_cve_date"),
        Index("ix_epss_history_date", "score_date"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    cve_id: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    score_date: Mapped[str] = mapped_column(String(16), nullable=False)  # YYYY-MM-DD
    epss_score: Mapped[float] = mapped_column(Float, nullable=False)
    epss_percentile: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    collected_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, nullable=False
    )
