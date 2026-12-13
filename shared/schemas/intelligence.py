"""Canonical intelligence data contracts shared across Agents 1-8."""

from __future__ import annotations

from datetime import datetime
from enum import Enum
from typing import Any, Literal
from uuid import UUID, NAMESPACE_URL, uuid5

from pydantic import BaseModel, Field


class IntelligenceType(str, Enum):
    VULNERABILITY = "vulnerability"
    EXPLOIT_EVIDENCE = "exploit_evidence"
    EPSS_SCORE = "epss_score"
    THREAT_CAMPAIGN = "threat_campaign"
    IOC = "ioc"
    MALWARE = "malware"
    ADVISORY = "advisory"
    EMERGING_SIGNAL = "emerging_signal"


class VerificationStatus(str, Enum):
    UNVERIFIED = "unverified"
    CORROBORATED = "corroborated"
    CONFIRMED_EXPLOITED = "confirmed_exploited"
    DISPUTED = "disputed"


class SourceTrustTier(str, Enum):
    AUTHORITATIVE = "authoritative"
    CURATED_COMMUNITY = "curated_community"
    OSINT_UNVERIFIED = "osint_unverified"


class EntityType(str, Enum):
    CVE = "cve"
    CWE = "cwe"
    CPE = "cpe"
    VENDOR = "vendor"
    PRODUCT = "product"
    IP = "ip"
    DOMAIN = "domain"
    URL = "url"
    HASH = "hash"
    THREAT_ACTOR = "threat_actor"
    MALWARE = "malware"
    ATTACK_TECHNIQUE = "attack_technique"
    CAMPAIGN = "campaign"


class CollectionRunStatus(str, Enum):
    RUNNING = "running"
    SUCCEEDED = "succeeded"
    PARTIAL = "partial"
    FAILED = "failed"
    SKIPPED = "skipped"


class EvidenceRef(BaseModel):
    """Supporting reference or source evidence attached to an intelligence claim."""

    url: str
    ref_type: str = "reference"
    source_label: str | None = None
    tags: list[str] = Field(default_factory=list)


class ExtractedEntity(BaseModel):
    """Deterministic or NLP-extracted cybersecurity entity."""

    entity_type: EntityType
    value: str
    normalized_value: str
    vendor: str | None = None
    product: str | None = None
    version: str | None = None
    confidence: float = Field(default=1.0, ge=0.0, le=1.0)
    extractor: str = "deterministic"


class VulnerabilityMetrics(BaseModel):
    """Structured vulnerability telemetry consumed by Agents 3, 4, and 5."""

    cve_id: str | None = None
    cvss_v3_score: float | None = Field(default=None, ge=0.0, le=10.0)
    cvss_v3_vector: str | None = None
    cvss_v4_score: float | None = Field(default=None, ge=0.0, le=10.0)
    cvss_severity: str | None = None
    epss_score: float | None = Field(default=None, ge=0.0, le=1.0)
    epss_percentile: float | None = Field(default=None, ge=0.0, le=1.0)
    is_kev: bool = False
    kev_date_added: datetime | None = None
    kev_due_date: datetime | None = None
    kev_ransomware_use: str | None = None
    has_poc_reference: bool = False
    has_patch_reference: bool = False
    cwe_ids: list[str] = Field(default_factory=list)
    cpe_uris: list[str] = Field(default_factory=list)


class Provenance(BaseModel):
    """Source lineage and temporal metadata for auditability and look-ahead-free evaluation."""

    source_name: str
    source_url: str
    source_id: str
    source_trust_tier: SourceTrustTier
    published_at: datetime | None = None
    event_at: datetime | None = None
    collected_at: datetime
    updated_at: datetime | None = None
    raw_snapshot_id: str | None = None
    content_hash: str
    is_untrusted_text: bool = True


class RawCollectedItem(BaseModel):
    """Intermediate collector output before normalization and deduplication."""

    source_name: str
    source_url: str
    source_id: str
    source_trust_tier: SourceTrustTier
    intelligence_type: IntelligenceType
    title: str
    description: str = ""
    published_at: datetime | None = None
    event_at: datetime | None = None
    updated_at: datetime | None = None
    collected_at: datetime
    raw_payload: dict[str, Any]
    structured_hints: dict[str, Any] = Field(default_factory=dict)


class NormalizedIntelligenceRecord(BaseModel):
    """Standardized intelligence record exposed by Agent 1 to downstream agents."""

    record_id: str
    source_name: str
    source_url: str
    source_id: str
    intelligence_type: IntelligenceType
    title: str
    description: str
    entities: list[ExtractedEntity] = Field(default_factory=list)
    vulnerability_metrics: VulnerabilityMetrics | None = None
    provenance: Provenance
    evidence: list[EvidenceRef] = Field(default_factory=list)
    confidence: float = Field(ge=0.0, le=1.0)
    verification_status: VerificationStatus
    corroborating_sources: list[str] = Field(default_factory=list)
    version: int = 1

    @staticmethod
    def deterministic_id(source_name: str, source_id: str) -> str:
        """Generate a stable UUID5 for a source-specific record identifier."""
        key = f"proactive-cyber-framework:{source_name}:{source_id}"
        return str(UUID(str(uuid5(NAMESPACE_URL, key))))


class CollectionRunSummary(BaseModel):
    """Summary of one collector execution cycle."""

    run_id: str
    source_name: str
    status: CollectionRunStatus
    started_at: datetime
    completed_at: datetime | None = None
    records_fetched: int = 0
    records_created: int = 0
    records_updated: int = 0
    records_unchanged: int = 0
    records_failed: int = 0
    watermark_before: str | None = None
    watermark_after: str | None = None
    error_message: str | None = None


class CVECorrelationView(BaseModel):
    """Aggregated multi-source view for a single CVE across NVD, KEV, EPSS, and OTX."""

    cve_id: str
    sources: list[str]
    independent_source_count: int
    is_kev: bool = False
    kev_due_date: datetime | None = None
    kev_ransomware_use: str | None = None
    cvss_v3_score: float | None = None
    cvss_severity: str | None = None
    epss_score: float | None = None
    epss_percentile: float | None = None
    has_poc_reference: bool = False
    has_patch_reference: bool = False
    affected_products: list[str] = Field(default_factory=list)
    threat_actors: list[str] = Field(default_factory=list)
    malware_families: list[str] = Field(default_factory=list)
    records: list[NormalizedIntelligenceRecord] = Field(default_factory=list)


class IntelligenceQueryFilters(BaseModel):
    """Filter parameters for querying normalized intelligence records."""

    intelligence_type: IntelligenceType | None = None
    source_name: str | None = None
    cve_id: str | None = None
    verification_status: VerificationStatus | None = None
    since: datetime | None = None
    until: datetime | None = None
    search: str | None = None
    limit: int = Field(default=50, ge=1, le=500)
    offset: int = Field(default=0, ge=0)


class InvestigationStatus(str, Enum):
    COMPLETED = "completed"
    NEEDS_REVIEW = "needs_review"
    APPROVED = "approved"
    REJECTED = "rejected"
    FAILED = "failed"


class ToolTraceStep(BaseModel):
    """Single audited tool invocation made by the Investigation Agent."""

    step: int
    tool_name: str
    arguments: dict[str, Any] = Field(default_factory=dict)
    result_preview: str = ""
    error: str | None = None


class InvestigationRequest(BaseModel):
    """Research/verification request sent by a human or downstream agent."""

    goal: str = Field(min_length=3, max_length=2000)
    record_id: str | None = None
    cve_id: str | None = None
    requester: str = "manual"
    max_steps: int | None = Field(default=None, ge=1, le=15)
    max_tool_calls: int | None = Field(default=None, ge=1, le=25)
    allow_web_fetch: bool = True
    allow_refresh: bool = True


class InvestigationReport(BaseModel):
    """Auditable investigation output produced by Agent 1's reasoning loop."""

    investigation_id: str
    goal: str
    requester: str = "manual"
    record_id: str | None = None
    cve_id: str | None = None
    status: InvestigationStatus
    summary: str
    findings: list[str] = Field(default_factory=list)
    recommended_verification_status: VerificationStatus = VerificationStatus.UNVERIFIED
    recommended_confidence: float = Field(default=0.5, ge=0.0, le=1.0)
    extracted_entities: list[ExtractedEntity] = Field(default_factory=list)
    evidence_urls: list[str] = Field(default_factory=list)
    requires_human_approval: bool = False
    supervisor_notes: str | None = None
    reviewed_by: str | None = None
    reviewed_at: datetime | None = None
    steps_taken: list[ToolTraceStep] = Field(default_factory=list)
    model_used: str = ""
    total_tokens: int = 0
    created_at: datetime
    completed_at: datetime | None = None


class SupervisorReviewRequest(BaseModel):
    """Human supervisor approval or rejection for an agent investigation."""

    decision: Literal["approve", "reject"]
    reviewer: str = Field(default="supervisor", min_length=1, max_length=128)
    notes: str | None = Field(default=None, max_length=2000)
    apply_to_record: bool = True
    evidence_urls: list[str] = Field(default_factory=list)
    override_confidence: float | None = Field(default=None, ge=0.0, le=1.0)
    override_verification_status: VerificationStatus | None = None


class RecordVerificationRequest(BaseModel):
    """Direct human-supervisor verification with external proof URLs and trust score."""

    verification_status: VerificationStatus
    confidence: float = Field(ge=0.0, le=1.0)
    evidence_urls: list[str] = Field(default_factory=list)
    reviewer: str = Field(default="supervisor", min_length=1, max_length=128)
    notes: str | None = Field(default=None, max_length=2000)
