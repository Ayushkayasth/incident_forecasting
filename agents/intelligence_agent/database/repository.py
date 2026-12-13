"""Repository layer for persisting and querying normalized threat intelligence."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal
from uuid import uuid4

from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from agents.intelligence_agent.database.models import (
    CollectionRunORM,
    ExtractedEntityORM,
    IntelligenceRecordORM,
    InvestigationORM,
    RawSnapshotORM,
    RecordVersionORM,
    SourceWatermarkORM,
)
from shared.schemas.intelligence import (
    CVECorrelationView,
    CollectionRunStatus,
    CollectionRunSummary,
    EntityType,
    EvidenceRef,
    ExtractedEntity,
    IntelligenceQueryFilters,
    IntelligenceType,
    InvestigationReport,
    InvestigationRequest,
    InvestigationStatus,
    NormalizedIntelligenceRecord,
    Provenance,
    RecordVerificationRequest,
    SourceTrustTier,
    SupervisorReviewRequest,
    ToolTraceStep,
    VerificationStatus,
    VulnerabilityMetrics,
)
from shared.time_utils import now_ist, to_ist, to_utc


def _as_ist(dt: datetime | None) -> datetime | None:
    return to_ist(dt)


def _as_utc(dt: datetime | None) -> datetime | None:
    return to_utc(dt)


class IntelligenceRepository:
    """Encapsulates all database reads and writes for Agent 1."""

    def __init__(self, session: Session) -> None:
        self.session = session

    def get_watermark(self, source_name: str) -> str | None:
        row = self.session.get(SourceWatermarkORM, source_name)
        return row.watermark if row else None

    def set_watermark(self, source_name: str, watermark: str) -> None:
        now = to_utc(now_ist())
        row = self.session.get(SourceWatermarkORM, source_name)
        if row is None:
            row = SourceWatermarkORM(source_name=source_name, watermark=watermark, updated_at=now)
            self.session.add(row)
        else:
            row.watermark = watermark
            row.updated_at = now
        self.session.flush()

    def start_collection_run(
        self, source_name: str, watermark_before: str | None = None
    ) -> CollectionRunSummary:
        run_id = str(uuid4())
        started_at = to_utc(now_ist())
        orm = CollectionRunORM(
            run_id=run_id,
            source_name=source_name,
            status=CollectionRunStatus.RUNNING.value,
            started_at=started_at,
            watermark_before=watermark_before,
        )
        self.session.add(orm)
        self.session.flush()
        return self._run_to_schema(orm)

    def finish_collection_run(
        self,
        run_id: str,
        *,
        status: CollectionRunStatus,
        records_fetched: int = 0,
        records_created: int = 0,
        records_updated: int = 0,
        records_unchanged: int = 0,
        records_failed: int = 0,
        watermark_after: str | None = None,
        error_message: str | None = None,
    ) -> CollectionRunSummary:
        orm = self.session.get(CollectionRunORM, run_id)
        if orm is None:
            raise ValueError(f"Unknown collection run: {run_id}")

        orm.status = status.value
        orm.completed_at = to_utc(now_ist())
        orm.records_fetched = records_fetched
        orm.records_created = records_created
        orm.records_updated = records_updated
        orm.records_unchanged = records_unchanged
        orm.records_failed = records_failed
        orm.watermark_after = watermark_after
        orm.error_message = error_message
        self.session.flush()
        return self._run_to_schema(orm)

    def list_collection_runs(
        self, source_name: str | None = None, limit: int = 25
    ) -> list[CollectionRunSummary]:
        stmt = select(CollectionRunORM).order_by(CollectionRunORM.started_at.desc()).limit(limit)
        if source_name:
            stmt = stmt.where(CollectionRunORM.source_name == source_name)
        rows = self.session.scalars(stmt).all()
        return [self._run_to_schema(row) for row in rows]

    def upsert_record(
        self,
        record: NormalizedIntelligenceRecord,
        raw_payload: dict[str, Any],
    ) -> Literal["created", "updated", "unchanged"]:
        """Persist a normalized record, preserving immutable raw snapshots and version history."""
        existing = self.session.scalar(
            select(IntelligenceRecordORM).where(
                IntelligenceRecordORM.source_name == record.source_name,
                IntelligenceRecordORM.source_id == record.source_id,
            )
        )

        if existing is not None and existing.content_hash == record.provenance.content_hash:
            return "unchanged"

        snapshot_id = str(uuid4())
        snapshot = RawSnapshotORM(
            snapshot_id=snapshot_id,
            source_name=record.source_name,
            source_id=record.source_id,
            content_hash=record.provenance.content_hash,
            raw_payload=raw_payload,
            collected_at=record.provenance.collected_at,
        )
        self.session.add(snapshot)
        self.session.flush()

        cve_id = record.vulnerability_metrics.cve_id if record.vulnerability_metrics else None
        if not cve_id:
            for ent in record.entities:
                if ent.entity_type == EntityType.CVE:
                    cve_id = ent.normalized_value
                    break

        metrics_dict = (
            record.vulnerability_metrics.model_dump(mode="json")
            if record.vulnerability_metrics
            else None
        )
        evidence_list = [ev.model_dump(mode="json") for ev in record.evidence]

        if existing is None:
            version = 1
            orm = IntelligenceRecordORM(
                record_id=record.record_id,
                source_name=record.source_name,
                source_url=record.source_url,
                source_id=record.source_id,
                source_trust_tier=record.provenance.source_trust_tier.value,
                intelligence_type=record.intelligence_type.value,
                cve_id=cve_id,
                title=record.title[:512],
                description=record.description,
                published_at=_as_utc(record.provenance.published_at),
                event_at=_as_utc(record.provenance.event_at),
                collected_at=_as_utc(record.provenance.collected_at) or to_utc(now_ist()),
                updated_at=_as_utc(record.provenance.updated_at),
                raw_snapshot_id=snapshot_id,
                content_hash=record.provenance.content_hash,
                is_untrusted_text=record.provenance.is_untrusted_text,
                vulnerability_metrics=metrics_dict,
                evidence=evidence_list,
                confidence=record.confidence,
                verification_status=record.verification_status.value,
                corroborating_sources=record.corroborating_sources,
                version=version,
            )
            self.session.add(orm)
            self.session.flush()
            self._replace_entities(orm, record.entities)
            outcome: Literal["created", "updated", "unchanged"] = "created"
        else:
            version = existing.version + 1
            existing.source_url = record.source_url
            existing.source_trust_tier = record.provenance.source_trust_tier.value
            existing.intelligence_type = record.intelligence_type.value
            existing.cve_id = cve_id
            existing.title = record.title[:512]
            existing.description = record.description
            existing.published_at = _as_utc(record.provenance.published_at)
            existing.event_at = _as_utc(record.provenance.event_at)
            existing.collected_at = (
                _as_utc(record.provenance.collected_at) or to_utc(now_ist())
            )
            existing.updated_at = _as_utc(record.provenance.updated_at)
            existing.raw_snapshot_id = snapshot_id
            existing.content_hash = record.provenance.content_hash
            existing.is_untrusted_text = record.provenance.is_untrusted_text
            existing.vulnerability_metrics = metrics_dict
            existing.evidence = evidence_list
            existing.confidence = max(existing.confidence, record.confidence)
            existing.verification_status = record.verification_status.value
            existing.version = version
            self._replace_entities(existing, record.entities)
            orm = existing
            outcome = "updated"

        self.session.flush()

        if cve_id:
            self._refresh_cve_corroboration(cve_id)

        normalized_snapshot = self._orm_to_schema(orm).model_dump(mode="json")
        version_row = RecordVersionORM(
            record_id=orm.record_id,
            version=version,
            content_hash=orm.content_hash,
            raw_snapshot_id=snapshot_id,
            observed_at=orm.collected_at,
            normalized_payload=normalized_snapshot,
        )
        self.session.add(version_row)
        self.session.flush()
        return outcome

    def _replace_entities(
        self, orm: IntelligenceRecordORM, entities: list[ExtractedEntity]
    ) -> None:
        orm.entities.clear()
        self.session.flush()
        seen: set[tuple[str, str]] = set()
        for ent in entities:
            key = (ent.entity_type.value, ent.normalized_value)
            if key in seen:
                continue
            seen.add(key)
            orm.entities.append(
                ExtractedEntityORM(
                    entity_type=ent.entity_type.value,
                    value=ent.value[:512],
                    normalized_value=ent.normalized_value[:512],
                    vendor=ent.vendor[:256] if ent.vendor else None,
                    product=ent.product[:256] if ent.product else None,
                    version=ent.version[:128] if ent.version else None,
                    confidence=ent.confidence,
                    extractor=ent.extractor,
                )
            )

    def _refresh_cve_corroboration(self, cve_id: str) -> None:
        """Update corroborating_sources and status across independent records referencing the same CVE."""
        rows = self.session.scalars(
            select(IntelligenceRecordORM).where(IntelligenceRecordORM.cve_id == cve_id)
        ).all()
        if not rows:
            return

        distinct_sources = sorted({row.source_name for row in rows})
        has_kev = any(
            row.source_name == "cisa_kev"
            or row.verification_status == VerificationStatus.CONFIRMED_EXPLOITED.value
            for row in rows
        )

        for row in rows:
            others = [src for src in distinct_sources if src != row.source_name]
            row.corroborating_sources = others
            if has_kev and row.source_name == "cisa_kev":
                row.verification_status = VerificationStatus.CONFIRMED_EXPLOITED.value
            elif has_kev and row.verification_status != VerificationStatus.CONFIRMED_EXPLOITED.value:
                row.verification_status = VerificationStatus.CORROBORATED.value
            elif len(distinct_sources) >= 2 and row.verification_status == VerificationStatus.UNVERIFIED.value:
                row.verification_status = VerificationStatus.CORROBORATED.value

    def get_record(self, record_id: str) -> NormalizedIntelligenceRecord | None:
        orm = self.session.get(IntelligenceRecordORM, record_id)
        return self._orm_to_schema(orm) if orm else None

    def get_record_history(self, record_id: str) -> list[dict[str, Any]]:
        rows = self.session.scalars(
            select(RecordVersionORM)
            .where(RecordVersionORM.record_id == record_id)
            .order_by(RecordVersionORM.version.asc())
        ).all()
        return [
            {
                "version": row.version,
                "content_hash": row.content_hash,
                "raw_snapshot_id": row.raw_snapshot_id,
                "observed_at": _as_ist(row.observed_at),
                "record": row.normalized_payload,
            }
            for row in rows
        ]

    def query_records(
        self, filters: IntelligenceQueryFilters
    ) -> tuple[list[NormalizedIntelligenceRecord], int]:
        stmt = select(IntelligenceRecordORM)
        count_stmt = select(func.count(IntelligenceRecordORM.record_id))

        conditions = []
        if filters.intelligence_type:
            conditions.append(
                IntelligenceRecordORM.intelligence_type == filters.intelligence_type.value
            )
        if filters.source_name:
            conditions.append(IntelligenceRecordORM.source_name == filters.source_name)
        if filters.cve_id:
            normalized_cve = filters.cve_id.strip().upper()
            cve_record_ids = select(ExtractedEntityORM.record_id).where(
                ExtractedEntityORM.entity_type == EntityType.CVE.value,
                ExtractedEntityORM.normalized_value == normalized_cve,
            )
            conditions.append(
                or_(
                    IntelligenceRecordORM.cve_id == normalized_cve,
                    IntelligenceRecordORM.record_id.in_(cve_record_ids),
                )
            )
        if filters.verification_status:
            conditions.append(
                IntelligenceRecordORM.verification_status == filters.verification_status.value
            )
        if filters.since:
            conditions.append(IntelligenceRecordORM.collected_at >= _as_utc(filters.since))
        if filters.until:
            conditions.append(IntelligenceRecordORM.collected_at <= _as_utc(filters.until))
        if filters.search:
            pattern = f"%{filters.search.strip()}%"
            conditions.append(
                or_(
                    IntelligenceRecordORM.title.ilike(pattern),
                    IntelligenceRecordORM.description.ilike(pattern),
                    IntelligenceRecordORM.cve_id.ilike(pattern),
                )
            )

        if conditions:
            stmt = stmt.where(*conditions)
            count_stmt = count_stmt.where(*conditions)

        total = int(self.session.scalar(count_stmt) or 0)
        rows = self.session.scalars(
            stmt.order_by(
                IntelligenceRecordORM.published_at.desc().nullslast(),
                IntelligenceRecordORM.collected_at.desc(),
            )
            .offset(filters.offset)
            .limit(filters.limit)
        ).all()
        return [self._orm_to_schema(row) for row in rows], total

    def get_cve_correlation(self, cve_id: str) -> CVECorrelationView | None:
        normalized_cve = cve_id.strip().upper()
        entity_record_ids = select(ExtractedEntityORM.record_id).where(
            ExtractedEntityORM.entity_type == EntityType.CVE.value,
            ExtractedEntityORM.normalized_value == normalized_cve,
        )
        rows = self.session.scalars(
            select(IntelligenceRecordORM)
            .where(
                or_(
                    IntelligenceRecordORM.cve_id == normalized_cve,
                    IntelligenceRecordORM.record_id.in_(entity_record_ids),
                )
            )
            .order_by(IntelligenceRecordORM.collected_at.desc())
        ).all()
        if not rows:
            return None

        records = [self._orm_to_schema(row) for row in rows]
        sources = sorted({r.source_name for r in records})

        is_kev = False
        kev_due_date = None
        kev_ransomware_use = None
        cvss_v3_score = None
        cvss_severity = None
        epss_score = None
        epss_percentile = None
        has_poc = False
        has_patch = False
        products: set[str] = set()
        actors: set[str] = set()
        malware: set[str] = set()

        for rec in records:
            vm = rec.vulnerability_metrics
            if vm:
                if vm.is_kev:
                    is_kev = True
                if vm.kev_due_date and not kev_due_date:
                    kev_due_date = vm.kev_due_date
                if vm.kev_ransomware_use and not kev_ransomware_use:
                    kev_ransomware_use = vm.kev_ransomware_use
                if vm.cvss_v3_score is not None and cvss_v3_score is None:
                    cvss_v3_score = vm.cvss_v3_score
                if vm.cvss_severity and not cvss_severity:
                    cvss_severity = vm.cvss_severity
                if vm.epss_score is not None and epss_score is None:
                    epss_score = vm.epss_score
                if vm.epss_percentile is not None and epss_percentile is None:
                    epss_percentile = vm.epss_percentile
                if vm.has_poc_reference:
                    has_poc = True
                if vm.has_patch_reference:
                    has_patch = True

            for ent in rec.entities:
                if ent.entity_type == EntityType.PRODUCT:
                    label = f"{ent.vendor}:{ent.product}" if ent.vendor and ent.product else ent.value
                    products.add(label)
                elif ent.entity_type == EntityType.THREAT_ACTOR:
                    actors.add(ent.value)
                elif ent.entity_type == EntityType.MALWARE:
                    malware.add(ent.value)

        return CVECorrelationView(
            cve_id=normalized_cve,
            sources=sources,
            independent_source_count=len(sources),
            is_kev=is_kev,
            kev_due_date=kev_due_date,
            kev_ransomware_use=kev_ransomware_use,
            cvss_v3_score=cvss_v3_score,
            cvss_severity=cvss_severity,
            epss_score=epss_score,
            epss_percentile=epss_percentile,
            has_poc_reference=has_poc,
            has_patch_reference=has_patch,
            affected_products=sorted(products),
            threat_actors=sorted(actors),
            malware_families=sorted(malware),
            records=records,
        )

    def list_known_cve_ids(self, limit: int = 1000) -> list[str]:
        stmt = (
            select(IntelligenceRecordORM.cve_id)
            .where(IntelligenceRecordORM.cve_id.is_not(None))
            .distinct()
            .limit(limit)
        )
        return [cve for cve in self.session.scalars(stmt).all() if cve]

    def list_priority_cves(self, limit: int = 5) -> list[str]:
        """Return newest high-priority CVEs ordered by publication/addition date (KEV first)."""
        if limit <= 0:
            return []
        kev_rows = self.session.scalars(
            select(IntelligenceRecordORM.cve_id)
            .where(
                IntelligenceRecordORM.source_name == "cisa_kev",
                IntelligenceRecordORM.cve_id.is_not(None),
            )
            .order_by(
                IntelligenceRecordORM.published_at.desc().nullslast(),
                IntelligenceRecordORM.collected_at.desc(),
            )
            .limit(limit * 3)
        ).all()
        seen: list[str] = []
        for cve in kev_rows:
            if cve and cve not in seen:
                seen.append(cve)
            if len(seen) >= limit:
                return seen

        other_rows = self.session.scalars(
            select(IntelligenceRecordORM.cve_id)
            .where(IntelligenceRecordORM.cve_id.is_not(None))
            .order_by(
                IntelligenceRecordORM.published_at.desc().nullslast(),
                IntelligenceRecordORM.collected_at.desc(),
            )
            .limit(limit * 3)
        ).all()
        for cve in other_rows:
            if cve and cve not in seen:
                seen.append(cve)
            if len(seen) >= limit:
                break
        return seen

    def get_daily_auto_investigation_usage(self) -> tuple[int, int]:
        """Return (count_today, total_tokens_today) for background auto_watcher runs (IST day)."""
        day_start_ist = now_ist().replace(hour=0, minute=0, second=0, microsecond=0)
        day_start = to_utc(day_start_ist)
        row = self.session.execute(
            select(
                func.count(InvestigationORM.investigation_id),
                func.coalesce(func.sum(InvestigationORM.total_tokens), 0),
            ).where(
                InvestigationORM.requester == "auto_watcher",
                InvestigationORM.created_at >= day_start,
            )
        ).one()
        return int(row[0] or 0), int(row[1] or 0)

    def find_next_auto_investigation_candidate(
        self, max_steps: int = 3, max_tool_calls: int = 4
    ) -> InvestigationRequest | None:
        """Select one high-signal, not-yet-investigated OSINT or KEV item."""
        investigated_records = set(
            self.session.scalars(
                select(InvestigationORM.record_id).where(InvestigationORM.record_id.is_not(None))
            ).all()
        )
        investigated_cves = set(
            self.session.scalars(
                select(InvestigationORM.cve_id).where(InvestigationORM.cve_id.is_not(None))
            ).all()
        )

        # Priority 1: Unverified dynamic/RSS OSINT items mentioning exploits, PoCs, or CVEs
        osint_rows = self.session.scalars(
            select(IntelligenceRecordORM)
            .where(
                IntelligenceRecordORM.source_name.in_(["dynamic_osint", "rss_osint"]),
                IntelligenceRecordORM.verification_status == VerificationStatus.UNVERIFIED.value,
            )
            .order_by(IntelligenceRecordORM.collected_at.desc())
            .limit(30)
        ).all()
        keywords = ("exploit", "poc", "zero-day", "0-day", "ransomware", "rce", "cve-")
        for row in osint_rows:
            if row.record_id in investigated_records:
                continue
            blob = f"{row.title} {row.description}".lower()
            if any(k in blob for k in keywords):
                return InvestigationRequest(
                    goal=(
                        f"Verify this emerging OSINT signal ({row.source_name}): '{row.title}'. "
                        "Check local NVD/KEV/EPSS records and inspect cited evidence if needed to "
                        "determine whether it is corroborated, disputed, or unverified."
                    ),
                    record_id=row.record_id,
                    cve_id=row.cve_id,
                    requester="auto_watcher",
                    max_steps=max_steps,
                    max_tool_calls=max_tool_calls,
                    allow_web_fetch=True,
                    allow_refresh=False,
                )

        # Priority 2: Newly ingested CISA KEV CVE not yet investigated
        kev_rows = self.session.scalars(
            select(IntelligenceRecordORM)
            .where(
                IntelligenceRecordORM.source_name == "cisa_kev",
                IntelligenceRecordORM.cve_id.is_not(None),
            )
            .order_by(IntelligenceRecordORM.collected_at.desc())
            .limit(20)
        ).all()
        for row in kev_rows:
            if row.record_id in investigated_records or (row.cve_id and row.cve_id in investigated_cves):
                continue
            return InvestigationRequest(
                goal=(
                    f"Correlate newly tracked CISA KEV vulnerability {row.cve_id} ({row.title}) "
                    "with NVD/EPSS/OTX and check for PoCs or exploitation preconditions."
                ),
                record_id=row.record_id,
                cve_id=row.cve_id,
                requester="auto_watcher",
                max_steps=max_steps,
                max_tool_calls=max_tool_calls,
                allow_web_fetch=True,
                allow_refresh=False,
            )

        return None

    def get_stats(self) -> dict[str, Any]:
        total_records = int(
            self.session.scalar(select(func.count(IntelligenceRecordORM.record_id))) or 0
        )
        total_snapshots = int(
            self.session.scalar(select(func.count(RawSnapshotORM.snapshot_id))) or 0
        )
        by_source = dict(
            self.session.execute(
                select(IntelligenceRecordORM.source_name, func.count(IntelligenceRecordORM.record_id))
                .group_by(IntelligenceRecordORM.source_name)
            ).all()
        )
        by_type = dict(
            self.session.execute(
                select(
                    IntelligenceRecordORM.intelligence_type,
                    func.count(IntelligenceRecordORM.record_id),
                ).group_by(IntelligenceRecordORM.intelligence_type)
            ).all()
        )
        by_status = dict(
            self.session.execute(
                select(
                    IntelligenceRecordORM.verification_status,
                    func.count(IntelligenceRecordORM.record_id),
                ).group_by(IntelligenceRecordORM.verification_status)
            ).all()
        )
        return {
            "total_records": total_records,
            "total_raw_snapshots": total_snapshots,
            "records_by_source": by_source,
            "records_by_type": by_type,
            "records_by_verification_status": by_status,
        }

    def _orm_to_schema(self, orm: IntelligenceRecordORM) -> NormalizedIntelligenceRecord:
        metrics = (
            VulnerabilityMetrics.model_validate(orm.vulnerability_metrics)
            if orm.vulnerability_metrics
            else None
        )
        evidence = [EvidenceRef.model_validate(item) for item in (orm.evidence or [])]
        entities = [
            ExtractedEntity(
                entity_type=EntityType(ent.entity_type),
                value=ent.value,
                normalized_value=ent.normalized_value,
                vendor=ent.vendor,
                product=ent.product,
                version=ent.version,
                confidence=ent.confidence,
                extractor=ent.extractor,
            )
            for ent in orm.entities
        ]
        return NormalizedIntelligenceRecord(
            record_id=orm.record_id,
            source_name=orm.source_name,
            source_url=orm.source_url,
            source_id=orm.source_id,
            intelligence_type=IntelligenceType(orm.intelligence_type),
            title=orm.title,
            description=orm.description,
            entities=entities,
            vulnerability_metrics=metrics,
            provenance=Provenance(
                source_name=orm.source_name,
                source_url=orm.source_url,
                source_id=orm.source_id,
                source_trust_tier=SourceTrustTier(orm.source_trust_tier),
                published_at=_as_ist(orm.published_at),
                event_at=_as_ist(orm.event_at),
                collected_at=_as_ist(orm.collected_at) or now_ist(),
                updated_at=_as_ist(orm.updated_at),
                raw_snapshot_id=orm.raw_snapshot_id,
                content_hash=orm.content_hash,
                is_untrusted_text=orm.is_untrusted_text,
            ),
            evidence=evidence,
            confidence=orm.confidence,
            verification_status=VerificationStatus(orm.verification_status),
            corroborating_sources=list(orm.corroborating_sources or []),
            version=orm.version,
        )

    @staticmethod
    def _run_to_schema(orm: CollectionRunORM) -> CollectionRunSummary:
        return CollectionRunSummary(
            run_id=orm.run_id,
            source_name=orm.source_name,
            status=CollectionRunStatus(orm.status),
            started_at=_as_ist(orm.started_at) or now_ist(),
            completed_at=_as_ist(orm.completed_at),
            records_fetched=orm.records_fetched,
            records_created=orm.records_created,
            records_updated=orm.records_updated,
            records_unchanged=orm.records_unchanged,
            records_failed=orm.records_failed,
            watermark_before=orm.watermark_before,
            watermark_after=orm.watermark_after,
            error_message=orm.error_message,
        )

    def save_investigation(self, report: InvestigationReport) -> InvestigationReport:
        """Persist an InvestigationReport produced by the Investigation Agent."""
        orm = InvestigationORM(
            investigation_id=report.investigation_id,
            goal=report.goal,
            requester=report.requester,
            record_id=report.record_id,
            cve_id=report.cve_id,
            status=report.status.value,
            summary=report.summary,
            findings=report.findings,
            recommended_verification_status=report.recommended_verification_status.value,
            recommended_confidence=report.recommended_confidence,
            extracted_entities=[e.model_dump(mode="json") for e in report.extracted_entities],
            evidence_urls=report.evidence_urls,
            requires_human_approval=report.requires_human_approval,
            supervisor_notes=report.supervisor_notes,
            reviewed_by=report.reviewed_by,
            reviewed_at=_as_utc(report.reviewed_at),
            steps_taken=[s.model_dump(mode="json") for s in report.steps_taken],
            model_used=report.model_used,
            total_tokens=report.total_tokens,
            created_at=_as_utc(report.created_at) or to_utc(now_ist()),
            completed_at=_as_utc(report.completed_at),
        )
        self.session.add(orm)
        self.session.flush()
        return self._investigation_to_schema(orm)

    def get_investigation(self, investigation_id: str) -> InvestigationReport | None:
        orm = self.session.get(InvestigationORM, investigation_id)
        return self._investigation_to_schema(orm) if orm else None

    def list_investigations(
        self, status: InvestigationStatus | None = None, limit: int = 25
    ) -> list[InvestigationReport]:
        stmt = select(InvestigationORM).order_by(InvestigationORM.created_at.desc()).limit(limit)
        if status is not None:
            stmt = stmt.where(InvestigationORM.status == status.value)
        rows = self.session.scalars(stmt).all()
        return [self._investigation_to_schema(row) for row in rows]

    def _apply_verification_to_record(
        self,
        rec_orm: IntelligenceRecordORM,
        *,
        verification_status: str,
        confidence: float,
        cve_id: str | None = None,
        agent_evidence_urls: list[str] | None = None,
        supervisor_evidence_urls: list[str] | None = None,
        supervisor_name: str = "supervisor",
        extracted_entities: list[dict[str, Any]] | None = None,
        now: datetime,
    ) -> None:
        """Apply verified status, trust score, and proof links to a record with version history."""
        rec_orm.verification_status = verification_status
        rec_orm.confidence = max(0.0, min(1.0, float(confidence)))
        if cve_id and not rec_orm.cve_id:
            rec_orm.cve_id = cve_id

        existing_urls = {
            ev.get("url") for ev in (rec_orm.evidence or []) if isinstance(ev, dict)
        }
        updated_evidence = list(rec_orm.evidence or [])

        for url in supervisor_evidence_urls or []:
            clean_u = url.strip()
            if clean_u.startswith(("http://", "https://")) and clean_u not in existing_urls:
                existing_urls.add(clean_u)
                updated_evidence.append(
                    EvidenceRef(
                        url=clean_u,
                        ref_type="supervisor_verified_evidence",
                        source_label=f"supervisor:{supervisor_name}",
                    ).model_dump(mode="json")
                )

        for url in agent_evidence_urls or []:
            clean_u = url.strip()
            if clean_u.startswith(("http://", "https://")) and clean_u not in existing_urls:
                existing_urls.add(clean_u)
                updated_evidence.append(
                    EvidenceRef(
                        url=clean_u,
                        ref_type="agent_verified_evidence",
                        source_label="investigation_agent",
                    ).model_dump(mode="json")
                )

        rec_orm.evidence = updated_evidence

        if extracted_entities:
            merged_entities = self._orm_to_schema(rec_orm).entities + [
                ExtractedEntity.model_validate(e) for e in extracted_entities
            ]
            self._replace_entities(rec_orm, merged_entities)

        rec_orm.version += 1
        rec_orm.updated_at = now
        self.session.flush()
        if rec_orm.cve_id:
            self._refresh_cve_corroboration(rec_orm.cve_id)

        self.session.add(
            RecordVersionORM(
                record_id=rec_orm.record_id,
                version=rec_orm.version,
                content_hash=rec_orm.content_hash,
                raw_snapshot_id=rec_orm.raw_snapshot_id,
                observed_at=now,
                normalized_payload=self._orm_to_schema(rec_orm).model_dump(mode="json"),
            )
        )

    def review_investigation(
        self, investigation_id: str, review: SupervisorReviewRequest
    ) -> InvestigationReport | None:
        """Record supervisor approval or rejection and optionally apply updates to linked record."""
        orm = self.session.get(InvestigationORM, investigation_id)
        if orm is None:
            return None

        now = to_utc(now_ist())
        orm.status = (
            InvestigationStatus.APPROVED.value
            if review.decision == "approve"
            else InvestigationStatus.REJECTED.value
        )
        orm.reviewed_by = review.reviewer
        orm.reviewed_at = now
        orm.supervisor_notes = review.notes
        orm.requires_human_approval = False

        valid_sup_urls = [
            u.strip()
            for u in review.evidence_urls
            if u and u.strip().startswith(("http://", "https://"))
        ]
        if valid_sup_urls:
            merged_urls = list(orm.evidence_urls or [])
            for u in valid_sup_urls:
                if u not in merged_urls:
                    merged_urls.append(u)
            orm.evidence_urls = merged_urls

        if review.override_verification_status is not None:
            orm.recommended_verification_status = review.override_verification_status.value
        if review.override_confidence is not None:
            orm.recommended_confidence = review.override_confidence

        if review.decision == "approve" and review.apply_to_record and orm.record_id:
            rec_orm = self.session.get(IntelligenceRecordORM, orm.record_id)
            if rec_orm is not None:
                target_conf = (
                    review.override_confidence
                    if review.override_confidence is not None
                    else max(rec_orm.confidence, orm.recommended_confidence)
                )
                self._apply_verification_to_record(
                    rec_orm,
                    verification_status=orm.recommended_verification_status,
                    confidence=target_conf,
                    cve_id=orm.cve_id,
                    agent_evidence_urls=list(orm.evidence_urls or []),
                    supervisor_evidence_urls=valid_sup_urls,
                    supervisor_name=review.reviewer,
                    extracted_entities=list(orm.extracted_entities or []),
                    now=now,
                )

        self.session.flush()
        return self._investigation_to_schema(orm)

    def verify_record(
        self, record_id: str, req: RecordVerificationRequest
    ) -> NormalizedIntelligenceRecord | None:
        """Directly attach supervisor proof links and trust score to any intelligence record."""
        rec_orm = self.session.get(IntelligenceRecordORM, record_id)
        if rec_orm is None:
            return None

        now = to_utc(now_ist())
        self._apply_verification_to_record(
            rec_orm,
            verification_status=req.verification_status.value,
            confidence=req.confidence,
            supervisor_evidence_urls=req.evidence_urls,
            supervisor_name=req.reviewer,
            now=now,
        )
        self.session.flush()
        return self._orm_to_schema(rec_orm)

    @staticmethod
    def _investigation_to_schema(orm: InvestigationORM) -> InvestigationReport:
        return InvestigationReport(
            investigation_id=orm.investigation_id,
            goal=orm.goal,
            requester=orm.requester,
            record_id=orm.record_id,
            cve_id=orm.cve_id,
            status=InvestigationStatus(orm.status),
            summary=orm.summary,
            findings=list(orm.findings or []),
            recommended_verification_status=VerificationStatus(
                orm.recommended_verification_status
            ),
            recommended_confidence=orm.recommended_confidence,
            extracted_entities=[
                ExtractedEntity.model_validate(e) for e in (orm.extracted_entities or [])
            ],
            evidence_urls=list(orm.evidence_urls or []),
            requires_human_approval=orm.requires_human_approval,
            supervisor_notes=orm.supervisor_notes,
            reviewed_by=orm.reviewed_by,
            reviewed_at=_as_ist(orm.reviewed_at),
            steps_taken=[ToolTraceStep.model_validate(s) for s in (orm.steps_taken or [])],
            model_used=orm.model_used,
            total_tokens=orm.total_tokens,
            created_at=_as_ist(orm.created_at) or now_ist(),
            completed_at=_as_ist(orm.completed_at),
        )
