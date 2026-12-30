"""Repository layer for persisting and querying normalized threat intelligence."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal
from uuid import uuid4

from sqlalchemy import delete, func, insert, or_, select, tuple_, update
from sqlalchemy.orm import Session, noload
from sqlalchemy.orm.attributes import set_committed_value

from agents.intelligence_agent.database.models import (
    CollectionRunORM,
    EPSSHistoryORM,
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

    def get_existing_hashes(
        self, source_name: str, source_ids: list[str]
    ) -> dict[str, str]:
        """Return {source_id: content_hash} for existing records from one source."""
        if not source_ids:
            return {}
        result: dict[str, str] = {}
        chunk_size = 500
        for idx in range(0, len(source_ids), chunk_size):
            chunk = source_ids[idx : idx + chunk_size]
            rows = self.session.execute(
                select(IntelligenceRecordORM.source_id, IntelligenceRecordORM.content_hash).where(
                    IntelligenceRecordORM.source_name == source_name,
                    IntelligenceRecordORM.source_id.in_(chunk),
                )
            ).all()
            for source_id, content_hash in rows:
                result[source_id] = content_hash
        return result

    @staticmethod
    def _extract_cve_id(record: NormalizedIntelligenceRecord) -> str | None:
        cve_id = record.vulnerability_metrics.cve_id if record.vulnerability_metrics else None
        if cve_id:
            return cve_id
        for ent in record.entities:
            if ent.entity_type == EntityType.CVE:
                return ent.normalized_value
        return None

    @staticmethod
    def _build_entity_orms(entities: list[ExtractedEntity]) -> list[ExtractedEntityORM]:
        seen: set[tuple[str, str]] = set()
        built: list[ExtractedEntityORM] = []
        for ent in entities:
            key = (ent.entity_type.value, ent.normalized_value)
            if key in seen:
                continue
            seen.add(key)
            built.append(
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
        return built

    @staticmethod
    def _dedupe_entity_schemas(entities: list[ExtractedEntity]) -> list[ExtractedEntity]:
        seen: set[tuple[str, str]] = set()
        deduped: list[ExtractedEntity] = []
        for ent in entities:
            key = (ent.entity_type.value, ent.normalized_value)
            if key in seen:
                continue
            seen.add(key)
            deduped.append(
                ent.model_copy(
                    update={
                        "value": ent.value[:512],
                        "normalized_value": ent.normalized_value[:512],
                        "vendor": ent.vendor[:256] if ent.vendor else None,
                        "product": ent.product[:256] if ent.product else None,
                        "version": ent.version[:128] if ent.version else None,
                    }
                )
            )
        return deduped

    def _exec_insert_chunks(
        self, model: Any, rows: list[dict[str, Any]], chunk_size: int = 40
    ) -> None:
        for idx in range(0, len(rows), chunk_size):
            self.session.execute(insert(model).values(rows[idx : idx + chunk_size]))

    def _replace_entities(
        self, orm: IntelligenceRecordORM, entities: list[ExtractedEntity]
    ) -> None:
        orm.entities.clear()
        self.session.flush()
        orm.entities = self._build_entity_orms(entities)

    def _prepare_upsert_orms(
        self,
        record: NormalizedIntelligenceRecord,
        existing: IntelligenceRecordORM | None,
        snapshot_id: str,
    ) -> tuple[
        IntelligenceRecordORM,
        list[ExtractedEntityORM],
        str | None,
        Literal["created", "updated"],
    ]:
        cve_id = self._extract_cve_id(record)
        metrics_dict = (
            record.vulnerability_metrics.model_dump(mode="json")
            if record.vulnerability_metrics
            else None
        )
        evidence_list = [ev.model_dump(mode="json") for ev in record.evidence]
        entity_orms = self._build_entity_orms(record.entities)

        if existing is None:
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
                version=1,
            )
            outcome: Literal["created", "updated"] = "created"
        else:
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
            existing.version = existing.version + 1
            orm = existing
            outcome = "updated"

        return orm, entity_orms, cve_id, outcome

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

        snapshot = RawSnapshotORM(
            snapshot_id=str(uuid4()),
            source_name=record.source_name,
            source_id=record.source_id,
            content_hash=record.provenance.content_hash,
            raw_payload=raw_payload,
            collected_at=record.provenance.collected_at,
        )
        self.session.add(snapshot)
        self.session.flush()

        orm, entity_orms, cve_id, outcome = self._prepare_upsert_orms(
            record, existing, snapshot.snapshot_id
        )

        if existing is None:
            orm.entities = entity_orms
            self.session.add(orm)
        else:
            self._replace_entities(existing, record.entities)

        self.session.flush()

        if cve_id:
            self._refresh_cve_corroboration(cve_id)

        normalized_snapshot = self._orm_to_schema(orm).model_dump(mode="json")
        version_row = RecordVersionORM(
            record_id=orm.record_id,
            version=orm.version,
            content_hash=orm.content_hash,
            raw_snapshot_id=snapshot.snapshot_id,
            observed_at=orm.collected_at,
            normalized_payload=normalized_snapshot,
        )
        self.session.add(version_row)
        self.session.flush()
        return outcome

    def upsert_records_batch(
        self,
        items: list[tuple[NormalizedIntelligenceRecord, dict[str, Any]]],
    ) -> list[Literal["created", "updated", "unchanged"]]:
        """Batch-persist normalized records in minimal database roundtrips."""
        if not items:
            return []

        keys = list({(rec.source_name, rec.source_id) for rec, _ in items})
        existing_rows = self.session.scalars(
            select(IntelligenceRecordORM)
            .where(
                tuple_(
                    IntelligenceRecordORM.source_name,
                    IntelligenceRecordORM.source_id,
                ).in_(keys)
            )
            .options(noload(IntelligenceRecordORM.entities))
        ).all()
        existing_map: dict[tuple[str, str], IntelligenceRecordORM] = {
            (row.source_name, row.source_id): row for row in existing_rows
        }

        outcomes: list[Literal["created", "updated", "unchanged"]] = ["unchanged"] * len(items)
        pending: list[tuple[int, NormalizedIntelligenceRecord, IntelligenceRecordORM | None, RawSnapshotORM]] = []

        for idx, (record, raw_payload) in enumerate(items):
            key = (record.source_name, record.source_id)
            existing = existing_map.get(key)
            if existing is not None and existing.content_hash == record.provenance.content_hash:
                continue
            snapshot = RawSnapshotORM(
                snapshot_id=str(uuid4()),
                source_name=record.source_name,
                source_id=record.source_id,
                content_hash=record.provenance.content_hash,
                raw_payload=raw_payload,
                collected_at=record.provenance.collected_at,
            )
            pending.append((idx, record, existing, snapshot))

        if not pending:
            return outcomes

        # Insert all parent raw_snapshots first via multi-row INSERT so FKs resolve in 1 roundtrip.
        snapshot_rows = [
            {
                "snapshot_id": snap.snapshot_id,
                "source_name": snap.source_name,
                "source_id": snap.source_id,
                "content_hash": snap.content_hash,
                "raw_payload": snap.raw_payload,
                "collected_at": _as_utc(snap.collected_at) or to_utc(now_ist()),
            }
            for _, _, _, snap in pending
        ]
        self._exec_insert_chunks(RawSnapshotORM, snapshot_rows, chunk_size=100)

        new_record_rows: list[dict[str, Any]] = []
        new_entity_rows: list[dict[str, Any]] = []
        new_meta: dict[str, tuple[NormalizedIntelligenceRecord, str, datetime, list[ExtractedEntity]]] = {}
        updated_pending: list[tuple[IntelligenceRecordORM, list[ExtractedEntityORM], str]] = []
        touched_cves: set[str] = set()
        seen_new_keys: set[tuple[str, str]] = set()

        for idx, record, existing, snapshot in pending:
            key = (record.source_name, record.source_id)
            if existing is None and key not in seen_new_keys:
                seen_new_keys.add(key)
                cve_id = self._extract_cve_id(record)
                collected_utc = _as_utc(record.provenance.collected_at) or to_utc(now_ist())
                metrics_dict = (
                    record.vulnerability_metrics.model_dump(mode="json")
                    if record.vulnerability_metrics
                    else None
                )
                evidence_list = [ev.model_dump(mode="json") for ev in record.evidence]
                deduped_entities = self._dedupe_entity_schemas(record.entities)

                new_record_rows.append(
                    {
                        "record_id": record.record_id,
                        "source_name": record.source_name,
                        "source_url": record.source_url,
                        "source_id": record.source_id,
                        "source_trust_tier": record.provenance.source_trust_tier.value,
                        "intelligence_type": record.intelligence_type.value,
                        "cve_id": cve_id,
                        "title": record.title[:512],
                        "description": record.description,
                        "published_at": _as_utc(record.provenance.published_at),
                        "event_at": _as_utc(record.provenance.event_at),
                        "collected_at": collected_utc,
                        "updated_at": _as_utc(record.provenance.updated_at),
                        "raw_snapshot_id": snapshot.snapshot_id,
                        "content_hash": record.provenance.content_hash,
                        "is_untrusted_text": record.provenance.is_untrusted_text,
                        "vulnerability_metrics": metrics_dict,
                        "evidence": evidence_list,
                        "confidence": record.confidence,
                        "verification_status": record.verification_status.value,
                        "corroborating_sources": list(record.corroborating_sources),
                        "version": 1,
                    }
                )
                for ent in deduped_entities:
                    new_entity_rows.append(
                        {
                            "record_id": record.record_id,
                            "entity_type": ent.entity_type.value,
                            "value": ent.value,
                            "normalized_value": ent.normalized_value,
                            "vendor": ent.vendor,
                            "product": ent.product,
                            "version": ent.version,
                            "confidence": ent.confidence,
                            "extractor": ent.extractor,
                        }
                    )
                new_meta[record.record_id] = (
                    record,
                    snapshot.snapshot_id,
                    collected_utc,
                    deduped_entities,
                )
                if cve_id:
                    touched_cves.add(cve_id)
                outcomes[idx] = "created"
            else:
                if existing is None:
                    existing = self.session.scalar(
                        select(IntelligenceRecordORM).where(
                            IntelligenceRecordORM.source_name == record.source_name,
                            IntelligenceRecordORM.source_id == record.source_id,
                        )
                    )
                orm, entity_orms, cve_id, outcome = self._prepare_upsert_orms(
                    record, existing, snapshot.snapshot_id
                )
                if existing is None:
                    orm.entities = entity_orms
                    self.session.add(orm)
                    updated_pending.append((orm, [], snapshot.snapshot_id))
                else:
                    updated_pending.append((existing, entity_orms, snapshot.snapshot_id))
                if cve_id:
                    touched_cves.add(cve_id)
                outcomes[idx] = outcome

        if new_record_rows:
            self._exec_insert_chunks(IntelligenceRecordORM, new_record_rows, chunk_size=40)
        if new_entity_rows:
            self._exec_insert_chunks(ExtractedEntityORM, new_entity_rows, chunk_size=100)

        if updated_pending:
            newly_added_orms = {
                existing_orm
                for existing_orm, _, _ in updated_pending
                if existing_orm in self.session.new
            }
            existing_updated_ids = [
                existing_orm.record_id
                for existing_orm, _, _ in updated_pending
                if existing_orm not in newly_added_orms
            ]
            if existing_updated_ids:
                for idx in range(0, len(existing_updated_ids), 500):
                    self.session.execute(
                        delete(ExtractedEntityORM).where(
                            ExtractedEntityORM.record_id.in_(
                                existing_updated_ids[idx : idx + 500]
                            )
                        )
                    )
            self.session.flush()

            updated_entity_rows: list[dict[str, Any]] = []
            for existing_orm, entity_orms, _ in updated_pending:
                if existing_orm in newly_added_orms:
                    continue
                for ent_orm in entity_orms:
                    updated_entity_rows.append(
                        {
                            "record_id": existing_orm.record_id,
                            "entity_type": ent_orm.entity_type,
                            "value": ent_orm.value,
                            "normalized_value": ent_orm.normalized_value,
                            "vendor": ent_orm.vendor,
                            "product": ent_orm.product,
                            "version": ent_orm.version,
                            "confidence": ent_orm.confidence,
                            "extractor": ent_orm.extractor,
                        }
                    )
            if updated_entity_rows:
                self._exec_insert_chunks(ExtractedEntityORM, updated_entity_rows, chunk_size=100)
            for existing_orm, entity_orms, _ in updated_pending:
                if existing_orm not in newly_added_orms:
                    set_committed_value(existing_orm, "entities", entity_orms)

        corroborated_by_id: dict[str, IntelligenceRecordORM] = {}
        if touched_cves:
            corroborated_by_id = self._refresh_cve_corroboration_bulk(touched_cves)

        version_rows: list[dict[str, Any]] = []
        for record_id, (record, snapshot_id, collected_utc, deduped_entities) in new_meta.items():
            corr_orm = corroborated_by_id.get(record_id)
            verification_status = (
                VerificationStatus(corr_orm.verification_status)
                if corr_orm is not None
                else record.verification_status
            )
            corroborating_sources = (
                list(corr_orm.corroborating_sources or [])
                if corr_orm is not None
                else list(record.corroborating_sources)
            )
            snapshot_schema = record.model_copy(
                update={
                    "title": record.title[:512],
                    "entities": deduped_entities,
                    "provenance": record.provenance.model_copy(
                        update={
                            "raw_snapshot_id": snapshot_id,
                            "collected_at": _as_ist(collected_utc) or now_ist(),
                        }
                    ),
                    "verification_status": verification_status,
                    "corroborating_sources": corroborating_sources,
                    "version": 1,
                }
            )
            version_rows.append(
                {
                    "record_id": record_id,
                    "version": 1,
                    "content_hash": record.provenance.content_hash,
                    "raw_snapshot_id": snapshot_id,
                    "observed_at": collected_utc,
                    "normalized_payload": snapshot_schema.model_dump(mode="json"),
                }
            )

        for orm, _, snapshot_id in updated_pending:
            version_rows.append(
                {
                    "record_id": orm.record_id,
                    "version": orm.version,
                    "content_hash": orm.content_hash,
                    "raw_snapshot_id": snapshot_id,
                    "observed_at": _as_utc(orm.collected_at) or to_utc(now_ist()),
                    "normalized_payload": self._orm_to_schema(orm).model_dump(mode="json"),
                }
            )

        if version_rows:
            self._exec_insert_chunks(RecordVersionORM, version_rows, chunk_size=100)
        return outcomes

    @staticmethod
    def _compute_corroboration_updates(
        rows: list[IntelligenceRecordORM],
    ) -> list[tuple[IntelligenceRecordORM, list[str], str]]:
        if not rows:
            return []

        distinct_sources = sorted({row.source_name for row in rows})
        has_kev = any(
            row.source_name == "cisa_kev"
            or row.verification_status == VerificationStatus.CONFIRMED_EXPLOITED.value
            for row in rows
        )

        changes: list[tuple[IntelligenceRecordORM, list[str], str]] = []
        for row in rows:
            others = [src for src in distinct_sources if src != row.source_name]
            new_status = row.verification_status
            if has_kev and row.source_name == "cisa_kev":
                new_status = VerificationStatus.CONFIRMED_EXPLOITED.value
            elif has_kev and row.verification_status != VerificationStatus.CONFIRMED_EXPLOITED.value:
                new_status = VerificationStatus.CORROBORATED.value
            elif (
                len(distinct_sources) >= 2
                and row.verification_status == VerificationStatus.UNVERIFIED.value
            ):
                new_status = VerificationStatus.CORROBORATED.value

            if list(row.corroborating_sources or []) != others or row.verification_status != new_status:
                changes.append((row, others, new_status))
        return changes

    @classmethod
    def _apply_cve_corroboration(cls, rows: list[IntelligenceRecordORM]) -> None:
        for row, others, new_status in cls._compute_corroboration_updates(rows):
            row.corroborating_sources = others
            row.verification_status = new_status

    def _refresh_cve_corroboration(self, cve_id: str) -> None:
        """Update corroborating_sources and status across independent records referencing the same CVE."""
        rows = self.session.scalars(
            select(IntelligenceRecordORM)
            .where(IntelligenceRecordORM.cve_id == cve_id)
            .options(noload(IntelligenceRecordORM.entities))
        ).all()
        self._apply_cve_corroboration(list(rows))

    def _refresh_cve_corroboration_bulk(
        self, cve_ids: set[str]
    ) -> dict[str, IntelligenceRecordORM]:
        """Update corroborating_sources and status across all touched CVEs in grouped SQL UPDATEs."""
        if not cve_ids:
            return {}
        cve_list = list(cve_ids)
        rows: list[IntelligenceRecordORM] = []
        for idx in range(0, len(cve_list), 500):
            rows.extend(
                self.session.scalars(
                    select(IntelligenceRecordORM)
                    .where(IntelligenceRecordORM.cve_id.in_(cve_list[idx : idx + 500]))
                    .options(noload(IntelligenceRecordORM.entities))
                ).all()
            )
        grouped: dict[str, list[IntelligenceRecordORM]] = {}
        by_id: dict[str, IntelligenceRecordORM] = {}
        for row in rows:
            by_id[row.record_id] = row
            if row.cve_id:
                grouped.setdefault(row.cve_id, []).append(row)

        buckets: dict[tuple[tuple[str, ...], str], list[IntelligenceRecordORM]] = {}
        for group_rows in grouped.values():
            for row, others, new_status in self._compute_corroboration_updates(group_rows):
                buckets.setdefault((tuple(others), new_status), []).append(row)

        for (others_tuple, new_status), target_rows in buckets.items():
            others_list = list(others_tuple)
            target_ids = [r.record_id for r in target_rows]
            for idx in range(0, len(target_ids), 500):
                self.session.execute(
                    update(IntelligenceRecordORM)
                    .where(IntelligenceRecordORM.record_id.in_(target_ids[idx : idx + 500]))
                    .values(
                        corroborating_sources=others_list,
                        verification_status=new_status,
                    )
                )
            for row in target_rows:
                set_committed_value(row, "corroborating_sources", list(others_list))
                set_committed_value(row, "verification_status", new_status)

        return by_id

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

    @staticmethod
    def _build_record_conditions(filters: IntelligenceQueryFilters) -> list[Any]:
        conditions: list[Any] = []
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
        return conditions

    def query_records(
        self, filters: IntelligenceQueryFilters
    ) -> tuple[list[NormalizedIntelligenceRecord], int]:
        stmt = select(IntelligenceRecordORM)
        count_stmt = select(func.count(IntelligenceRecordORM.record_id))

        conditions = self._build_record_conditions(filters)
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

    def iter_records_for_export(
        self,
        filters: IntelligenceQueryFilters,
        *,
        max_rows: int = 25000,
        chunk_size: int = 500,
    ):
        """Yield matching records in chunks beyond the API pagination cap for CSV export."""
        conditions = self._build_record_conditions(filters)
        base_stmt = select(IntelligenceRecordORM)
        if conditions:
            base_stmt = base_stmt.where(*conditions)
        base_stmt = base_stmt.order_by(
            IntelligenceRecordORM.published_at.desc().nullslast(),
            IntelligenceRecordORM.collected_at.desc(),
            IntelligenceRecordORM.record_id.asc(),
        )

        offset = 0
        while offset < max_rows:
            batch_limit = min(chunk_size, max_rows - offset)
            rows = self.session.scalars(base_stmt.offset(offset).limit(batch_limit)).all()
            if not rows:
                break
            for row in rows:
                yield self._orm_to_schema(row)
            if len(rows) < batch_limit:
                break
            offset += len(rows)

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

    def upsert_epss_history_batch(self, rows: list[dict[str, Any]]) -> int:
        """Persist compact daily (cve_id, score_date, epss_score, epss_percentile) snapshots for Agent 3."""
        if not rows:
            return 0
        deduped: dict[tuple[str, str], dict[str, Any]] = {}
        for r in rows:
            cve = str(r.get("cve_id") or "").strip().upper()
            sdate = str(r.get("score_date") or "").strip()[:10]
            if not cve or len(sdate) != 10:
                continue
            deduped[(cve, sdate)] = {
                "cve_id": cve,
                "score_date": sdate,
                "epss_score": float(r["epss_score"]),
                "epss_percentile": float(r.get("epss_percentile") or 0.0),
                "collected_at": to_utc(now_ist()),
            }
        if not deduped:
            return 0

        dates = list({k[1] for k in deduped})
        existing_keys: set[tuple[str, str]] = set()
        for d in dates:
            cves_for_date = [cve for cve, sdate in deduped if sdate == d]
            for idx in range(0, len(cves_for_date), 500):
                chunk = cves_for_date[idx : idx + 500]
                found = self.session.scalars(
                    select(EPSSHistoryORM.cve_id).where(
                        EPSSHistoryORM.score_date == d,
                        EPSSHistoryORM.cve_id.in_(chunk),
                    )
                ).all()
                for c in found:
                    existing_keys.add((c, d))

        to_insert = [val for key, val in deduped.items() if key not in existing_keys]
        if to_insert:
            self._exec_insert_chunks(EPSSHistoryORM, to_insert, chunk_size=200)
            self.session.flush()
        return len(to_insert)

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
        total_records = sum(int(v) for v in by_source.values())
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
