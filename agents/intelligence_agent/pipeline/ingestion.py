"""End-to-end intelligence ingestion pipeline orchestrating collection, validation, and storage."""

from __future__ import annotations

import logging
from typing import Any

from sqlalchemy.orm import Session, sessionmaker

from agents.intelligence_agent.agent.llm_client import OpenAICompatibleLLMClient
from agents.intelligence_agent.collectors import (
    BaseCollector,
    DynamicOSINTCollector,
    EPSSCollector,
    KEVCollector,
    NVDCollector,
    OTXCollector,
    RSSCollector,
)
from agents.intelligence_agent.config.settings import Settings
from agents.intelligence_agent.database.repository import IntelligenceRepository
from agents.intelligence_agent.processors import (
    HybridEntityExtractor,
    IntelligenceNormalizer,
    deduplicate_batch,
    validate_raw_item,
)
from shared.schemas.intelligence import CollectionRunStatus, CollectionRunSummary

logger = logging.getLogger(__name__)


class IngestionPipeline:
    """Runs external intelligence collectors and stores normalized, deduplicated records."""

    DEFAULT_ORDER = (
        "cisa_kev",
        "nist_nvd",
        "first_epss",
        "alienvault_otx",
        "rss_osint",
        "dynamic_osint",
    )

    def __init__(
        self,
        settings: Settings,
        session_factory: sessionmaker[Session],
        collectors: dict[str, BaseCollector] | None = None,
        normalizer: IntelligenceNormalizer | None = None,
        llm_client: OpenAICompatibleLLMClient | None = None,
    ) -> None:
        self.settings = settings
        self.session_factory = session_factory
        self.llm_client = llm_client or OpenAICompatibleLLMClient(settings)
        if normalizer is not None:
            self.normalizer = normalizer
        else:
            extractor = HybridEntityExtractor(
                self.llm_client,
                enable_llm=settings.rss_enable_llm_extraction,
            )
            self.normalizer = IntelligenceNormalizer(extractor=extractor)
        self.collectors: dict[str, BaseCollector] = (
            collectors
            if collectors is not None
            else {
                "cisa_kev": KEVCollector(settings),
                "nist_nvd": NVDCollector(settings),
                "first_epss": EPSSCollector(settings),
                "alienvault_otx": OTXCollector(settings),
                "rss_osint": RSSCollector(settings),
                "dynamic_osint": DynamicOSINTCollector(settings),
            }
        )

    def available_sources(self) -> list[str]:
        return list(self.collectors.keys())

    async def run_source(
        self,
        source_name: str,
        *,
        force_full: bool = False,
        extra_context: dict[str, Any] | None = None,
    ) -> CollectionRunSummary:
        """Execute one collector end-to-end and persist its results."""
        collector = self.collectors.get(source_name)
        if collector is None:
            raise ValueError(f"Unknown source {source_name!r}. Available: {self.available_sources()}")

        with self.session_factory() as session:
            repo = IntelligenceRepository(session)
            watermark_before = None if force_full else repo.get_watermark(source_name)
            run = repo.start_collection_run(source_name, watermark_before=watermark_before)
            context: dict[str, Any] = dict(extra_context or {})
            if source_name == "first_epss":
                context["cve_ids"] = repo.list_known_cve_ids(limit=1000)
            elif source_name == "dynamic_osint" and not context.get("topic"):
                context["priority_cves"] = repo.list_priority_cves(
                    limit=self.settings.dynamic_osint_max_priority_cves
                )
            session.commit()

        try:
            result = await collector.collect(watermark=watermark_before, context=context)
        except Exception as exc:
            logger.exception("[%s] Collector failed: %s", source_name, exc)
            with self.session_factory() as session:
                repo = IntelligenceRepository(session)
                summary = repo.finish_collection_run(
                    run.run_id,
                    status=CollectionRunStatus.FAILED,
                    error_message=str(exc),
                )
                session.commit()
                return summary

        if result.skipped_reason:
            logger.info("[%s] Skipped: %s", source_name, result.skipped_reason)
            with self.session_factory() as session:
                repo = IntelligenceRepository(session)
                summary = repo.finish_collection_run(
                    run.run_id,
                    status=CollectionRunStatus.SKIPPED,
                    watermark_after=result.next_watermark,
                    error_message=result.skipped_reason,
                )
                session.commit()
                return summary

        deduped_items = deduplicate_batch(result.items)
        fetched = len(result.items)
        created = updated = unchanged = failed = 0

        with self.session_factory() as session:
            repo = IntelligenceRepository(session)
            for item in deduped_items:
                errors = validate_raw_item(item)
                if errors:
                    failed += 1
                    logger.warning(
                        "[%s] Dropping invalid item %s: %s",
                        source_name,
                        item.source_id,
                        "; ".join(errors),
                    )
                    continue
                try:
                    normalized = await self.normalizer.normalize_async(item)
                    outcome = repo.upsert_record(normalized, item.raw_payload)
                    if outcome == "created":
                        created += 1
                    elif outcome == "updated":
                        updated += 1
                    else:
                        unchanged += 1
                except Exception as exc:
                    failed += 1
                    logger.exception(
                        "[%s] Failed normalizing/storing %s: %s",
                        source_name,
                        item.source_id,
                        exc,
                    )

            if result.next_watermark and (failed == 0 or created + updated + unchanged > 0):
                repo.set_watermark(source_name, result.next_watermark)

            status = (
                CollectionRunStatus.PARTIAL
                if failed > 0 and (created + updated + unchanged > 0)
                else (
                    CollectionRunStatus.FAILED
                    if failed > 0 and created + updated + unchanged == 0
                    else CollectionRunStatus.SUCCEEDED
                )
            )
            summary = repo.finish_collection_run(
                run.run_id,
                status=status,
                records_fetched=fetched,
                records_created=created,
                records_updated=updated,
                records_unchanged=unchanged,
                records_failed=failed,
                watermark_after=result.next_watermark,
            )
            session.commit()
            return summary

    async def run_all(self, *, force_full: bool = False) -> list[CollectionRunSummary]:
        """Run all configured collectors in dependency order."""
        ordered = [s for s in self.DEFAULT_ORDER if s in self.collectors]
        for s in self.collectors:
            if s not in ordered:
                ordered.append(s)

        summaries: list[CollectionRunSummary] = []
        for source_name in ordered:
            summaries.append(await self.run_source(source_name, force_full=force_full))
        return summaries
