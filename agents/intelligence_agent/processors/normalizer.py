"""Normalization of heterogeneous source items into the common intelligence schema."""

from __future__ import annotations

from datetime import datetime

from agents.intelligence_agent.processors.deduplicator import compute_content_hash
from agents.intelligence_agent.processors.entity_extractor import (
    BaseEntityExtractor,
    DeterministicEntityExtractor,
)
from agents.intelligence_agent.processors.validator import sanitize_untrusted_text
from shared.schemas.intelligence import (
    EvidenceRef,
    ExtractedEntity,
    NormalizedIntelligenceRecord,
    Provenance,
    RawCollectedItem,
    SourceTrustTier,
    VerificationStatus,
    VulnerabilityMetrics,
)


def _parse_optional_dt(value: str | None) -> datetime | None:
    if not value:
        return None
    return datetime.fromisoformat(value)


class IntelligenceNormalizer:
    """Transforms RawCollectedItem objects into NormalizedIntelligenceRecord instances."""

    def __init__(self, extractor: BaseEntityExtractor | None = None) -> None:
        self.extractor = extractor or DeterministicEntityExtractor()

    def normalize(self, item: RawCollectedItem) -> NormalizedIntelligenceRecord:
        entities = self.extractor.extract(item)
        return self._assemble_record(item, entities)

    async def normalize_async(self, item: RawCollectedItem) -> NormalizedIntelligenceRecord:
        entities = await self.extractor.extract_async(item)
        return self._assemble_record(item, entities)

    def _assemble_record(
        self, item: RawCollectedItem, entities: list[ExtractedEntity]
    ) -> NormalizedIntelligenceRecord:
        hints = item.structured_hints or {}
        content_hash = compute_content_hash(item)
        clean_title = sanitize_untrusted_text(item.title, max_length=512)
        clean_desc = sanitize_untrusted_text(item.description, max_length=8000)

        vuln_metrics = self._build_vulnerability_metrics(item, hints)
        evidence = self._build_evidence(item, hints)
        confidence, status = self._initial_assessment(item)

        return NormalizedIntelligenceRecord(
            record_id=NormalizedIntelligenceRecord.deterministic_id(
                item.source_name, item.source_id
            ),
            source_name=item.source_name,
            source_url=item.source_url,
            source_id=item.source_id,
            intelligence_type=item.intelligence_type,
            title=clean_title,
            description=clean_desc,
            entities=entities,
            vulnerability_metrics=vuln_metrics,
            provenance=Provenance(
                source_name=item.source_name,
                source_url=item.source_url,
                source_id=item.source_id,
                source_trust_tier=item.source_trust_tier,
                published_at=item.published_at,
                event_at=item.event_at,
                collected_at=item.collected_at,
                updated_at=item.updated_at,
                content_hash=content_hash,
                is_untrusted_text=True,
            ),
            evidence=evidence,
            confidence=confidence,
            verification_status=status,
            corroborating_sources=[],
            version=1,
        )

    @staticmethod
    def _build_vulnerability_metrics(
        item: RawCollectedItem, hints: dict
    ) -> VulnerabilityMetrics | None:
        cve_id = hints.get("cve_id")
        if not cve_id and item.source_name not in ("cisa_kev", "nist_nvd", "first_epss"):
            return None

        return VulnerabilityMetrics(
            cve_id=str(cve_id).upper() if cve_id else None,
            cvss_v3_score=hints.get("cvss_v3_score"),
            cvss_v3_vector=hints.get("cvss_v3_vector"),
            cvss_v4_score=hints.get("cvss_v4_score"),
            cvss_severity=hints.get("cvss_severity"),
            epss_score=hints.get("epss_score"),
            epss_percentile=hints.get("epss_percentile"),
            is_kev=item.source_name == "cisa_kev",
            kev_date_added=_parse_optional_dt(hints.get("date_added")),
            kev_due_date=_parse_optional_dt(hints.get("due_date")),
            kev_ransomware_use=hints.get("known_ransomware_campaign_use"),
            has_poc_reference=bool(hints.get("has_poc_reference", False)),
            has_patch_reference=bool(hints.get("has_patch_reference", False)),
            cwe_ids=list(hints.get("cwe_ids") or hints.get("cwes") or []),
            cpe_uris=list(hints.get("cpe_uris") or []),
        )

    @staticmethod
    def _build_evidence(item: RawCollectedItem, hints: dict) -> list[EvidenceRef]:
        pub_domain = hints.get("publisher_domain")
        rep_score = hints.get("reputation_score")
        primary_label = (
            f"{pub_domain} (rep={rep_score:.2f})"
            if pub_domain and rep_score is not None
            else item.source_name
        )
        refs: list[EvidenceRef] = [
            EvidenceRef(
                url=item.source_url,
                ref_type="primary_source",
                source_label=primary_label,
                tags=[str(hints["reputation_tier"])] if hints.get("reputation_tier") else [],
            )
        ]
        seen_urls = {item.source_url}

        for ref in hints.get("references", []):
            if isinstance(ref, dict):
                url = str(ref.get("url", "")).strip()
                tags = [str(t) for t in ref.get("tags", [])]
                source_label = ref.get("source")
            else:
                url = str(ref).strip()
                tags = []
                source_label = None
            if url.startswith(("http://", "https://")) and url not in seen_urls:
                seen_urls.add(url)
                refs.append(
                    EvidenceRef(
                        url=url,
                        ref_type="exploit_reference"
                        if any(t.lower() == "exploit" for t in tags)
                        else "advisory_reference",
                        source_label=source_label,
                        tags=tags,
                    )
                )

        for url in hints.get("reference_urls", []):
            url_str = str(url).strip()
            if url_str.startswith(("http://", "https://")) and url_str not in seen_urls:
                seen_urls.add(url_str)
                refs.append(EvidenceRef(url=url_str, ref_type="advisory_reference"))

        return refs

    @staticmethod
    def _initial_assessment(item: RawCollectedItem) -> tuple[float, VerificationStatus]:
        # Confirmed exploited only when explicitly listed in authoritative CISA KEV;
        # published PoCs or community pulses are never automatically marked confirmed exploited.
        if item.source_name == "cisa_kev":
            return 0.98, VerificationStatus.CONFIRMED_EXPLOITED
        rep_score = (item.structured_hints or {}).get("reputation_score")
        if rep_score is not None:
            try:
                bounded = max(0.10, min(0.88, float(rep_score)))
                return round(bounded, 2), VerificationStatus.UNVERIFIED
            except (TypeError, ValueError):
                pass
        if item.source_trust_tier == SourceTrustTier.AUTHORITATIVE:
            return 0.90, VerificationStatus.UNVERIFIED
        if item.source_trust_tier == SourceTrustTier.CURATED_COMMUNITY:
            return 0.65, VerificationStatus.UNVERIFIED
        return 0.45, VerificationStatus.UNVERIFIED
