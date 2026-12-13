"""Content hashing and batch deduplication helpers."""

from __future__ import annotations

import hashlib
import json

from shared.schemas.intelligence import RawCollectedItem


def compute_content_hash(item: RawCollectedItem) -> str:
    """Compute a deterministic SHA-256 hash over content fields (excluding collected_at)."""
    canonical = {
        "source_name": item.source_name,
        "source_id": item.source_id,
        "source_url": item.source_url,
        "intelligence_type": item.intelligence_type.value,
        "title": item.title,
        "description": item.description,
        "published_at": item.published_at.isoformat() if item.published_at else None,
        "updated_at": item.updated_at.isoformat() if item.updated_at else None,
        "structured_hints": item.structured_hints,
    }
    encoded = json.dumps(canonical, sort_keys=True, separators=(",", ":"), default=str).encode(
        "utf-8"
    )
    return hashlib.sha256(encoded).hexdigest()


def deduplicate_batch(items: list[RawCollectedItem]) -> list[RawCollectedItem]:
    """Deduplicate items within a single collector batch by (source_name, source_id)."""
    latest_by_key: dict[tuple[str, str], RawCollectedItem] = {}
    for item in items:
        key = (item.source_name, item.source_id)
        existing = latest_by_key.get(key)
        if existing is None:
            latest_by_key[key] = item
            continue
        if item.updated_at and (
            existing.updated_at is None or item.updated_at >= existing.updated_at
        ):
            latest_by_key[key] = item
    return list(latest_by_key.values())
