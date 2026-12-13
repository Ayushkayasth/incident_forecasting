"""Input validation and untrusted-text sanitization safeguards."""

from __future__ import annotations

import re

from shared.schemas.intelligence import RawCollectedItem

CVE_PATTERN = re.compile(r"^CVE-\d{4}-\d{4,7}$", re.IGNORECASE)
_CONTROL_CHARS_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
_PROMPT_TAG_RE = re.compile(
    r"</?(?:system|assistant|user|instruction|prompt|tool_call)[^>]*>",
    re.IGNORECASE,
)


def validate_cve_id(cve_id: str) -> bool:
    """Return True if the string matches canonical CVE identifier format."""
    return bool(CVE_PATTERN.match(cve_id.strip()))


def sanitize_untrusted_text(text: str, max_length: int = 8000) -> str:
    """Clean control characters and neutralize prompt-like markup in external text."""
    if not text:
        return ""
    cleaned = _CONTROL_CHARS_RE.sub(" ", text)
    cleaned = _PROMPT_TAG_RE.sub("[redacted-tag]", cleaned)
    cleaned = re.sub(r"\s+", " ", cleaned).strip()
    if len(cleaned) > max_length:
        cleaned = cleaned[: max_length - 3].rstrip() + "..."
    return cleaned


def validate_raw_item(item: RawCollectedItem) -> list[str]:
    """Validate mandatory fields and provenance constraints on a collected item."""
    errors: list[str] = []
    if not item.source_name.strip():
        errors.append("Missing source_name")
    if not item.source_id.strip():
        errors.append("Missing source_id")
    if not item.source_url.strip().startswith(("http://", "https://")):
        errors.append(f"Invalid source_url: {item.source_url!r}")
    if not item.title.strip():
        errors.append("Missing title")

    cve_hint = item.structured_hints.get("cve_id")
    if cve_hint and not validate_cve_id(str(cve_hint)):
        errors.append(f"Malformed cve_id hint: {cve_hint!r}")

    return errors
