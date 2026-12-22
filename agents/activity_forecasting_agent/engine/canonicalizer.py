"""Entity canonicalization and trust-tier weighting for Agent 2 correlation."""

from __future__ import annotations

import re
from uuid import NAMESPACE_URL, uuid5

_MITRE_SOFTWARE_SUFFIX_RE = re.compile(r"\s*-\s*S\d{4}$", re.IGNORECASE)
_WHITESPACE_RE = re.compile(r"[\s_]+")
_NOISY_VALUES = {"", "-", "n/a", "na", "none", "null", "unknown", "unspecified", "*"}

SOURCE_TRUST_WEIGHTS: dict[str, float] = {
    "authoritative": 1.0,
    "vendor_advisory": 0.9,
    "curated_community": 0.75,
    "trusted_news": 0.65,
    "osint_unverified": 0.45,
}

SOURCE_NAME_WEIGHTS: dict[str, float] = {
    "cisa_kev": 1.0,
    "nist_nvd": 0.92,
    "first_epss": 0.9,
    "alienvault_otx": 0.75,
    "rss_osint": 0.65,
    "dynamic_osint": 0.55,
}


def deterministic_node_id(entity_type: str, canonical_name: str) -> str:
    return str(uuid5(NAMESPACE_URL, f"agent2-node:{entity_type}:{canonical_name}"))


def deterministic_edge_id(source_node_id: str, relation_type: str, target_node_id: str) -> str:
    return str(uuid5(NAMESPACE_URL, f"agent2-edge:{source_node_id}:{relation_type}:{target_node_id}"))


def record_trust_weight(record: dict) -> float:
    tier_w = SOURCE_TRUST_WEIGHTS.get(str(record.get("source_trust_tier") or ""), 0.5)
    src_w = SOURCE_NAME_WEIGHTS.get(str(record.get("source_name") or ""), 0.5)
    verif = str(record.get("verification_status") or "")
    bonus = 0.1 if verif == "confirmed_exploited" else (0.05 if verif == "corroborated" else 0.0)
    return round(min(1.0, max(tier_w, src_w) + bonus), 3)


def _clean_label(raw: str) -> str:
    cleaned = _MITRE_SOFTWARE_SUFFIX_RE.sub("", raw.strip())
    cleaned = _WHITESPACE_RE.sub(" ", cleaned).strip(" .,:;")
    return cleaned


def canonicalize_entity(raw_entity: dict) -> list[tuple[str, str, str]]:
    """Map one extracted entity dict into one or more canonical (entity_type, canonical_name, display_name) tuples."""
    etype = str(raw_entity.get("entity_type") or "").strip().lower()
    val = str(raw_entity.get("value") or "").strip()
    norm = str(raw_entity.get("normalized_value") or val).strip()
    vendor = _clean_label(str(raw_entity.get("vendor") or ""))
    product = _clean_label(str(raw_entity.get("product") or ""))

    out: list[tuple[str, str, str]] = []

    if etype == "cve":
        cve = norm.upper()
        if cve.startswith("CVE-"):
            out.append(("cve", cve, cve))
        return out

    if etype == "cwe":
        cwe = norm.upper()
        if cwe.startswith("CWE-"):
            out.append(("cwe", cwe, cwe))
        return out

    if etype == "attack_technique":
        tid = norm.upper()
        if tid.startswith("T1"):
            out.append(("attack_technique", tid, tid))
        return out

    if etype == "cpe":
        parts = norm.lower().split(":")
        if len(parts) >= 5:
            cpe_vendor = _clean_label(parts[3])
            cpe_product = _clean_label(parts[4])
            if cpe_vendor and cpe_vendor not in _NOISY_VALUES:
                out.append(("vendor", cpe_vendor, cpe_vendor.title()))
            if cpe_product and cpe_product not in _NOISY_VALUES:
                full = f"{cpe_vendor}:{cpe_product}" if cpe_vendor and cpe_vendor not in _NOISY_VALUES else cpe_product
                out.append(("product", full, full))
        return out

    if etype == "vendor":
        cleaned = _clean_label(norm or val).lower()
        if cleaned and cleaned not in _NOISY_VALUES and len(cleaned) >= 2:
            out.append(("vendor", cleaned, _clean_label(val) or cleaned.title()))
        return out

    if etype == "product":
        p_clean = (product or _clean_label(norm or val)).lower()
        v_clean = vendor.lower()
        if v_clean and v_clean not in _NOISY_VALUES and len(v_clean) >= 2:
            out.append(("vendor", v_clean, vendor.title()))
        if p_clean and p_clean not in _NOISY_VALUES and len(p_clean) >= 2:
            if v_clean and not p_clean.startswith(f"{v_clean}:"):
                canon = f"{v_clean}:{p_clean}"
            else:
                canon = p_clean
            out.append(("product", canon, canon))
        return out

    if etype in {"threat_actor", "malware"}:
        cleaned = _clean_label(val or norm)
        canon = cleaned.lower()
        if canon and canon not in _NOISY_VALUES and len(canon) >= 2:
            out.append((etype, canon, cleaned))
        return out

    return out
