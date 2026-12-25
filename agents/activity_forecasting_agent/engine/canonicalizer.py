"""Entity canonicalization, alias resolution, and trust-tier weighting for Agent 2 correlation."""

from __future__ import annotations

import ipaddress
import re
from uuid import NAMESPACE_URL, uuid5

_MITRE_SOFTWARE_SUFFIX_RE = re.compile(r"\s*-\s*S\d{4}$", re.IGNORECASE)
_CORP_SUFFIX_RE = re.compile(
    r",?\s+\b(inc|incorporated|corp|corporation|ltd|limited|llc|gmbh|plc|co)\.?$",
    re.IGNORECASE,
)
_WHITESPACE_RE = re.compile(r"[\s_]+")
_NOISY_VALUES = {"", "-", "n/a", "na", "none", "null", "unknown", "unspecified", "*"}
_NOISY_DOMAINS = {"example.com", "example.org", "example.net", "localhost", "invalid"}
_IOC_TYPES = {"ip", "domain", "hash", "url"}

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

# Curated cross-source aliases: (entity_type, lowercase_alias) -> (canonical_name, display_name)
BUILTIN_ALIASES: dict[tuple[str, str], tuple[str, str]] = {
    # Threat actors
    ("threat_actor", "cozy bear"): ("apt29", "APT29"),
    ("threat_actor", "midnight blizzard"): ("apt29", "APT29"),
    ("threat_actor", "nobelium"): ("apt29", "APT29"),
    ("threat_actor", "unc2452"): ("apt29", "APT29"),
    ("threat_actor", "fancy bear"): ("apt28", "APT28"),
    ("threat_actor", "forest blizzard"): ("apt28", "APT28"),
    ("threat_actor", "strontium"): ("apt28", "APT28"),
    ("threat_actor", "sofacy"): ("apt28", "APT28"),
    ("threat_actor", "lazarus"): ("lazarus group", "Lazarus Group"),
    ("threat_actor", "hidden cobra"): ("lazarus group", "Lazarus Group"),
    ("threat_actor", "diamond sleet"): ("lazarus group", "Lazarus Group"),
    ("threat_actor", "voodoo bear"): ("sandworm", "Sandworm"),
    ("threat_actor", "seashell blizzard"): ("sandworm", "Sandworm"),
    ("threat_actor", "iridium"): ("sandworm", "Sandworm"),
    ("threat_actor", "bronze silhouette"): ("volt typhoon", "Volt Typhoon"),
    ("threat_actor", "vance"): ("volt typhoon", "Volt Typhoon"),
    ("threat_actor", "salt typhoon"): ("salt typhoon", "Salt Typhoon"),
    ("threat_actor", "famous sparrow"): ("famoussparrow", "FamousSparrow"),
    ("threat_actor", "scattered spider"): ("scattered spider", "Scattered Spider"),
    ("threat_actor", "octo tempest"): ("scattered spider", "Scattered Spider"),
    ("threat_actor", "unc3944"): ("scattered spider", "Scattered Spider"),
    ("threat_actor", "ta505"): ("cl0p", "Cl0p"),
    ("threat_actor", "clop"): ("cl0p", "Cl0p"),
    ("threat_actor", "fin11"): ("cl0p", "Cl0p"),
    ("threat_actor", "lapsus$"): ("lapsus$", "LAPSUS$"),
    ("threat_actor", "dev-0537"): ("lapsus$", "LAPSUS$"),
    # Malware families
    ("malware", "lockbit 2.0"): ("lockbit", "LockBit"),
    ("malware", "lockbit 3.0"): ("lockbit", "LockBit"),
    ("malware", "lockbit black"): ("lockbit", "LockBit"),
    ("malware", "clop"): ("cl0p", "Cl0p"),
    ("malware", "blackcat"): ("alphv", "ALPHV"),
    ("malware", "blackcat/alphv"): ("alphv", "ALPHV"),
    ("malware", "cobaltstrike"): ("cobalt strike", "Cobalt Strike"),
    ("malware", "beacon"): ("cobalt strike", "Cobalt Strike"),
    ("malware", "conti ransomware"): ("conti", "Conti"),
    ("malware", "black basta ransomware"): ("black basta", "Black Basta"),
    ("malware", "akira ransomware"): ("akira", "Akira"),
    ("malware", "play ransomware"): ("play", "Play"),
    ("malware", "lumma stealer"): ("lumma", "Lumma"),
    ("malware", "lummac2"): ("lumma", "Lumma"),
    # Vendors
    ("vendor", "msft"): ("microsoft", "Microsoft"),
    ("vendor", "palo alto"): ("palo alto networks", "Palo Alto Networks"),
    ("vendor", "pan"): ("palo alto networks", "Palo Alto Networks"),
    ("vendor", "cisco systems"): ("cisco", "Cisco"),
    ("vendor", "check point software"): ("check point", "Check Point"),
    ("vendor", "checkpoint"): ("check point", "Check Point"),
    ("vendor", "red hat"): ("redhat", "Red Hat"),
    ("vendor", "hewlett packard enterprise"): ("hpe", "HPE"),
    ("vendor", "vmware"): ("vmware", "VMware"),
    ("vendor", "f5 networks"): ("f5", "F5"),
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


def _clean_vendor_name(raw: str) -> str:
    cleaned = _clean_label(raw)
    cleaned = _CORP_SUFFIX_RE.sub("", cleaned).strip(" .,:;")
    return cleaned


def _resolve_alias(
    entity_type: str,
    canonical_name: str,
    display_name: str,
    alias_map: dict[tuple[str, str], tuple[str, str]] | None = None,
) -> tuple[str, str]:
    key = (entity_type, canonical_name)
    if alias_map and key in alias_map:
        return alias_map[key]
    if key in BUILTIN_ALIASES:
        return BUILTIN_ALIASES[key]
    return canonical_name, display_name


def _canonicalize_ioc(ioc_type: str, raw_val: str) -> tuple[str, str, str] | None:
    cleaned = raw_val.strip().lower()
    if not cleaned or cleaned in _NOISY_VALUES:
        return None
    if ioc_type == "ip":
        try:
            addr = ipaddress.ip_address(cleaned)
        except ValueError:
            return None
        if addr.is_private or addr.is_loopback or addr.is_unspecified or addr.is_link_local or addr.is_multicast:
            return None
        # Guard against software version strings mis-extracted as IPv4 (e.g. 2.0.0.20, 1.21.0.6, 17.0.21.0)
        if addr.version == 4:
            o0, o1, o2, o3 = addr.packed
            if o3 == 0 or (o0 <= 25 and (o1 == 0 or o2 == 0)):
                return None
        return ("ip", str(addr), str(addr))
    if ioc_type == "domain":
        cleaned = cleaned.strip(".").removeprefix("www.")
        if "." not in cleaned or cleaned in _NOISY_DOMAINS or len(cleaned) < 4:
            return None
        return ("domain", cleaned[:256], cleaned[:256])
    if ioc_type == "hash":
        if not re.fullmatch(r"[0-9a-f]{32}|[0-9a-f]{40}|[0-9a-f]{64}", cleaned):
            return None
        return ("hash", cleaned, cleaned)
    if ioc_type == "url":
        if not cleaned.startswith(("http://", "https://")) or len(cleaned) < 12:
            return None
        return ("url", cleaned[:256], cleaned[:256])
    return None


def canonicalize_entity(
    raw_entity: dict,
    *,
    alias_map: dict[tuple[str, str], tuple[str, str]] | None = None,
    include_iocs: bool = False,
) -> list[tuple[str, str, str]]:
    """Map one extracted entity dict into one or more canonical (entity_type, canonical_name, display_name) tuples."""
    etype = str(raw_entity.get("entity_type") or "").strip().lower()
    val = str(raw_entity.get("value") or "").strip()
    norm = str(raw_entity.get("normalized_value") or val).strip()
    vendor = _clean_vendor_name(str(raw_entity.get("vendor") or ""))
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
            cpe_vendor = _clean_vendor_name(parts[3])
            cpe_product = _clean_label(parts[4])
            if cpe_vendor and cpe_vendor not in _NOISY_VALUES:
                vc, vd = _resolve_alias("vendor", cpe_vendor.lower(), cpe_vendor.title(), alias_map)
                out.append(("vendor", vc, vd))
                cpe_vendor = vc
            if cpe_product and cpe_product not in _NOISY_VALUES:
                full = (
                    f"{cpe_vendor}:{cpe_product}"
                    if cpe_vendor and cpe_vendor not in _NOISY_VALUES
                    else cpe_product
                )
                pc, pd = _resolve_alias("product", full, full, alias_map)
                out.append(("product", pc, pd))
        return out

    if etype == "vendor":
        disp = _clean_vendor_name(val or norm)
        cleaned = _clean_vendor_name(norm or val).lower()
        if cleaned and cleaned not in _NOISY_VALUES and len(cleaned) >= 2:
            vc, vd = _resolve_alias("vendor", cleaned, disp or cleaned.title(), alias_map)
            out.append(("vendor", vc, vd))
        return out

    if etype == "product":
        p_clean = (product or _clean_label(norm or val)).lower()
        v_clean = vendor.lower()
        if v_clean and v_clean not in _NOISY_VALUES and len(v_clean) >= 2:
            vc, vd = _resolve_alias("vendor", v_clean, vendor.title(), alias_map)
            out.append(("vendor", vc, vd))
            v_clean = vc
        if p_clean and p_clean not in _NOISY_VALUES and len(p_clean) >= 2:
            if v_clean and not p_clean.startswith(f"{v_clean}:"):
                canon = f"{v_clean}:{p_clean}"
            else:
                canon = p_clean
            pc, pd = _resolve_alias("product", canon, canon, alias_map)
            out.append(("product", pc, pd))
        return out

    if etype in {"threat_actor", "malware", "campaign"}:
        cleaned = _clean_label(val or norm)
        canon = cleaned.lower()
        if canon and canon not in _NOISY_VALUES and len(canon) >= 2:
            rc, rd = _resolve_alias(etype, canon, cleaned, alias_map)
            out.append((etype, rc, rd))
        return out

    if include_iocs and etype in _IOC_TYPES:
        ioc = _canonicalize_ioc(etype, norm or val)
        if ioc is not None:
            out.append(ioc)
        return out

    return out
