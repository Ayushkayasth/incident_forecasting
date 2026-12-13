"""Domain reputation scoring for cybersecurity OSINT publishers and platforms."""

from __future__ import annotations

from urllib.parse import urlparse

# Reputation scores in [0.0, 1.0] for known cybersecurity publishers and platforms.
DEFAULT_DOMAIN_REPUTATION: dict[str, tuple[float, str]] = {
    # Official / Government / Standards (0.90 - 0.98)
    "cisa.gov": (0.98, "authoritative"),
    "nvd.nist.gov": (0.98, "authoritative"),
    "nist.gov": (0.95, "authoritative"),
    "first.org": (0.95, "authoritative"),
    "cert.org": (0.93, "authoritative"),
    "kb.cert.org": (0.93, "authoritative"),
    "ncsc.gov.uk": (0.92, "authoritative"),
    # Official Vendor Security Advisories (0.85 - 0.92)
    "msrc.microsoft.com": (0.92, "vendor_advisory"),
    "sec.cloudapps.microsoft.com": (0.90, "vendor_advisory"),
    "sec.cisco.com": (0.90, "vendor_advisory"),
    "fortiguard.com": (0.90, "vendor_advisory"),
    "security.paloaltonetworks.com": (0.90, "vendor_advisory"),
    "redhat.com": (0.88, "vendor_advisory"),
    "ubuntu.com": (0.88, "vendor_advisory"),
    "debian.org": (0.88, "vendor_advisory"),
    "advisories.checkpoint.com": (0.86, "vendor_advisory"),
    # Trusted Threat Labs & Security Journalism (0.72 - 0.85)
    "mandiant.com": (0.85, "trusted_threat_intel"),
    "cloud.google.com": (0.84, "trusted_threat_intel"),
    "unit42.paloaltonetworks.com": (0.85, "trusted_threat_intel"),
    "talosintelligence.com": (0.85, "trusted_threat_intel"),
    "securelist.com": (0.84, "trusted_threat_intel"),
    "dragos.com": (0.84, "trusted_threat_intel"),
    "crowdstrike.com": (0.83, "trusted_threat_intel"),
    "sentinelone.com": (0.83, "trusted_threat_intel"),
    "sophos.com": (0.82, "trusted_threat_intel"),
    "rapid7.com": (0.82, "trusted_threat_intel"),
    "tenable.com": (0.82, "trusted_threat_intel"),
    "qualys.com": (0.82, "trusted_threat_intel"),
    "recordedfuture.com": (0.82, "trusted_threat_intel"),
    "bleepingcomputer.com": (0.80, "trusted_security_news"),
    "thehackernews.com": (0.78, "trusted_security_news"),
    "krebsonsecurity.com": (0.82, "trusted_security_news"),
    "therecord.media": (0.80, "trusted_security_news"),
    "cyberscoop.com": (0.78, "trusted_security_news"),
    "darkreading.com": (0.76, "trusted_security_news"),
    "securityweek.com": (0.78, "trusted_security_news"),
    "infosecurity-magazine.com": (0.76, "trusted_security_news"),
    "bankinfosecurity.com": (0.75, "trusted_security_news"),
    "industrialcyber.co": (0.74, "trusted_security_news"),
    "securityaffairs.com": (0.74, "trusted_security_news"),
    "socprime.com": (0.75, "trusted_security_news"),
    "acronis.com": (0.78, "trusted_threat_intel"),
    "arstechnica.com": (0.74, "trusted_tech_news"),
    "wired.com": (0.72, "trusted_tech_news"),
    "exploit-db.com": (0.78, "trusted_threat_intel"),
    "otx.alienvault.com": (0.76, "curated_community"),
    "infosec.exchange": (0.68, "curated_community"),
    # General Developer / Community Platforms (0.55 - 0.65)
    "github.com": (0.65, "community_code"),
    "reddit.com": (0.55, "community_forum"),
}

UNKNOWN_DOMAIN_REPUTATION = 0.25


def extract_domain(url: str | None) -> str:
    """Return normalized hostname without leading 'www.'."""
    if not url:
        return ""
    try:
        host = (urlparse(url.strip()).hostname or "").lower()
    except ValueError:
        return ""
    return host.removeprefix("www.")


def score_domain_reputation(
    url_or_domain: str | None,
    custom_scores: dict[str, float] | None = None,
) -> tuple[str, float, str]:
    """Return (domain, reputation_score, reputation_tier) for a publisher URL or domain."""
    raw = (url_or_domain or "").strip().lower()
    domain = extract_domain(raw) if "://" in raw else raw.removeprefix("www.")
    if not domain:
        return "", UNKNOWN_DOMAIN_REPUTATION, "unknown"

    if custom_scores:
        for candidate in _domain_candidates(domain):
            if candidate in custom_scores:
                score = max(0.0, min(1.0, float(custom_scores[candidate])))
                return domain, score, "custom_trusted" if score >= 0.65 else "custom_low"

    for candidate in _domain_candidates(domain):
        if candidate in DEFAULT_DOMAIN_REPUTATION:
            score, tier = DEFAULT_DOMAIN_REPUTATION[candidate]
            return domain, score, tier

    if domain.endswith(".gov") or domain.endswith(".gov.uk"):
        return domain, 0.92, "authoritative"

    return domain, UNKNOWN_DOMAIN_REPUTATION, "unverified_site"


def _domain_candidates(domain: str) -> list[str]:
    """Yield exact domain and parent domains (e.g. blog.example.com -> example.com)."""
    parts = domain.split(".")
    out = [domain]
    if len(parts) >= 3:
        out.append(".".join(parts[-2:]))
    if len(parts) >= 4:
        out.append(".".join(parts[-3:]))
    return out
