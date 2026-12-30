"""Look-ahead-free per-CVE feature fusion across Agent 1 records, EPSS history, and Agent 2 surges."""

from __future__ import annotations

from collections import defaultdict
from datetime import datetime, timedelta
import re
from typing import Any

from agents.activity_forecasting_agent.engine.canonicalizer import (
    canonicalize_entity,
    record_trust_weight,
)
from shared.schemas.vuln_forecast import VulnFeatureVector
from shared.time_utils import to_ist

_WEAPONIZED_RE = re.compile(
    r"\b(metasploit|nuclei\s+template|actively\s+exploited|in\s+the\s+wild|mass\s+exploitation|weaponized|exploit\s+kit)\b",
    re.IGNORECASE,
)
_POC_RE = re.compile(
    r"\b(proof[- ]of[- ]concept|exploit-db|packet\s*storm|poc\s+available|working\s+exploit|exploit\s+code|cve-\d{4}-\d+\s+poc)\b",
    re.IGNORECASE,
)
_CHATTER_RE = re.compile(r"\b(poc|exploit|rce|zero[- ]day|0day)\b", re.IGNORECASE)

_EXPOSURE_RULES: list[tuple[str, re.Pattern[str]]] = [
    ("vpn_firewall", re.compile(r"\b(vpn|firewall|fortios|fortimanager|fortigate|ivanti|pulse\s+secure|netscaler|citrix|palo\s*alto|pan-os|globalprotect|sonicwall|asa|ftd|junos|sophos|checkpoint)\b", re.I)),
    ("mail_collab", re.compile(r"\b(exchange|outlook|sharepoint|confluence|jira|zimbra|roundcube|teams|slack|webmail|smtp)\b", re.I)),
    ("web_server_cms", re.compile(r"\b(wordpress|drupal|joomla|apache|nginx|iis|tomcat|spring|struts|weblogic|jboss|grafana|gitlab|jenkins|php|rails|magento|drupal)\b", re.I)),
    ("ot_ics", re.compile(r"\b(scada|plc|ics|rtu|siemens|schneider|rockwell|hitachi\s+energy|modbus|hmi|bacnet|industrial)\b", re.I)),
    ("cloud_identity", re.compile(r"\b(active\s+directory|ldap|kerberos|oauth|saml|okta|pingid|pingidm|keycloak|entra|azure|aws|kubernetes|docker|vmware\s+esxi|vcenter)\b", re.I)),
    ("os_kernel", re.compile(r"\b(linux\s+kernel|windows\s+kernel|win32k|clfs|sudo|openssh|glibc|systemd|android|ios)\b", re.I)),
    ("browser_client", re.compile(r"\b(chrome|chromium|firefox|safari|edge|webkit|v8|acrobat|pdf\s+reader|office|word|excel)\b", re.I)),
]


def classify_edge_exposure(text: str) -> str:
    """Classify a CVE's exposure surface into a coarse internet-facing risk category."""
    blob = text or ""
    for label, pattern in _EXPOSURE_RULES:
        if pattern.search(blob):
            return label
    return "library_other"


def classify_exploit_maturity(
    *,
    is_kev: bool,
    has_poc_ref: bool,
    github_poc_count: int,
    verif_status: str,
    title_desc_blob: str,
    source_names: set[str],
) -> int:
    """Assign exploit maturity tier in {0, 1, 2, 3}.

    0: no exploit signal
    1: unverified chatter or bare repo mention
    2: credible PoC reference / GitHub PoC / NVD Exploit tag
    3: weaponized (Metasploit, Nuclei, KEV, confirmed active exploitation)
    """
    if is_kev or verif_status == "confirmed_exploited" or _WEAPONIZED_RE.search(title_desc_blob):
        return 3
    if has_poc_ref or github_poc_count >= 2 or _POC_RE.search(title_desc_blob):
        return 2
    if github_poc_count >= 1 or (
        ({"rss_osint", "dynamic_osint", "alienvault_otx"} & source_names)
        and _CHATTER_RE.search(title_desc_blob)
    ):
        return 1
    return 0


def _parse_cvss_vector(vec: str | None) -> tuple[bool, bool, bool, bool]:
    """Return (av_network, low_complexity, no_privs, no_user_interaction) from a CVSS v3 vector."""
    if not vec:
        return False, False, False, False
    up = vec.upper()
    return (
        "AV:N" in up,
        "AC:L" in up,
        "PR:N" in up,
        "UI:N" in up,
    )


def build_cve_feature_vectors(
    records: list[dict[str, Any]],
    entities_by_rec: dict[str, list[dict[str, Any]]],
    *,
    as_of: datetime,
    epss_deltas: dict[str, dict[str, float]] | None = None,
    agent2_forecasts: dict[tuple[str, str], dict[str, Any]] | None = None,
    agent2_clusters_by_cve: dict[str, list[dict[str, Any]]] | None = None,
    feedback_by_cve: dict[str, str] | None = None,
    alias_map: dict[tuple[str, str], tuple[str, str]] | None = None,
    known_kev_cves: set[str] | None = None,
    max_cves: int = 2000,
) -> list[VulnFeatureVector]:
    """Build strictly look-ahead-free feature vectors per CVE known on or before `as_of`."""
    ref = to_ist(as_of) or as_of
    t_7d = ref - timedelta(days=7)
    epss_map = epss_deltas or {}
    a2_map = agent2_forecasts or {}
    a2_clusters = agent2_clusters_by_cve or {}
    fb_map = feedback_by_cve or {}
    kev_set = known_kev_cves or set()

    by_cve: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for rec in records:
        cve = str(rec.get("cve_id") or "").strip().upper()
        if cve.startswith("CVE-"):
            by_cve[cve].append(rec)

    vectors: list[VulnFeatureVector] = []
    for cve_id, recs in by_cve.items():
        cvss_v3: float | None = None
        cvss_v4: float | None = None
        cvss_vec: str | None = None
        epss_score: float | None = None
        epss_pct: float | None = None
        is_kev = cve_id in kev_set
        has_poc_ref = False
        github_poc_count = 0
        otx_pulse_count = 0
        osint_7d = 0
        trust_weights: list[float] = []
        sources: set[str] = set()
        verif_statuses: set[str] = set()
        earliest_obs: datetime | None = None
        cwes: set[str] = set()
        vendors: set[str] = set()
        products: set[str] = set()
        actors: set[str] = set()
        malware: set[str] = set()
        text_parts: list[str] = []

        for rec in recs:
            src = str(rec.get("source_name") or "")
            sources.add(src)
            verif = str(rec.get("verification_status") or "unverified")
            verif_statuses.add(verif)
            trust_weights.append(record_trust_weight(rec))
            obs = rec["observed_at"]
            if earliest_obs is None or obs < earliest_obs:
                earliest_obs = obs

            title = str(rec.get("title") or "")
            desc = str(rec.get("description") or "")
            text_parts.append(f"{title} {desc}"[:600])

            vm = rec.get("vulnerability_metrics") or {}
            if vm.get("cvss_v3_score") is not None:
                val = float(vm["cvss_v3_score"])
                cvss_v3 = val if cvss_v3 is None else max(cvss_v3, val)
            if vm.get("cvss_v4_score") is not None:
                val = float(vm["cvss_v4_score"])
                cvss_v4 = val if cvss_v4 is None else max(cvss_v4, val)
            if vm.get("cvss_v3_vector") and not cvss_vec:
                cvss_vec = str(vm["cvss_v3_vector"])
            if vm.get("epss_score") is not None:
                val = float(vm["epss_score"])
                epss_score = val if epss_score is None else max(epss_score, val)
            if vm.get("epss_percentile") is not None:
                val = float(vm["epss_percentile"])
                epss_pct = val if epss_pct is None else max(epss_pct, val)
            if vm.get("is_kev") or verif == "confirmed_exploited":
                is_kev = True
            if vm.get("has_poc_reference"):
                has_poc_ref = True
            for cwe in vm.get("cwe_ids") or []:
                cwes.add(str(cwe).upper())

            if src == "dynamic_osint" and "[github]" in title.lower():
                github_poc_count += 1
            if src == "alienvault_otx":
                otx_pulse_count += 1
            if src in {"rss_osint", "dynamic_osint", "alienvault_otx"} and obs >= t_7d:
                osint_7d += 1

            for raw_ent in entities_by_rec.get(rec["record_id"], []):
                for etype, cname, dname in canonicalize_entity(raw_ent, alias_map=alias_map):
                    if etype == "cwe":
                        cwes.add(cname)
                    elif etype == "vendor":
                        vendors.add(cname)
                    elif etype == "product":
                        products.add(cname)
                    elif etype == "threat_actor":
                        actors.add(dname)
                    elif etype == "malware":
                        malware.add(dname)

        # Pull compact epss_history metrics/deltas when available
        ed = epss_map.get(cve_id) or {}
        if epss_score is None and ed.get("epss_score") is not None:
            epss_score = float(ed["epss_score"])
        if epss_pct is None and ed.get("epss_percentile") is not None:
            epss_pct = float(ed["epss_percentile"])
        delta_7d = float(ed.get("delta_7d") or 0.0)
        delta_30d = float(ed.get("delta_30d") or 0.0)

        blob = " ".join(text_parts)
        exposure = classify_edge_exposure(f"{' '.join(vendors)} {' '.join(products)} {blob}")
        maturity = classify_exploit_maturity(
            is_kev=is_kev,
            has_poc_ref=has_poc_ref,
            github_poc_count=github_poc_count,
            verif_status="confirmed_exploited" if is_kev else ("corroborated" if "corroborated" in verif_statuses else "unverified"),
            title_desc_blob=blob,
            source_names=sources,
        )

        # Fuse Agent 2 surge scores & graph centrality from linked entities
        surge_scores: list[float] = []
        pr_scores: list[float] = []
        kev_neighbors = 0
        linked_actors = set(actors)
        linked_malware = set(malware)

        entity_keys: list[tuple[str, str]] = (
            [("vendor", v) for v in vendors]
            + [("product", p) for p in products]
            + [("cwe", c.lower()) for c in cwes]
            + [("threat_actor", a.lower()) for a in actors]
            + [("malware", m.lower()) for m in malware]
        )
        for key in entity_keys:
            fc = a2_map.get(key)
            if fc is None:
                continue
            surge_scores.append(float(fc.get("forecast_score") or 0.0))
            pr_scores.append(float(fc.get("graph_centrality") or 0.0))
            kev_neighbors += int(fc.get("kev_count_7d") or 0)
            for a in fc.get("linked_actors") or []:
                linked_actors.add(str(a))
            for m in fc.get("linked_malware") or []:
                linked_malware.add(str(m))

        has_pre_cve_cluster = False
        for cl in a2_clusters.get(cve_id, []):
            if cl.get("has_pre_cve_signals"):
                has_pre_cve_cluster = True
            for a in cl.get("threat_actors") or []:
                linked_actors.add(str(a))
            for m in cl.get("malware_families") or []:
                linked_malware.add(str(m))

        cvss_eff = max([x for x in (cvss_v4, cvss_v3) if x is not None], default=0.0)
        av_net, low_cx, no_priv, no_ui = _parse_cvss_vector(cvss_vec)
        age_days = max(0.0, (ref - earliest_obs).total_seconds() / 86400.0) if earliest_obs else 0.0
        disagreement = (
            ("unverified" in verif_statuses and "corroborated" in verif_statuses and maturity >= 1)
            or (cvss_eff >= 8.0 and (epss_score is not None and epss_score < 0.05) and maturity >= 1)
        )
        agent1_verified = fb_map.get(cve_id) == "resolved" or ("confirmed_exploited" in verif_statuses)

        vectors.append(
            VulnFeatureVector(
                cve_id=cve_id,
                as_of=ref,
                cvss_v3_score=cvss_v3,
                cvss_v4_score=cvss_v4,
                cvss_effective=round(cvss_eff, 2),
                attack_vector_network=av_net,
                low_complexity=low_cx,
                no_privs_required=no_priv,
                no_user_interaction=no_ui,
                edge_exposure_class=exposure,
                cve_age_days=round(age_days, 2),
                cwe_ids=sorted(cwes)[:10],
                vendors=sorted(vendors)[:8],
                products=sorted(products)[:8],
                epss_score=round(epss_score, 5) if epss_score is not None else None,
                epss_percentile=round(epss_pct, 5) if epss_pct is not None else None,
                delta_epss_7d=round(delta_7d, 5),
                delta_epss_30d=round(delta_30d, 5),
                is_already_kev=is_kev,
                exploit_maturity_tier=maturity,
                github_poc_count=github_poc_count,
                otx_pulse_count=otx_pulse_count,
                osint_mentions_7d=osint_7d,
                corroborating_sources=len(sources),
                avg_source_trust=round(sum(trust_weights) / len(trust_weights), 3) if trust_weights else 0.5,
                agent1_verified=agent1_verified,
                agent2_max_surge_score=round(max(surge_scores), 4) if surge_scores else 0.0,
                agent2_avg_surge_score=round(sum(surge_scores) / len(surge_scores), 4) if surge_scores else 0.0,
                agent2_max_pagerank=round(max(pr_scores), 4) if pr_scores else 0.0,
                agent2_linked_actors=sorted(linked_actors)[:10],
                agent2_linked_malware=sorted(linked_malware)[:10],
                agent2_linked_kev_neighbors=min(50, kev_neighbors),
                agent2_has_pre_cve_cluster=has_pre_cve_cluster,
                missing_cvss=(cvss_v3 is None and cvss_v4 is None),
                missing_epss=(epss_score is None),
                source_disagreement=disagreement,
            )
        )

    # Prioritize CVEs with richest risk signal before applying `max_cves` cap
    vectors.sort(
        key=lambda v: (
            v.is_already_kev,
            v.exploit_maturity_tier,
            v.epss_score or 0.0,
            v.agent2_max_surge_score,
            v.cvss_effective,
        ),
        reverse=True,
    )
    return vectors[:max_cves]
