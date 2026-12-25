"""Temporal threat knowledge graph construction, PageRank centrality, and community clustering."""

from __future__ import annotations

from collections import defaultdict, deque
from datetime import datetime
import math
import re
from typing import Any
from uuid import NAMESPACE_URL, uuid5

from agents.activity_forecasting_agent.engine.canonicalizer import (
    canonicalize_entity,
    deterministic_edge_id,
    deterministic_node_id,
    record_trust_weight,
)
from shared.time_utils import to_utc

MAX_GRAPH_NODES = 2500
MAX_GRAPH_EDGES = 5000
MAX_CLUSTERS = 100
IOC_TYPES = {"ip", "domain", "hash", "url"}
CLUSTER_ANCHOR_TYPES = {"threat_actor", "malware", "campaign", "product"}
_STOPWORDS = {
    "the", "and", "for", "with", "that", "this", "from", "are", "was", "were",
    "have", "has", "new", "alert", "report", "reports", "warning", "security",
    "vulnerability", "vulnerabilities", "critical", "active", "actively", "under",
    "attack", "attacks", "threat", "actors", "actor", "flaw", "flaws", "bug",
}
_TOKEN_RE = re.compile(r"[a-z0-9]{3,}")

_EDGE_RULES: dict[tuple[str, str], str] = {
    ("campaign", "threat_actor"): "attributed_to",
    ("campaign", "malware"): "uses",
    ("campaign", "cve"): "exploits",
    ("campaign", "product"): "targets",
    ("campaign", "vendor"): "targets",
    ("campaign", "attack_technique"): "employs_technique",
    ("campaign", "ip"): "uses_ioc",
    ("campaign", "domain"): "uses_ioc",
    ("campaign", "hash"): "uses_ioc",
    ("threat_actor", "malware"): "uses",
    ("threat_actor", "cve"): "exploits",
    ("threat_actor", "product"): "targets",
    ("threat_actor", "vendor"): "targets",
    ("threat_actor", "attack_technique"): "employs_technique",
    ("threat_actor", "ip"): "uses_ioc",
    ("threat_actor", "domain"): "uses_ioc",
    ("threat_actor", "hash"): "uses_ioc",
    ("malware", "cve"): "exploits",
    ("malware", "product"): "targets",
    ("malware", "vendor"): "targets",
    ("malware", "attack_technique"): "employs_technique",
    ("malware", "ip"): "uses_ioc",
    ("malware", "domain"): "uses_ioc",
    ("malware", "hash"): "uses_ioc",
    ("cve", "product"): "affects",
    ("cve", "vendor"): "affects",
    ("cve", "cwe"): "has_weakness",
    ("cve", "attack_technique"): "employs_technique",
    ("cve", "ip"): "observed_with_ioc",
    ("cve", "domain"): "observed_with_ioc",
    ("cve", "hash"): "observed_with_ioc",
    ("vendor", "product"): "produces",
    ("product", "cwe"): "exhibits_weakness",
}


def _headline_fingerprint(title: str) -> str:
    tokens = sorted({t for t in _TOKEN_RE.findall((title or "").lower()) if t not in _STOPWORDS})
    return " ".join(tokens[:6])


def _compute_pagerank(
    node_ids: set[str],
    edge_rows: list[dict[str, Any]],
    *,
    damping: float = 0.85,
    iterations: int = 15,
) -> dict[str, float]:
    """Compute weighted undirected PageRank scores normalized to [0, 1]."""
    if not node_ids:
        return {}
    adj: dict[str, list[tuple[str, float]]] = defaultdict(list)
    weighted_deg: dict[str, float] = defaultdict(float)
    for e in edge_rows:
        u = e["source_node_id"]
        v = e["target_node_id"]
        if u not in node_ids or v not in node_ids:
            continue
        w = max(0.01, float(e["weight"]))
        adj[u].append((v, w))
        adj[v].append((u, w))
        weighted_deg[u] += w
        weighted_deg[v] += w

    n = len(node_ids)
    pr = {nid: 1.0 / n for nid in node_ids}
    base = (1.0 - damping) / n
    for _ in range(iterations):
        new_pr = {nid: base for nid in node_ids}
        dangling_sum = sum(pr[nid] for nid in node_ids if weighted_deg.get(nid, 0.0) <= 0.0)
        dangling_share = damping * dangling_sum / n
        for u in node_ids:
            deg = weighted_deg.get(u, 0.0)
            if deg <= 0.0:
                continue
            contrib = damping * pr[u] / deg
            for v, w in adj[u]:
                new_pr[v] += contrib * w
        if dangling_share > 0:
            for nid in node_ids:
                new_pr[nid] += dangling_share
        pr = new_pr

    max_pr = max(pr.values(), default=1.0)
    return {nid: (val / max_pr if max_pr > 0 else 0.0) for nid, val in pr.items()}


def _build_community_clusters(
    cluster_records: list[dict[str, Any]],
    node_stats: dict[str, dict[str, Any]],
    edge_stats: dict[str, dict[str, Any]],
    *,
    max_clusters: int,
) -> list[dict[str, Any]]:
    """Group multi-source campaigns using connected components over actors, malware, campaigns, products, and shared IOCs.

    Ultra-high-degree generic hubs (e.g., vendor nodes or products appearing in >15 records) are
    excluded from bridging edges so unrelated campaigns don't collapse into one giant component.
    """
    if not cluster_records:
        return []

    # Collect per-anchor participating records & eligible bridging edges
    eligible_nodes: set[str] = set()
    rec_to_anchors: dict[str, list[str]] = defaultdict(list)
    for item in cluster_records:
        rec_id = item["record_id"]
        anchors = item["anchor_nids"]
        for nid in anchors:
            eligible_nodes.add(nid)
            rec_to_anchors[rec_id].append(nid)

    if not eligible_nodes:
        return []

    # Map shared IOCs appearing in >=2 campaign records (but <=12 to skip noisy CDNs/scanners)
    ioc_to_recs: dict[str, set[str]] = defaultdict(set)
    for item in cluster_records:
        for ioc_nid in item["ioc_nids"]:
            ioc_to_recs[ioc_nid].add(item["record_id"])
    bridging_iocs = {nid for nid, rids in ioc_to_recs.items() if 2 <= len(rids) <= 12}

    adj: dict[str, set[str]] = defaultdict(set)
    for e in edge_stats.values():
        u, v = e["source_node_id"], e["target_node_id"]
        u_type, v_type = e["source_type"], e["target_type"]
        if u in eligible_nodes and v in eligible_nodes:
            # Skip bridging across overly common products or dual-use malware/tools so unrelated campaigns stay distinct
            u_deg_ok = (
                (u_type != "product" or len(node_stats[u]["record_ids"]) <= 15)
                and (u_type != "malware" or len(node_stats[u]["record_ids"]) <= 10)
            )
            v_deg_ok = (
                (v_type != "product" or len(node_stats[v]["record_ids"]) <= 15)
                and (v_type != "malware" or len(node_stats[v]["record_ids"]) <= 10)
            )
            if u_deg_ok and v_deg_ok and (u_type in {"threat_actor", "malware", "campaign"} or v_type in {"threat_actor", "malware", "campaign"}):
                adj[u].add(v)
                adj[v].add(u)

    # Also bridge anchor nodes that share the exact same rare IOC across records
    ioc_to_anchors: dict[str, set[str]] = defaultdict(set)
    for item in cluster_records:
        for ioc_nid in item["ioc_nids"]:
            if ioc_nid in bridging_iocs:
                for an in item["anchor_nids"]:
                    if node_stats[an]["entity_type"] in {"threat_actor", "malware", "campaign"}:
                        ioc_to_anchors[ioc_nid].add(an)
    for an_set in ioc_to_anchors.values():
        an_list = list(an_set)
        if len(an_list) <= 8:
            for i in range(len(an_list)):
                for j in range(i + 1, len(an_list)):
                    adj[an_list[i]].add(an_list[j])
                    adj[an_list[j]].add(an_list[i])

    # Connected components BFS
    node_to_comp: dict[str, int] = {}
    comp_members: dict[int, list[str]] = {}
    comp_id = 0
    for nid in sorted(eligible_nodes):
        if nid in node_to_comp:
            continue
        q = deque([nid])
        node_to_comp[nid] = comp_id
        members = [nid]
        while q:
            cur = q.popleft()
            for nxt in adj.get(cur, ()):
                if nxt not in node_to_comp:
                    node_to_comp[nxt] = comp_id
                    members.append(nxt)
                    q.append(nxt)
        comp_members[comp_id] = members
        comp_id += 1

    # Aggregate each record into its component(s)
    type_priority = {"campaign": 0, "threat_actor": 1, "malware": 2, "product": 3}
    cluster_buckets: dict[int, dict[str, Any]] = {}
    for cid, members in comp_members.items():
        # Pick the highest-priority, highest-weighted anchor as canonical cluster key/title
        anchor_nid = min(
            members,
            key=lambda m: (
                type_priority.get(node_stats[m]["entity_type"], 9),
                -node_stats[m]["weighted_score"],
                node_stats[m]["canonical_name"],
            ),
        )
        ans = node_stats[anchor_nid]
        atype = ans["entity_type"]
        aval = ans["canonical_name"]
        adisp = ans["display_name"]
        if atype == "threat_actor":
            title = f"Actor Campaign: {adisp}"
        elif atype == "malware":
            title = f"Malware Activity: {adisp}"
        elif atype == "campaign":
            title = f"Campaign: {adisp}"
        else:
            title = f"Product Signal Cluster: {adisp}"
        ckey = f"{atype}:{aval}"
        cluster_buckets[cid] = {
            "cluster_id": str(uuid5(NAMESPACE_URL, f"agent2-cluster:{ckey}")),
            "cluster_key": ckey[:256],
            "title": title[:512],
            "primary_entity_type": atype,
            "primary_entity": aval[:256],
            "record_ids": set(),
            "sources": set(),
            "cve_ids": set(),
            "threat_actors": set(),
            "malware_families": set(),
            "attack_techniques": set(),
            "products": set(),
            "has_pre_cve_signals": False,
            "score_sum": 0.0,
            "first_seen_at": None,
            "last_seen_at": None,
        }

    for item in cluster_records:
        cids = {node_to_comp[nid] for nid in item["anchor_nids"] if nid in node_to_comp}
        for cid in cids:
            cb = cluster_buckets[cid]
            if item["record_id"] in cb["record_ids"]:
                continue
            cb["record_ids"].add(item["record_id"])
            cb["sources"].add(item["source_name"])
            cb["cve_ids"].update(item["cves"][:10])
            cb["threat_actors"].update(item["actors"][:10])
            cb["malware_families"].update(item["malware"][:10])
            cb["attack_techniques"].update(item["techniques"][:10])
            cb["products"].update(item["products"][:10])
            if not item["cves"] and item["source_name"] in {"rss_osint", "dynamic_osint", "alienvault_otx"}:
                cb["has_pre_cve_signals"] = True
            cb["score_sum"] += item["trust_w"]
            obs_dt = item["observed_at"]
            if cb["first_seen_at"] is None or obs_dt < cb["first_seen_at"]:
                cb["first_seen_at"] = obs_dt
            if cb["last_seen_at"] is None or obs_dt > cb["last_seen_at"]:
                cb["last_seen_at"] = obs_dt

    qualified = [
        cb
        for cb in cluster_buckets.values()
        if cb["first_seen_at"] is not None
        and (
            len(cb["record_ids"]) >= 2
            or (cb["has_pre_cve_signals"] and (cb["threat_actors"] or cb["malware_families"]))
        )
    ]
    qualified.sort(
        key=lambda c: (len(c["sources"]), c["score_sum"], len(c["record_ids"])),
        reverse=True,
    )
    return [
        {
            "cluster_id": c["cluster_id"],
            "cluster_key": c["cluster_key"],
            "title": c["title"],
            "primary_entity_type": c["primary_entity_type"],
            "primary_entity": c["primary_entity"],
            "record_count": len(c["record_ids"]),
            "source_count": len(c["sources"]),
            "sources": sorted(c["sources"]),
            "cve_ids": sorted(c["cve_ids"])[:25],
            "threat_actors": sorted(c["threat_actors"])[:15],
            "malware_families": sorted(c["malware_families"])[:15],
            "attack_techniques": sorted(c["attack_techniques"])[:15],
            "products": sorted(c["products"])[:15],
            "has_pre_cve_signals": bool(c["has_pre_cve_signals"]),
            "cluster_score": round(
                min(
                    1.0,
                    (len(c["sources"]) * 0.2)
                    + (c["score_sum"] * 0.08)
                    + (0.15 if c["has_pre_cve_signals"] else 0.0),
                ),
                3,
            ),
            "first_seen_at": to_utc(c["first_seen_at"]),
            "last_seen_at": to_utc(c["last_seen_at"]),
        }
        for c in qualified[:max_clusters]
    ]


def build_graph_and_clusters(
    records: list[dict[str, Any]],
    entities_by_rec: dict[str, list[dict[str, Any]]],
    *,
    as_of: datetime,
    alias_map: dict[tuple[str, str], tuple[str, str]] | None = None,
    max_graph_nodes: int = MAX_GRAPH_NODES,
    max_graph_edges: int = MAX_GRAPH_EDGES,
    max_clusters: int = MAX_CLUSTERS,
    edge_decay_half_life_days: float = 21.0,
    enable_ioc_nodes: bool = True,
    max_iocs_per_record: int = 6,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], list[dict[str, Any]], dict[str, dict[str, Any]]]:
    """Construct canonical nodes, temporally decayed typed edges, community clusters, and entity telemetry."""
    node_stats: dict[str, dict[str, Any]] = {}
    edge_stats: dict[str, dict[str, Any]] = {}
    cluster_records: list[dict[str, Any]] = []

    half_life = max(1.0, float(edge_decay_half_life_days))

    for rec in records:
        rec_id = rec["record_id"]
        obs_dt: datetime = rec["observed_at"]
        age_days = max(0.0, (as_of - obs_dt).total_seconds() / 86400.0)
        decay = math.pow(0.5, age_days / half_life)
        src_name = str(rec["source_name"])
        trust_w = record_trust_weight(rec)
        decayed_w = trust_w * decay
        vm = rec.get("vulnerability_metrics") or {}
        is_kev = bool(vm.get("is_kev")) or rec.get("verification_status") == "confirmed_exploited"
        epss_score = vm.get("epss_score")
        has_poc = bool(vm.get("has_poc_reference"))
        title_fp = _headline_fingerprint(str(rec.get("title") or ""))

        canon_entities: dict[str, tuple[str, str, str]] = {}
        if rec.get("cve_id"):
            cve_val = str(rec["cve_id"]).strip().upper()
            if cve_val.startswith("CVE-"):
                nid = deterministic_node_id("cve", cve_val)
                canon_entities[nid] = ("cve", cve_val, cve_val)

        ioc_count = 0
        raw_iocs: list[str] = []
        ioc_nids: list[str] = []
        for raw_ent in entities_by_rec.get(rec_id, []):
            raw_type = str(raw_ent.get("entity_type") or "").lower()
            is_ioc = raw_type in IOC_TYPES
            if is_ioc:
                raw_iocs.append(f"{raw_type}:{raw_ent.get('normalized_value')}")
                if not enable_ioc_nodes or ioc_count >= max_iocs_per_record:
                    continue
            resolved = canonicalize_entity(
                raw_ent,
                alias_map=alias_map,
                include_iocs=(enable_ioc_nodes and is_ioc),
            )
            if is_ioc and resolved:
                ioc_count += 1
            for etype, cname, dname in resolved:
                nid = deterministic_node_id(etype, cname)
                canon_entities[nid] = (etype, cname, dname)
                if etype in IOC_TYPES:
                    ioc_nids.append(nid)

        by_type: dict[str, list[tuple[str, str, str]]] = defaultdict(list)
        for nid, (etype, cname, dname) in canon_entities.items():
            by_type[etype].append((nid, cname, dname))
            ns = node_stats.get(nid)
            if ns is None:
                ns = {
                    "node_id": nid,
                    "entity_type": etype,
                    "canonical_name": cname,
                    "display_name": dname,
                    "aliases": set(),
                    "record_ids": set(),
                    "sources": set(),
                    "kev_cves": set(),
                    "weighted_score": 0.0,
                    "pagerank": 0.0,
                    "sample_record_ids": [],
                    "first_seen_at": obs_dt,
                    "last_seen_at": obs_dt,
                    "events": [],
                    "linked_cve_scores": {},
                    "linked_actor_scores": {},
                    "linked_malware_scores": {},
                }
                node_stats[nid] = ns

            ns["aliases"].add(dname)
            ns["record_ids"].add(rec_id)
            ns["sources"].add(src_name)
            if is_kev and rec.get("cve_id"):
                ns["kev_cves"].add(str(rec["cve_id"]).upper())
            ns["weighted_score"] += decayed_w
            if len(ns["sample_record_ids"]) < 10 and rec_id not in ns["sample_record_ids"]:
                ns["sample_record_ids"].append(rec_id)
            if obs_dt < ns["first_seen_at"]:
                ns["first_seen_at"] = obs_dt
            if obs_dt > ns["last_seen_at"]:
                ns["last_seen_at"] = obs_dt

            ns["events"].append(
                {
                    "record_id": rec_id,
                    "observed_at": obs_dt,
                    "source_name": src_name,
                    "trust_weight": trust_w,
                    "is_kev": is_kev,
                    "epss_score": float(epss_score) if epss_score is not None else None,
                    "has_poc": has_poc,
                    "cve_id": rec.get("cve_id"),
                    "title_fp": title_fp,
                }
            )

        # Deterministic sorting so truncation never drops higher-signal entities arbitrarily
        for et in by_type:
            by_type[et].sort(key=lambda item: item[1])

        cves_in_rec = [c for _, c, _ in by_type.get("cve", [])]
        actors_in_rec = [d for _, _, d in by_type.get("threat_actor", [])]
        malware_in_rec = [d for _, _, d in by_type.get("malware", [])]
        products_in_rec = [c for _, c, _ in by_type.get("product", [])]
        techniques_in_rec = [c for _, c, _ in by_type.get("attack_technique", [])]

        # Score-ranked cross-links (KEV + recency weighted)
        link_boost = (2.0 if is_kev else 0.0) + decayed_w
        for nid in canon_entities:
            ns = node_stats[nid]
            for c in cves_in_rec[:15]:
                ns["linked_cve_scores"][c] = ns["linked_cve_scores"].get(c, 0.0) + link_boost
            for a in actors_in_rec[:12]:
                ns["linked_actor_scores"][a] = ns["linked_actor_scores"].get(a, 0.0) + link_boost
            for m in malware_in_rec[:12]:
                ns["linked_malware_scores"][m] = ns["linked_malware_scores"].get(m, 0.0) + link_boost

        # Create typed directed graph edges for co-occurring entities in this record
        for (src_type, tgt_type), rel_type in _EDGE_RULES.items():
            src_list = by_type.get(src_type, [])[:10]
            tgt_list = by_type.get(tgt_type, [])[:12]
            for src_id, _, src_disp in src_list:
                for tgt_id, _, tgt_disp in tgt_list:
                    if src_id == tgt_id:
                        continue
                    eid = deterministic_edge_id(src_id, rel_type, tgt_id)
                    es = edge_stats.get(eid)
                    if es is None:
                        es = {
                            "edge_id": eid,
                            "source_node_id": src_id,
                            "source_label": src_disp[:256],
                            "source_type": src_type,
                            "target_node_id": tgt_id,
                            "target_label": tgt_disp[:256],
                            "target_type": tgt_type,
                            "relation_type": rel_type,
                            "weight": 0.0,
                            "record_count": 0,
                            "first_seen_at": obs_dt,
                            "last_seen_at": obs_dt,
                        }
                        edge_stats[eid] = es
                    es["weight"] += decayed_w
                    es["record_count"] += 1
                    if obs_dt < es["first_seen_at"]:
                        es["first_seen_at"] = obs_dt
                    if obs_dt > es["last_seen_at"]:
                        es["last_seen_at"] = obs_dt

        # Collect eligible records for community-based campaign clustering
        anchor_nids = [
            nid
            for et in ("campaign", "threat_actor", "malware")
            for nid, _, _ in by_type.get(et, [])
        ]
        if not anchor_nids and products_in_rec and (
            techniques_in_rec or raw_iocs or src_name in {"rss_osint", "dynamic_osint", "alienvault_otx"}
        ):
            anchor_nids = [nid for nid, _, _ in by_type.get("product", [])[:3]]

        if anchor_nids:
            cluster_records.append(
                {
                    "record_id": rec_id,
                    "source_name": src_name,
                    "observed_at": obs_dt,
                    "trust_w": trust_w,
                    "anchor_nids": anchor_nids,
                    "ioc_nids": ioc_nids,
                    "cves": cves_in_rec,
                    "actors": actors_in_rec,
                    "malware": malware_in_rec,
                    "techniques": techniques_in_rec,
                    "products": products_in_rec,
                }
            )

    # Finalize ranked cross-links on every node for forecaster consumption
    for ns in node_stats.values():
        ns["linked_cves"] = [
            k for k, _ in sorted(ns["linked_cve_scores"].items(), key=lambda x: (-x[1], x[0]))[:25]
        ]
        ns["linked_actors"] = [
            k for k, _ in sorted(ns["linked_actor_scores"].items(), key=lambda x: (-x[1], x[0]))[:20]
        ]
        ns["linked_malware"] = [
            k for k, _ in sorted(ns["linked_malware_scores"].items(), key=lambda x: (-x[1], x[0]))[:20]
        ]

    # Materialize top nodes and edges (guaranteed endpoint consistency)
    sorted_nodes = sorted(
        node_stats.values(),
        key=lambda n: (n["weighted_score"], len(n["sources"]), len(n["record_ids"])),
        reverse=True,
    )
    kept_nodes_list = sorted_nodes[:max_graph_nodes]
    kept_node_ids = {n["node_id"] for n in kept_nodes_list}

    sorted_edges = sorted(
        [
            e
            for e in edge_stats.values()
            if e["source_node_id"] in kept_node_ids and e["target_node_id"] in kept_node_ids
        ],
        key=lambda e: (e["weight"], e["record_count"]),
        reverse=True,
    )[:max_graph_edges]

    # Compute weighted undirected PageRank centrality on the kept graph
    pagerank_map = _compute_pagerank(kept_node_ids, sorted_edges)
    for nid, pr_val in pagerank_map.items():
        node_stats[nid]["pagerank"] = pr_val

    node_rows = [
        {
            "node_id": n["node_id"],
            "entity_type": n["entity_type"],
            "canonical_name": n["canonical_name"][:256],
            "display_name": n["display_name"][:256],
            "aliases": sorted(n["aliases"])[:12],
            "record_count": len(n["record_ids"]),
            "source_count": len(n["sources"]),
            "kev_count": len(n["kev_cves"]),
            "weighted_score": round(float(n["weighted_score"]), 3),
            "sample_record_ids": n["sample_record_ids"],
            "first_seen_at": to_utc(n["first_seen_at"]),
            "last_seen_at": to_utc(n["last_seen_at"]),
        }
        for n in kept_nodes_list
    ]

    edge_rows = [
        {
            "edge_id": e["edge_id"],
            "source_node_id": e["source_node_id"],
            "source_label": e["source_label"],
            "source_type": e["source_type"],
            "target_node_id": e["target_node_id"],
            "target_label": e["target_label"],
            "target_type": e["target_type"],
            "relation_type": e["relation_type"],
            "weight": round(float(e["weight"]), 3),
            "record_count": int(e["record_count"]),
            "first_seen_at": to_utc(e["first_seen_at"]),
            "last_seen_at": to_utc(e["last_seen_at"]),
        }
        for e in sorted_edges
    ]

    cluster_rows = _build_community_clusters(
        cluster_records, node_stats, edge_stats, max_clusters=max_clusters
    )

    return node_rows, edge_rows, cluster_rows, node_stats
