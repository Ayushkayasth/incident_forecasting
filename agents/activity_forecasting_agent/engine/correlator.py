"""Temporal threat knowledge graph construction and multi-source campaign clustering."""

from __future__ import annotations

from collections import defaultdict
from datetime import datetime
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

_EDGE_RULES: dict[tuple[str, str], str] = {
    ("threat_actor", "malware"): "uses",
    ("threat_actor", "cve"): "exploits",
    ("threat_actor", "product"): "targets",
    ("threat_actor", "vendor"): "targets",
    ("threat_actor", "attack_technique"): "employs_technique",
    ("malware", "cve"): "exploits",
    ("malware", "product"): "targets",
    ("malware", "vendor"): "targets",
    ("malware", "attack_technique"): "employs_technique",
    ("cve", "product"): "affects",
    ("cve", "vendor"): "affects",
    ("cve", "cwe"): "has_weakness",
    ("cve", "attack_technique"): "employs_technique",
    ("product", "cwe"): "exhibits_weakness",
}


def build_graph_and_clusters(
    records: list[dict[str, Any]],
    entities_by_rec: dict[str, list[dict[str, Any]]],
    *,
    as_of: datetime,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], list[dict[str, Any]], dict[str, dict[str, Any]]]:
    """Construct canonical nodes, typed temporal edges, campaign clusters, and entity telemetry."""
    node_stats: dict[str, dict[str, Any]] = {}
    edge_stats: dict[str, dict[str, Any]] = {}
    cluster_buckets: dict[str, dict[str, Any]] = {}

    for rec in records:
        rec_id = rec["record_id"]
        obs_dt: datetime = rec["observed_at"]
        src_name = str(rec["source_name"])
        trust_w = record_trust_weight(rec)
        vm = rec.get("vulnerability_metrics") or {}
        is_kev = bool(vm.get("is_kev")) or rec.get("verification_status") == "confirmed_exploited"
        epss_score = vm.get("epss_score")
        has_poc = bool(vm.get("has_poc_reference"))

        canon_entities: dict[str, tuple[str, str, str]] = {}
        if rec.get("cve_id"):
            cve_val = str(rec["cve_id"]).strip().upper()
            if cve_val.startswith("CVE-"):
                nid = deterministic_node_id("cve", cve_val)
                canon_entities[nid] = ("cve", cve_val, cve_val)

        raw_iocs: list[str] = []
        for raw_ent in entities_by_rec.get(rec_id, []):
            raw_type = str(raw_ent.get("entity_type") or "").lower()
            if raw_type in {"ip", "domain", "hash", "url"}:
                raw_iocs.append(f"{raw_type}:{raw_ent.get('normalized_value')}")
            for etype, cname, dname in canonicalize_entity(raw_ent):
                nid = deterministic_node_id(etype, cname)
                canon_entities[nid] = (etype, cname, dname)

        # Track per-record node participation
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
                    "sample_record_ids": [],
                    "first_seen_at": obs_dt,
                    "last_seen_at": obs_dt,
                    "events": [],
                    "linked_cves": set(),
                    "linked_actors": set(),
                    "linked_malware": set(),
                }
                node_stats[nid] = ns

            ns["aliases"].add(dname)
            ns["record_ids"].add(rec_id)
            ns["sources"].add(src_name)
            if is_kev and rec.get("cve_id"):
                ns["kev_cves"].add(str(rec["cve_id"]).upper())
            ns["weighted_score"] += trust_w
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
                }
            )

        # Cross-link metadata for forecasts
        cves_in_rec = [c for _, c, _ in by_type.get("cve", [])]
        actors_in_rec = [d for _, _, d in by_type.get("threat_actor", [])]
        malware_in_rec = [d for _, _, d in by_type.get("malware", [])]
        products_in_rec = [c for _, c, _ in by_type.get("product", [])]
        techniques_in_rec = [c for _, c, _ in by_type.get("attack_technique", [])]

        for nid in canon_entities:
            ns = node_stats[nid]
            for c in cves_in_rec[:10]:
                if len(ns["linked_cves"]) < 25:
                    ns["linked_cves"].add(c)
            for a in actors_in_rec[:10]:
                if len(ns["linked_actors"]) < 20:
                    ns["linked_actors"].add(a)
            for m in malware_in_rec[:10]:
                if len(ns["linked_malware"]) < 20:
                    ns["linked_malware"].add(m)

        # Create typed directed graph edges for co-occurring entities in this record
        # Cap combinations per record so noisy giant advisories stay bounded.
        for (src_type, tgt_type), rel_type in _EDGE_RULES.items():
            src_list = by_type.get(src_type, [])[:6]
            tgt_list = by_type.get(tgt_type, [])[:8]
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
                    es["weight"] += trust_w
                    es["record_count"] += 1
                    if obs_dt < es["first_seen_at"]:
                        es["first_seen_at"] = obs_dt
                    if obs_dt > es["last_seen_at"]:
                        es["last_seen_at"] = obs_dt

        # Multi-source campaign & pre-CVE clustering (exclude plain NVD/EPSS CVE-only rows)
        if actors_in_rec or malware_in_rec or (products_in_rec and (techniques_in_rec or raw_iocs or src_name in {"rss_osint", "dynamic_osint", "alienvault_otx"})):
            if actors_in_rec:
                anchor_type, anchor_val = "threat_actor", actors_in_rec[0].lower()
                title = f"Actor Campaign: {actors_in_rec[0]}"
            elif malware_in_rec:
                anchor_type, anchor_val = "malware", malware_in_rec[0].lower()
                title = f"Malware Activity: {malware_in_rec[0]}"
            else:
                anchor_type, anchor_val = "product", products_in_rec[0].lower()
                title = f"Product Signal Cluster: {products_in_rec[0]}"

            ckey = f"{anchor_type}:{anchor_val}"
            cb = cluster_buckets.get(ckey)
            if cb is None:
                cb = {
                    "cluster_id": str(uuid5(NAMESPACE_URL, f"agent2-cluster:{ckey}")),
                    "cluster_key": ckey[:256],
                    "title": title[:512],
                    "primary_entity_type": anchor_type,
                    "primary_entity": anchor_val[:256],
                    "record_ids": set(),
                    "sources": set(),
                    "cve_ids": set(),
                    "threat_actors": set(),
                    "malware_families": set(),
                    "attack_techniques": set(),
                    "products": set(),
                    "has_pre_cve_signals": False,
                    "score_sum": 0.0,
                    "first_seen_at": obs_dt,
                    "last_seen_at": obs_dt,
                }
                cluster_buckets[ckey] = cb

            cb["record_ids"].add(rec_id)
            cb["sources"].add(src_name)
            cb["cve_ids"].update(cves_in_rec[:10])
            cb["threat_actors"].update(actors_in_rec[:10])
            cb["malware_families"].update(malware_in_rec[:10])
            cb["attack_techniques"].update(techniques_in_rec[:10])
            cb["products"].update(products_in_rec[:10])
            if not cves_in_rec and src_name in {"rss_osint", "dynamic_osint", "alienvault_otx"}:
                cb["has_pre_cve_signals"] = True
            cb["score_sum"] += trust_w
            if obs_dt < cb["first_seen_at"]:
                cb["first_seen_at"] = obs_dt
            if obs_dt > cb["last_seen_at"]:
                cb["last_seen_at"] = obs_dt

    # Materialize top nodes, ensuring any endpoint of a kept edge is retained
    sorted_nodes = sorted(
        node_stats.values(),
        key=lambda n: (n["weighted_score"], len(n["sources"]), len(n["record_ids"])),
        reverse=True,
    )
    kept_nodes_list = sorted_nodes[:MAX_GRAPH_NODES]
    kept_node_ids = {n["node_id"] for n in kept_nodes_list}

    sorted_edges = sorted(
        [
            e
            for e in edge_stats.values()
            if e["source_node_id"] in kept_node_ids and e["target_node_id"] in kept_node_ids
        ],
        key=lambda e: (e["weight"], e["record_count"]),
        reverse=True,
    )[:MAX_GRAPH_EDGES]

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

    # Materialize clusters with >= 2 records or pre-CVE multi-entity signals
    qualified_clusters = [
        cb
        for cb in cluster_buckets.values()
        if len(cb["record_ids"]) >= 2 or (cb["has_pre_cve_signals"] and (cb["threat_actors"] or cb["malware_families"]))
    ]
    qualified_clusters.sort(
        key=lambda c: (len(c["sources"]), c["score_sum"], len(c["record_ids"])),
        reverse=True,
    )
    cluster_rows = [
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
                min(1.0, (len(c["sources"]) * 0.2) + (c["score_sum"] * 0.08) + (0.15 if c["has_pre_cve_signals"] else 0.0)),
                3,
            ),
            "first_seen_at": to_utc(c["first_seen_at"]),
            "last_seen_at": to_utc(c["last_seen_at"]),
        }
        for c in qualified_clusters[:MAX_CLUSTERS]
    ]

    return node_rows, edge_rows, cluster_rows, node_stats
