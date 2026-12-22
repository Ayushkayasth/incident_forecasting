"""Statistical external threat-activity forecasting engine (look-ahead-free)."""

from __future__ import annotations

from datetime import datetime, timedelta
import math
from typing import Any
from uuid import uuid4

from shared.schemas.activity import ThreatTrendLabel
from shared.time_utils import to_utc

FORECASTABLE_TYPES = {
    "vendor",
    "product",
    "threat_actor",
    "malware",
    "attack_technique",
    "cwe",
}
MAX_FORECASTS_PER_RUN = 500


def _linear_slope(values: list[float]) -> float:
    n = len(values)
    if n < 2:
        return 0.0
    x_mean = (n - 1) / 2.0
    y_mean = sum(values) / n
    num = sum((i - x_mean) * (y - y_mean) for i, y in enumerate(values))
    den = sum((i - x_mean) ** 2 for i in range(n))
    return num / den if den > 0 else 0.0


def compute_activity_forecasts(
    node_stats: dict[str, dict[str, Any]],
    edge_rows: list[dict[str, Any]],
    *,
    run_id: str,
    as_of: datetime,
    horizon_days: int = 7,
) -> tuple[list[dict[str, Any]], int, int]:
    """Compute 7-day activity surge forecasts across threat actors, malware, products, vendors, and CWEs."""
    degree_by_node: dict[str, int] = {}
    for e in edge_rows:
        src_id = e["source_node_id"]
        tgt_id = e["target_node_id"]
        degree_by_node[src_id] = degree_by_node.get(src_id, 0) + 1
        degree_by_node[tgt_id] = degree_by_node.get(tgt_id, 0) + 1
    max_degree = max(degree_by_node.values(), default=1)

    t_24h = as_of - timedelta(hours=24)
    t_7d = as_of - timedelta(days=7)
    t_30d = as_of - timedelta(days=30)
    as_of_utc = to_utc(as_of)

    candidates: list[dict[str, Any]] = []
    for nid, ns in node_stats.items():
        etype = ns["entity_type"]
        if etype not in FORECASTABLE_TYPES:
            continue

        events_30d = [ev for ev in ns["events"] if t_30d <= ev["observed_at"] <= as_of]
        if len(events_30d) < 2:
            continue

        seen_30d_recs = {ev["record_id"] for ev in events_30d}
        events_7d = [ev for ev in events_30d if ev["observed_at"] >= t_7d]
        events_24h = [ev for ev in events_7d if ev["observed_at"] >= t_24h]

        count_30d = len(seen_30d_recs)
        count_7d = len({ev["record_id"] for ev in events_7d})
        count_24h = len({ev["record_id"] for ev in events_24h})

        sources_7d = {ev["source_name"] for ev in events_7d}
        kev_7d = len({ev["cve_id"] for ev in events_7d if ev["is_kev"] and ev["cve_id"]})
        high_epss_7d = len(
            {
                ev["cve_id"]
                for ev in events_7d
                if ev["epss_score"] is not None and ev["epss_score"] >= 0.5 and ev["cve_id"]
            }
        )
        avg_trust_7d = (
            sum(ev["trust_weight"] for ev in events_7d) / len(events_7d) if events_7d else 0.4
        )

        # Prior 23-day baseline rate (strictly non-overlapping with the recent 7-day window)
        prior_23d_count = max(0, count_30d - count_7d)
        baseline_daily_rate = prior_23d_count / 23.0
        recent_daily_rate = count_7d / 7.0
        velocity_ratio = (recent_daily_rate + 0.05) / (baseline_daily_rate + 0.05)

        expected_7d = max(baseline_daily_rate * 7.0, 0.35)
        poisson_z = (count_7d - expected_7d) / math.sqrt(expected_7d)

        # Weekly bucket trend across last 4 weeks [oldest -> newest]
        weekly_counts = [0.0, 0.0, 0.0, 0.0]
        seen_week_recs: list[set[str]] = [set(), set(), set(), set()]
        for ev in events_30d:
            days_ago = max(0.0, (as_of - ev["observed_at"]).total_seconds() / 86400.0)
            bucket = 3 - min(3, int(days_ago // 7.5))
            seen_week_recs[bucket].add(ev["record_id"])
        for idx in range(4):
            weekly_counts[idx] = float(len(seen_week_recs[idx]))
        trend_slope = _linear_slope(weekly_counts)

        graph_centrality = degree_by_node.get(nid, 0) / max_degree

        # Composite surge forecast score in [0.0, 1.0]
        z_component = min(1.0, max(0.0, poisson_z / 5.0))
        vel_component = min(1.0, max(0.0, (velocity_ratio - 1.0) / 3.0))
        diversity_component = min(1.0, len(sources_7d) / 4.0)
        severity_component = min(
            1.0, (kev_7d * 0.35) + (high_epss_7d * 0.2) + (avg_trust_7d * 0.25)
        )
        slope_component = min(1.0, max(0.0, trend_slope / 4.0))

        forecast_score = min(
            1.0,
            max(
                0.0,
                0.32 * z_component
                + 0.22 * vel_component
                + 0.16 * diversity_component
                + 0.15 * severity_component
                + 0.08 * graph_centrality
                + 0.07 * slope_component,
            ),
        )

        # EWMA-smoothed 7-day forward volume projection
        predicted_next_7d = max(
            0.0,
            round((0.65 * count_7d) + (0.35 * expected_7d) + max(0.0, trend_slope * 0.5), 2),
        )

        if count_7d >= 3 and (poisson_z >= 2.0 or velocity_ratio >= 2.2) and forecast_score >= 0.52:
            trend_label = ThreatTrendLabel.SURGE
        elif forecast_score >= 0.34 or (count_7d >= 2 and velocity_ratio >= 1.45):
            trend_label = ThreatTrendLabel.ELEVATED
        elif count_30d >= 4 and velocity_ratio <= 0.6:
            trend_label = ThreatTrendLabel.DECLINING
        else:
            trend_label = ThreatTrendLabel.STABLE

        # Uncertainty is high when activity is rising or elevated, yet authoritative corroboration is low
        auth_ratio = min(1.0, (kev_7d + (1 if len(sources_7d) >= 2 else 0)) / 3.0)
        uncertainty = round(
            min(1.0, max(0.05, (1.0 - auth_ratio) * (0.45 + 0.55 * (1.0 - avg_trust_7d)))),
            3,
        )
        needs_investigation = bool(
            trend_label in {ThreatTrendLabel.SURGE, ThreatTrendLabel.ELEVATED}
            and uncertainty >= 0.5
            and len(sources_7d) <= 2
            and kev_7d == 0
        )

        rationale = (
            f"{count_7d} mentions in 7d (24h: {count_24h}) vs {baseline_daily_rate:.2f}/day prior baseline; "
            f"Z={poisson_z:.2f}, velocity={velocity_ratio:.2f}x across {len(sources_7d)} source(s)"
            + (f", {kev_7d} KEV" if kev_7d else "")
            + (f", {high_epss_7d} high-EPSS" if high_epss_7d else "")
            + (" [needs Agent 1 verification]" if needs_investigation else "")
        )

        candidates.append(
            {
                "forecast_id": str(uuid4()),
                "run_id": run_id,
                "as_of": as_of_utc,
                "horizon_days": horizon_days,
                "is_latest": True,
                "node_id": nid,
                "entity_type": etype,
                "canonical_name": ns["canonical_name"][:256],
                "display_name": ns["display_name"][:256],
                "count_24h": count_24h,
                "count_7d": count_7d,
                "count_30d": count_30d,
                "distinct_sources_7d": len(sources_7d),
                "kev_count_7d": kev_7d,
                "high_epss_count_7d": high_epss_7d,
                "baseline_daily_rate": round(baseline_daily_rate, 3),
                "recent_daily_rate": round(recent_daily_rate, 3),
                "velocity_ratio": round(velocity_ratio, 3),
                "poisson_z_score": round(poisson_z, 3),
                "trend_slope": round(trend_slope, 3),
                "graph_centrality": round(graph_centrality, 3),
                "forecast_score": round(forecast_score, 4),
                "predicted_next_7d_count": predicted_next_7d,
                "trend_label": trend_label.value,
                "uncertainty": uncertainty,
                "needs_agent1_investigation": needs_investigation,
                "rationale": rationale,
                "linked_cves": sorted(ns["linked_cves"])[:15],
                "linked_actors": sorted(ns["linked_actors"])[:10],
                "linked_malware": sorted(ns["linked_malware"])[:10],
            }
        )

    candidates.sort(
        key=lambda f: (f["forecast_score"], f["count_7d"], f["poisson_z_score"]),
        reverse=True,
    )
    selected = candidates[:MAX_FORECASTS_PER_RUN]
    surge_count = sum(1 for f in selected if f["trend_label"] == ThreatTrendLabel.SURGE.value)
    elevated_count = sum(1 for f in selected if f["trend_label"] == ThreatTrendLabel.ELEVATED.value)
    return selected, surge_count, elevated_count
