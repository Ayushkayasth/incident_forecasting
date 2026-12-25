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
    "campaign",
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


def _dedupe_events_by_story(events: list[dict[str, Any]]) -> int:
    """Count distinct stories by collapsing near-identical headline fingerprints inside 48h buckets."""
    seen: set[tuple[str, int]] = set()
    unique_recs = 0
    for ev in events:
        fp = str(ev.get("title_fp") or "").strip()
        if not fp:
            unique_recs += 1
            continue
        obs = ev["observed_at"]
        bucket_48h = int(obs.timestamp() // (48 * 3600))
        key = (fp, bucket_48h)
        if key not in seen:
            seen.add(key)
            unique_recs += 1
    return unique_recs


def compute_activity_forecasts(
    node_stats: dict[str, dict[str, Any]],
    edge_rows: list[dict[str, Any]],
    *,
    run_id: str,
    as_of: datetime,
    horizon_days: int = 7,
    observed_prior_days: float = 23.0,
    max_forecasts: int = MAX_FORECASTS_PER_RUN,
    surge_z_threshold: float = 2.0,
    surge_velocity_threshold: float = 2.2,
    surge_score_threshold: float = 0.52,
    overdispersion: float = 0.08,
    feedback_by_entity: dict[tuple[str, str], str] | None = None,
) -> tuple[list[dict[str, Any]], int, int]:
    """Compute horizon-aware activity surge forecasts with prediction intervals and Agent 1 feedback."""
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
    eff_prior_days = min(23.0, max(1.0, float(observed_prior_days)))
    horizon_scale = max(1.0 / 7.0, float(horizon_days) / 7.0)
    disp = max(0.0, float(overdispersion))
    feedback_map = feedback_by_entity or {}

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
        deduped_7d = _dedupe_events_by_story(events_7d) if events_7d else 0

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

        # Coverage-aware prior baseline rate (strictly non-overlapping with the recent 7-day window)
        prior_count = max(0, count_30d - count_7d)
        baseline_daily_rate = prior_count / eff_prior_days
        recent_daily_rate = count_7d / 7.0
        velocity_ratio = (recent_daily_rate + 0.05) / (baseline_daily_rate + 0.05)

        expected_7d = max(baseline_daily_rate * 7.0, 0.35)
        # Quasi-Poisson variance accounts for overdispersed security news bursts
        quasi_var = expected_7d + disp * (expected_7d ** 2)
        poisson_z = (count_7d - expected_7d) / math.sqrt(max(quasi_var, 1e-6))

        # Exact 7-day weekly buckets across last 4 weeks [oldest -> newest]
        weekly_counts = [0.0, 0.0, 0.0, 0.0]
        seen_week_recs: list[set[str]] = [set(), set(), set(), set()]
        for ev in events_30d:
            days_ago = max(0.0, (as_of - ev["observed_at"]).total_seconds() / 86400.0)
            if days_ago >= 28.0:
                continue
            bucket = 3 - min(3, int(days_ago // 7.0))
            seen_week_recs[bucket].add(ev["record_id"])
        for idx in range(4):
            weekly_counts[idx] = float(len(seen_week_recs[idx]))
        trend_slope = _linear_slope(weekly_counts)

        # Prefer weighted PageRank centrality when available; fall back to normalized degree
        pr_score = float(ns.get("pagerank") or 0.0)
        deg_score = degree_by_node.get(nid, 0) / max_degree
        graph_centrality = pr_score if pr_score > 0.0 else deg_score

        # Penalize purely syndicated duplicate-headline bursts in diversity component
        syndication_ratio = (deduped_7d / count_7d) if count_7d > 0 else 1.0
        effective_sources = len(sources_7d) * (0.5 + 0.5 * syndication_ratio)

        # Composite surge forecast score in [0.0, 1.0]
        z_component = min(1.0, max(0.0, poisson_z / 5.0))
        vel_component = min(1.0, max(0.0, (velocity_ratio - 1.0) / 3.0))
        diversity_component = min(1.0, effective_sources / 4.0)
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

        # Horizon-scaled EWMA projection with bidirectional trend slope
        weekly_projection = max(
            0.0,
            (0.65 * count_7d) + (0.35 * expected_7d) + (trend_slope * 0.5),
        )
        predicted_next_count = round(weekly_projection * horizon_scale, 2)

        # 80% quasi-Poisson prediction interval (z_80 = 1.2816)
        pred_std = math.sqrt(max(0.25, predicted_next_count + disp * (predicted_next_count ** 2)))
        predicted_lower_80 = round(max(0.0, predicted_next_count - 1.2816 * pred_std), 2)
        predicted_upper_80 = round(predicted_next_count + 1.2816 * pred_std, 2)

        # Agent 1 supervisor feedback integration
        feedback_status = feedback_map.get((etype.lower(), ns["canonical_name"].lower()))
        if feedback_status == "rejected":
            forecast_score = round(forecast_score * 0.7, 4)

        if (
            count_7d >= 3
            and (poisson_z >= surge_z_threshold or velocity_ratio >= surge_velocity_threshold)
            and forecast_score >= surge_score_threshold
        ):
            trend_label = ThreatTrendLabel.SURGE
        elif forecast_score >= 0.34 or (count_7d >= 2 and velocity_ratio >= 1.45):
            trend_label = ThreatTrendLabel.ELEVATED
        elif count_30d >= 4 and velocity_ratio <= 0.6:
            trend_label = ThreatTrendLabel.DECLINING
        else:
            trend_label = ThreatTrendLabel.STABLE

        # Uncertainty decreases when corroborated by KEV, multiple sources, or resolved Agent 1 review
        auth_ratio = min(1.0, (kev_7d + (1 if len(sources_7d) >= 2 else 0)) / 3.0)
        uncertainty = min(1.0, max(0.05, (1.0 - auth_ratio) * (0.45 + 0.55 * (1.0 - avg_trust_7d))))
        if feedback_status == "resolved":
            uncertainty = max(0.05, uncertainty * 0.45)
        uncertainty = round(uncertainty, 3)

        needs_investigation = bool(
            feedback_status not in {"resolved", "rejected"}
            and trend_label in {ThreatTrendLabel.SURGE, ThreatTrendLabel.ELEVATED}
            and uncertainty >= 0.5
            and len(sources_7d) <= 2
            and kev_7d == 0
        )

        coverage_note = (
            f" (partial baseline: {eff_prior_days:.0f}d)" if eff_prior_days < 20.0 else ""
        )
        dedupe_note = (
            f", {deduped_7d} unique stories" if deduped_7d and deduped_7d < count_7d else ""
        )
        feedback_note = (
            " [Agent 1 verified]"
            if feedback_status == "resolved"
            else (" [supervisor dampened]" if feedback_status == "rejected" else "")
        )
        rationale = (
            f"{count_7d} mentions in 7d (24h: {count_24h}{dedupe_note}) vs {baseline_daily_rate:.2f}/day prior baseline{coverage_note}; "
            f"Z={poisson_z:.2f}, velocity={velocity_ratio:.2f}x across {len(sources_7d)} source(s); "
            f"{horizon_days}d proj={predicted_next_count:.1f} [{predicted_lower_80:.1f}–{predicted_upper_80:.1f}]"
            + (f", {kev_7d} KEV" if kev_7d else "")
            + (f", {high_epss_7d} high-EPSS" if high_epss_7d else "")
            + feedback_note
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
                "deduped_count_7d": deduped_7d,
                "observed_baseline_days": eff_prior_days,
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
                "predicted_next_7d_count": predicted_next_count,
                "predicted_lower_80": predicted_lower_80,
                "predicted_upper_80": predicted_upper_80,
                "trend_label": trend_label.value,
                "uncertainty": uncertainty,
                "needs_agent1_investigation": needs_investigation,
                "rationale": rationale,
                "linked_cves": list(ns.get("linked_cves") or [])[:15],
                "linked_actors": list(ns.get("linked_actors") or [])[:10],
                "linked_malware": list(ns.get("linked_malware") or [])[:10],
            }
        )

    candidates.sort(
        key=lambda f: (f["forecast_score"], f["count_7d"], f["poisson_z_score"]),
        reverse=True,
    )
    selected = candidates[:max_forecasts]
    surge_count = sum(1 for f in selected if f["trend_label"] == ThreatTrendLabel.SURGE.value)
    elevated_count = sum(1 for f in selected if f["trend_label"] == ThreatTrendLabel.ELEVATED.value)
    return selected, surge_count, elevated_count
