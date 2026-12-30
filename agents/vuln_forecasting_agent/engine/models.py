"""Ablation ladder models & interpretable fused exploitation risk scorer for Agent 3."""

from __future__ import annotations

import math
from typing import Callable
from uuid import uuid4

from shared.schemas.vuln_forecast import (
    VulnExploitationForecast,
    VulnFeatureVector,
    VulnPriorityTier,
    VulnQueueType,
)

MODEL_VERSION = "agent3_v1_fusion"

_EXPOSURE_BONUS: dict[str, float] = {
    "vpn_firewall": 0.95,
    "mail_collab": 0.85,
    "cloud_identity": 0.75,
    "web_server_cms": 0.65,
    "ot_ics": 0.55,
    "os_kernel": 0.35,
    "browser_client": 0.30,
    "library_other": 0.0,
}

_MATURITY_BONUS: dict[int, float] = {0: 0.0, 1: 0.45, 2: 1.05, 3: 1.85}


def _sigmoid(x: float) -> float:
    x_clamped = max(-20.0, min(20.0, x))
    return 1.0 / (1.0 + math.exp(-x_clamped))


def _logit(p: float) -> float:
    p_clamped = max(1e-4, min(1.0 - 1e-4, p))
    return math.log(p_clamped / (1.0 - p_clamped))


def score_cvss_only(fv: VulnFeatureVector, *, horizon_days: int = 14) -> float:
    """Reference baseline 1: normalized CVSS score only."""
    del horizon_days
    return round(min(1.0, max(0.0, fv.cvss_effective / 10.0)), 4)


def score_epss_only(fv: VulnFeatureVector, *, horizon_days: int = 14) -> float:
    """Reference baseline 2: FIRST EPSS probability (neutral 0.02 fallback if missing)."""
    del horizon_days
    base = fv.epss_score if fv.epss_score is not None else 0.02
    return round(min(1.0, max(0.0, base)), 4)


def score_cvss_plus_epss(fv: VulnFeatureVector, *, horizon_days: int = 14) -> float:
    """Reference baseline 3: log-odds blend of EPSS and CVSS."""
    del horizon_days
    epss = fv.epss_score if fv.epss_score is not None else 0.02
    z = 0.65 * _logit(epss) + 0.35 * ((fv.cvss_effective - 6.0) * 0.7)
    return round(_sigmoid(z), 4)


def score_agent1_features(fv: VulnFeatureVector, *, horizon_days: int = 14) -> tuple[float, list[tuple[str, float]]]:
    """Model 4: Agent 1 signals (NVD + EPSS velocity + exploit maturity + exposure + OSINT)."""
    horizon_adj = 0.25 * math.log(max(1.0, horizon_days) / 14.0)
    epss = fv.epss_score if fv.epss_score is not None else 0.02
    # Start near calibrated prior centered on EPSS log-odds
    z = -0.35 + 0.72 * _logit(epss) + horizon_adj
    contributions: list[tuple[str, float]] = []

    if fv.epss_score is not None and fv.epss_score >= 0.2:
        contributions.append((f"High EPSS ({fv.epss_score:.2f})", 0.72 * max(0.0, _logit(epss) + 2.5)))

    cvss_part = (fv.cvss_effective - 5.5) * 0.22
    z += cvss_part
    if fv.cvss_effective >= 8.0:
        contributions.append((f"Severe CVSS ({fv.cvss_effective:.1f})", cvss_part))

    if fv.attack_vector_network and fv.no_privs_required:
        z += 0.40
        contributions.append(("Unauth network-reachable", 0.40))

    vel_part = min(1.4, max(-0.4, fv.delta_epss_7d * 8.0 + fv.delta_epss_30d * 2.5))
    z += vel_part
    if fv.delta_epss_7d >= 0.03:
        contributions.append((f"EPSS jumping (+{fv.delta_epss_7d:.2f} in 7d)", vel_part))

    mat_part = _MATURITY_BONUS.get(fv.exploit_maturity_tier, 0.0)
    z += mat_part
    if fv.exploit_maturity_tier >= 3:
        contributions.append(("Weaponized / active exploit signal", mat_part))
    elif fv.exploit_maturity_tier == 2:
        contributions.append(("Credible PoC code available", mat_part))
    elif fv.exploit_maturity_tier == 1:
        contributions.append(("Early unverified exploit chatter", mat_part))

    exp_part = _EXPOSURE_BONUS.get(fv.edge_exposure_class, 0.0)
    z += exp_part
    if exp_part >= 0.55:
        contributions.append((f"High-risk edge surface ({fv.edge_exposure_class})", exp_part))

    osint_part = min(0.75, fv.otx_pulse_count * 0.22 + fv.osint_mentions_7d * 0.14)
    z += osint_part
    if osint_part >= 0.25:
        contributions.append((f"OSINT/OTX activity ({fv.otx_pulse_count} OTX, {fv.osint_mentions_7d} 7d)", osint_part))

    if fv.is_already_kev:
        z = max(z, 3.2)
        contributions.append(("Already listed in CISA KEV", 3.2))

    return _sigmoid(z), contributions


def score_fusion(
    fv: VulnFeatureVector,
    *,
    horizon_days: int = 14,
    feedback_status: str | None = None,
) -> tuple[float, list[str]]:
    """Model 5 (Production v1): Agent 1 + Agent 2 threat-graph surge fusion with top-3 drivers."""
    base_prob, contributions = score_agent1_features(fv, horizon_days=horizon_days)
    z = _logit(base_prob)

    surge_part = fv.agent2_max_surge_score * 1.10
    z += surge_part
    if fv.agent2_max_surge_score >= 0.45:
        contributions.append((f"Linked entity surging in Agent 2 ({fv.agent2_max_surge_score:.2f})", surge_part))

    pr_part = fv.agent2_max_pagerank * 0.35
    z += pr_part
    if fv.agent2_linked_kev_neighbors >= 2:
        kn_part = min(0.65, fv.agent2_linked_kev_neighbors * 0.12)
        z += kn_part
        contributions.append((f"{fv.agent2_linked_kev_neighbors} KEV-linked graph neighbors", kn_part))

    if fv.agent2_has_pre_cve_cluster:
        z += 0.35
        contributions.append(("Linked to pre-CVE campaign cluster", 0.35))

    if feedback_status == "rejected":
        z -= 1.0
        contributions.append(("Dampened by supervisor review", -1.0))
    elif feedback_status == "resolved":
        z += 0.25
        contributions.append(("Verified by Agent 1 investigation", 0.25))

    prob = round(_sigmoid(z), 4)
    if fv.is_already_kev:
        prob = round(max(prob, 0.96), 4)

    top_drivers = [label for label, _score in sorted(contributions, key=lambda x: -abs(x[1]))[:4]]
    return prob, top_drivers


ABLATION_MODELS: dict[str, Callable[[VulnFeatureVector, int], float]] = {
    "cvss_only": lambda fv, h: score_cvss_only(fv, horizon_days=h),
    "epss_only": lambda fv, h: score_epss_only(fv, horizon_days=h),
    "cvss_plus_epss": lambda fv, h: score_cvss_plus_epss(fv, horizon_days=h),
    "agent1_features": lambda fv, h: round(score_agent1_features(fv, horizon_days=h)[0], 4),
    "agent1_plus_agent2_fusion": lambda fv, h: score_fusion(fv, horizon_days=h)[0],
}


def compute_uncertainty(fv: VulnFeatureVector, *, feedback_status: str | None = None) -> float:
    """Estimate epistemic uncertainty in [0.05, 1.0] driving Agent 1 escalation."""
    u = 0.22
    if fv.missing_epss:
        u += 0.28
    if fv.missing_cvss:
        u += 0.18
    if fv.corroborating_sources <= 1:
        u += 0.16
    if fv.source_disagreement:
        u += 0.18
    if fv.exploit_maturity_tier == 1:
        u += 0.12
    if fv.is_already_kev or fv.agent1_verified or feedback_status == "resolved":
        u *= 0.35
    return round(min(1.0, max(0.05, u)), 3)


def assign_tier_and_queue(
    *,
    prob: float,
    fv: VulnFeatureVector,
    uncertainty: float,
    feedback_status: str | None = None,
) -> tuple[VulnPriorityTier, VulnQueueType, bool]:
    """Assign priority tier and action queue (`patch_now`, `verify_first`, `monitor`)."""
    if prob >= 0.70 or fv.is_already_kev:
        tier = VulnPriorityTier.CRITICAL
    elif prob >= 0.45:
        tier = VulnPriorityTier.HIGH
    elif prob >= 0.22:
        tier = VulnPriorityTier.MEDIUM
    else:
        tier = VulnPriorityTier.LOW

    needs_a1 = bool(
        not fv.is_already_kev
        and feedback_status not in {"resolved", "rejected"}
        and (
            (
                fv.cvss_effective >= 7.0
                and (0.25 <= prob <= 0.72 or (fv.missing_epss and fv.exploit_maturity_tier >= 1))
                and uncertainty >= 0.45
            )
            or (fv.source_disagreement and fv.exploit_maturity_tier >= 1)
        )
    )

    if (prob >= 0.55 and uncertainty < 0.65) or fv.is_already_kev:
        queue = VulnQueueType.PATCH_NOW
    elif needs_a1:
        queue = VulnQueueType.VERIFY_FIRST
    else:
        queue = VulnQueueType.MONITOR
    return tier, queue, needs_a1


def build_vuln_forecast(
    fv: VulnFeatureVector,
    *,
    horizon_days: int = 14,
    feedback_status: str | None = None,
) -> VulnExploitationForecast:
    """Produce a complete, explainable Agent 3 exploitation forecast for one CVE."""
    prob, drivers = score_fusion(fv, horizon_days=horizon_days, feedback_status=feedback_status)
    uncertainty = compute_uncertainty(fv, feedback_status=feedback_status)
    tier, queue, needs_a1 = assign_tier_and_queue(
        prob=prob, fv=fv, uncertainty=uncertainty, feedback_status=feedback_status
    )
    epss_base = fv.epss_score
    delta_epss = round(prob - (epss_base if epss_base is not None else 0.0), 4)

    rationale_parts = [f"{horizon_days}d exploit prob {prob * 100:.1f}% ({tier.value})"]
    if epss_base is not None:
        rationale_parts.append(f"vs EPSS {epss_base * 100:.1f}% ({delta_epss * 100:+.1f}pp)")
    if drivers:
        rationale_parts.append("drivers: " + "; ".join(drivers[:3]))
    if needs_a1:
        rationale_parts.append("[needs Agent 1 verification]")

    return VulnExploitationForecast(
        forecast_id=str(uuid4()),
        as_of=fv.as_of,
        horizon_days=horizon_days,
        cve_id=fv.cve_id,
        model_version=MODEL_VERSION,
        exploit_probability=prob,
        epss_baseline_prob=epss_base,
        delta_vs_epss=delta_epss,
        cvss_effective=fv.cvss_effective,
        exploit_maturity_tier=fv.exploit_maturity_tier,
        edge_exposure_class=fv.edge_exposure_class,
        priority_tier=tier,
        queue_type=queue,
        uncertainty=uncertainty,
        needs_agent1_investigation=needs_a1,
        is_already_kev=fv.is_already_kev,
        agent2_max_surge_score=fv.agent2_max_surge_score,
        top_drivers=drivers,
        rationale=" | ".join(rationale_parts),
        linked_vendors=fv.vendors,
        linked_products=fv.products,
        linked_actors=fv.agent2_linked_actors,
        linked_malware=fv.agent2_linked_malware,
    )
