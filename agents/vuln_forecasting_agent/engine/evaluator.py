"""Look-ahead-free rolling ablation & calibration evaluator for Agent 3 (zero heavy dependencies)."""

from __future__ import annotations

from datetime import datetime, timedelta
from statistics import mean, median
from uuid import uuid4

from sqlalchemy.orm import Session, sessionmaker

from agents.activity_forecasting_agent.database.repository import ActivityRepository
from agents.vuln_forecasting_agent.database.repository import VulnForecastRepository
from agents.vuln_forecasting_agent.engine.feature_builder import build_cve_feature_vectors
from agents.vuln_forecasting_agent.engine.labeler import extract_future_exploit_events
from agents.vuln_forecasting_agent.engine.models import ABLATION_MODELS
from shared.schemas.vuln_forecast import VulnAblationModelMetrics, VulnBacktestReport
from shared.time_utils import now_ist, to_ist, to_utc


def _compute_pr_auc(y_true: list[int], y_score: list[float]) -> float:
    total_pos = sum(y_true)
    if total_pos == 0 or not y_true:
        return 0.0
    pairs = sorted(zip(y_score, y_true), key=lambda x: -x[0])
    tp = 0
    fp = 0
    prev_recall = 0.0
    auc = 0.0
    for _score, label in pairs:
        if label == 1:
            tp += 1
        else:
            fp += 1
        precision = tp / (tp + fp)
        recall = tp / total_pos
        auc += (recall - prev_recall) * precision
        prev_recall = recall
    return round(auc, 4)


def _compute_roc_auc(y_true: list[int], y_score: list[float]) -> float:
    pos = [s for y, s in zip(y_true, y_score) if y == 1]
    neg = [s for y, s in zip(y_true, y_score) if y == 0]
    if not pos or not neg:
        return 0.0
    wins = 0.0
    for ps in pos:
        for ns in neg:
            if ps > ns:
                wins += 1.0
            elif ps == ns:
                wins += 0.5
    return round(wins / (len(pos) * len(neg)), 4)


def _compute_brier(y_true: list[int], y_score: list[float]) -> float:
    if not y_true:
        return 0.0
    return round(sum((s - y) ** 2 for y, s in zip(y_true, y_score)) / len(y_true), 4)


def _compute_at_k(y_true: list[int], y_score: list[float], k: int = 25) -> tuple[float, float]:
    total_pos = sum(y_true)
    if not y_true:
        return 0.0, 0.0
    top_k = sorted(zip(y_score, y_true), key=lambda x: -x[0])[:k]
    hits = sum(y for _s, y in top_k)
    return round(hits / len(top_k), 4), (round(hits / total_pos, 4) if total_pos else 0.0)


def _compute_calibration_bins(y_true: list[int], y_score: list[float], num_bins: int = 5) -> list[dict[str, float | int]]:
    if not y_true:
        return []
    bins: list[dict[str, float | int]] = []
    step = 1.0 / num_bins
    for i in range(num_bins):
        lo = i * step
        hi = (i + 1) * step
        members = [
            (s, y)
            for s, y in zip(y_score, y_true)
            if (lo <= s < hi) or (i == num_bins - 1 and lo <= s <= hi)
        ]
        if not members:
            continue
        bins.append(
            {
                "bin_low": round(lo, 2),
                "bin_high": round(hi, 2),
                "count": len(members),
                "avg_predicted": round(mean(s for s, _ in members), 4),
                "actual_rate": round(mean(y for _, y in members), 4),
            }
        )
    return bins


def run_vuln_backtest(
    session_factory: sessionmaker[Session],
    *,
    as_of_dates: list[datetime] | None = None,
    horizon_days: int = 14,
    max_cutoffs: int = 3,
    label_mode: str = "kev_only",
    max_cves: int = 2000,
) -> VulnBacktestReport:
    """Evaluate the full 5-model ablation ladder on strict look-ahead-free historical cutoffs."""
    with session_factory() as session:
        repo = VulnForecastRepository(session)
        alias_map = ActivityRepository(session).get_approved_alias_map()
        if as_of_dates:
            cutoffs = [to_ist(dt) or now_ist() for dt in as_of_dates]
        else:
            earliest, latest = repo.get_cve_time_range()
            if earliest is None or latest is None or latest <= earliest + timedelta(days=horizon_days):
                cutoffs = []
            else:
                upper = latest - timedelta(days=horizon_days)
                lower = earliest + timedelta(days=min(7, max(1, horizon_days // 2)))
                if upper <= lower or max_cutoffs <= 1:
                    cutoffs = [upper]
                else:
                    span = (upper - lower).total_seconds()
                    step = span / max(1, max_cutoffs - 1)
                    cutoffs = [lower + timedelta(seconds=step * idx) for idx in range(max_cutoffs)]

        y_true_all: list[int] = []
        scores_by_model: dict[str, list[float]] = {m: [] for m in ABLATION_MODELS}
        lead_days_by_model: dict[str, list[float]] = {m: [] for m in ABLATION_MODELS}

        for cutoff in cutoffs:
            recs, ents = repo.load_cve_records(
                as_of=cutoff, lookback_days=180, strict_lookahead=True
            )
            epss_deltas = repo.get_epss_deltas(as_of=cutoff)
            a2_fc, a2_cl = repo.load_agent2_signals(as_of=cutoff, live=False)
            kev_set = repo.load_known_kev_cves(as_of=cutoff, strict_lookahead=True)
            vectors = build_cve_feature_vectors(
                recs,
                ents,
                as_of=cutoff,
                epss_deltas=epss_deltas,
                agent2_forecasts=a2_fc,
                agent2_clusters_by_cve=a2_cl,
                alias_map=alias_map,
                known_kev_cves=kev_set,
                max_cves=max_cves,
            )
            future_recs = repo.load_all_kev_like_records(
                start_after=cutoff, end_at=cutoff + timedelta(days=horizon_days)
            )
            future_events = extract_future_exploit_events(
                future_recs,
                as_of=cutoff,
                horizon_days=horizon_days,
                label_mode=label_mode,
            )
            cutoff_utc = to_utc(cutoff)

            for fv in vectors:
                # Only evaluate CVEs NOT already in KEV at cutoff T
                if fv.is_already_kev:
                    continue
                ev_dt = future_events.get(fv.cve_id)
                label = 1 if ev_dt is not None else 0
                y_true_all.append(label)
                for mname, fn in ABLATION_MODELS.items():
                    s = fn(fv, horizon_days)
                    scores_by_model[mname].append(s)
                    # Lead-time: days early when model flags >= 0.45 before KEV addition
                    if label == 1 and ev_dt is not None and s >= 0.45:
                        lead_days_by_model[mname].append(
                            round(max(0.0, (ev_dt - cutoff_utc).total_seconds() / 86400.0), 2)
                        )

        ablation: list[VulnAblationModelMetrics] = []
        for mname in ABLATION_MODELS:
            sc = scores_by_model[mname]
            p25, r25 = _compute_at_k(y_true_all, sc, k=25)
            leads = lead_days_by_model[mname]
            ablation.append(
                VulnAblationModelMetrics(
                    model_name=mname,
                    pr_auc=_compute_pr_auc(y_true_all, sc),
                    roc_auc=_compute_roc_auc(y_true_all, sc),
                    brier_score=_compute_brier(y_true_all, sc),
                    precision_at_25=p25,
                    recall_at_25=r25,
                    median_kev_lead_days=round(median(leads), 2) if leads else None,
                    mean_kev_lead_days=round(mean(leads), 2) if leads else None,
                )
            )

        fusion_scores = scores_by_model["agent1_plus_agent2_fusion"]
        report = VulnBacktestReport(
            backtest_id=str(uuid4()),
            as_of_dates=cutoffs,
            horizon_days=horizon_days,
            label_mode=label_mode,
            total_evaluated=len(y_true_all),
            positive_count=sum(y_true_all),
            ablation=ablation,
            calibration_bins=_compute_calibration_bins(y_true_all, fusion_scores),
            created_at=now_ist(),
        )
        saved = repo.save_backtest_report(report)
        session.commit()
        return saved
