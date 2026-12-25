"""Look-ahead-free historical backtesting and calibration evaluation for Agent 2."""

from __future__ import annotations

from collections import defaultdict
from datetime import datetime, timedelta
import math
from typing import Any
from uuid import uuid4

from sqlalchemy import func, select
from sqlalchemy.orm import Session, sessionmaker

from agents.activity_forecasting_agent.database.repository import ActivityRepository
from agents.activity_forecasting_agent.engine.canonicalizer import canonicalize_entity
from agents.activity_forecasting_agent.engine.correlator import build_graph_and_clusters
from agents.activity_forecasting_agent.engine.forecaster import compute_activity_forecasts
from agents.intelligence_agent.config.settings import Settings
from agents.intelligence_agent.database.models import ExtractedEntityORM, IntelligenceRecordORM
from shared.schemas.activity import ActivityBacktestReport, ThreatTrendLabel
from shared.time_utils import now_ist, to_ist, to_utc


def _select_auto_cutoffs(
    earliest: datetime | None,
    latest: datetime | None,
    *,
    horizon_days: int,
    max_cutoffs: int,
) -> list[datetime]:
    """Choose evenly spaced historical cutoffs with at least `horizon_days` of future ground truth."""
    if earliest is None or latest is None:
        return []
    upper = latest - timedelta(days=horizon_days)
    lower = earliest + timedelta(days=min(14, max(3, horizon_days)))
    if upper <= lower:
        return [upper] if latest > earliest + timedelta(days=horizon_days) else []
    if max_cutoffs <= 1:
        return [upper]
    total_span = (upper - lower).total_seconds()
    step = total_span / max(1, max_cutoffs - 1)
    return [lower + timedelta(seconds=step * idx) for idx in range(max_cutoffs)]


def _load_realized_entity_counts(
    session: Session,
    *,
    start_after: datetime,
    end_at: datetime,
    alias_map: dict[tuple[str, str], tuple[str, str]],
) -> dict[tuple[str, str], int]:
    """Count distinct records mentioning each canonical entity strictly inside (start_after, end_at]."""
    start_utc = to_utc(start_after)
    end_utc = to_utc(end_at)
    effective_ts = func.coalesce(
        IntelligenceRecordORM.published_at,
        IntelligenceRecordORM.event_at,
        IntelligenceRecordORM.collected_at,
    )
    rec_ids = list(
        session.scalars(
            select(IntelligenceRecordORM.record_id).where(
                effective_ts > start_utc,
                effective_ts <= end_utc,
            )
        ).all()
    )
    if not rec_ids:
        return {}

    recs_by_entity: dict[tuple[str, str], set[str]] = defaultdict(set)
    chunk_size = 500
    for idx in range(0, len(rec_ids), chunk_size):
        chunk = rec_ids[idx : idx + chunk_size]
        ent_rows = session.execute(
            select(
                ExtractedEntityORM.record_id,
                ExtractedEntityORM.entity_type,
                ExtractedEntityORM.value,
                ExtractedEntityORM.normalized_value,
                ExtractedEntityORM.vendor,
                ExtractedEntityORM.product,
            ).where(ExtractedEntityORM.record_id.in_(chunk))
        ).all()
        for erow in ent_rows:
            raw_ent = {
                "entity_type": erow.entity_type,
                "value": erow.value,
                "normalized_value": erow.normalized_value,
                "vendor": erow.vendor,
                "product": erow.product,
            }
            for etype, cname, _dname in canonicalize_entity(raw_ent, alias_map=alias_map):
                recs_by_entity[(etype, cname)].add(erow.record_id)

    return {key: len(rids) for key, rids in recs_by_entity.items()}


def run_activity_backtest(
    session_factory: sessionmaker[Session],
    *,
    as_of_dates: list[datetime] | None = None,
    horizon_days: int = 7,
    lookback_days: int = 90,
    max_cutoffs: int = 4,
    settings: Settings | None = None,
) -> ActivityBacktestReport:
    """Evaluate Agent 2 forecasts across historical cutoffs without modifying the live graph."""
    cfg = settings

    with session_factory() as session:
        repo = ActivityRepository(session)
        alias_map = repo.get_approved_alias_map()
        if as_of_dates:
            cutoffs = [to_ist(dt) or now_ist() for dt in as_of_dates]
        else:
            earliest, latest = repo.get_data_time_range()
            cutoffs = _select_auto_cutoffs(
                earliest, latest, horizon_days=horizon_days, max_cutoffs=max_cutoffs
            )

        abs_errors: list[float] = []
        sq_errors: list[float] = []
        baseline_abs_errors: list[float] = []
        brier_terms: list[float] = []
        in_interval = 0
        tp = fp = fn = 0
        per_cutoff: list[dict[str, float | int | str]] = []

        for cutoff in cutoffs:
            records, entities_by_rec = repo.load_analysis_dataset(
                as_of=cutoff,
                lookback_days=lookback_days,
                strict_lookahead=True,
            )
            observed_prior_days = repo.compute_observed_prior_days(as_of=cutoff)
            _nodes, edge_rows, _clusters, node_stats = build_graph_and_clusters(
                records,
                entities_by_rec,
                as_of=cutoff,
                alias_map=alias_map,
                max_graph_nodes=(cfg.activity_max_graph_nodes if cfg else 2500),
                max_graph_edges=(cfg.activity_max_graph_edges if cfg else 5000),
                max_clusters=(cfg.activity_max_clusters if cfg else 100),
                edge_decay_half_life_days=(cfg.activity_edge_decay_half_life_days if cfg else 21.0),
                enable_ioc_nodes=(cfg.activity_enable_ioc_nodes if cfg else True),
                max_iocs_per_record=(cfg.activity_max_iocs_per_record if cfg else 6),
            )
            forecasts, _surge_n, _elev_n = compute_activity_forecasts(
                node_stats,
                edge_rows,
                run_id=f"backtest:{cutoff.date().isoformat()}",
                as_of=cutoff,
                horizon_days=horizon_days,
                observed_prior_days=observed_prior_days,
                max_forecasts=(cfg.activity_max_forecasts_per_run if cfg else 500),
                surge_z_threshold=(cfg.activity_surge_z_threshold if cfg else 2.0),
                surge_velocity_threshold=(cfg.activity_surge_velocity_threshold if cfg else 2.2),
                surge_score_threshold=(cfg.activity_surge_score_threshold if cfg else 0.52),
                overdispersion=(cfg.activity_overdispersion if cfg else 0.08),
            )
            realized = _load_realized_entity_counts(
                session,
                start_after=cutoff,
                end_at=cutoff + timedelta(days=horizon_days),
                alias_map=alias_map,
            )

            c_abs: list[float] = []
            c_tp = c_fp = c_fn = 0
            for fc in forecasts:
                key = (fc["entity_type"].lower(), fc["canonical_name"].lower())
                actual = float(realized.get(key, 0))
                pred = float(fc["predicted_next_7d_count"])
                base_pred = float(fc["baseline_daily_rate"]) * horizon_days
                err = pred - actual
                abs_errors.append(abs(err))
                sq_errors.append(err * err)
                baseline_abs_errors.append(abs(base_pred - actual))
                c_abs.append(abs(err))

                if fc["predicted_lower_80"] <= actual <= fc["predicted_upper_80"]:
                    in_interval += 1

                # Ground-truth surge: at least 3 mentions AND >=1.8x prior baseline expectation
                expected = max(base_pred, 0.35 * (horizon_days / 7.0))
                actual_surge = actual >= 3.0 and actual >= 1.8 * expected
                pred_surge = fc["trend_label"] == ThreatTrendLabel.SURGE.value
                brier_terms.append((float(fc["forecast_score"]) - (1.0 if actual_surge else 0.0)) ** 2)

                if pred_surge and actual_surge:
                    tp += 1
                    c_tp += 1
                elif pred_surge and not actual_surge:
                    fp += 1
                    c_fp += 1
                elif not pred_surge and actual_surge:
                    fn += 1
                    c_fn += 1

            per_cutoff.append(
                {
                    "as_of": cutoff.isoformat(),
                    "records_analyzed": len(records),
                    "evaluated": len(forecasts),
                    "mae": round(sum(c_abs) / len(c_abs), 4) if c_abs else 0.0,
                    "tp": c_tp,
                    "fp": c_fp,
                    "fn": c_fn,
                }
            )

        total = len(abs_errors)
        mae = (sum(abs_errors) / total) if total else 0.0
        rmse = math.sqrt(sum(sq_errors) / total) if total else 0.0
        brier = (sum(brier_terms) / total) if total else 0.0
        coverage = (in_interval / total) if total else 0.0
        base_mae = (sum(baseline_abs_errors) / total) if total else 0.0
        skill = (1.0 - (mae / base_mae)) if base_mae > 1e-9 else 0.0

        precision = (tp / (tp + fp)) if (tp + fp) else 0.0
        recall = (tp / (tp + fn)) if (tp + fn) else 0.0
        f1 = (2.0 * precision * recall / (precision + recall)) if (precision + recall) else 0.0

        report = ActivityBacktestReport(
            backtest_id=str(uuid4()),
            as_of_dates=cutoffs,
            horizon_days=horizon_days,
            lookback_days=lookback_days,
            total_evaluated=total,
            surge_precision=round(precision, 4),
            surge_recall=round(recall, 4),
            surge_f1=round(f1, 4),
            mae=round(mae, 4),
            rmse=round(rmse, 4),
            brier_score=round(brier, 4),
            coverage_80pct=round(coverage, 4),
            mean_baseline_mae=round(base_mae, 4),
            skill_vs_baseline=round(skill, 4),
            per_cutoff=per_cutoff,
            created_at=now_ist(),
        )
        saved = repo.save_backtest_report(report)
        session.commit()
        return saved
