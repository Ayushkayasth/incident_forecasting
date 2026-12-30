"""Repository layer for Agent 3 (Vulnerability Exploitation Forecasting)."""

from __future__ import annotations

from collections import defaultdict
from datetime import datetime, timedelta
from typing import Any
from uuid import uuid4

from sqlalchemy import delete, func, insert, or_, select, update
from sqlalchemy.orm import Session

from agents.activity_forecasting_agent.database.models import (
    ThreatActivityForecastORM,
    ThreatClusterORM,
)
from agents.intelligence_agent.database.models import (
    EPSSHistoryORM,
    ExtractedEntityORM,
    IntelligenceRecordORM,
    InvestigationORM,
    RecordVersionORM,
)
from agents.vuln_forecasting_agent.database.models import (
    VulnBacktestRunORM,
    VulnEscalationORM,
    VulnExploitationForecastORM,
    VulnForecastRunORM,
)
from shared.schemas.vuln_forecast import (
    VulnAblationModelMetrics,
    VulnBacktestReport,
    VulnEscalationSummary,
    VulnExploitationForecast,
    VulnForecastRunSummary,
    VulnPriorityTier,
    VulnQueueType,
)
from shared.time_utils import now_ist, to_ist, to_utc


class VulnForecastRepository:
    """Encapsulates all Agent 3 reads, persistence, EPSS delta lookups, and escalation tracking."""

    def __init__(self, session: Session) -> None:
        self.session = session

    @staticmethod
    def _exec_insert_chunks(session: Session, model: Any, rows: list[dict[str, Any]], chunk_size: int = 80) -> None:
        for idx in range(0, len(rows), chunk_size):
            session.execute(insert(model).values(rows[idx : idx + chunk_size]))

    def load_cve_records(
        self,
        *,
        as_of: datetime,
        lookback_days: int = 180,
        strict_lookahead: bool = False,
    ) -> tuple[list[dict[str, Any]], dict[str, list[dict[str, Any]]]]:
        """Load CVE-linked intelligence records (and descriptions) known on or before `as_of`."""
        as_of_utc = to_utc(as_of)
        cutoff_utc = to_utc(as_of - timedelta(days=lookback_days))
        effective_ts = func.coalesce(
            IntelligenceRecordORM.published_at,
            IntelligenceRecordORM.event_at,
            IntelligenceRecordORM.collected_at,
        )
        rec_rows = self.session.execute(
            select(
                IntelligenceRecordORM.record_id,
                IntelligenceRecordORM.source_name,
                IntelligenceRecordORM.source_trust_tier,
                IntelligenceRecordORM.cve_id,
                IntelligenceRecordORM.title,
                IntelligenceRecordORM.description,
                IntelligenceRecordORM.published_at,
                IntelligenceRecordORM.event_at,
                IntelligenceRecordORM.collected_at,
                IntelligenceRecordORM.verification_status,
                IntelligenceRecordORM.confidence,
                IntelligenceRecordORM.vulnerability_metrics,
            ).where(
                IntelligenceRecordORM.cve_id.is_not(None),
                effective_ts <= as_of_utc,
                effective_ts >= cutoff_utc,
            )
        ).all()
        if not rec_rows:
            return [], {}

        record_ids = [r.record_id for r in rec_rows]
        latest_ver_by_rec: dict[str, dict[str, Any]] = {}
        recs_with_ver: set[str] = set()
        chunk_size = 500
        if strict_lookahead:
            for idx in range(0, len(record_ids), chunk_size):
                chunk = record_ids[idx : idx + chunk_size]
                has_ver = self.session.execute(
                    select(RecordVersionORM.record_id)
                    .where(RecordVersionORM.record_id.in_(chunk))
                    .distinct()
                ).scalars().all()
                recs_with_ver.update(has_ver)
                if not has_ver:
                    continue
                subq = (
                    select(
                        RecordVersionORM.record_id.label("rid"),
                        func.max(RecordVersionORM.version).label("max_ver"),
                    )
                    .where(
                        RecordVersionORM.record_id.in_(has_ver),
                        RecordVersionORM.observed_at <= as_of_utc,
                    )
                    .group_by(RecordVersionORM.record_id)
                    .subquery()
                )
                for vrow in self.session.execute(
                    select(RecordVersionORM.record_id, RecordVersionORM.normalized_payload).join(
                        subq,
                        (RecordVersionORM.record_id == subq.c.rid)
                        & (RecordVersionORM.version == subq.c.max_ver),
                    )
                ).all():
                    latest_ver_by_rec[vrow.record_id] = vrow.normalized_payload or {}

        records: list[dict[str, Any]] = []
        entities_by_rec: dict[str, list[dict[str, Any]]] = {}
        fallback_ent_ids: list[str] = []

        for row in rec_rows:
            obs_ist = to_ist(row.published_at or row.event_at or row.collected_at) or now_ist()
            if strict_lookahead:
                payload = latest_ver_by_rec.get(row.record_id)
                if payload is not None:
                    prov = payload.get("provenance") or {}
                    vm = payload.get("vulnerability_metrics") or {}
                    records.append(
                        {
                            "record_id": row.record_id,
                            "source_name": payload.get("source_name") or row.source_name,
                            "source_trust_tier": prov.get("source_trust_tier") or row.source_trust_tier,
                            "cve_id": vm.get("cve_id") or row.cve_id,
                            "title": payload.get("title") or row.title,
                            "description": payload.get("description") or row.description,
                            "observed_at": obs_ist,
                            "verification_status": payload.get("verification_status") or row.verification_status,
                            "confidence": float(payload.get("confidence", row.confidence) or 0.5),
                            "vulnerability_metrics": vm,
                        }
                    )
                    if payload.get("entities"):
                        entities_by_rec[row.record_id] = [
                            {
                                "entity_type": e.get("entity_type"),
                                "value": e.get("value"),
                                "normalized_value": e.get("normalized_value"),
                                "vendor": e.get("vendor"),
                                "product": e.get("product"),
                            }
                            for e in payload["entities"]
                        ]
                    continue
                if row.record_id in recs_with_ver:
                    continue
                if to_utc(row.collected_at) > as_of_utc:
                    continue

            records.append(
                {
                    "record_id": row.record_id,
                    "source_name": row.source_name,
                    "source_trust_tier": row.source_trust_tier,
                    "cve_id": row.cve_id,
                    "title": row.title,
                    "description": row.description,
                    "observed_at": obs_ist,
                    "verification_status": row.verification_status,
                    "confidence": float(row.confidence or 0.5),
                    "vulnerability_metrics": row.vulnerability_metrics or {},
                }
            )
            fallback_ent_ids.append(row.record_id)

        for idx in range(0, len(fallback_ent_ids), chunk_size):
            chunk = fallback_ent_ids[idx : idx + chunk_size]
            for erow in self.session.execute(
                select(
                    ExtractedEntityORM.record_id,
                    ExtractedEntityORM.entity_type,
                    ExtractedEntityORM.value,
                    ExtractedEntityORM.normalized_value,
                    ExtractedEntityORM.vendor,
                    ExtractedEntityORM.product,
                ).where(ExtractedEntityORM.record_id.in_(chunk))
            ).all():
                entities_by_rec.setdefault(erow.record_id, []).append(
                    {
                        "entity_type": erow.entity_type,
                        "value": erow.value,
                        "normalized_value": erow.normalized_value,
                        "vendor": erow.vendor,
                        "product": erow.product,
                    }
                )
        return records, entities_by_rec

    def load_known_kev_cves(self, *, as_of: datetime, strict_lookahead: bool = False) -> set[str]:
        """Return ALL CVE IDs present in CISA KEV on or before `as_of` regardless of lookback window."""
        as_of_utc = to_utc(as_of)
        rows = self.session.execute(
            select(
                IntelligenceRecordORM.cve_id,
                IntelligenceRecordORM.published_at,
                IntelligenceRecordORM.collected_at,
                IntelligenceRecordORM.vulnerability_metrics,
            ).where(
                IntelligenceRecordORM.source_name == "cisa_kev",
                IntelligenceRecordORM.cve_id.is_not(None),
            )
        ).all()
        known: set[str] = set()
        for cve_id, pub, coll, vm in rows:
            if not cve_id:
                continue
            vm_dict = vm or {}
            kev_added = vm_dict.get("kev_date_added")
            ref_dt = None
            if kev_added:
                try:
                    ref_dt = to_utc(datetime.fromisoformat(str(kev_added).replace("Z", "+00:00")))
                except ValueError:
                    ref_dt = None
            if ref_dt is None:
                ref_dt = to_utc(pub or coll)
            if strict_lookahead:
                # For historical cutoffs, require both KEV addition date and collection <= as_of
                if ref_dt is not None and ref_dt > as_of_utc:
                    continue
                if coll is not None and to_utc(coll) > as_of_utc:
                    continue
            else:
                if ref_dt is not None and ref_dt > as_of_utc:
                    continue
            known.add(str(cve_id).strip().upper())
        return known

    def load_all_kev_like_records(self, *, start_after: datetime, end_at: datetime) -> list[dict[str, Any]]:
        """Load candidate positive-label records strictly for future ground-truth evaluation."""
        end_utc = to_utc(end_at)
        rows = self.session.execute(
            select(
                IntelligenceRecordORM.record_id,
                IntelligenceRecordORM.source_name,
                IntelligenceRecordORM.cve_id,
                IntelligenceRecordORM.published_at,
                IntelligenceRecordORM.event_at,
                IntelligenceRecordORM.collected_at,
                IntelligenceRecordORM.verification_status,
                IntelligenceRecordORM.vulnerability_metrics,
            ).where(
                IntelligenceRecordORM.cve_id.is_not(None),
                or_(
                    IntelligenceRecordORM.source_name == "cisa_kev",
                    IntelligenceRecordORM.verification_status == "confirmed_exploited",
                ),
            )
        ).all()
        out: list[dict[str, Any]] = []
        for r in rows:
            obs = r.published_at or r.event_at or r.collected_at
            if obs is None or to_utc(obs) > end_utc + timedelta(days=2):
                continue
            out.append(
                {
                    "record_id": r.record_id,
                    "source_name": r.source_name,
                    "cve_id": r.cve_id,
                    "observed_at": to_ist(obs) or now_ist(),
                    "verification_status": r.verification_status,
                    "vulnerability_metrics": r.vulnerability_metrics or {},
                }
            )
        del start_after
        return out

    def get_epss_deltas(self, *, as_of: datetime) -> dict[str, dict[str, float]]:
        """Compute latest EPSS score, percentile, delta_7d, and delta_30d strictly on/before `as_of`."""
        ref_date = (to_ist(as_of) or now_ist()).strftime("%Y-%m-%d")
        cut_35 = ((to_ist(as_of) or now_ist()) - timedelta(days=35)).strftime("%Y-%m-%d")
        d7_target = ((to_ist(as_of) or now_ist()) - timedelta(days=7)).strftime("%Y-%m-%d")
        d30_target = ((to_ist(as_of) or now_ist()) - timedelta(days=30)).strftime("%Y-%m-%d")

        rows = self.session.execute(
            select(
                EPSSHistoryORM.cve_id,
                EPSSHistoryORM.score_date,
                EPSSHistoryORM.epss_score,
                EPSSHistoryORM.epss_percentile,
            ).where(
                EPSSHistoryORM.score_date <= ref_date,
                EPSSHistoryORM.score_date >= cut_35,
            )
        ).all()
        by_cve: dict[str, list[tuple[str, float, float]]] = defaultdict(list)
        for cve, sdate, score, pct in rows:
            by_cve[cve].append((sdate, float(score), float(pct)))

        out: dict[str, dict[str, float]] = {}
        for cve, series in by_cve.items():
            series.sort(key=lambda x: x[0])
            latest_d, latest_s, latest_p = series[-1]
            prior_7 = [s for d, s, _ in series if d <= d7_target]
            prior_30 = [s for d, s, _ in series if d <= d30_target]
            d7 = (latest_s - prior_7[-1]) if prior_7 else 0.0
            d30 = (latest_s - prior_30[-1]) if prior_30 else 0.0
            out[cve] = {
                "score_date": latest_d,  # type: ignore[dict-item]
                "epss_score": latest_s,
                "epss_percentile": latest_p,
                "delta_7d": d7,
                "delta_30d": d30,
            }
        return out

    def load_agent2_signals(
        self, *, as_of: datetime, live: bool = True
    ) -> tuple[dict[tuple[str, str], dict[str, Any]], dict[str, list[dict[str, Any]]]]:
        """Load Agent 2 entity forecasts and clusters strictly on or before `as_of` (zero future leakage)."""
        as_of_utc = to_utc(as_of)
        fc_map: dict[tuple[str, str], dict[str, Any]] = {}

        if live:
            rows = self.session.execute(
                select(
                    ThreatActivityForecastORM.entity_type,
                    ThreatActivityForecastORM.canonical_name,
                    ThreatActivityForecastORM.forecast_score,
                    ThreatActivityForecastORM.graph_centrality,
                    ThreatActivityForecastORM.kev_count_7d,
                    ThreatActivityForecastORM.linked_actors,
                    ThreatActivityForecastORM.linked_malware,
                ).where(ThreatActivityForecastORM.is_latest.is_(True))
            ).all()
        else:
            max_as_of = self.session.scalar(
                select(func.max(ThreatActivityForecastORM.as_of)).where(
                    ThreatActivityForecastORM.as_of <= as_of_utc
                )
            )
            if max_as_of is None:
                rows = []
            else:
                rows = self.session.execute(
                    select(
                        ThreatActivityForecastORM.entity_type,
                        ThreatActivityForecastORM.canonical_name,
                        ThreatActivityForecastORM.forecast_score,
                        ThreatActivityForecastORM.graph_centrality,
                        ThreatActivityForecastORM.kev_count_7d,
                        ThreatActivityForecastORM.linked_actors,
                        ThreatActivityForecastORM.linked_malware,
                    ).where(ThreatActivityForecastORM.as_of == max_as_of)
                ).all()

        for r in rows:
            fc_map[(str(r.entity_type).lower(), str(r.canonical_name).lower())] = {
                "forecast_score": float(r.forecast_score or 0.0),
                "graph_centrality": float(r.graph_centrality or 0.0),
                "kev_count_7d": int(r.kev_count_7d or 0),
                "linked_actors": list(r.linked_actors or []),
                "linked_malware": list(r.linked_malware or []),
            }

        clusters_by_cve: dict[str, list[dict[str, Any]]] = defaultdict(list)
        if live:
            for cl in self.session.execute(
                select(
                    ThreatClusterORM.cve_ids,
                    ThreatClusterORM.threat_actors,
                    ThreatClusterORM.malware_families,
                    ThreatClusterORM.has_pre_cve_signals,
                )
            ).all():
                info = {
                    "threat_actors": list(cl.threat_actors or []),
                    "malware_families": list(cl.malware_families or []),
                    "has_pre_cve_signals": bool(cl.has_pre_cve_signals),
                }
                for cve in cl.cve_ids or []:
                    clusters_by_cve[str(cve).upper()].append(info)
        return fc_map, clusters_by_cve

    def start_run(self, *, as_of: datetime, horizon_days: int, model_version: str) -> str:
        run_id = str(uuid4())
        self.session.add(
            VulnForecastRunORM(
                run_id=run_id,
                status="running",
                as_of=to_utc(as_of),
                horizon_days=horizon_days,
                model_version=model_version,
                started_at=to_utc(now_ist()),
            )
        )
        self.session.flush()
        return run_id

    def finish_run(
        self,
        run_id: str,
        *,
        status: str,
        cves_scored: int = 0,
        patch_now_count: int = 0,
        verify_first_count: int = 0,
        critical_count: int = 0,
        high_count: int = 0,
        duration_seconds: float = 0.0,
        error_message: str | None = None,
    ) -> VulnForecastRunSummary:
        orm = self.session.get(VulnForecastRunORM, run_id)
        if orm is None:
            raise ValueError(f"Unknown vuln forecast run {run_id}")
        orm.status = status
        orm.cves_scored = cves_scored
        orm.patch_now_count = patch_now_count
        orm.verify_first_count = verify_first_count
        orm.critical_count = critical_count
        orm.high_count = high_count
        orm.duration_seconds = duration_seconds
        orm.completed_at = to_utc(now_ist())
        orm.error_message = error_message
        self.session.flush()
        return self._run_to_schema(orm)

    def store_forecasts(
        self,
        *,
        run_id: str,
        as_of: datetime,
        forecasts: list[VulnExploitationForecast],
        features_by_cve: dict[str, dict[str, Any]],
        mark_latest: bool = True,
    ) -> None:
        if mark_latest:
            day_start_utc = to_utc(to_ist(as_of).replace(hour=0, minute=0, second=0, microsecond=0))
            self.session.execute(
                delete(VulnExploitationForecastORM).where(
                    VulnExploitationForecastORM.is_latest.is_(False),
                    VulnExploitationForecastORM.as_of >= day_start_utc,
                )
            )
            self.session.execute(
                update(VulnExploitationForecastORM)
                .where(VulnExploitationForecastORM.is_latest.is_(True))
                .values(is_latest=False)
            )
        rows = [
            {
                "forecast_id": f.forecast_id,
                "run_id": run_id,
                "as_of": to_utc(f.as_of),
                "horizon_days": f.horizon_days,
                "is_latest": mark_latest,
                "cve_id": f.cve_id,
                "model_version": f.model_version,
                "exploit_probability": f.exploit_probability,
                "epss_baseline_prob": f.epss_baseline_prob,
                "delta_vs_epss": f.delta_vs_epss,
                "cvss_effective": f.cvss_effective,
                "exploit_maturity_tier": f.exploit_maturity_tier,
                "edge_exposure_class": f.edge_exposure_class,
                "priority_tier": f.priority_tier.value,
                "queue_type": f.queue_type.value,
                "uncertainty": f.uncertainty,
                "needs_agent1_investigation": f.needs_agent1_investigation,
                "is_already_kev": f.is_already_kev,
                "agent2_max_surge_score": f.agent2_max_surge_score,
                "top_drivers": f.top_drivers,
                "rationale": f.rationale,
                "linked_vendors": f.linked_vendors,
                "linked_products": f.linked_products,
                "linked_actors": f.linked_actors,
                "linked_malware": f.linked_malware,
                "features_json": features_by_cve.get(f.cve_id, {}),
            }
            for f in forecasts
        ]
        if rows:
            self._exec_insert_chunks(self.session, VulnExploitationForecastORM, rows, chunk_size=60)
        self.session.flush()

    def get_summary(self) -> dict[str, Any]:
        by_tier = dict(
            self.session.execute(
                select(
                    VulnExploitationForecastORM.priority_tier,
                    func.count(VulnExploitationForecastORM.forecast_id),
                )
                .where(VulnExploitationForecastORM.is_latest.is_(True))
                .group_by(VulnExploitationForecastORM.priority_tier)
            ).all()
        )
        by_queue = dict(
            self.session.execute(
                select(
                    VulnExploitationForecastORM.queue_type,
                    func.count(VulnExploitationForecastORM.forecast_id),
                )
                .where(VulnExploitationForecastORM.is_latest.is_(True))
                .group_by(VulnExploitationForecastORM.queue_type)
            ).all()
        )
        epss_hist_rows = int(self.session.scalar(select(func.count(EPSSHistoryORM.id))) or 0)
        esc_count = int(self.session.scalar(select(func.count(VulnEscalationORM.escalation_id))) or 0)
        bt_count = int(self.session.scalar(select(func.count(VulnBacktestRunORM.backtest_id))) or 0)
        last_run = self.session.scalar(
            select(VulnForecastRunORM).order_by(VulnForecastRunORM.started_at.desc()).limit(1)
        )
        return {
            "latest_forecasts_total": sum(int(v) for v in by_tier.values()),
            "by_priority_tier": {str(k): int(v) for k, v in by_tier.items()},
            "by_queue_type": {str(k): int(v) for k, v in by_queue.items()},
            "epss_history_rows": epss_hist_rows,
            "escalations_count": esc_count,
            "backtests_count": bt_count,
            "last_run": self._run_to_schema(last_run).model_dump(mode="json") if last_run else None,
        }

    def list_forecasts(
        self,
        *,
        priority_tier: VulnPriorityTier | None = None,
        queue_type: VulnQueueType | None = None,
        min_prob: float = 0.0,
        exclude_kev: bool = False,
        needs_investigation_only: bool = False,
        search: str | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> tuple[list[VulnExploitationForecast], int]:
        stmt = select(VulnExploitationForecastORM).where(VulnExploitationForecastORM.is_latest.is_(True))
        cnt = select(func.count(VulnExploitationForecastORM.forecast_id)).where(
            VulnExploitationForecastORM.is_latest.is_(True)
        )
        conds = []
        if priority_tier:
            conds.append(VulnExploitationForecastORM.priority_tier == priority_tier.value)
        if queue_type:
            conds.append(VulnExploitationForecastORM.queue_type == queue_type.value)
        if min_prob > 0:
            conds.append(VulnExploitationForecastORM.exploit_probability >= min_prob)
        if exclude_kev:
            conds.append(VulnExploitationForecastORM.is_already_kev.is_(False))
        if needs_investigation_only:
            conds.append(VulnExploitationForecastORM.needs_agent1_investigation.is_(True))
        if search and search.strip():
            pat = f"%{search.strip()}%"
            conds.append(
                or_(
                    VulnExploitationForecastORM.cve_id.ilike(pat),
                    VulnExploitationForecastORM.rationale.ilike(pat),
                    VulnExploitationForecastORM.edge_exposure_class.ilike(pat),
                )
            )
        if conds:
            stmt = stmt.where(*conds)
            cnt = cnt.where(*conds)
        total = int(self.session.scalar(cnt) or 0)
        rows = self.session.scalars(
            stmt.order_by(
                VulnExploitationForecastORM.exploit_probability.desc(),
                VulnExploitationForecastORM.cvss_effective.desc(),
            )
            .offset(offset)
            .limit(limit)
        ).all()
        return [self._forecast_to_schema(r) for r in rows], total

    def get_forecast_by_cve(self, cve_id: str) -> tuple[VulnExploitationForecast, dict[str, Any]] | None:
        norm = cve_id.strip().upper()
        orm = self.session.scalar(
            select(VulnExploitationForecastORM)
            .where(
                VulnExploitationForecastORM.cve_id == norm,
                VulnExploitationForecastORM.is_latest.is_(True),
            )
            .limit(1)
        )
        if orm is None:
            return None
        return self._forecast_to_schema(orm), dict(orm.features_json or {})

    def record_escalation(
        self,
        *,
        run_id: str | None,
        cve_id: str,
        investigation_id: str,
        status: str = "escalated",
        outcome_summary: str = "",
    ) -> VulnEscalationSummary:
        orm = VulnEscalationORM(
            escalation_id=str(uuid4()),
            run_id=run_id,
            cve_id=cve_id.strip().upper(),
            investigation_id=investigation_id,
            status=status[:32],
            outcome_summary=outcome_summary,
            created_at=to_utc(now_ist()),
            updated_at=to_utc(now_ist()),
        )
        self.session.add(orm)
        self.session.flush()
        return self._esc_to_schema(orm)

    def sync_escalation_outcomes(self) -> int:
        open_rows = self.session.scalars(
            select(VulnEscalationORM).where(
                VulnEscalationORM.status.in_(["escalated", "needs_review", "pending"])
            )
        ).all()
        if not open_rows:
            return 0
        inv_map = {
            i.investigation_id: i
            for i in self.session.scalars(
                select(InvestigationORM).where(
                    InvestigationORM.investigation_id.in_([r.investigation_id for r in open_rows])
                )
            ).all()
        }
        updated = 0
        for row in open_rows:
            inv = inv_map.get(row.investigation_id)
            if inv is None:
                continue
            new_status = row.status
            summary = row.outcome_summary
            if inv.status == "rejected":
                new_status = "rejected"
                summary = (inv.supervisor_notes or inv.summary or "Rejected")[:500]
            elif inv.status in {"approved", "completed"}:
                new_status = "resolved"
                summary = (inv.summary or "Verified by Agent 1")[:500]
            elif inv.status == "failed":
                new_status = "failed"
                summary = (inv.error_message or "Failed")[:500]
            if new_status != row.status or summary != row.outcome_summary:
                row.status = new_status
                row.outcome_summary = summary
                row.updated_at = to_utc(now_ist())
                updated += 1
        if updated:
            self.session.flush()
        return updated

    def get_cve_feedback_map(self, *, as_of: datetime, lookback_days: int = 30) -> dict[str, str]:
        cutoff = to_utc(as_of - timedelta(days=lookback_days))
        as_of_utc = to_utc(as_of)
        rows = self.session.scalars(
            select(VulnEscalationORM)
            .where(
                VulnEscalationORM.status.in_(["resolved", "rejected"]),
                VulnEscalationORM.created_at >= cutoff,
                VulnEscalationORM.created_at <= as_of_utc,
            )
            .order_by(VulnEscalationORM.created_at.desc())
        ).all()
        out: dict[str, str] = {}
        for r in rows:
            if r.cve_id not in out:
                out[r.cve_id] = r.status
        return out

    def find_next_borderline_cve(self, *, lookback_hours: int = 24) -> VulnExploitationForecast | None:
        cands, _ = self.list_forecasts(
            queue_type=VulnQueueType.VERIFY_FIRST, exclude_kev=True, limit=25
        )
        if not cands:
            return None
        cutoff = to_utc(now_ist() - timedelta(hours=lookback_hours))
        recent = set(
            self.session.scalars(
                select(VulnEscalationORM.cve_id).where(VulnEscalationORM.created_at >= cutoff)
            ).all()
        )
        for cand in cands:
            if cand.cve_id not in recent:
                return cand
        return None

    def list_escalations(self, *, limit: int = 50) -> list[VulnEscalationSummary]:
        rows = self.session.scalars(
            select(VulnEscalationORM).order_by(VulnEscalationORM.created_at.desc()).limit(limit)
        ).all()
        return [self._esc_to_schema(r) for r in rows]

    def save_backtest_report(self, report: VulnBacktestReport) -> VulnBacktestReport:
        orm = VulnBacktestRunORM(
            backtest_id=report.backtest_id,
            as_of_dates=[to_utc(dt).isoformat() for dt in report.as_of_dates],
            horizon_days=report.horizon_days,
            label_mode=report.label_mode,
            total_evaluated=report.total_evaluated,
            positive_count=report.positive_count,
            ablation_json=[m.model_dump(mode="json") for m in report.ablation],
            calibration_bins=report.calibration_bins,
            created_at=to_utc(report.created_at),
        )
        self.session.add(orm)
        self.session.flush()
        return self._backtest_to_schema(orm)

    def list_backtest_reports(self, *, limit: int = 20) -> list[VulnBacktestReport]:
        rows = self.session.scalars(
            select(VulnBacktestRunORM).order_by(VulnBacktestRunORM.created_at.desc()).limit(limit)
        ).all()
        return [self._backtest_to_schema(r) for r in rows]

    def get_last_succeeded_run_age_minutes(self) -> float | None:
        last_completed = self.session.scalar(
            select(VulnForecastRunORM.completed_at)
            .where(VulnForecastRunORM.status == "succeeded")
            .order_by(VulnForecastRunORM.completed_at.desc())
            .limit(1)
        )
        if last_completed is None:
            return None
        return max(0.0, (to_utc(now_ist()) - to_utc(last_completed)).total_seconds() / 60.0)

    def get_cve_time_range(self) -> tuple[datetime | None, datetime | None]:
        eff = func.coalesce(
            IntelligenceRecordORM.published_at,
            IntelligenceRecordORM.event_at,
            IntelligenceRecordORM.collected_at,
        )
        row = self.session.execute(
            select(func.min(eff), func.max(eff)).where(IntelligenceRecordORM.cve_id.is_not(None))
        ).one()
        return to_ist(row[0]), to_ist(row[1])

    @staticmethod
    def _forecast_to_schema(orm: VulnExploitationForecastORM) -> VulnExploitationForecast:
        return VulnExploitationForecast(
            forecast_id=orm.forecast_id,
            as_of=to_ist(orm.as_of) or now_ist(),
            horizon_days=orm.horizon_days,
            cve_id=orm.cve_id,
            model_version=orm.model_version,
            exploit_probability=orm.exploit_probability,
            epss_baseline_prob=orm.epss_baseline_prob,
            delta_vs_epss=orm.delta_vs_epss,
            cvss_effective=orm.cvss_effective,
            exploit_maturity_tier=orm.exploit_maturity_tier,
            edge_exposure_class=orm.edge_exposure_class,
            priority_tier=VulnPriorityTier(orm.priority_tier),
            queue_type=VulnQueueType(orm.queue_type),
            uncertainty=orm.uncertainty,
            needs_agent1_investigation=orm.needs_agent1_investigation,
            is_already_kev=orm.is_already_kev,
            agent2_max_surge_score=orm.agent2_max_surge_score,
            top_drivers=list(orm.top_drivers or []),
            rationale=orm.rationale,
            linked_vendors=list(orm.linked_vendors or []),
            linked_products=list(orm.linked_products or []),
            linked_actors=list(orm.linked_actors or []),
            linked_malware=list(orm.linked_malware or []),
        )

    @staticmethod
    def _run_to_schema(orm: VulnForecastRunORM) -> VulnForecastRunSummary:
        return VulnForecastRunSummary(
            run_id=orm.run_id,
            status=orm.status,
            as_of=to_ist(orm.as_of) or now_ist(),
            horizon_days=orm.horizon_days,
            model_version=orm.model_version,
            cves_scored=orm.cves_scored,
            patch_now_count=orm.patch_now_count,
            verify_first_count=orm.verify_first_count,
            critical_count=orm.critical_count,
            high_count=orm.high_count,
            duration_seconds=orm.duration_seconds,
            error_message=orm.error_message,
        )

    @staticmethod
    def _esc_to_schema(orm: VulnEscalationORM) -> VulnEscalationSummary:
        return VulnEscalationSummary(
            escalation_id=orm.escalation_id,
            run_id=orm.run_id,
            cve_id=orm.cve_id,
            investigation_id=orm.investigation_id,
            status=orm.status,
            outcome_summary=orm.outcome_summary,
            created_at=to_ist(orm.created_at) or now_ist(),
            updated_at=to_ist(orm.updated_at),
        )

    @staticmethod
    def _backtest_to_schema(orm: VulnBacktestRunORM) -> VulnBacktestReport:
        dates = []
        for raw in orm.as_of_dates or []:
            try:
                dates.append(to_ist(datetime.fromisoformat(str(raw))) or now_ist())
            except ValueError:
                continue
        return VulnBacktestReport(
            backtest_id=orm.backtest_id,
            as_of_dates=dates,
            horizon_days=orm.horizon_days,
            label_mode=orm.label_mode,
            total_evaluated=orm.total_evaluated,
            positive_count=orm.positive_count,
            ablation=[VulnAblationModelMetrics(**m) for m in (orm.ablation_json or [])],
            calibration_bins=list(orm.calibration_bins or []),
            created_at=to_ist(orm.created_at) or now_ist(),
        )
