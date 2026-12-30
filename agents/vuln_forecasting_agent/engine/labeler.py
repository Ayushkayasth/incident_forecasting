"""Ground-truth exploitation label builder for look-ahead-free Agent 3 backtesting."""

from __future__ import annotations

from datetime import datetime, timedelta
from typing import Any

from shared.time_utils import to_utc


def extract_future_exploit_events(
    all_records: list[dict[str, Any]],
    *,
    as_of: datetime,
    horizon_days: int = 14,
    label_mode: str = "kev_only",
) -> dict[str, datetime]:
    """Return {cve_id: earliest_event_dt_utc} for CVEs newly exploited inside (as_of, as_of + horizon_days].

    Supports two evaluation label modes:
    - `kev_only`: strictly CISA KEV additions (standard academic benchmark)
    - `kev_or_verified`: CISA KEV OR supervisor-confirmed active exploitation
    """
    start_utc = to_utc(as_of)
    end_utc = to_utc(as_of + timedelta(days=horizon_days))
    events: dict[str, datetime] = {}

    for rec in all_records:
        cve_id = str(rec.get("cve_id") or "").strip().upper()
        if not cve_id.startswith("CVE-"):
            continue
        vm = rec.get("vulnerability_metrics") or {}
        src = str(rec.get("source_name") or "")
        verif = str(rec.get("verification_status") or "")

        is_pos = (src == "cisa_kev" or bool(vm.get("is_kev")))
        if label_mode == "kev_or_verified" and verif == "confirmed_exploited":
            is_pos = True
        if not is_pos:
            continue

        # Prefer authoritative kev_date_added when present, else observed_at/collected_at
        raw_dt = vm.get("kev_date_added") or rec.get("observed_at")
        if raw_dt is None:
            continue
        if isinstance(raw_dt, str):
            try:
                event_dt = to_utc(datetime.fromisoformat(raw_dt.replace("Z", "+00:00")))
            except ValueError:
                continue
        else:
            event_dt = to_utc(raw_dt)

        if start_utc < event_dt <= end_utc:
            prev = events.get(cve_id)
            if prev is None or event_dt < prev:
                events[cve_id] = event_dt

    return events
