# Agent 3: Vulnerability Exploitation Forecasting — Plan & Design Documentation

> **Project Context:** Part 3 of the 8-Agent Proactive Cyber Threat Intelligence & Incident Forecasting Framework  
> **Status:** **Planned (Design Ready)** — registered in `ui/registry.py` as `vuln_forecasting_agent` (`layer="forecasting"`)  
> **Primary Inputs:** **Agent 1** (`intelligence_records`, `record_versions`, `extracted_entities`, EPSS/CVSS/PoC/KEV history) + **Agent 2** (threat graph centrality, vendor/product/CWE/actor surges, campaign clusters)  
> **Primary Outputs:** Look-ahead-free **per-CVE exploitation probability** (`7d`, `14d`, `30d`), **predicted KEV lead-time**, **confidence/uncertainty score**, **top plain-English drivers**, and **Agent 1 escalation triggers** feeding **Agents 5 and 6**

---

## 1. Plain-Language Summary: What Agent 3 Does

Think of **Agent 3** as the **CVE Risk Predictor**:

1. Every week, hundreds of new CVEs appear — no security team can patch all of them at once.
2. **Agent 2** tells you *"which actors, malware, products, vendors, or bug classes are heating up externally."*
3. **Agent 3** zooms down to **each individual CVE** (e.g., `CVE-2026-142748`) and answers:
   - ***"How likely is this specific CVE to be actively exploited in the next 7, 14, or 30 days?"***
   - ***"How many days BEFORE CISA adds it to KEV can we catch it?"***
   - ***"Which exact signals (EPSS jump, public GitHub PoC, surging vendor/malware, CWE trend, OSINT chatter) are driving the risk?"***
4. When a high-impact CVE looks **borderline or uncertain**, Agent 3 **autonomously asks Agent 1** to investigate (check GitHub PoCs, advisories, news) inside the shared daily LLM token budget — instead of guessing blindly.

### How Agent 3 Differs From Agents 1, 2, 4, and 5

| Agent | Level | Question It Answers |
| :--- | :--- | :--- |
| **Agent 1** *(Online)* | Record / Evidence | *What threat data exists, and is this claim verified?* |
| **Agent 2** *(Online)* | Entity / Campaign | *Which actors, malware, products, vendors, CWEs, or techniques are surging externally?* |
| **Agent 3** *(This Plan)* | **Individual CVE** | *Will this **specific CVE** be exploited / added to CISA KEV soon, and how early can we warn?* |
| **Agent 4** *(Planned)* | Pre-CVE / Zero-Day | *How dangerous is this early threat chatter **before** an official CVE exists?* |
| **Agent 5** *(Planned)* | Company Assets | *Do we actually run the affected software inside **our** organisation?* |

---

## 2. Planned Architecture

```mermaid
flowchart TD
    subgraph Inputs["Inputs From Online Agents (Local PostgreSQL 16)"]
        A1["Agent 1 Data (NVD CVSS/CWE/CPE, EPSS history, GitHub PoCs, OTX, OSINT, record_versions)"]
        A2["Agent 2 Signals (vendor/product/CWE surge scores, PageRank centrality, linked actors/malware, cluster scores)"]
    end

    subgraph A3["Agent 3: agents/vuln_forecasting_agent/"]
        FEAT["feature_builder.py (strict as_of snapshot features — zero future leakage)"]
        LABELS["labeler.py (ground-truth future KEV / confirmed exploitation in T+1..T+H)"]
        MODEL["models.py (Baseline + Calibrated Logistic + LightGBM/XGBoost + Ensemble)"]
        CAL["evaluator.py (PR-AUC, ROC-AUC, Brier, Precision@K, KEV Lead-Time vs EPSS/CVSS)"]
        AGENTIC["explainer.py (plain-English risk drivers, drift checks, uncertainty escalation)"]
    end

    subgraph Loop["Closed Loop and Delivery"]
        DB["New Agent 3 Tables (vuln_features, vuln_forecasts, vuln_backtest_runs, vuln_escalations)"]
        A1_LOOP["Agent 1 InvestigationAgent (verify borderline CVEs within daily token cap)"]
        API["FastAPI (/api/v1/vuln-forecasts/*) + CSV Export + CLI"]
        UI["Dashboard UI (Agent 3 Tab — flip online in ui/registry.py)"]
        DOWN["Handoff to Agent 5 (Org Relevance) and Agent 6 (Response Playbooks)"]
    end

    A1 --> FEAT
    A2 --> FEAT
    A1 --> LABELS
    FEAT --> MODEL
    LABELS --> CAL
    MODEL --> CAL
    MODEL --> AGENTIC
    AGENTIC -->|"Borderline high-CVSS CVE"| A1_LOOP
    A1_LOOP -->|"Verified outcome"| FEAT
    MODEL --> DB
    CAL --> DB
    DB --> API --> UI
    DB --> DOWN
```

---

## 3. Why Not Just Use CVSS or EPSS? (Research Value)

This is the **core research question** Agent 3 lets you prove with real numbers in your thesis/paper:

| Approach | Strength | Blind Spot |
| :--- | :--- | :--- |
| **CVSS only** | Standard severity score available early | Measures *theoretical severity*, **not** real exploitation (tons of CVSS 9.8 bugs are never exploited) |
| **EPSS only** | Great daily statistical baseline | Updates slowly, misses fresh GitHub PoC spikes, lacks **graph/campaign surge context** and **agentic verification** |
| **Agent 3 (Fusion)** | Combines **NVD + EPSS velocity + PoC/OSINT + Agent 2 threat-graph surges + Agent 1 verification** | Evaluated head-to-head against **CVSS-only** and **EPSS-only** on identical look-ahead-free splits |

Because our Linux workstation (`31 GB RAM`, local PostgreSQL 16) holds **full append-only `record_versions`**, Agent 3 can run **completely honest historical comparisons** with zero look-ahead bias.

---

## 4. Strict Look-Ahead-Free Design (Zero Cheating)

When predicting at cutoff date **`T`** for horizon **`H`** days (`7`, `14`, or `30`):

- **Allowed features (strictly known at or before `T`):**
  - Latest `record_versions` payload with `observed_at <= T`
  - Only EPSS values observed `<= T`
  - Only PoC / OTX / RSS / Dynamic OSINT mentions observed `<= T`
  - Only Agent 2 graph snapshots / forecasts with `as_of <= T`
- **Strictly forbidden features (would leak the future):**
  - Any `is_kev=True` flag that arrived after `T`
  - Current `kev_date_added` or `confirmed_exploited` status set after `T`
  - CVSS/EPSS revisions published after `T`
  - Future Agent 2 surges
- **Ground-truth target label (`y = 1` vs `y = 0`):**
  - **`y = 1`** if the CVE (not yet in KEV at `T`) is **added to CISA KEV** (or supervisor-confirmed actively exploited) strictly inside **`(T, T + H]`**.
  - **`y = 0`** otherwise (for CVEs already observable at `T` and followed through `T + H`).

---

## 5. Planned Feature Set (5 Signal Groups)

| Group | Example Features (all strictly `<= as_of`) | Why It Helps |
| :--- | :--- | :--- |
| **1. Static Vulnerability Traits** | `cvss_v3_score`, `cvss_v4_score`, attack vector (`NETWORK`/`LOCAL`), privileges required, user interaction, CWE category, vendor/product count, CVE age (days since publish) | Captures how easy & attractive the bug is to exploit remotely |
| **2. EPSS Level & Momentum** | Latest `epss_score`, `epss_percentile`, `delta_epss_7d`, `delta_epss_30d`, `epss_acceleration` | Rising EPSS often precedes KEV listing by days/weeks |
| **3. Early Exploit & OSINT Signals (Agent 1)** | `has_poc_reference`, GitHub PoC repo count, `otx_pulse_count`, `rss_mentions_7d`, `dynamic_osint_mentions_7d`, `corroborating_source_count`, `avg_source_trust`, `agent1_verified_flag` | Catches weaponization & chatter *before* EPSS fully reacts |
| **4. Threat Graph & Surge Fusion (Agent 2)** | Max/mean `forecast_score` of linked **vendor**, **product**, **CWE**, **threat actor**, **malware**; `has_pre_cve_linked_cluster`; `pagerank_centrality`; `linked_actor_count`; `linked_malware_count`; `linked_kev_neighbor_count` | Key thesis hypothesis: CVEs linked to actively surging actors/malware/products get exploited sooner |
| **5. Uncertainty & Data Quality** | `missing_cvss_flag`, `missing_epss_flag`, `observation_age_hours`, `source_disagreement_flag` | Lets Agent 3 know *when it doesn't know enough* and should escalate to Agent 1 |

---

## 6. Three-Phase Implementation Plan

### Phase 1 — Clean Data Pipeline + Transparent Baseline
- Build `feature_builder.py` (strict `record_versions` point-in-time feature extraction) and `labeler.py` (future KEV additions).
- Implement **two reference baselines** to beat:
  1. `cvss_only` baseline
  2. `epss_only` baseline
- Implement an **interpretable fused heuristic/weighted baseline** (`agent3_v1_fusion`) that outputs `0–100%` risk, `priority_tier` (`critical`, `high`, `medium`, `low`), uncertainty, and top 3 human-readable reasons.
- Add DB tables, FastAPI endpoints, unit tests, CSV export, and enable the **Agent 3** tab in the dashboard (`ui/registry.py`).

### Phase 2 — Trained & Calibrated ML Models (On Linux Workstation)
- Add `scikit-learn` (and optionally `lightgbm` / `xgboost`) to `requirements.txt` — runs effortlessly on the **31 GB RAM** workstation!
- Train with **rolling time-series splits** (never random train/test split, which causes temporal leakage!):
  - **Logistic Regression (calibrated)** — fast, interpretable weights for the paper.
  - **Gradient Boosted Trees (LightGBM / HistGradientBoosting)** — captures non-linear interactions (e.g., *network-reachable + public PoC + surging actor*).
- Apply **probability calibration** (Platt scaling or Isotonic regression) so *"70% risk"* genuinely means ~70% exploited rate.
- Save model artifacts + training metadata (`feature_importances`, split dates, metrics) for full reproducibility.

### Phase 3 — Lead-Time Analysis, Ablation Study & Agentic Loop
- **Ablation study (huge thesis win!):** compare `CVSS-only` vs `EPSS-only` vs `Agent 1 features` vs **`Agent 1 + Agent 2 graph fusion`** to prove exactly how much Agent 2 improves forecasting.
- **KEV lead-time measurement:** calculate *"how many days earlier did Agent 3 flag each CVE before CISA KEV added it?"* (median & mean days).
- **Agentic loop:** automatically escalate borderline high-impact CVEs (e.g., `cvss >= 7.0`, predicted risk `0.35–0.65`, `uncertainty >= 0.5`) to **Agent 1's `InvestigationAgent`** within the shared daily token budget, and sync outcomes back.
- **Plain-English rationale & drift watch:** generate concise cached explanations for the top critical CVEs and monitor calibration drift week over week.

---

## 7. Evaluation Metrics (Simple Words)

| Metric | Plain-English Meaning | Why It Matters |
| :--- | :--- | :--- |
| **`PR-AUC`** | How good Agent 3 is at catching rare real exploits without flooding you with false alarms | **Best primary metric** because only ~1–5% of CVEs are ever exploited |
| **`ROC-AUC`** | Overall ranking quality between exploited vs non-exploited CVEs | Good secondary check |
| **`Brier Score`** | How honest the probability % is (0.0 = perfect, 0.25 = random coin flip) | Proves predicted % scores are trustworthy |
| **`Precision@K` / `Recall@K`** | Out of the **top K** CVEs (e.g., top 25), how many truly got exploited? | Matches how real SOC teams patch ("fix the top 25 first") |
| **`KEV Lead-Time (days)`** | How many days *before* CISA KEV listed a CVE Agent 3 raised a High/Critical alert | Directly proves **proactive** early warning |
| **Calibration Plot** | When Agent 3 predicts ~60%, do ~60% actually get exploited? | Key trust check for human supervisors |

---

## 8. Planned Code Layout, Database Tables & APIs

### Folder Layout (`agents/vuln_forecasting_agent/`)
```text
agents/vuln_forecasting_agent/
├── __init__.py
├── main.py                      # CLI: build-features, train, run, backtest, summary
├── api/
│   └── routes.py                # /api/v1/vuln-forecasts/* FastAPI router
├── database/
│   ├── models.py                # SQLAlchemy ORM tables below
│   └── repository.py            # Point-in-time feature queries, forecasts, backtests
├── engine/
│   ├── feature_builder.py       # Look-ahead-free Agent 1 + Agent 2 feature fusion
│   ├── labeler.py               # Future KEV / confirmed-exploit ground-truth builder
│   ├── models.py                # CVSS/EPSS baselines, fused scorer, Logistic, GBT
│   ├── evaluator.py             # Rolling time-split backtest, PR-AUC, Brier, lead-time
│   └── analyzer.py              # Orchestrator, run lock, rationale cache, Agent 1 loop
└── tests/
    └── test_vuln_agent.py       # Look-ahead tests, label tests, API/auth/CSV tests
```

### Planned Database Tables (Additive — Safe With Existing DB)
| Table | Purpose |
| :--- | :--- |
| `vuln_feature_snapshots` | Stored point-in-time feature vectors per `(cve_id, as_of)` for fast reproducible training |
| `vuln_exploitation_forecasts` | Latest & daily predicted `7d/14d/30d` probabilities, priority tier, uncertainty, top drivers |
| `vuln_forecast_runs` | Audit log of runs (duration, CVEs scored, model version, errors) |
| `vuln_model_registry` | Saved model metadata, feature importances, training split dates, calibration stats |
| `vuln_backtest_runs` | Ablation & rolling-backtest comparison (`CVSS` vs `EPSS` vs `Fusion`) |
| `vuln_escalations` | Structured Agent 3 ↔ Agent 1 investigation links & synced outcomes |

### Planned API Endpoints (`/api/v1/vuln-forecasts`)
- `GET /health` — zero-DB liveness probe
- `GET /summary` — counts by priority tier (`critical`/`high`/`medium`/`low`), model version, last run, escalations
- `POST /run` — score all active CVEs for chosen `horizon_days` (`7`/`14`/`30`) *(auth-protected)*
- `POST /train` — train & calibrate models on rolling historical splits *(auth-protected)*
- `POST /backtest` — run look-ahead-free ablation backtest vs CVSS & EPSS *(auth-protected)*
- `GET /forecasts` — paginated/filtered ranked CVE list (`priority_tier`, `min_prob`, `needs_investigation_only`, `search`, `vendor`, `cwe`)
- `GET /forecasts/{cve_id}` — detailed risk breakdown + top drivers + linked Agent 2 nodes
- `GET /forecasts/export.csv` — formula-safe IST CSV export
- `POST /escalate` — send a borderline CVE to Agent 1 *(auth-protected)*
- `GET /backtests` & `GET /models` — evaluation & ablation results for the dashboard and thesis

---

## 9. Dashboard Integration (`ui/`)
Once built, flipping `vuln_forecasting_agent` from `"planned"` → `"online"` in `ui/registry.py` lights up **Agent 3** automatically on the System Map and adds a dedicated **Agent 3: CVE Exploit Forecast** tab featuring:
- Top KPI strip (`Critical CVEs`, `High Risk`, `Borderline / Uncertain`, `Median KEV Lead-Time`, `PR-AUC vs EPSS`)
- Horizon switch (`7d` / `14d` / `30d`) + **`Run Forecast`** + **`Run Backtest`** buttons
- Ranked CVE table with probability bar, **delta vs EPSS**, top 3 plain-English reason pills, and **`Ask Agent 1 to Verify`** button
- Side-by-side **Ablation Chart/Table** (`CVSS-only` vs `EPSS-only` vs `Agent 1 + Agent 2 Fusion`)

---

## 10. Honest Limitations & Research Considerations
1. **Small positive class at first:** Because our corpus started collecting in December 2026, only a modest number of *newly added* KEV CVEs exist inside our own timeline so far — **Phase 1's interpretable baseline + EPSS/PoC/Agent 2 fusion works immediately**, and ML training grows stronger every month as more labeled history accumulates (we can also evaluate historical backfills carefully without look-ahead leakage).
2. **KEV lag is not exact zero-day exploit time:** CISA KEV tracks *known, prioritized exploitation*, not the exact hour the first exploit happened — we document this transparently as a standard literature proxy.
3. **Human stays in control:** High-priority scores are **decision-support recommendations**, never auto-patching commands. Borderline claims escalate to Agent 1 and the Supervisor Inbox.
