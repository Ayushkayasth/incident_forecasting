# Agent 2: Threat Correlation & External Threat Activity Forecasting — Research Documentation

> **Project Context:** Part 2 of an 8-Agent Proactive Cyber Threat Intelligence & Incident Forecasting Framework  
> **Status:** Production-Deployed & Verified (`33/33` automated tests passing · live on dedicated **Linux workstation** + Docker PostgreSQL 16 + Cloudflare Tunnel HTTP/2)  
> **Live Dashboard:** Cloudflare Tunnel HTTPS `/dashboard` → **Agent 2: Threat Graph & Forecasts** *(current quick-tunnel URL from `journalctl -u cyber-tunnel`; Render + Neon paused as cold backup)*  
> **Primary Input:** Provenance-tracked, versioned intelligence from **Agent 1** (`intelligence_records`, `record_versions`, `extracted_entities`, `investigations`)  
> **Primary Output:** Canonical threat knowledge graph, community campaign clusters, pre-CVE signals, horizon-aware activity forecasts with 80% prediction intervals, backtest calibration metrics, and Agent 1 escalation feedback feeding **Agents 3, 4, 5, and 6**

---

## 1. Plain-Language Summary: What Agent 2 Actually Does

If **Agent 1** is the *newsroom* that collects thousands of separate reports, **Agent 2** is the *pattern-finder* that connects them into one live map and predicts what is about to spike next:

1. Agent 2 links separate advisories, CVEs, threat actors, malware families, products, vendors, CWEs, MITRE ATT&CK techniques, and public IOCs into a **temporal threat knowledge graph**.
2. It merges duplicate names (`Cozy Bear` + `Midnight Blizzard` → `APT29`) and collapses syndicated duplicate headlines so noisy news bursts don't look like fake attacks.
3. It groups related reports into **campaign clusters** — including **pre-CVE clusters** detected before an official CVE ID is even published.
4. It **forecasts external threat activity** over the next `7` days (configurable `1–30` days), giving each entity a trend label (`surge`, `elevated`, `stable`, `declining`), a composite urgency score, a predicted count with an **80% prediction interval**, and an **uncertainty score**.
5. It is truly **agentic**: it writes cached AI campaign hypotheses, proposes new aliases for **human review**, flags its own high-uncertainty blind spots, **autonomously asks Agent 1 to investigate** them inside a strict daily LLM token budget, learns from Agent 1's outcomes, and grades its own past predictions via **look-ahead-free backtesting**.

### Formal Definition: "External Threat Activity Forecasting"

> **External threat activity forecasting** is the look-ahead-free estimation of how much **observable, outside-the-organisation threat activity** (advisories, campaigns, PoCs, multi-source reports) around an entity — threat actor, malware, campaign, vendor, product, CWE, or ATT&CK technique — is likely to **continue, decline, or surge** over an upcoming horizon, together with an explicit **uncertainty estimate**.

| Agent | Question It Answers |
| :--- | :--- |
| **Agent 1** *(Perception)* | *What threat intelligence exists, and is this claim verified?* |
| **Agent 2** *(This Agent — Correlation & Activity Forecasting)* | *Who/what is connected, and which actors, malware, products, vendors, CWEs, or techniques are **surging externally**?* |
| **Agent 3** *(Planned)* | *Will this **specific CVE** be exploited / added to CISA KEV soon?* |
| **Agent 4** *(Planned)* | *How risky is this **pre-CVE / zero-day** signal before an official CVE exists?* |
| **Agent 5** *(Planned)* | *Does this threat actually affect **our organisation's** internal assets?* |
| **Agent 6** *(Planned)* | *What detection rules & response playbook should we run?* |

> **Research Scope Note:** Agent 2 forecasts **observable external reporting/telemetry activity** (a measurable proxy built from authoritative feeds + curated/open OSINT), not hidden private intrusions. That is why it uses trust weighting, headline deduplication, baseline-coverage correction, and Agent 1 verification escalations.

---

## 2. End-to-End Architecture

```mermaid
flowchart TD
    subgraph A1["Agent 1 Data Layer (Neon PostgreSQL / SQLite)"]
        REC["intelligence_records"]
        VER["record_versions (strict as_of state)"]
        ENT["extracted_entities"]
        INV["investigations (HITL outcomes)"]
    end

    subgraph A2_Core["Agent 2 Core Engine (agents/activity_forecasting_agent/)"]
        REPO["ActivityRepository (look-ahead-free loader + balanced graph queries)"]
        CANON["canonicalizer.py (aliases, corp suffix cleanup, public IOC filter)"]
        CORR["correlator.py (temporal decay, PageRank, community clusters)"]
        FC["forecaster.py (quasi-Poisson Z, horizon scaling, 80% intervals)"]
        BT["backtester.py (non-destructive MAE, RMSE, Brier, coverage, F1)"]
    end

    subgraph A2_Agentic["Agentic & Human-in-the-Loop Layer"]
        ANA["ThreatActivityAnalyzer (run lock + snapshot guard + unified budget)"]
        LLM["Campaign Brief Synthesizer (OpenRouter LLM, 24h cache)"]
        ALIAS_TBL["entity_aliases (pending -> human approval)"]
        ESC_TBL["activity_escalations (structured Agent 2 <-> Agent 1 link)"]
    end

    subgraph Outputs["Persistence, API & Online Dashboard"]
        DB["Graph Nodes/Edges/Clusters + Forecasts + Snapshots"]
        API["FastAPI (/api/v1/activity/*) + CSV Export + CLI"]
        UI["Online Dashboard (/dashboard -> Agent 2 Tab)"]
    end

    REC --> REPO
    VER --> REPO
    ENT --> REPO
    ALIAS_TBL -->|"approved=True"| CANON
    REPO --> CANON --> CORR --> FC
    INV --> ESC_TBL -->|"verified / rejected feedback"| FC
    CORR --> DB
    FC --> DB
    FC -->|"High uncertainty surge"| ESC_TBL
    ESC_TBL -->|"Escalate"| INV
    DB --> BT
    DB --> LLM --> ALIAS_TBL
    DB --> ANA --> API --> UI
```

---

## 3. Core Components Explained (With Concrete Examples)

### 3.1 Triggering, Concurrency Lock & Safe Snapshots (`analyzer.py`, `jobs.py`, `main.py`)
Agent 2 runs in four ways:
1. **In-process APScheduler** (`agents/intelligence_agent/scheduler/jobs.py`): every `INTELLIGENCE_ACTIVITY_INTERVAL_MINUTES` (default `60` min) + autonomous cycle.
2. **Cloud cron** (`.github/workflows/cron.yml` / `cron-job.org`): calls `POST /api/v1/intelligence/cron/tick?background=true` every 30 minutes (`:13` / `:43`).
3. **Online Dashboard / API:** `POST /api/v1/activity/run`.
4. **Standalone CLI:** `python -m agents.activity_forecasting_agent.main {run,backtest,summary,brief}`.

Two built-in safety guards protect production data:
- **Concurrency lock (`threading.Lock`):** If two runs overlap (e.g., cron tick + manual dashboard click), the second waits up to 60s or returns `status="skipped_locked"` so `DELETE + INSERT` graph swaps never race.
- **Snapshot protection:** If you pass a historical `as_of` cutoff while a live graph already exists, Agent 2 automatically saves a non-destructive summary to `threat_graph_snapshots` and marks those forecasts `is_latest=False` — it **never wipes out your live dashboard**.

---

### 3.2 Strict Look-Ahead-Free Data Loading (`repository.py`)
In academic forecasting, **look-ahead bias** happens when a model accidentally peeks at future information (for example, knowing today that a CVE was later added to CISA KEV when evaluating last week's forecast).

**How Agent 2 prevents it (`strict_lookahead=True` by default):**
1. Filters records whose effective timestamp (`COALESCE(published_at, event_at, collected_at)`) lies inside `[as_of - lookback_days, as_of]` (default `90` days).
2. Looks up the latest `record_versions` row with `observed_at <= as_of` and reconstructs `cve_id`, `vulnerability_metrics` (`is_kev`, `epss_score`, `has_poc_reference`), `verification_status`, `confidence`, and `entities` **strictly from that past snapshot**.
3. If a record's versions were *all* observed after `as_of`, it is **excluded completely**.

**Concrete Example:**
- On **Day 1**, `CVE-2026-55555` is collected from NVD as `unverified`, `is_kev=False`.
- On **Day 7**, CISA adds it to KEV (`confirmed_exploited`, `is_kev=True`).
- When Agent 2 backtests at **`as_of = Day 4`**, it reads **Version 1** (`unverified`, `is_kev=False`) — zero future leakage!
- On a live run (**Day 7+**), it reads **Version 2** (`confirmed_exploited`, `is_kev=True`).

It also computes **`observed_baseline_days`** (clamped `[1, 23]`) so a fresh deployment with only 5 days of history doesn't divide by 23 and falsely label every entity a `surge`.

---

### 3.3 Canonicalization, Aliases & IOC Filtering (`canonicalizer.py`)
Different security feeds call the same thing by different names. Before building the graph, every entity passes through `canonicalize_entity()`:

| Raw Input from Feed | Entity Type | Canonical Output | Why |
| :--- | :--- | :--- | :--- |
| `Cozy Bear` | `threat_actor` | `("threat_actor", "apt29", "APT29")` | Built-in alias merge |
| `Midnight Blizzard` | `threat_actor` | `("threat_actor", "apt29", "APT29")` | Same canonical node! |
| `LockBit 3.0` | `malware` | `("malware", "lockbit", "LockBit")` | Versioned alias merge |
| `Cobalt Strike - S0154` | `threat_actor` | `("threat_actor", "cobalt strike", "Cobalt Strike")` | Strips MITRE `- SXXXX` suffix |
| `Fortinet Inc.` | `vendor` | `("vendor", "fortinet", "Fortinet")` | Strips corporate suffix |
| `cpe:2.3:a:fortinet:fortios:7.2:*:*:*:*:*:*:*` | `cpe` | `vendor:fortinet` + `product:fortinet:fortios` | Splits CPE into linked nodes |
| `127.0.0.1` / `198.51.100.42` | `ip` | *(dropped)* | Loopback / RFC 5737 test-net |
| `2.0.0.20` / `17.0.21.0` | `ip` | *(dropped)* | Version number mis-parsed as IPv4 |
| `185.220.101.1` | `ip` | `("ip", "185.220.101.1", "185.220.101.1")` | Valid public routable IOC |

- **Human-approved DB aliases (`entity_aliases`)** override/extend the built-in table automatically once approved in the dashboard.
- **Deterministic node IDs:** `uuid5(NAMESPACE_URL, f"agent2-node:{entity_type}:{canonical_name}")` ensures every entity keeps the exact same ID across runs.
- **Trust weighting:** assigns `record_trust_weight` in `[0.45, 1.0]` using `cisa_kev=1.0`, `nist_nvd=0.92`, `first_epss=0.90`, `alienvault_otx=0.75`, `rss_osint=0.65`, `dynamic_osint=0.55`, plus `+0.10` (`confirmed_exploited`) or `+0.05` (`corroborated`).

---

### 3.4 Temporal Knowledge Graph & Visual Examples (`correlator.py`)

#### Why Do We Need a Graph (Instead of Just a Table)?
A flat table only tells you *"XMRig appeared 5 times this week."* The threat graph solves four problems a table cannot:
1. **Instant "how do they attack?" picture:** See the full kill chain (entry CVE + techniques + malware + IOCs) in one glance.
2. **Multi-hop pivoting:** Click any neighbor node (e.g., `CVE-2026-142748`) to jump immediately to everything linked to it — vendors, products, CWEs, IPs, or other actors sharing the same bug.
3. **Better forecasting math:** Weighted **PageRank centrality** feeds into `forecast_score`, and **connected components** link scattered reports into campaigns via shared rare IOCs.
4. **Actionable handoff:** **Agent 3** receives linked CVEs, **Agent 5** checks linked products against company assets, and **Agent 6** converts linked ATT&CK IDs into detection rules.

#### Example 1: Real Live `XMRig` Malware Graph (From Your Dashboard)

This is based on the actual `XMRig` node live in your deployment:

```mermaid
flowchart LR
    XMRIG(["XMRig (malware)"])
    CVE["CVE-2026-142748 (cve)"]
    T1190["T1190 · Exploit Public App"]
    T1078["T1078 · Valid Accounts"]
    T1059["T1059.003 · Windows Cmd Shell"]
    T1053["T1053.005 · Scheduled Task"]
    T1055["T1055 · Process Injection"]
    T1027["T1027 · Obfuscated Files"]
    T1036["T1036.005 · Match Legit Name"]
    T1071["T1071.001 · Web Protocols C2"]
    T1105["T1105 · Ingress Tool Transfer"]
    T1082["T1082 · System Info Discovery"]

    XMRIG -->|exploits| CVE
    XMRIG -->|employs_technique| T1190
    XMRIG -->|employs_technique| T1078
    XMRIG -->|employs_technique| T1059
    XMRIG -->|employs_technique| T1053
    XMRIG -->|employs_technique| T1055
    XMRIG -->|employs_technique| T1027
    XMRIG -->|employs_technique| T1036
    XMRIG -->|employs_technique| T1071
    XMRIG -->|employs_technique| T1105
    XMRIG -->|employs_technique| T1082
```

**How a new analyst reads this in 10 seconds:**
- **How it gets in:** exploits `CVE-2026-142748` / public-facing apps (`T1190`) or valid logins (`T1078`).
- **How it runs & stays alive:** Windows Command Shell (`T1059.003`) + Scheduled Task (`T1053.005`).
- **How it hides:** Process Injection (`T1055`), Obfuscation (`T1027`), Masquerading (`T1036.005`).
- **How it communicates & grabs tools:** HTTP(S) C2 (`T1071.001`) + Ingress Tool Transfer (`T1105`).
- **What it checks:** System Info Discovery (`T1082`).

#### Example 2: Cross-Source IOC Correlation & Alias Merging

Even when two feeds use different names and *no CVE exists yet*, Agent 2 merges them:

```mermaid
flowchart LR
    OTX["AlienVault OTX: 'Cozy Bear' hitting FortiOS via 185.220.101.1"]
    RSS["RSS OSINT: 'Midnight Blizzard' using 185.220.101.1 (NO CVE YET)"]

    APT29(["APT29 (canonical threat_actor)"])
    IP["185.220.101.1 (public ip)"]
    FORTI["fortinet:fortios (product)"]
    VEND["fortinet (vendor)"]

    OTX --> APT29
    RSS --> APT29
    APT29 -->|uses_ioc| IP
    APT29 -->|targets| FORTI
    VEND -->|produces| FORTI
```

Because both reports resolve to `apt29` and share rare public C2 IP `185.220.101.1`, they merge into **one** `threat_actor:apt29` cluster flagged **`has_pre_cve_signals = True`**.

#### Graph Mechanics Under the Hood
- **All 12 node types:** `threat_actor`, `malware`, `campaign`, `cve`, `product`, `vendor`, `cwe`, `attack_technique`, `ip`, `domain`, `hash`, `url`.
- **Edge rules:** `attributed_to`, `uses`, `exploits`, `targets`, `affects`, `has_weakness`, `employs_technique`, `produces` (`vendor → product`), `exhibits_weakness`, `uses_ioc`, `observed_with_ioc`.
- **Older reports slowly lose weight (time decay):**
  ```text
  decayed_weight = trust_weight * (0.5 ^ (age_in_days / 21))
  ```
  In plain English: a report from **today** counts **100% (`1.0x`)**, a report from **21 days ago** counts **50% (`0.5x`)**, and a report from **42 days ago** counts **25% (`0.25x`)**. This keeps the map focused on what hackers are doing *now*, not months ago.
- **How important a node is (weighted PageRank):** Think of Google's old page-ranking idea — a threat connected to many important, heavily reported CVEs and actors gets a higher centrality score between `0` and `1` (computed in 15 quick passes).
- **Balanced neighborhood view (`get_node_neighborhood`):** When you open a node on the dashboard, the server picks a **balanced mix** first — up to `4` top neighbors of each type (`threat_actor`, `malware`, `campaign`, `cve`, `product`, `vendor`, `cwe`, `ip`, `domain`, `hash`) and up to `6` top `attack_technique` nodes — before filling remaining slots by weight. That stops long lists of ATT&CK codes from hiding the actual actors, CVEs, or products.
- **Readable MITRE labels & tooltips:** `ui/static/app.js` translates raw codes into simple names (e.g., `T1190 · Exploit Public App`) with hover tooltips showing full details, record count, source count, and KEV count.

---

### 3.5 Grouping Related Reports Into Campaigns (`correlator.py`)
Instead of dumping every article into a bucket based only on the first actor name it finds, Agent 2 walks the graph like a detective connecting strings on a corkboard (**connected components / BFS**):
- **Starting points (anchors):** `campaign`, `threat_actor`, `malware` (or `product` when paired with ATT&CK techniques, IOCs, or OSINT sources).
- **How two reports get linked together:** either they appear in the **same report**, OR they share the **exact same rare public IOC** (seen in `2` to `12` campaign reports — e.g., the same attacker server IP).
- **Safety brake (hub guard):** super-common products (`> 15` records), broad vendors, and popular dual-use tools (`> 10` records, like `ADRecon`, `Cobalt Strike`, or `Chisel`) are **not** allowed to glue unrelated attackers together into one giant messy cluster.
- **Cluster score (how urgent the campaign looks, from `0.0` to `1.0`):**
  ```text
  cluster_score = min(1.0,  0.20 * number_of_sources
                          + 0.08 * total_trust_weight
                          + 0.15 if cluster has pre-CVE signals else 0)
  ```
  In plain English: more independent sources + more trusted reports + early pre-CVE warnings = higher priority score (capped at `1.0`).

---

### 3.6 How Agent 2 Predicts Spikes (`forecaster.py`)
Agent 2 checks every `vendor`, `product`, `threat_actor`, `malware`, `campaign`, `attack_technique`, and `cwe` that appeared **at least 2 times in the last 30 days**.

1. **Remove copy-paste duplicate news (`deduped_count_7d`):** Builds a simple fingerprint from each title's main words inside 48-hour windows.
   - *Example:* If The Hacker News and Google News both repost *"DupVendor router breach hits hospitals"*, raw `count_7d = 2` but **`deduped_count_7d = 1`** so one story copied twice doesn't look like two attacks.
2. **Compare this week to normal (`baseline` and `velocity`):**
   - `baseline_daily_rate = older_reports_count / observed_baseline_days` (how often this threat normally shows up per day)
   - `recent_daily_rate = count_7d / 7` (how often it showed up this past week)
   - `velocity_ratio = (recent_daily_rate + 0.05) / (baseline_daily_rate + 0.05)` (e.g., **`5x`** means it's appearing 5 times faster than normal)
3. **Measure how surprising the jump is (burst-adjusted Z-score):**
   ```text
   expected_7d = max(baseline_daily_rate * 7, 0.35)
   variance    = expected_7d + 0.08 * (expected_7d ^ 2)
   Z_score     = (count_7d - expected_7d) / sqrt(variance)
   ```
   In plain English: a **higher Z-score** means this week's spike is much bigger than random day-to-day noise. The extra `0.08 * (expected_7d ^ 2)` term is a simple cushion so normal news bursts don't trigger fake alarms.
4. **Check the 4-week direction (`trend_slope`):** Splits the last 28 days into four exact 7-day weeks and draws a straight line through the counts — **positive** means growing week over week, **negative** means cooling down.
5. **Combine everything into one `forecast_score` (`0` to `100%`):**
   - `32%` how surprising the jump is (`Z_score`)
   - `22%` how much faster it's moving (`velocity_ratio`)
   - `16%` how many *unique* sources reported it (adjusted for duplicate headlines)
   - `15%` how serious it is (CISA KEV confirmed exploits, high EPSS probability, source trust)
   - `8%` how central it is in the threat graph (PageRank)
   - `7%` whether the 4-week trend is climbing
6. **Estimate the next `N` days + an 80% range:**
   ```text
   weekly_estimate = max(0, 0.65 * count_7d + 0.35 * expected_7d + 0.5 * trend_slope)
   predicted_count = weekly_estimate * (horizon_days / 7)
   spread          = sqrt(max(0.25, predicted_count + 0.08 * (predicted_count ^ 2)))
   low_80          = max(0, predicted_count - 1.28 * spread)
   high_80         = predicted_count + 1.28 * spread
   ```
   In plain English: *"We expect roughly `predicted_count` reports over the next `horizon_days` days, and about 80% of the time the real count should fall between `low_80` and `high_80`."*
7. **Pick a simple trend label:**
   - **`surge`:** at least `3` reports in 7 days, big jump (`Z >= 2.0` OR `velocity >= 2.2x`), AND score `>= 52%`.
   - **`elevated`:** score `>= 34%` OR (`>= 2` reports in 7 days AND `velocity >= 1.45x`).
   - **`declining`:** active over 30 days (`>= 4` reports) but slowed down (`velocity <= 0.6x`).
   - **`stable`:** normal background level.
8. **Score how confident we are (`uncertainty`) & decide if Agent 1 should verify:**
   - Confirmed KEV exploits and multiple sources **lower** uncertainty; single unverified OSINT blogs **raise** it.
   - If a threat is `surge`/`elevated`, `uncertainty >= 50%`, `<= 2` sources, `0` KEV CVEs, and not already reviewed → Agent 2 sets **`needs_agent1_investigation = True`** (shows the **`Ask Agent 1 to Verify`** button).
9. **Learn from Agent 1 / human decisions:**
   - If a human **rejected** it as a false alarm in the last 14 days → cuts `forecast_score` by `30%` (`[supervisor dampened]`).
   - If Agent 1 **verified** it → cuts `uncertainty` by `55%` (`[Agent 1 verified]`).

**Worked Example (Real Live Card on Your Render Dashboard):**
> **`Quantum` [vendor] · `surge (78%)` · `next 7d ~3.3 [0.7–6.0]`**  
> `7d: 4` · `30d: 4` · `Z: 6.09` · `Vel: 12.43x` · `Unc: 5%` · Linked CVEs: `CVE-2026-156442`, `CVE-2026-156441`
- Jumped from `0` reports in the prior 23 days to `4` in the last 7 days → `Z = 6.09`, `Vel = 12.43×`, pushing `forecast_score` to `78%`.
- Backed by authoritative sources → `Unc = 5%`, so **no** Agent 1 verification needed.
- Compare with **`XMRig` [malware]** (`surge`, `Unc = 57%`, 1 source, 0 KEV) → Agent 2 flags **`Ask Agent 1 to Verify`**!

---

### 3.7 Look-Ahead-Free Backtesting & Calibration (`backtester.py`)
Clicking **`Run Backtest ($0)`** evaluates Agent 2 honestly on past data **without modifying the live graph**:
- Reconstructs features strictly at each historical cutoff `T` using `strict_lookahead=True`.
- Counts **actual realized records** strictly inside `(T, T + horizon_days]`.
- Reports:

| Metric | Plain-English Meaning | What "Good" Looks Like |
| :--- | :--- | :--- |
| **`MAE` / `RMSE`** | Average count error between forecast and reality | Lower is better |
| **`skill_vs_baseline`** | `1 - MAE / baseline_MAE` (vs. naive prior average) | **Positive (`> 0%`)** means Agent 2 beats a naive baseline |
| **`coverage_80pct`** | % of actual counts landing inside `[lower_80, upper_80]` | Close to **`80%`** |
| **`surge_precision / recall / f1`** | Accuracy of `surge` alerts (actual surge = `≥3` and `≥1.8×` expected) | Higher is better |
| **`brier_score`** | Calibration of `forecast_score` as surge probability | Closer to **`0.0`** |

---

### 3.8 Why Agent 2 Is Truly Agentic (Not Just a Script)
Inside `run_autonomous_agentic_cycle()` (`analyzer.py`):
1. **Unified daily LLM token budget:** Counts **both** Agent 1 auto-investigation tokens *and* Agent 2 campaign brief tokens (IST day) against `auto_investigate_max_tokens_per_day` (`40,000`), updating `tokens_today` immediately after generating a brief before deciding whether to escalate.
2. **Cached AI campaign hypotheses:** Synthesizes 2–3 sentence evidence-backed explanations (`hypothesis`, `likely_attack_pattern`, `alias_candidates`, `recommended_focus`, `confidence`), cached for `24h`.
3. **Human-gated alias learning:** LLM-proposed `alias_candidates` are saved as **`approved=False, source="llm_candidate"`** in the **Entity Alias Review Inbox** — nothing silently corrupts the graph without human approval.
4. **Autonomous escalation & learning loop:** Picks the top unverified surging entity not escalated in the last 24h (tracked structurally in `activity_escalations`), sends it to **Agent 1's `InvestigationAgent`**, and syncs the supervisor's final decision back into Agent 2 on the next run.

---

## 4. Database Schema (10 Agent 2 Tables)

All tables and additive columns auto-create on startup via `init_db()` (`agents/intelligence_agent/database/connection.py`).

| Table | Purpose |
| :--- | :--- |
| `threat_graph_nodes` | Canonical entities (capped at top `2,500` by default) |
| `threat_graph_edges` | Typed, temporally decayed edges (capped at top `5,000` by default) |
| `threat_clusters` | Connected-component campaign clusters & `has_pre_cve_signals` (top `100`) |
| `threat_activity_forecasts` | Forecasts, 80% intervals, `deduped_count_7d`, `observed_baseline_days`, `is_latest` |
| `activity_analysis_runs` | Audit log of every run (duration, counts, status, errors) |
| `threat_campaign_briefs` | Cached LLM hypotheses and token usage |
| `threat_graph_snapshots` | Non-destructive summaries saved during historical `as_of` runs |
| `entity_aliases` | Approved (`supervisor`) and pending (`llm_candidate`) alias merges |
| `activity_escalations` | Structured Agent 2 ↔ Agent 1 investigation links & synced outcomes |
| `activity_backtest_runs` | Persisted look-ahead-free evaluation & calibration metrics |

> **Are Graph Nodes & Clusters "Fixed"?** No — `2,500` nodes, `5,000` edges, `100` clusters, and `500` forecasts are **top-N ceilings** configured in `settings.py` (originally sized for Render free-tier RAM and Neon write speed). Every run evaluates the full 90-day dataset and swaps in new high-weight threats as old ones decay. On the Linux workstation (`31 GB RAM`, local PostgreSQL 16), you can raise caps anytime via `.env` (`INTELLIGENCE_ACTIVITY_MAX_GRAPH_NODES`, etc.).

---

## 5. How to Use the Online Dashboard (Quick 4-Step Guide)

Open your live `/dashboard` URL → **Agent 2: Threat Graph & Forecasts**:

1. **Glance at the top KPIs (5 sec):** Check **`Surges`**, **`Pre-CVE Clusters`**, **`Pending Aliases`**, **`Escalations`**, and **`Brief Tok (Today)`**.
2. **Filter the noise (10 sec):** Set **`Trend = surge`** to narrow `500` rows to the hottest spikes; tick **`Uncertain only`** to see only shaky spikes that need verification.
3. **Inspect the graph (30 sec):** Click **`View Graph`** or **`Explore Cluster Graph`**. Hover any node for its full tooltip + MITRE description, drag nodes to untangle, or click any neighbor to pivot.
4. **Take action (15 sec):**
   - **`Ask Agent 1 to Verify`** → launches Agent 1 research (result goes to **Supervisor Inbox** and feeds back into Agent 2).
   - **`Generate AI Hypothesis`** → creates a plain-English campaign summary (uses cached LLM result within 24h).
   - **`Run Backtest ($0)`** → evaluates forecast accuracy & calibration (zero LLM cost).
   - **`Approve`** in **Entity Alias Review Inbox** → merges pending alias names on the next run.
   - **`Download Forecast CSV`** → exports IST-timestamped, formula-safe CSV for Excel / research papers.

---

## 6. API Endpoints & Standalone CLI

Base prefix: `/api/v1/activity` *(mutating `POST` routes require `Authorization: Bearer <token>` or `X-API-Key` when `INTELLIGENCE_API_AUTH_TOKEN` is set)*

| Method & Path | Purpose |
| :--- | :--- |
| `GET /health` | Instant zero-DB liveness probe |
| `GET /summary` | Live counts of nodes, edges, clusters, trends, aliases, escalations, backtests, brief tokens |
| `POST /run` | Rebuild graph & forecasts (`as_of`, `horizon_days`, `lookback_days`, `persist_graph`, `strict_lookahead`) |
| `POST /backtest` | Run non-destructive look-ahead-free backtest |
| `GET /backtests` | List saved backtest reports |
| `GET /forecasts` | Filtered/paginated forecasts (`entity_type`, `trend_label`, `min_score`, `needs_investigation_only`, `search`) |
| `GET /forecasts/export.csv` | Formula-safe IST CSV export |
| `GET /clusters` | Campaign clusters (`pre_cve_only`) |
| `GET /graph/node` | Type-balanced 1-hop neighborhood + sample records |
| `POST /escalate` | Escalate an uncertain surging entity to Agent 1 |
| `GET /escalations` | List structured escalations & outcomes |
| `GET /aliases` | List approved and pending aliases |
| `POST /aliases` | Create/update a supervisor alias |
| `POST /aliases/{alias_id}/review` | Approve or keep pending an LLM alias candidate |
| `GET /briefs` | List cached campaign hypotheses |
| `POST /brief` | Generate (or return 24h cached) LLM campaign brief |

**Standalone CLI (`agents/activity_forecasting_agent/main.py`):**
```powershell
python -m agents.activity_forecasting_agent.main run --horizon-days 7
python -m agents.activity_forecasting_agent.main backtest --max-cutoffs 4
python -m agents.activity_forecasting_agent.main summary
python -m agents.activity_forecasting_agent.main brief
```

**Environment Variables (`INTELLIGENCE_`-prefixed):**
`activity_enabled` (`true`) · `activity_interval_minutes` (`360` default / `60` on local workstation) · `activity_cron_min_interval_minutes` (`360` when using external cron) · `activity_default_lookback_days` (`90`) · `activity_max_graph_nodes` (`2500`) · `activity_max_graph_edges` (`5000`) · `activity_max_clusters` (`100`) · `activity_max_forecasts_per_run` (`500`) · `activity_brief_cache_hours` (`24`) · `activity_edge_decay_half_life_days` (`21.0`) · `activity_enable_ioc_nodes` (`true`) · `activity_max_iocs_per_record` (`6`) · `activity_surge_z_threshold` (`2.0`) · `activity_surge_velocity_threshold` (`2.2`) · `activity_surge_score_threshold` (`0.52`) · `activity_overdispersion` (`0.08`).

---

## 7. Real-World Engineering Challenges Solved

1. **Look-ahead leakage in historical runs:** Earlier code filtered only by `published_at <= as_of` and read mutable current rows (leaking later KEV flags backward). Fixed by reconstructing historical state from `record_versions` and protecting the live graph with non-destructive `threat_graph_snapshots`.
2. **Cold-start false surges & ignored `horizon_days`:** Early baseline division assumed a full 23 days of history and ignored `horizon_days`. Fixed with `observed_baseline_days`, horizon scaling (`horizon_days / 7`), quasi-Poisson overdispersion, exact 7-day buckets, and 80% prediction intervals.
3. **Version strings mis-extracted as IPv4 IOCs:** Real `rss_osint` advisories (e.g., Java/OpenJDK) caused values like `2.0.0.20` and `17.0.21.0` to be stored as `ip` entities. Fixed in `canonicalizer.py` by dropping `.0` network addresses and low-first-octet version-shaped tuples, plus private/loopback/RFC 5737 ranges.
4. **Dual-use tools over-merging OTX campaigns:** Shared tools like `ADRecon` and `Chisel` bridged 61 unrelated OTX pulses into one giant component. Fixed by blocking products (`>15` records) and dual-use malware (`>10` records) from bridging community components.
5. **ATT&CK edges drowning out graph explorers:** Opening `XMRig` returned `29` `attack_technique` nodes + `1` `cve` with bare codes like `T1053.005`. Fixed with type-balanced neighborhood selection in `repository.py`, human-readable MITRE names, hover tooltips, and enlarged SVG spacing in `app.js`.
6. **Token budget leaks & fragile escalation dedup:** Campaign brief tokens previously bypassed Agent 1's daily token cap, and escalation deduplication used substring matching on prompt text. Fixed with unified IST daily token accounting and the structured `activity_escalations` table.
7. **Neon 5 GB monthly egress spike & forecast table bloat (Hotfix `3a4ec0e` + Workstation Move):** Fetching `record_versions.normalized_payload` on live runs (`~82 MB/run` across `53k` rows) combined with running every 30 min (`82,000` forecast rows in 3 days) pushed Neon to 80% of 5 GB monthly transfer. Fixed by skipping `record_versions` on live runs (`as_of=None`), pushing `MAX(version)` and `observed_prior_days` aggregation into SQL, throttling external cron runs to `6h`, pruning redundant same-day forecast snapshots — and then migrating production off Render + Neon to a **dedicated 31 GB RAM Linux workstation** with local Docker PostgreSQL 16 (zero egress limit).

---

## 8. Verified Live Production Snapshot (As of `2026-12-28 16:34 IST`)

- **Live Hosting:** Dedicated **Linux workstation** (`31 GB RAM`, Docker PostgreSQL 16, `cyber-agents` + `cyber-tunnel` `systemd` services, Cloudflare Tunnel HTTP/2, `auth_required: true`, `scheduler_running: true`) — migrated from Render + Neon
- **Underlying Corpus:** `21,652` intelligence records · `57,068` raw snapshots *(all 6 collectors succeeding cleanly on localhost scheduler)*
- **Live Graph & Forecasts:** `2,500` nodes · `4,477` edges · `100` clusters (`76` pre-CVE) · `500` forecasts (`18` `surge`, `93` `elevated`, `216` `stable`, `173` `declining`) · `4` uncertain surges
- **Top Live Surges:** `vendor:Quantum` (`78%`), `cwe:CWE-80` (`70%`), `cwe:CWE-321` (`70%`)
- **Top Live Clusters:** `Actor Campaign: Emperador` (`33` recs, Pre-CVE) · `Malware Activity: XMRig` (`31` recs, Pre-CVE) · `Product Signal Cluster: oracle:graalvm` (`30` recs)
- **Agentic Activity:** `45` AI briefs (latest: `Storm-0940`, `Mimikatz`; `7,873` brief tokens today) · `26` pending alias candidates (e.g., `plex miner → xmrig`) · `1` structured escalation logged
- **Automated Tests:** **`33 passed`**, `0 failed` (`node --check ui/static/app.js` passed cleanly; unauthenticated `POST /api/v1/activity/run` verified returning `401`)

---

## 9. Handoff to Next Agents (Agents 3–6)

Agent 2 exposes clean, typed contracts ready for the next layers of the framework (`ui/registry.py`):
- **Agent 3 (Vulnerability Exploitation Forecasting):** consumes `linked_cves`, `forecast_score`, `trend_label`, and `cluster_score` via `GET /api/v1/activity/forecasts` & `/clusters`.
- **Agent 4 (Emerging / Zero-Day Risk):** consumes `pre_cve_only=true` clusters and high-uncertainty OSINT surges.
- **Agent 5 (Organisation Relevance):** maps `vendor` / `product` graph nodes against internal asset inventory & CPE versions.
- **Agent 6 (Incident Response Planning):** converts graph-linked ATT&CK technique IDs (e.g., `T1190`, `T1053.005`, `T1071.001`) and AI hypotheses into concrete detection & mitigation playbooks.
