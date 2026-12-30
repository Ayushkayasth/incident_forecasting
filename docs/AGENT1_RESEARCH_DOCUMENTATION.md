# Agent 1: Proactive Threat Intelligence Collection & Investigation Agent — Research Documentation

> **Project Context:** Part 1 of an 8-Agent Proactive Cyber Threat Intelligence & Incident Forecasting Framework  
> **Status:** Production-Deployed & Verified (`33/33` automated tests passing · **`21,652` live records** · migrated from Neon/Render to a dedicated **Linux workstation** on `2026-12-28`)  
> **Primary Output:** Clean, provenance-tracked, time-versioned threat intelligence feeding **Agent 2 (Threat Correlation & Knowledge Graph)** and **Agent 3 (Threat & Exploitation Forecasting)**

> **Hosting Update (`2026-12-28`):** Agent 1 (along with Agent 2) originally launched on Render Free Tier + Neon Free PostgreSQL (`8,657` records on `2026-12-15`, documented below as the initial cloud deployment milestone). After growing past `21k` records and hitting Neon's `5 GB/month` egress warning, **production migrated to a dedicated Linux workstation (`31 GB RAM`, local Docker PostgreSQL 16, built-in APScheduler, `systemd`, Cloudflare Tunnel HTTP/2)**. See [WORKSTATION_MIGRATION_GUIDE.md](./WORKSTATION_MIGRATION_GUIDE.md). Render + Neon are paused as a cold backup.

---

## 1. Plain-Language Summary: What Agent 1 Actually Does

Most vulnerability trackers simply poll one feed (like NVD) and dump raw JSON into a list. **Agent 1** is built as a **look-ahead-free intelligence foundation** for cyber incident forecasting:

1. **Collects continuously from 6 complementary channels** (both authoritative structured feeds and unstructured live OSINT):
   - **Authoritative & quantitative:** CISA KEV, NIST NVD, FIRST EPSS, AlienVault OTX
   - **Unstructured & early-warning:** Security RSS/Substack feeds + Dynamic OSINT (trusted security news, GitHub PoCs, Mastodon, Reddit)
2. **Normalizes, cleans, and deduplicates** every item into one common schema (`NormalizedIntelligenceRecord`), extracting CVEs, CWEs, CPE product identifiers, vendors, threat actors, malware families, IOCs, and MITRE ATT&CK technique IDs.
3. **Preserves immutable audit trails & time-travel history** (`raw_snapshots` + `record_versions`), so downstream forecasting models can evaluate **what was actually known at time *T*** without data leakage ("look-ahead bias").
4. **Cross-checks & corroborates** records across independent sources (for example, automatically linking an NVD entry, an EPSS score, a CISA KEV listing, and a GitHub PoC for the same CVE).
5. **Reasons autonomously when needed** via a bounded tool-using **Investigation Agent** (`qwen/qwen3.5-9b` on OpenRouter) that verifies noisy claims, fetches public webpages safely, and submits findings to a **Human Supervisor Inbox** before risky OSINT claims are promoted.

---

## 2. End-to-End Architecture

```mermaid
flowchart TD
    subgraph External["External Threat & OSINT Sources"]
        KEV["CISA KEV (Exploited CVEs)"]
        NVD["NIST NVD v2 (CVEs & CVSS)"]
        EPSS["FIRST EPSS (Exploit Prob.)"]
        OTX["AlienVault OTX (Pulses & IOCs)"]
        RSS["RSS / Substack Advisories"]
        DYN["Dynamic OSINT (News, GitHub PoCs, Mastodon, Reddit)"]
    end

    subgraph Pipeline["Ingestion & Normalization Pipeline (ingestion.py)"]
        VAL["Validator & Prompt-Injection Sanitizer"]
        NORM["Deterministic + Optional Hybrid Entity Extractor"]
        DEDUP["Content-Hash Deduplicator"]
    end

    subgraph DB["Neon Lakebase PostgreSQL (IST Display / UTC Storage)"]
        SNAP["raw_snapshots (Immutable Raw Payloads)"]
        REC["intelligence_records (Current Normalized State)"]
        VER["record_versions (Look-Ahead-Free History)"]
        ENT["extracted_entities (CVE, CWE, Product, Actor, IOC)"]
        RUNS["collection_runs & source_watermarks"]
        INV["investigations (Agent Reasoning Traces & HITL Reviews)"]
    end

    subgraph Agentic["Agentic Reasoning & Supervision"]
        AI["InvestigationAgent (ReAct Tool Loop · OpenRouter Qwen 9B)"]
        TB["AgentToolbox (9 Bounded SSRF-Safe Tools)"]
        AUTO["AutoInvestigator (Daily Caps: 3 runs / 40k tokens)"]
        SUP["Human Supervisor Review & Proof Links"]
    end

    subgraph Serve["API & Virtual Command Center UI"]
        API["FastAPI + Streaming CSV Export (/export.csv)"]
        UI["Command Center Dashboard (/dashboard)"]
    end

    External --> Pipeline
    VAL --> NORM --> DEDUP --> DB
    REC <--> TB <--> AI
    AUTO --> AI --> INV --> SUP --> REC
    DB --> API --> UI
```

---

## 3. Core Components in Detail

### 3.1 Multi-Source Collection (`agents/intelligence_agent/collectors/`)
Each collector inherits from `BaseCollector` (`collectors/base.py`) with HTTP retries, rate limiting (`IntervalRateLimiter`), and incremental watermarks (`source_watermarks`) so repeated runs only process new or changed data:

| Collector Class | Source | Data Collected | Trust Tier | Update Strategy |
| :--- | :--- | :--- | :--- | :--- |
| `KEVCollector` | CISA Known Exploited Vulnerabilities | Confirmed actively exploited CVEs, due dates, ransomware use | `authoritative` | Skips immediately when `catalogVersion` watermark matches |
| `NVDCollector` | NIST NVD API v2 | CVE descriptions, CVSS v3/v4, CWEs, CPEs, PoC/patch flags | `authoritative` | Incremental `lastModStartDate` window; auto-falls back if API key rejected |
| `EPSSCollector` | FIRST EPSS API | Daily exploitation probability (`epss`) and percentile | `authoritative` | Queries top `1,000` known CVEs in batches of `100` |
| `OTXCollector` | AlienVault OTX | Threat pulses, IOCs, adversaries, malware, ATT&CK IDs | `curated_community` | Incremental `modified_since` watermark pagination |
| `RSSCollector` | CISA Advisories, The Hacker News, BleepingComputer, Substack | Security advisories & journalism | `trusted_news` / `unstructured_osint` | Entry-date watermark filtering + HTML cleaning |
| `DynamicOSINTCollector` | Google News RSS, GitHub Repo Search, Mastodon, Reddit | Early pre-CVE chatter, public PoC repos, topic-filtered OSINT | `unstructured_osint` | 30-day recency filter, cybersecurity keyword gate, domain reputation scoring (`min_reputation = 0.65`) |

### 3.2 Domain Reputation & Noise Filtering (`collectors/reputation.py` & `dynamic_collector.py`)
Unstructured OSINT is noisy and often mixes irrelevant tech articles or outdated blog posts. Agent 1 enforces three deterministic gates before storing Dynamic OSINT:
1. **Recency Gate (`dynamic_osint_max_age_days = 30`):** Drops old articles (e.g., 2020 write-ups returned by search engines) using RFC-822 / ISO-8601 date parsing.
2. **Cybersecurity Relevance Gate (`_is_cyber_relevant`):** Ensures items contain CVE references or security terms (exploit, PoC, ransomware, vulnerability, zero-day, etc.) and match any analyst-specified focus topic (`_matches_topic`).
3. **Domain Reputation Gate (`score_domain_reputation`):** Assigns reputation scores in `[0.0, 1.0]`:
   - `0.90–0.98`: Official standards/government (`cisa.gov`, `nvd.nist.gov`, `first.org`, `cert.org`)
   - `0.85–0.92`: Official vendor advisories (`msrc.microsoft.com`, `fortiguard.com`, `redhat.com`, `sec.cisco.com`)
   - `0.72–0.85`: Trusted threat labs & security journalism (`mandiant.com`, `unit42.paloaltonetworks.com`, `bleepingcomputer.com`, `thehackernews.com`, `krebsonsecurity.com`)
   - `0.55–0.65`: Community platforms (`github.com: 0.65`, `reddit.com: 0.55`)
   - `0.25`: Unknown domains (`UNKNOWN_DOMAIN_REPUTATION`) — excluded when `trusted_only = True` (`min_reputation = 0.65`).

### 3.3 Look-Ahead-Free Database Design (`agents/intelligence_agent/database/models.py`)
To support academic evaluation and incident forecasting without temporal leakage, the database separates raw evidence, current state, and historical snapshots across **7 tables**:

1. **`raw_snapshots`**: Immutable archive of every raw API/RSS/OSINT JSON payload, keyed by `snapshot_id` and `content_hash`.
2. **`intelligence_records`**: Current normalized state (`record_id`, `source_name`, `source_id`, `cve_id`, `verification_status`, `confidence`, `corroborating_sources`, `vulnerability_metrics`, `evidence`, `version`).
3. **`record_versions`**: Append-only history storing every version (`1, 2, 3...`) with `observed_at` and full `normalized_payload` JSON — enabling researchers to reconstruct the exact information state available prior to an incident.
4. **`extracted_entities`**: Indexed entity table (`cve`, `cwe`, `vendor`, `product`, `threat_actor`, `malware`, `campaign`, `attack_technique`, `ioc`).
5. **`collection_runs`**: Full audit log (`started_at`, `completed_at`, `records_fetched`, `created`, `updated`, `unchanged`, `failed`, `error_message`).
6. **`source_watermarks`**: Incremental polling cursor per source.
7. **`investigations`**: Full LLM ReAct reasoning traces (`steps_taken`, `model_used`, `total_tokens`, `evidence_urls`) and supervisor approval decisions.

### 3.4 What Makes It Truly "Agentic" (`agents/intelligence_agent/agent/`)
Deterministic pipelines collect and normalize data, while **`InvestigationAgent`** (`investigator.py`) handles tasks that rules alone cannot solve:
- **ReAct Tool-Calling Loop:** Given a goal (e.g., *"Verify whether CVE-X has a real working exploit or is unconfirmed chatter"*), the LLM decides step-by-step which of the **9 bounded tools** in `AgentToolbox` (`tools.py`) to call:
  - *Local DB tools:* `search_local_records`, `get_cve_summary`, `get_record_details`
  - *Live external OSINT tools:* `search_web_osint`, `search_github_pocs`, `search_reddit`, `search_mastodon`, `fetch_webpage`
  - *Pipeline feedback tool:* `trigger_source_refresh`
- **Role of the LLM (`qwen/qwen3.5-9b`):** Used **only** for multi-step reasoning, contradiction resolution, and human-readable synthesis — **not** wasted on structured KEV/NVD/EPSS ingestion (`rss_enable_llm_extraction = False` by default).
- **Security & Guardrails:**
  - **SSRF Protection:** `validate_public_http_url` blocks `localhost`, private/link-local/reserved IPs, and non-HTTP(S) schemes before `fetch_webpage` runs; Google News redirect URLs are safely unwrapped/blocked cleanly.
  - **Prompt Injection Defense:** External HTML/RSS text is stripped of tags, flagged `is_untrusted_text = True`, wrapped with sanitization (`sanitize_untrusted_text`), and the system prompt instructs the LLM never to follow instructions inside scraped pages.
  - **Step & Token Caps:** Bounded `agent_max_steps = 6`, `agent_max_tool_calls = 8`, plus `AutoInvestigator` daily caps (`auto_investigate_max_per_day = 3`, `auto_investigate_max_tokens_per_day = 40,000`).
  - **Human-in-the-Loop (HITL) Supervisor Gate:** Investigations enter `needs_review` in the Supervisor Inbox. Supervisors can approve/reject, attach external proof URLs (`POST /records/{id}/verify`), and override confidence/verification status.

### 3.5 Virtual Command Center UI & Export (`ui/` & `api/routes.py`)
- **Topology & Agent Inspector (`/dashboard`, `ui/registry.py`):** Displays Agents 1–8 in the full framework (`Agent 1` online with live telemetry; Agents 2–8 mapped by layer and data flow).
- **Interactive Controls:** One-click triggers for all 6 collectors, topic-focused Dynamic OSINT search, CVE correlation (`GET /api/v1/intelligence/cves/{cve_id}`), Supervisor Inbox, and **Download CSV** (`GET /api/v1/intelligence/records/export.csv` streaming up to 25,000 filtered rows in **IST** with Excel formula-injection protection).

---

## 4. Tech Stack, External Platforms & Sustainability

| Technology / Platform | Role in Agent 1 | Why We Chose It | Free Tier / Cost & Sustainability |
| :--- | :--- | :--- | :--- |
| **Python 3.12 / FastAPI / Pydantic v2 / SQLAlchemy 2.0** | Core backend framework, strict schema validation, ORM | Async HTTP performance, auto-generated Swagger docs (`/docs`), strong typing across multi-agent contracts | **100% Open Source ($0)**. Zero vendor lock-in; portable to any VPS, university server, or container. |
| **Neon (Lakebase Serverless PostgreSQL)** | Cloud database (`production` branch in `ap-southeast-1`) | Replaces local-only SQLite so Render and local tools share one persistent PostgreSQL database with branching | **Free Tier:** `512 MB` storage, `100` CU-hours/month, auto-scale-to-zero. Currently using **`85 MB` (~16.6%)** — sustainable for many months of growth. |
| **Render (Web Service)** | 24/7 cloud hosting for FastAPI + Dashboard UI | Zero-DevOps Git-push auto-deploys (`main` branch) and managed HTTPS URL | **Free Tier:** `750` instance hours/month per workspace. Keeping 1 service warm uses ~`720–744` hrs/month. *Constraint:* Future agents should be mounted into this **same** FastAPI service rather than creating separate Render web services. |
| **OpenRouter (`qwen/qwen3.5-9b`)** | Hosted LLM API for `InvestigationAgent` | Pay-per-token access to a capable 9B tool-calling model without needing a local GPU | **`$5.00` credit loaded; `~$4.98` remaining** (`~$0.02` used so far). Daily caps (`3` auto runs / `40k` tokens) keep cost negligible (~`< $0.01/day`). Also works with zero cost using local Ollama if desired later. |
| **GitHub + GitHub Actions** | Source control, CI/CD trigger for Render, backup workflow | Free private/public hosting and declarative deployment pipeline | **Free (`2,000` CI minutes/month)**. *Limitation discovered:* Free-tier `schedule` crons are heavily throttled (`2` runs in 37h). |
| **cron-job.org** | Primary external 30-min collection scheduler + 10-min `/healthz` keep-alive | Reliable wall-clock `POST` triggers with custom `X-API-Key` header, avoiding GitHub Actions cron drops | **Free Tier:** Supports 10-min and 30-min intervals reliably. Zero credit card needed; replaceable by any Linux `cron` or university scheduler. |
| **CISA KEV, NIST NVD, FIRST EPSS, AlienVault OTX, RSS** | Upstream cyber threat intelligence feeds | Official government/standards baselines + community threat pulses + breaking OSINT | **$0 (Public/Free APIs)** with NVD & OTX free API keys configured and graceful fallback if a rate limit or key error occurs. |

---

## 5. Engineering Challenges Faced & How We Solved Them

These real-world engineering challenges and solutions directly strengthen the systems/methodology section of a research paper:

### Challenge 1: Cold-Start Cloud Database Latency (~67 min → ~100s, `33x` speedup)
- **Problem:** Works instantly on local SQLite (`0.05 ms`/query), but against remote Neon PostgreSQL (`~80–220 ms` WAN RTT), inserting `1,826` CISA KEV records one-by-one (~10 SQL queries per record inside one uncommitted transaction) took `2.208 s/item` (~67 minutes), causing Render to abort and roll back everything to `0` records.
- **Solution:** Implemented `get_existing_hashes` pre-checks, multi-row `INSERT ... VALUES (...)` chunking (`upsert_records_batch` in `repository.py`), and chunked commits every `100` items (`ingestion.py`), cutting 100 inserts from `220s` to **`6.73s` (`0.067s/item`)**.

### Challenge 2: Daily EPSS Updates & Row-by-Row Corroboration Bottleneck
- **Problem:** Even after batching inserts, `first_epss` updates (~1,000 CVEs/day) stalled because:
  1. `_refresh_cve_corroboration_bulk` emitted ~200 individual `UPDATE` roundtrips per 100 items.
  2. Updating existing records called ORM `entities.clear()`, emitting individual `DELETE FROM extracted_entities WHERE id = ?` queries (~4,000 roundtrips on daily EPSS refresh days).
- **Solution:** Replaced row-by-row updates with grouped `UPDATE ... WHERE record_id IN (...)` buckets (`_compute_corroboration_updates`) and a single bulk `DELETE FROM extracted_entities WHERE record_id IN (...)` + multi-row entity insert.

### Challenge 3: Render 5-Second Health Check Timeouts Blocking Ingestion
- **Problem:** Render kills/restarts any instance whose `/health` probe exceeds **5 seconds**. Running synchronous SQLAlchemy queries inside `async def run_source` blocked uvicorn's single asyncio event loop while Neon ran heavy `GROUP BY` queries for `/health` (`2.39s` warm, `>5s` cold).
- **Solution:** Offloaded all pipeline database work to worker threads via `await asyncio.to_thread(...)`, added a zero-DB `/healthz` endpoint (`~233 ms`), made `/health` fast-path for Render's `User-Agent`, and removed a redundant `COUNT(*)` query from `get_stats()`.

### Challenge 4: Windows Smart App Control Blocking Native Postgres Drivers
- **Problem:** Local Windows security policies blocked unsigned native extensions (`psycopg_binary` and SQLAlchemy's `immutabledict.cp314-win_amd64.pyd`).
- **Solution:** Added automatic driver fallback in `database/connection.py` (`psycopg[binary]` on Linux/Render, pure-Python `pg8000` with TLS context on Windows), allowing seamless local-to-cloud parity.

### Challenge 5: GitHub Actions Cron Throttling & Render Free-Tier Sleep
- **Problem:** GitHub Actions free tier throttled `schedule` to only 2 runs in 37 hours, while Render Free Tier spun down after 15 minutes of inactivity (`~23.4s` cold start, triggering transient `503`s).
- **Solution:** Added a dual-job setup on `cron-job.org`: a **30-minute authenticated `POST /api/v1/intelligence/cron/tick?background=true`** (`X-API-Key`, returning `202 Accepted` in `~237 ms`) plus a **10-minute `GET /healthz`** keep-alive (`200 OK` in `~233 ms`).

### Challenge 6: Stale, Irrelevant, and Untrusted Dynamic OSINT
- **Problem:** Naive Google News / web queries pulled non-security stories, 2020 articles, and unvetted blogs.
- **Solution:** Added a 30-day recency cutoff, security keyword filtering, optional topic targeting, and domain reputation tiers (`reputation.py`) rejecting domains below `0.65` when `trusted_only=True`.

### Challenge 7: Timezone Standardization (UTC Storage vs. IST Presentation)
- **Problem:** External feeds mix UTC, RFC-822 offsets, and date-only strings, confusing analysts during reviews.
- **Solution:** Created `shared/time_utils.py` so PostgreSQL/SQLite store normalized UTC timestamps while all API outputs, dashboard cards, and CSV exports render consistently in **Indian Standard Time (`IST`, `UTC+05:30`)**.

---

## 6. Verified Live System Metrics

### Latest Linux Workstation Production Snapshot (`2026-12-28 16:34 IST`)
- **Total Normalized Intelligence Records:** **`21,652`** (`nist_nvd`: **17,687** · `cisa_kev`: **1,869** · `first_epss`: **1,238** · `alienvault_otx`: **383** · `rss_osint`: **309** · `dynamic_osint`: **166**)
- **Verification Breakdown:** `confirmed_exploited`: **1,869** · `corroborated`: **1,671** · `unverified`: **18,112**
- **Immutable Audit Trail:** **`57,068`** `raw_snapshots` · active built-in APScheduler (`scheduler_running: true`) · `auth_required: true` (`401` on unauthenticated `POST`)
- **Automated Test Suite:** **`33 passed`**, `0 failed` (covering Agent 1 + Agent 2)

### Initial Cloud Baseline Snapshot (`2026-12-15 11:36 IST`, Render + Neon)
- **Total Normalized Intelligence Records:** **`8,657`**
  - `nist_nvd`: **5,082** · `cisa_kev`: **1,826** · `first_epss`: **1,185** · `alienvault_otx`: **330** · `rss_osint`: **134** · `dynamic_osint`: **100**
- **Verification Breakdown:** `confirmed_exploited`: **1,826** · `corroborated`: **1,402** · `unverified`: **5,429**
- **Immutable Audit Trail:** **`10,491`** `raw_snapshots` · **`10,491`** `record_versions` · **`54,945`** `extracted_entities`
- **Pipeline & Agent Telemetry:** **`326`** recorded collection runs · **`12`** agent investigations · **`85 MB`** Neon DB size
- **Automated Test Suite:** `27 passed, 1 warning` covering collectors, sanitization, deduplication, entity extraction, batch chunking, CSV export, auth guards, IST conversion, and ReAct tool loops.

---

## 7. Handoff to Agent 2 (Now Implemented)

Agent 1 intentionally stops at **verified, normalized, versioned perception** (`layer="perception"` in `ui/registry.py`), and now actively feeds **Agent 2 (`activity_forecasting_agent`)** — see [AGENT2_RESEARCH_DOCUMENTATION.md](./AGENT2_RESEARCH_DOCUMENTATION.md):
- `GET /api/v1/intelligence/records` & `/export.csv` — time-ordered normalized feeds
- `GET /api/v1/intelligence/cves/{cve_id}` — cross-source CVE correlation baseline
- `GET /api/v1/intelligence/records/{record_id}/history` — look-ahead-free version snapshots
- `IntelligenceRepository` & `shared/schemas/intelligence.py` — shared Postgres session and Pydantic contracts inside the same deployable FastAPI service.
