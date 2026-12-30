# Multi-Agent Architecture — Proactive Cybersecurity Framework

> **Purpose:** A single, easy-to-understand blueprint of the full **8-agent framework** — how all agents fit together, what data moves between them, where humans stay in control, and how the whole system runs in production.  
> **Current Status (`2026-12-28`):** **Agents 1 & 2 online** on a dedicated **Linux workstation server** (`31 GB RAM`, Docker PostgreSQL 16, Cloudflare Tunnel HTTP/2) · **Agents 3–8 planned** (registered in `ui/registry.py`).

---

## 1. The Big Picture (All 8 Agents at a Glance)

Think of the framework like a **cybersecurity team of 8 specialists** working in order — from noticing threats outside, to predicting attacks, checking if *your* company is at risk, writing a fix plan, double-checking the plan, and keeping the whole team honest.

```mermaid
flowchart TD
    EXT["External World (CISA KEV, NIST NVD, FIRST EPSS, OTX, RSS, News, GitHub PoCs)"]
    HUM(("Human Supervisor"))

    subgraph L1["Layer 1: Perception (ONLINE)"]
        A1["Agent 1: Intelligence Collection and Investigation"]
    end

    subgraph L2["Layer 2: Correlation and Activity Forecasting (ONLINE)"]
        A2["Agent 2: Threat Correlation and External Activity Forecasting"]
    end

    subgraph L3["Layer 3: Risk Forecasting (PLANNED)"]
        A3["Agent 3: Vulnerability Exploitation Forecasting"]
        A4["Agent 4: Emerging and Zero-Day Risk Assessment"]
    end

    subgraph L4["Layer 4: Exposure (PLANNED)"]
        A5["Agent 5: Organisation Relevance Assessment"]
    end

    subgraph L5["Layer 5: Planning (PLANNED)"]
        A6["Agent 6: Incident Response Planning"]
    end

    subgraph L6["Layer 6: Policy and Safety (PLANNED)"]
        A7["Agent 7: Independent Verification"]
    end

    subgraph L7["Layer 7: Audit and Feedback (PLANNED)"]
        A8["Agent 8: Orchestration and Calibration"]
    end

    EXT --> A1
    A1 --> A2
    A1 --> A3
    A1 --> A4
    A2 --> A3
    A2 --> A4
    A2 --> A5
    A3 --> A5
    A4 --> A5
    A3 --> A6
    A4 --> A6
    A5 --> A6
    A5 --> A7
    A6 --> A7
    A7 --> HUM
    A7 --> A8
    A8 -.->|"Calibration and routing"| A1
    A8 -.->|"Calibration and routing"| A2
    A8 -.->|"Calibration and routing"| A3
    A2 -.->|"Uncertainty escalation"| A1
    HUM -.->|"Approve or reject"| A1
    HUM -.->|"Approve aliases"| A2
```

---

## 2. Plain-English Role of Every Agent

| # | Agent | Layer | Status | What It Does (Simple Words) | Reads From | Feeds Into |
| :-: | :--- | :--- | :---: | :--- | :--- | :--- |
| **1** | **Intelligence Collection & Investigation** | Perception | **Online** | Collects threat feeds & OSINT, cleans/deduplicates records, saves history snapshots, and runs web-searching verification when asked. | External feeds + Agent 2 escalations | Agents 2, 3, 4 |
| **2** | **Threat Correlation & External Activity Forecasting** | Correlation | **Online** | Connects scattered reports into a live threat graph, groups campaigns, detects pre-CVE signals, predicts 7–30 day surges with 80% ranges, and asks Agent 1 to verify shaky spikes. | Agent 1 DB + version history + aliases | Agents 3, 4, 5 *(and back to 1)* |
| **3** | **Vulnerability Exploitation Forecasting** | Forecasting | Planned | Predicts whether a **specific CVE** is likely to be exploited soon or added to CISA KEV. | Agents 1, 2 (EPSS, NVD, surges) | Agents 5, 6 |
| **4** | **Emerging / Zero-Day Risk Assessment** | Forecasting | Planned | Scores risky **pre-CVE** chatter, PoC repos, and early signals before an official CVE or CVSS score exists. | Agents 1, 2 (pre-CVE clusters) | Agents 5, 6 |
| **5** | **Organisation Relevance Assessment** | Exposure | Planned | Matches external threats against **our company's** asset inventory, software versions, and exposure. | Agents 2, 3, 4 + internal assets | Agents 6, 7 |
| **6** | **Incident Response Planning** | Planning | Planned | Builds prioritized patching, temporary mitigation, detection rules (e.g., from ATT&CK IDs), and rollback plans. | Agents 3, 4, 5 | Agents 7, 8 |
| **7** | **Independent Verification** | Policy | Planned | Double-checks claims, forecasts, and response playbooks against proof and catches contradictions before human approval. | Agents 5, 6 | Agent 8 + Human |
| **8** | **Orchestration & Calibration** | Audit | Planned | Coordinates the full pipeline, routes uncertainty loops, tracks real forecast accuracy (Brier, PR-AUC, lead-time), and keeps an immutable audit trail. | Agent 7 + all logs | Agents 1, 2, 3 |

---

## 3. How Agents 1 & 2 Collaborate Today (Closed Feedback Loop)

Unlike a one-way pipeline, **Agent 2 talks back to Agent 1** whenever it sees a sudden spike it isn't sure about, and **humans stay in the loop** for risky decisions.

```mermaid
sequenceDiagram
    participant Sched as Built-in APScheduler
    participant A1 as Agent 1 (Collector + Investigator)
    participant DB as Local PostgreSQL 16
    participant A2 as Agent 2 (Graph + Forecaster)
    participant LLM as OpenRouter LLM (Qwen 9B)
    participant Human as Human Supervisor

    Sched->>A1: Trigger periodic collectors (15-360m)
    A1->>DB: Store raw snapshots, versions, entities
    Sched->>A2: Trigger correlation and forecast (60m)
    A2->>DB: Read current state (or version history for backtests)
    A2->>A2: Build graph, clusters, forecasts
    A2->>DB: Save graph, clusters, forecasts

    alt High-priority cluster needs summary
        A2->>LLM: Generate campaign brief (within daily token cap)
        LLM-->>A2: Hypothesis + proposed alias candidates
        A2->>DB: Save brief (24h cache) + pending aliases
        Human->>A2: Review and approve aliases
    end

    alt Surging threat has high uncertainty
        A2->>A1: Escalate uncertain entity + linked CVEs
        A1->>LLM: Run bounded ReAct tool loop
        A1->>DB: Save investigation (needs_review)
        Human->>A1: Approve or reject in Supervisor Inbox
        A2->>DB: Sync outcome on next run (dampen FP or lower uncertainty)
    end
```

---

## 4. Production Deployment & Runtime Architecture (Linux Workstation Server)

Instead of running 8 expensive servers or hitting free-tier cloud limits (Render `512 MB` RAM / Neon `512 MB` DB & `5 GB/mo` egress), **all agents live inside one modular Python/FastAPI service on a dedicated Linux workstation** (`31 GB RAM`, unlimited local PostgreSQL, zero egress cost).

Your **laptop** is used strictly for coding & testing — **GitHub** is the single source of truth — and the **Linux workstation** acts purely as the 24/7 server.

```mermaid
flowchart LR
    DEV["Developer Laptop (Code + Tests)"] -->|"git push origin main"| GH["GitHub Repository"]
    GH -->|"git pull + restart"| APP
    USER["Analyst / Professor Browser"] -->|"HTTPS /dashboard"| CF["Cloudflare Tunnel (cyber-tunnel.service, HTTP/2)"]
    CF -->|"http://127.0.0.1:8001"| APP

    subgraph WS["Dedicated Linux Workstation (31 GB RAM, Sleep Disabled)"]
        subgraph APP["cyber-agents.service (FastAPI + APScheduler)"]
            UI["Command Center UI (ui/registry.py)"]
            MOD1["agents/intelligence_agent (Agent 1)"]
            MOD2["agents/activity_forecasting_agent (Agent 2)"]
            MOD3["agents/future_agents (3-8)"]
            SHARED["shared/schemas + auth + time_utils"]
        end
        PG[("cyber-postgres (Docker PG 16, 127.0.0.1:5432 ONLY)")]
    end

    MOD1 --> SHARED
    MOD2 --> SHARED
    MOD3 -.-> SHARED
    APP --> UI
    MOD1 -->|"Localhost Read/Write"| PG
    MOD2 -->|"Localhost Read/Write"| PG
    MOD1 -->|"Tool-use LLM"| OR["OpenRouter API (qwen/qwen3.5-9b)"]
    MOD2 -->|"Campaign brief LLM"| OR
    MOD1 --> FEEDS["KEV, NVD, EPSS, OTX, RSS, Dynamic OSINT"]
```

> **Note:** PostgreSQL (`127.0.0.1:5432`) is **never** exposed to the internet. Only `127.0.0.1:8001` is routed through Cloudflare Tunnel (`--protocol http2`, since the campus firewall blocks UDP/QUIC and Tailscale). Mutating `POST` routes are locked behind `INTELLIGENCE_API_AUTH_TOKEN` (`401` without token).  
> **Legacy Backup:** The previous Render + Neon free-tier deployment (`render.yaml`, `cron-job.org`) is paused and retained only as a cold backup.

---

## 5. Key Design Rules Shared Across Every Agent

1. **One canonical contract layer (`shared/`):**
   - `shared/schemas/` defines Pydantic models shared between agents so every handoff is strongly typed.
   - `shared/time_utils.py` enforces **UTC in the database** and **IST (`UTC+05:30`) in API/UI/CSV outputs**.
   - `shared/auth.py` protects all mutating `POST` routes with `Bearer` / `X-API-Key` authentication when configured.
2. **Look-ahead-free by design:**
   - Every record keeps immutable `raw_snapshots` and append-only `record_versions` so backtesting agents can always replay *"what was actually known at time T?"* without peeking at future answers.
3. **Human-in-the-loop safety gates:**
   - Unverified OSINT escalations wait in Agent 1's **Supervisor Inbox**.
   - LLM-proposed entity aliases wait in Agent 2's **Entity Alias Review Inbox**.
   - Future response playbooks (Agent 6) will pass through **Agent 7** + human sign-off before execution.
4. **Shared LLM cost protection:**
   - Both Agent 1 auto-investigations and Agent 2 campaign briefs count against one unified daily token cap (`INTELLIGENCE_AUTO_INVESTIGATE_MAX_TOKENS_PER_DAY`, default `40,000`), keeping OpenRouter cost negligible (`< $0.01/day`).
5. **Plug-and-play agent registry (`ui/registry.py`):**
   - Every agent (1–8) is declared in one central registry with its `layer`, `status`, `endpoint_prefix`, `health_url`, `feeds_into`, and `capabilities`. As Agents 3–8 are built, flipping their status to `online` automatically lights them up in the Command Center UI.
6. **Repository layout:**
   ```text
   Research/
   ├── shared/                           # Canonical schemas, auth, UTC/IST helpers
   ├── ui/                               # Virtual Command Center UI & Agent Registry
   ├── agents/
   │   ├── intelligence_agent/           # Agent 1 (online)
   │   └── activity_forecasting_agent/   # Agent 2 (online)
   ├── docs/                             # Research, architecture & migration documentation
   ├── docker-compose.yml                # Private local PostgreSQL 16 (127.0.0.1:5432)
   └── render.yaml                       # Legacy cloud deployment spec (paused backup)
   ```

---

## 6. Related Documentation

- **Agent 1 Deep Dive:** [AGENT1_RESEARCH_DOCUMENTATION.md](./AGENT1_RESEARCH_DOCUMENTATION.md)
- **Agent 2 Deep Dive:** [AGENT2_RESEARCH_DOCUMENTATION.md](./AGENT2_RESEARCH_DOCUMENTATION.md)
- **Linux Workstation Server Guide:** [WORKSTATION_MIGRATION_GUIDE.md](./WORKSTATION_MIGRATION_GUIDE.md)
- **Setup, API Keys & CLI Guide:** [../agents/intelligence_agent/README.md](../agents/intelligence_agent/README.md)
