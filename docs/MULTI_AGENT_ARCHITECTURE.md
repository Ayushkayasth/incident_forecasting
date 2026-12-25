# Multi-Agent Architecture — Proactive Cybersecurity Framework

> **Purpose:** A single, easy-to-understand blueprint of the full **8-agent framework** — how all agents fit together, what data moves between them, where humans stay in control, and how the whole system runs in production.  
> **Current Status:** **Agents 1 & 2 online** in production (`https://proactive-cyber-agent1.onrender.com/dashboard`) · **Agents 3–8 planned** (already registered in `ui/registry.py`).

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
    participant Cron as Scheduler / Cron
    participant A1 as Agent 1 (Collector + Investigator)
    participant DB as Neon PostgreSQL
    participant A2 as Agent 2 (Graph + Forecaster)
    participant LLM as OpenRouter LLM (Qwen 9B)
    participant Human as Human Supervisor

    Cron->>A1: Trigger collection tick
    A1->>DB: Store raw snapshots, versions, entities
    Cron->>A2: Trigger correlation and forecast
    A2->>DB: Read strict look-ahead-free history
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

## 4. Shared Deployment & Runtime Architecture

Rather than running 8 expensive servers, **all agents live inside one modular Python/FastAPI service** with one shared PostgreSQL database and one unified dashboard.

```mermaid
flowchart LR
    CRON1["cron-job.org / GitHub Actions (every 30m)"] -->|"POST /api/v1/intelligence/cron/tick"| API
    KEEP["Keep-Alive Probe (every 10m)"] -->|"GET /healthz"| API
    USER["Analyst / Supervisor Browser"] -->|"HTTPS /dashboard"| API

    subgraph RENDER["Render Free Web Service (FastAPI)"]
        API["FastAPI Routers"]
        UI["Command Center UI (ui/registry.py)"]
        MOD1["agents/intelligence_agent"]
        MOD2["agents/activity_forecasting_agent"]
        MOD3["agents/future_agents (3-8)"]
        SHARED["shared/schemas + auth + time_utils"]
    end

    API --> MOD1
    API --> MOD2
    API -.-> MOD3
    MOD1 --> SHARED
    MOD2 --> SHARED
    API --> UI

    MOD1 -->|"Read/Write"| NEON[("Neon Lakebase PostgreSQL")]
    MOD2 -->|"Read/Write"| NEON
    MOD1 -->|"Tool-use LLM"| OR["OpenRouter API (qwen/qwen3.5-9b)"]
    MOD2 -->|"Campaign brief LLM"| OR
    MOD1 --> FEEDS["KEV, NVD, EPSS, OTX, RSS, Dynamic OSINT"]
```

---

## 5. Key Design Rules Shared Across Every Agent

1. **One canonical contract layer (`shared/`):**
   - `shared/schemas/` defines Pydantic models shared between agents so every handoff is strongly typed.
   - `shared/time_utils.py` enforces **UTC in the database** and **IST (`UTC+05:30`) in API/UI/CSV outputs**.
   - `shared/auth.py` protects all mutating `POST` routes with `Bearer` / `X-API-Key` authentication when configured.
2. **Look-ahead-free by design:**
   - Every record keeps immutable `raw_snapshots` and append-only `record_versions` so forecasting and backtesting agents can always replay *"what was actually known at time T?"* without peeking at future answers.
3. **Human-in-the-loop safety gates:**
   - Unverified OSINT escalations wait in Agent 1's **Supervisor Inbox**.
   - LLM-proposed entity aliases wait in Agent 2's **Entity Alias Review Inbox**.
   - Future response playbooks (Agent 6) will pass through **Agent 7** + human sign-off before execution.
4. **Shared LLM cost protection:**
   - Both Agent 1 auto-investigations and Agent 2 campaign briefs count against one unified daily token cap (`INTELLIGENCE_AUTO_INVESTIGATE_MAX_TOKENS_PER_DAY`, default `40,000`), keeping OpenRouter cost negligible.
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
   ├── docs/                             # Research & architecture documentation
   └── render.yaml                       # Single-service cloud deployment spec
   ```

---

## 6. Related Documentation

- **Agent 1 Deep Dive:** [AGENT1_RESEARCH_DOCUMENTATION.md](./AGENT1_RESEARCH_DOCUMENTATION.md)
- **Agent 2 Deep Dive:** [AGENT2_RESEARCH_DOCUMENTATION.md](./AGENT2_RESEARCH_DOCUMENTATION.md)
- **Setup & Usage Guide:** [../agents/intelligence_agent/README.md](../agents/intelligence_agent/README.md)
