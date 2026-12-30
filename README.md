# Proactive Cybersecurity Multi-Agent Framework

Research prototype for **A Threat Forecasting-Supported, Supervisable Multi-Agent Framework for Proactive Cybersecurity Incident Response**.

## Current Production Status (`2026-12-28`)

- **Agents Online:** **Agent 1** (Intelligence Collection & Investigation) + **Agent 2** (Threat Correlation & External Activity Forecasting)
- **Active Hosting:** Dedicated **Linux workstation** (`31 GB RAM`, Docker **PostgreSQL 16** on `127.0.0.1:5432`, built-in **APScheduler**, `systemd` services `cyber-agents` & `cyber-tunnel`, **Cloudflare Tunnel over HTTP/2**)
- **Legacy / Cold Backup:** Render + Neon free tier (paused after migrating `21,652` records & `57,068` raw snapshots to eliminate the `512 MB` RAM and `5 GB/month` Neon egress limits)
- **Workflow:** Laptop (dev & tests) → GitHub (`origin/main`) → Workstation (`git pull && sudo systemctl restart cyber-agents`)
- **Automated Tests:** `33 passed` (Python + FastAPI + Agent 1 + Agent 2)

## Workspace Layout

```text
Research/
├── shared/                              # Canonical Pydantic schemas, auth, UTC/IST time utils
├── ui/                                  # Virtual Multi-Agent Command Center UI & Agent Registry
├── agents/
│   ├── intelligence_agent/              # Agent 1: Continuous intelligence collection & investigation
│   └── activity_forecasting_agent/      # Agent 2: Threat graph, clustering, forecasting & backtesting
├── docs/
│   ├── MULTI_AGENT_ARCHITECTURE.md      # Full 8-agent blueprint with Mermaid diagrams
│   ├── AGENT1_RESEARCH_DOCUMENTATION.md # Agent 1 deep dive & engineering challenges
│   ├── AGENT2_RESEARCH_DOCUMENTATION.md # Agent 2 plain-language deep dive & live examples
│   └── WORKSTATION_MIGRATION_GUIDE.md   # Linux server-only setup (Docker PG + Cloudflare Tunnel)
├── docker-compose.yml                   # Private local PostgreSQL 16 (127.0.0.1:5432)
├── render.yaml                          # Legacy Render cloud deployment spec
├── requirements.txt
├── pyproject.toml
└── .env.example
```

## Implemented Agents

- **Agent 1 (`agents/intelligence_agent/`):** Collects CISA KEV, NIST NVD (API v2), FIRST EPSS, AlienVault OTX pulses, RSS/Substack advisories, and Dynamic OSINT (news, GitHub PoCs, Reddit, Mastodon); normalizes and validates records; extracts deterministic + selective LLM entities/IOCs; deduplicates updates while preserving immutable `raw_snapshots` and append-only `record_versions`; runs an OpenRouter-backed **Investigation Agent** (`qwen/qwen3.5-9b`) with SSRF-safe tools and human-supervisor approval.
- **Agent 2 (`agents/activity_forecasting_agent/`):** Builds a temporally decayed threat knowledge graph (actors, malware, campaigns, products, vendors, CVEs, CWEs, ATT&CK techniques, and filtered public IOCs) with built-in + human-approved alias resolution, connected-component community clustering (with hub guards), weighted PageRank centrality, horizon-aware quasi-Poisson surge forecasting with 80% prediction intervals and headline deduplication, strict `record_versions`-based look-ahead-free backtesting (`POST /api/v1/activity/backtest`), unified LLM budget-capped campaign briefs, and structured Agent 1 escalation feedback.

## Documentation

- [Multi-Agent Architecture (8-Agent Diagrams)](docs/MULTI_AGENT_ARCHITECTURE.md)
- [Agent 1 Research Documentation](docs/AGENT1_RESEARCH_DOCUMENTATION.md)
- [Agent 2 Research Documentation](docs/AGENT2_RESEARCH_DOCUMENTATION.md)
- [Linux Workstation Server Guide (Active Production Setup)](docs/WORKSTATION_MIGRATION_GUIDE.md)
- [Agent 1 Setup, API Keys & CLI Reference](agents/intelligence_agent/README.md)
