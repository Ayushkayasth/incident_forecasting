# Proactive Cybersecurity Multi-Agent Framework

Research prototype for **A Threat Forecasting-Supported, Supervisable Multi-Agent Framework for Proactive Cybersecurity Incident Response**.

## Workspace Layout

```text
Research/
├── shared/
│   └── schemas/          # Canonical Pydantic data contracts shared across Agents 1-8
├── ui/                   # Virtual Multi-Agent Command Center UI & extensible Agent Registry
├── agents/
│   └── intelligence_agent/   # Agent 1: Continuous intelligence collection & investigation agent
├── requirements.txt
├── pyproject.toml
└── .env.example
```

## Implemented Agents

- **Agent 1 (`agents/intelligence_agent/`):** Collects CISA KEV, NIST NVD (API v2), FIRST EPSS, AlienVault OTX pulses, and optional RSS/Substack OSINT feeds; normalizes and validates records; extracts deterministic + selective LLM entities/IOCs; deduplicates updates while preserving immutable raw snapshots and version history; runs an OpenRouter-backed **Investigation Agent** with dynamic OSINT search tools (`search_web_osint`, `search_github_pocs`, `search_reddit`, `search_mastodon`, SSRF-safe `fetch_webpage`) and human-supervisor approval; and serves downstream forecasting agents over FastAPI.

See [agents/intelligence_agent/README.md](agents/intelligence_agent/README.md) for setup, API keys, and usage.
