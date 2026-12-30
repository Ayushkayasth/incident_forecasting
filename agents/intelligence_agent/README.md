# Agent 1: Intelligence Collection & Investigation Agent

Hybrid threat intelligence service combining deterministic collection, normalization, deduplication, and provenance management with an **agentic Investigation Layer** (tool calling, dynamic OSINT discovery, and human-supervisor approval) for downstream forecasting agents (Agents 2–4).

## Integrated Sources

| Source | Key Required? | Data Collected |
|---|---|---|
| **CISA KEV** | No | Actively exploited vulnerabilities, due dates, ransomware campaign usage |
| **NIST NVD (v2)** | Optional (`INTELLIGENCE_NVD_API_KEY`) | CVEs, CVSS v3/v4, CWEs, CPEs, exploit/patch reference tags |
| **FIRST EPSS** | No | 30-day exploitation probability and percentile for collected CVEs |
| **AlienVault OTX** | Required for live pulses (`INTELLIGENCE_OTX_API_KEY`) | Threat pulses, IOCs, malware families, threat actors, MITRE ATT&CK IDs |
| **RSS / Substack / OSINT** | No (optional `INTELLIGENCE_RSS_FEEDS`) | Security news, Substack newsletters (`/feed`), Mastodon/Reddit RSS, CISA RSS |
| **Dynamic OSINT Watcher (`dynamic_osint`)** | No (0 LLM cost) | Automatically searches Google News, GitHub PoCs, Reddit, and Mastodon for priority CVEs & watch queries |
| **Auto-Investigator (`auto-investigate`)** | OpenRouter (`INTELLIGENCE_LLM_API_KEY`) | Budget-capped background verification (default max `3` runs/day, `40,000` tokens/day, `3` steps/run) |

## Agentic Investigation & OpenRouter (`qwen/qwen3.5-9b`)

Agent 1 combines deterministic collection with an **Investigation Agent** (`OpenAICompatibleLLMClient` + `InvestigationAgent`) and selective `HybridEntityExtractor` (LLM extraction runs only on unstructured `rss_osint` / `emerging_signal` items).

Available agent tools in [agent/tools.py](agent/tools.py):
- Local DB: `search_local_records`, `get_cve_summary`, `get_record_details`, `trigger_source_refresh`
- Dynamic OSINT: `search_web_osint` (Google News RSS), `search_github_pocs`, `search_reddit`, `search_mastodon`, and SSRF-safe `fetch_webpage`
- Supervisor gate: Unverified OSINT promotions and `confirmed_exploited` claims require human approval via `POST /api/v1/intelligence/investigations/{id}/review`

```env
INTELLIGENCE_LLM_BASE_URL=https://openrouter.ai/api/v1
INTELLIGENCE_LLM_API_KEY=<your-openrouter-key>
INTELLIGENCE_LLM_MODEL=qwen/qwen3.5-9b
INTELLIGENCE_RSS_FEEDS=["https://www.cisa.gov/cybersecurity-advisories/all.xml"]
```

```powershell
# Run an agentic investigation via CLI
python -m agents.intelligence_agent.main investigate "Verify active exploitation claims for CVE-2024-1234" --cve-id CVE-2024-1234
```

## Quickstart (Windows PowerShell)

```powershell
# 1. Activate virtual environment
.\.venv\Scripts\Activate.ps1

# 2. Optional: copy .env.example to .env and add API keys or PostgreSQL URL
Copy-Item .env.example .env

# 3. Run unit & integration tests
pytest

# 4. Run a one-shot collection cycle (KEV, NVD, EPSS work without any key)
python -m agents.intelligence_agent.main collect --source cisa_kev

# 5. Start the FastAPI server + APScheduler (Virtual Command Center at http://127.0.0.1:8001/dashboard, API Docs at /docs)
python -m agents.intelligence_agent.main serve --host 127.0.0.1 --port 8001
```

## How to Get Free API Keys (Optional / Recommended)

1. **OpenRouter API Key (for the Investigation Agent & unstructured RSS extraction):**
   - Create an account at https://openrouter.ai/ and generate an API key (set a spend limit such as \$5).
   - Set `INTELLIGENCE_LLM_API_KEY=<your-key>` and `INTELLIGENCE_LLM_MODEL=qwen/qwen3.5-9b` in `.env`.
2. **NIST NVD API Key (optional — increases rate limit from 5 to 50 requests per 30s):**
   - Visit https://nvd.nist.gov/developers/request-an-api-key
   - Enter your organization/email and activate the link sent to your email.
   - Set `INTELLIGENCE_NVD_API_KEY=<your-key>` in `.env`.
3. **AlienVault OTX API Key (required for OTX pulse ingestion):**
   - Create a free account at https://otx.alienvault.com/
   - Go to **Settings -> API Integration** and copy your OTX Key.
   - Subscribe to relevant pulses/authors in OTX, then set `INTELLIGENCE_OTX_API_KEY=<your-key>` in `.env`.

## Switching to PostgreSQL

Default configuration stores data in local SQLite (`sqlite:///./data/intelligence.db`). To switch to PostgreSQL (e.g. Neon):
1. `psycopg[binary]` is already listed in `requirements.txt`.
2. Set `INTELLIGENCE_DATABASE_URL=postgresql+psycopg://user:password@host/neondb?sslmode=require` in `.env` (plain `postgresql://` or `postgres://` URLs are also normalized automatically).

## Production Hosting (Linux Workstation Server — Active)

Production runs 24/7 on a dedicated Linux workstation (`31 GB RAM`, Docker **PostgreSQL 16** on `127.0.0.1:5432`, built-in **APScheduler**, `systemd` services `cyber-agents` & `cyber-tunnel`, and **Cloudflare Tunnel over HTTP/2**). See [WORKSTATION_MIGRATION_GUIDE.md](../../docs/WORKSTATION_MIGRATION_GUIDE.md) for setup, migration, backups, and daily `git pull && sudo systemctl restart cyber-agents` operations.

## Legacy Cloud Deployment (Paused Backup: Render + Neon + GitHub Actions)

*(Kept for reference / cold backup — replaced by the Linux workstation to remove Render's 512 MB RAM and Neon's 512 MB DB / 5 GB monthly egress caps.)*

1. Create a free PostgreSQL database at https://neon.tech and copy its connection string.
2. Push this repository to GitHub (keep `.env` untracked via `.gitignore`).
3. On https://render.com, deploy using `render.yaml` (`uvicorn agents.intelligence_agent.api.routes:create_app --factory --host 0.0.0.0 --port $PORT`) and fill `INTELLIGENCE_DATABASE_URL`, `INTELLIGENCE_LLM_API_KEY`, and optional `INTELLIGENCE_OTX_API_KEY`.
4. Copy Render's auto-generated `INTELLIGENCE_API_AUTH_TOKEN` and your Render URL (`https://<your-app>.onrender.com`) into your GitHub repo's **Settings -> Secrets and variables -> Actions** as `INTELLIGENCE_API_AUTH_TOKEN` and `RENDER_APP_URL`.
5. `.github/workflows/cron.yml` triggers `POST /api/v1/intelligence/cron/tick?background=true` every 30 minutes even when your PC is off. On the online `/dashboard`, click **API Token** to enter your token for remote `POST` actions.
