# Workstation Migration Guide (Replace Render + Neon)

> **Goal:** Run all agents (Agents 1–8), PostgreSQL, the scheduler, and the live HTTPS dashboard **directly on your professor's workstation (or institute server)** — eliminating Render's 512 MB RAM limit and Neon's 512 MB storage / 5 GB egress caps while keeping safe remote access from anywhere.

---

## Architecture on the Workstation

```text
Your Laptop (VS Code Remote-SSH) ──[Tailscale VPN]──► Workstation SSH + Private Dashboard
Public / Professor Browser       ──[Cloudflare Tunnel HTTPS]──► 127.0.0.1:8001 (FastAPI + UI)
                                                                      │
                                                    127.0.0.1:5432 ◄──┘ (PostgreSQL 16 — PRIVATE ONLY)
```

- **PostgreSQL (`127.0.0.1:5432`)** is **never** exposed to the internet.
- **FastAPI (`127.0.0.1:8001`)** runs both **Agent 1 & Agent 2** (plus future Agents 3–8) with `INTELLIGENCE_ENABLE_SCHEDULER=true` — no `cron-job.org` needed!
- **Tailscale** gives you private remote coding & terminal access from anywhere.
- **Cloudflare Tunnel (`cloudflared`)** gives you a free public HTTPS URL replacing Render.

---

## Fast Start: One Prompt for Antigravity on Sir's Workstation

Open this repo in **Antigravity** on Sir's workstation and paste this prompt:

```text
Set up this repository (https://github.com/Ayushkayasth/incident_forecasting.git) to replace Render and Neon using local PostgreSQL 16 + Tailscale + Cloudflare Tunnel.

Steps:
1. Check OS, Python version, Docker, PostgreSQL, RAM, and GPU.
2. Clone (if needed), create `.venv`, and install `requirements.txt`.
3. Start local PostgreSQL 16 using `docker-compose.yml` (set a strong random `POSTGRES_PASSWORD`; keep port bound to `127.0.0.1:5432` only). If Docker is unavailable, guide me through native PostgreSQL 16.
4. Create `.env` from `.env.example` with:
   - `INTELLIGENCE_DATABASE_URL` pointing to `postgresql+psycopg://cyber:<password>@127.0.0.1:5432/incident_forecasting`
   - `INTELLIGENCE_ENABLE_SCHEDULER=true`
   - `INTELLIGENCE_ACTIVITY_ENABLED=true`
   - `INTELLIGENCE_ACTIVITY_INTERVAL_MINUTES=60`
   - A strong randomly generated `INTELLIGENCE_API_AUTH_TOKEN` (save locally, never commit `.env` or print secrets)
   - Placeholders for `INTELLIGENCE_NVD_API_KEY`, `INTELLIGENCE_OTX_API_KEY`, and `INTELLIGENCE_LLM_API_KEY` (I will fill these myself).
5. Ask me whether to migrate existing data from Neon (`pg_dump` direct URL -> `pg_restore` local Postgres) or start fresh.
6. Run `pytest -q` and confirm all tests pass.
7. Start FastAPI bound to `127.0.0.1:8001` and verify `/healthz`, `/health` (`scheduler_running: true`), `/api/v1/activity/health`, and `/dashboard`.
8. Set up auto-start on boot (`systemd` on Linux or Task Scheduler on Windows).
9. Set up remote access:
   - Install **Tailscale** for private SSH / VS Code Remote-SSH access.
   - Install **`cloudflared` (Cloudflare Tunnel)** pointing ONLY to `http://127.0.0.1:8001` (never port 5432) so we get a public HTTPS URL replacing Render.
```

---

## Manual Step-by-Step Reference

### 1. Start PostgreSQL (`docker-compose.yml`)
```bash
export POSTGRES_PASSWORD="your-strong-random-password"
docker compose up -d
```

### 2. Migrate Existing Neon Data (One-Time)
Use Neon's **direct (non-pooled)** connection string (no `-pooler` in hostname):
```bash
pg_dump --format=custom --no-owner --no-acl \
  "postgresql://USER:PASS@ep-xxx.ap-southeast-1.aws.neon.tech/neondb?sslmode=require" \
  -f neon_backup.dump

pg_restore --no-owner --no-acl --clean --if-exists \
  -d "postgresql://cyber:your-strong-random-password@127.0.0.1:5432/incident_forecasting" \
  neon_backup.dump
```
*(Delete or move `neon_backup.dump` outside the git repository afterward.)*

### 3. Configure `.env` & Verify
```bash
cp .env.example .env
# Edit .env with local DB URL, INTELLIGENCE_ENABLE_SCHEDULER=true, strong INTELLIGENCE_API_AUTH_TOKEN, and API keys.
python3 -m venv .venv
source .venv/bin/activate   # Windows: .\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
pytest -q
```

### 4. Run the Server (Keep Private Behind Tunnel)
```bash
python -m agents.intelligence_agent.main serve --host 127.0.0.1 --port 8001
```
Check:
- `http://127.0.0.1:8001/healthz` → `{"status":"ok"}`
- `http://127.0.0.1:8001/health` → `"scheduler_running": true`
- `http://127.0.0.1:8001/api/v1/activity/health` → `{"status":"ok","agent":"activity_forecasting_agent"}`
- `http://127.0.0.1:8001/dashboard` → full UI with live Agents 1 & 2

### 5. Remote Access (Tailscale + Cloudflare Tunnel)

- **Private Coding & Admin (Tailscale):**
  1. Install Tailscale on Sir's workstation and your laptop.
  2. Connect via **VS Code → Remote-SSH** to `user@<tailscale-ip>`.
  3. Optionally expose privately to your Tailnet only with `tailscale serve --bg 8001`.

- **Public HTTPS Dashboard Replacing Render (Cloudflare Tunnel):**
  - *Quick temporary URL (testing):*
    ```bash
    cloudflared tunnel --url http://127.0.0.1:8001
    ```
  - *Permanent custom URL (production):*
    Create a named tunnel in Cloudflare Zero Trust (`cloudflared tunnel login` → `cloudflared tunnel create cyber-dashboard`) routing your hostname to `http://127.0.0.1:8001`, then run it as a service (`cloudflared service install`).

> **Security Checklist Before Turning On Any Public Tunnel**
> - `INTELLIGENCE_API_AUTH_TOKEN` is set to a strong random value (protects all `POST` endpoints).
> - PostgreSQL (`5432`) is bound ONLY to `127.0.0.1` — **never** routed through `cloudflared`.
> - `.env` and `*.dump` files are never committed to Git.

### 6. After Cutover — Stop Double Collection
1. Pause the 30-minute job in **`cron-job.org`** so Render/Neon stop collecting duplicates and spending OpenRouter credits twice.
2. Disable sleep/hibernate on Sir's workstation.
3. Keep Neon untouched for 1–2 weeks as a cold backup, and schedule a weekly local `pg_dump` backup on the workstation.

### 7. Optional: Free Local LLM (Ollama)
If Sir's workstation has a GPU (8+ GB VRAM):
```bash
ollama pull qwen2.5:7b
```
Set in `.env`:
```env
INTELLIGENCE_LLM_BASE_URL=http://127.0.0.1:11434/v1
INTELLIGENCE_LLM_API_KEY=ollama
INTELLIGENCE_LLM_MODEL=qwen2.5:7b
```
