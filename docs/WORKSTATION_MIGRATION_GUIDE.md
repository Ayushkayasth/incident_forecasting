# Workstation Migration & Server Operations Guide

> **Status (`2026-12-28`):** **LIVE & VERIFIED** on a dedicated Linux workstation (`som@som-WS`, `31 GB RAM`, Docker PostgreSQL 16, built-in APScheduler, `systemd` services `cyber-agents` & `cyber-tunnel`, Cloudflare Tunnel over HTTP/2).  
> **Workflow:** Your **laptop** is for development & tests only; **GitHub (`origin/main`)** is the single source of truth; the **Linux workstation** runs strictly as the 24/7 server.

---

## Active Server Architecture

```text
Your Laptop (dev & tests) ──[git push origin main]──► GitHub
                                                          │
                              [git pull + restart] ◄──────┘
                                                          ▼
Public / Professor Browser ──[Cloudflare Tunnel HTTP/2]──► 127.0.0.1:8001 (cyber-agents.service)
                                                                │
                                            127.0.0.1:5432 ◄────┘ (cyber-postgres: Docker PG 16 — PRIVATE)
```

- **Why Cloudflare Tunnel (`--protocol http2`) instead of Tailscale or QUIC?** On typical university/institute firewalls, Tailscale's control plane (`controlplane.tailscale.com:443`) and outbound UDP/QUIC (`7844`) are blocked, while outbound TCP/HTTP2 to Cloudflare (`region*.v2.argotunnel.com`) works cleanly.
- **PostgreSQL (`127.0.0.1:5432`)** is **never** exposed to the internet.
- **Built-in APScheduler (`INTELLIGENCE_ENABLE_SCHEDULER=true`)** runs both **Agent 1** and **Agent 2** automatically — no `cron-job.org` needed.
- **Legacy Render + Neon** (`render.yaml`) is paused and retained only as a cold backup.

---

## Setup Steps Used on the Linux Workstation

### 1. Prepare Ubuntu/Debian & Disable Sleep
```bash
sudo apt update && sudo apt install -y git python3 python3-venv python3-pip postgresql-client openssh-server curl
sudo systemctl enable --now ssh
sudo systemctl mask sleep.target suspend.target hibernate.target hybrid-sleep.target
```

### 2. Clone Server Code & Install Python Dependencies
```bash
mkdir -p ~/cyber-server && cd ~/cyber-server
git clone https://github.com/Ayushkayasth/incident_forecasting.git
cd incident_forecasting

python3 -m venv .venv
source .venv/bin/activate
pip install --upgrade pip
pip install -r requirements.txt
```

### 3. Start Private Local PostgreSQL 16 (`docker-compose.yml`)
```bash
python3 -c 'import secrets; print("POSTGRES_PASSWORD=" + secrets.token_urlsafe(24))' > .pg_env
chmod 600 .pg_env
sudo docker compose --env-file .pg_env up -d
sudo docker compose --env-file .pg_env ps
```

### 4. Migrate Existing Data From Neon (PG 18 → PG 16, One-Time)
Because Neon runs **PostgreSQL 18** while `docker-compose.yml` runs **PostgreSQL 16**, run `pg_dump` using the `postgres:18` container image and strip the PG 18-only `SET transaction_timeout` line:

```bash
read -s -p "Paste Neon DIRECT URL (no -pooler): " NEON_URL; echo ""
PG_PASS=$(cut -d= -f2- .pg_env)

sudo docker run --rm --network host postgres:18 pg_dump --format=plain --no-owner --no-acl "$NEON_URL" \
  | grep -v "^SET transaction_timeout" \
  | sudo docker exec -i -e PGPASSWORD="$PG_PASS" cyber-postgres psql -U cyber -d incident_forecasting -v ON_ERROR_STOP=0 -q

unset NEON_URL PG_PASS
```
*(Never commit `.env`, `.pg_env`, or any `*.dump` file to Git, and never paste secrets into chats or screenshots.)*

### 5. Create `.env` (Mode `600`)
Generate `.env` with the local DB URL from `.pg_env`, a strong random `INTELLIGENCE_API_AUTH_TOKEN`, `INTELLIGENCE_ENABLE_SCHEDULER=true`, `INTELLIGENCE_ACTIVITY_ENABLED=true`, `INTELLIGENCE_ACTIVITY_INTERVAL_MINUTES=60`, and your `NVD`, `OTX`, and `OpenRouter` API keys (`chmod 600 .env`).

### 6. Run the Multi-Agent Server as a 24/7 `systemd` Service
```bash
sudo tee /etc/systemd/system/cyber-agents.service > /dev/null <<EOF
[Unit]
Description=Proactive Cyber Multi-Agent Server
After=network-online.target docker.service
Wants=network-online.target

[Service]
Type=simple
User=$(whoami)
WorkingDirectory=$HOME/cyber-server/incident_forecasting
ExecStart=$HOME/cyber-server/incident_forecasting/.venv/bin/python -m agents.intelligence_agent.main serve --host 127.0.0.1 --port 8001
Restart=always
RestartSec=5

[Install]
WantedBy=multi-user.target
EOF

sudo systemctl daemon-reload
sudo systemctl enable --now cyber-agents
```

### 7. Expose Dashboard via Cloudflare Tunnel (`systemd`, HTTP/2)
```bash
curl -fsSL https://github.com/cloudflare/cloudflared/releases/latest/download/cloudflared-linux-amd64.deb -o /tmp/cloudflared.deb
sudo dpkg -i /tmp/cloudflared.deb && rm -f /tmp/cloudflared.deb

sudo tee /etc/systemd/system/cyber-tunnel.service > /dev/null <<EOF
[Unit]
Description=Cloudflare Tunnel for Cyber Multi-Agent Server
After=network-online.target cyber-agents.service
Wants=network-online.target

[Service]
Type=simple
ExecStart=/usr/bin/cloudflared tunnel --protocol http2 --url http://127.0.0.1:8001
Restart=always
RestartSec=5

[Install]
WantedBy=multi-user.target
EOF

sudo systemctl daemon-reload
sudo systemctl enable --now cyber-tunnel
sleep 6
sudo journalctl -u cyber-tunnel -n 30 --no-pager | grep trycloudflare
```

> **Quick-Tunnel URL Note:** Account-less `*.trycloudflare.com` URLs regenerate whenever `cyber-tunnel` restarts (e.g., after a reboot). Fetch the current link anytime with the `journalctl` command above — or attach a free Cloudflare domain later for a permanent fixed URL.

---

## Day-to-Day Operations Cheat Sheet

```bash
# Deploy new code pushed from your laptop
cd ~/cyber-server/incident_forecasting && git pull && .venv/bin/pip install -r requirements.txt && sudo systemctl restart cyber-agents

# Watch live server logs
sudo journalctl -u cyber-agents -f

# Check current Cloudflare Tunnel URL
sudo journalctl -u cyber-tunnel -n 50 --no-pager | grep trycloudflare

# Quick health verification
curl -s http://127.0.0.1:8001/healthz
curl -s http://127.0.0.1:8001/api/v1/activity/health
curl -s http://127.0.0.1:8001/health | python3 -m json.tool | grep -E "scheduler_running|llm_configured|auth_required"
```

### Weekly Local PostgreSQL Backup (`crontab -e`)
```cron
0 3 * * 0 PGPASSWORD=$(cut -d= -f2- $HOME/cyber-server/incident_forecasting/.pg_env) pg_dump --format=custom -h 127.0.0.1 -U cyber incident_forecasting -f $HOME/cyber-server/backup_$(date +\%F).dump
```

### Optional: Free Local LLM via Ollama (`$0`)
If the workstation has a GPU (8+ GB VRAM), run `ollama pull qwen2.5:7b` and set in `.env`:
```env
INTELLIGENCE_LLM_BASE_URL=http://127.0.0.1:11434/v1
INTELLIGENCE_LLM_API_KEY=ollama
INTELLIGENCE_LLM_MODEL=qwen2.5:7b
```
Then `sudo systemctl restart cyber-agents`.

### Post-Cutover Checklist (Completed `2026-12-28`)
- [x] Pause old `cron-job.org` 30-min trigger on Render (prevents duplicate collection & LLM spend).
- [x] Rotate OpenRouter key (with `$2.00` safety limit) and reset Neon password.
- [x] Verify unauthenticated `POST /api/v1/activity/run` returns `401`.
- [x] Confirm live collectors (`nist_nvd`, `cisa_kev`, `first_epss`, `alienvault_otx`, `rss_osint`, `dynamic_osint`) succeed on the workstation scheduler.
