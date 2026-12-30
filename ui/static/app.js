"use strict";

const state = {
  agents: [],
  selectedAgentId: "intelligence_agent",
  authRequired: false,
  apiToken: localStorage.getItem("agent1_api_token") || "",
};

function escapeHtml(str) {
  return String(str ?? "")
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");
}

function safeUrl(url) {
  const s = String(url ?? "").trim();
  return s.startsWith("http://") || s.startsWith("https://") ? s : null;
}

function extractDomain(url) {
  const safe = safeUrl(url);
  if (!safe) return "";
  try {
    return new URL(safe).hostname.replace(/^www\./, "");
  } catch {
    return "";
  }
}

function formatDateLabel(isoStr) {
  if (!isoStr) return "n/a";
  const d = new Date(isoStr);
  if (Number.isNaN(d.getTime())) return String(isoStr);
  const ist = new Date(d.getTime() + 5.5 * 60 * 60 * 1000);
  const yyyy = ist.getUTCFullYear();
  const mm = String(ist.getUTCMonth() + 1).padStart(2, "0");
  const dd = String(ist.getUTCDate()).padStart(2, "0");
  const hh = String(ist.getUTCHours()).padStart(2, "0");
  const min = String(ist.getUTCMinutes()).padStart(2, "0");
  return `${yyyy}-${mm}-${dd} ${hh}:${min} IST`;
}

function statusPillClass(status) {
  if (status === "online" || status === "approved" || status === "confirmed_exploited" || status === "resolved") {
    return "pill-online";
  }
  if (status === "needs_review" || status === "unverified" || status === "elevated" || status === "high" || status === "verify_first") {
    return "pill-warn";
  }
  if (status === "rejected" || status === "failed" || status === "disputed" || status === "surge" || status === "critical" || status === "patch_now") {
    return "pill-danger";
  }
  if (status === "corroborated" || status === "completed" || status === "stable" || status === "medium") {
    return "pill-info";
  }
  return "pill-planned";
}

async function fetchJson(url, options = {}) {
  const headers = new Headers(options.headers || {});
  if (state.apiToken && !headers.has("X-API-Key")) {
    headers.set("X-API-Key", state.apiToken);
  }
  const resp = await fetch(url, { ...options, headers });
  const data = await resp.json().catch(() => ({}));
  if (!resp.ok) {
    throw new Error(data.detail || `HTTP ${resp.status}`);
  }
  return data;
}

function renderTopology() {
  const grid = document.getElementById("topology-grid");
  grid.innerHTML = state.agents
    .map((agent) => {
      const selected = agent.id === state.selectedAgentId ? "selected" : "";
      const feeds = agent.feeds_into.length ? `Feeds -> ${agent.feeds_into.join(", ")}` : "Terminal / Feedback";
      let recCount = agent.layer;
      if (agent.metrics && typeof agent.metrics.total_records === "number") {
        recCount = `${agent.metrics.total_records} records`;
      } else if (agent.metrics && typeof agent.metrics.total_nodes === "number") {
        const surges = (agent.metrics.forecasts_by_trend || {}).surge || 0;
        recCount = `${agent.metrics.total_nodes} nodes · ${surges} surges`;
      } else if (agent.metrics && typeof agent.metrics.latest_forecasts_total === "number") {
        const crit = (agent.metrics.by_priority_tier || {}).critical || 0;
        recCount = `${agent.metrics.latest_forecasts_total} CVEs · ${crit} critical`;
      }
      return `
        <div class="agent-node ${escapeHtml(agent.status)} ${selected}" data-agent-id="${escapeHtml(agent.id)}">
          <div class="node-top">
            <span>Agent ${agent.agent_number}</span>
            <span class="pill ${statusPillClass(agent.status)}">${escapeHtml(agent.status)}</span>
          </div>
          <div class="node-title">${escapeHtml(agent.short_name)}</div>
          <div class="node-role">${escapeHtml(agent.role)}</div>
          <div class="node-flow">${escapeHtml(recCount)} · ${escapeHtml(feeds)}</div>
        </div>
      `;
    })
    .join("");

  grid.querySelectorAll(".agent-node").forEach((el) => {
    el.addEventListener("click", () => {
      state.selectedAgentId = el.dataset.agentId;
      renderTopology();
      renderInspector();
    });
  });
}

function renderInspector() {
  const agent = state.agents.find((a) => a.id === state.selectedAgentId) || state.agents[0];
  if (!agent) return;

  document.getElementById("inspector-title").textContent = agent.name;
  const pill = document.getElementById("inspector-status");
  pill.textContent = agent.status;
  pill.className = `pill ${statusPillClass(agent.status)}`;

  const caps = (agent.capabilities || []).map((c) => `<li>${escapeHtml(c)}</li>`).join("");
  const flows = (agent.feeds_into || []).length
    ? agent.feeds_into.map((id) => `<code>${escapeHtml(id)}</code>`).join(" ")
    : "<span class='muted'>None</span>";

  let liveSection = "";
  if (agent.status === "online" && agent.metrics && agent.id === "intelligence_agent") {
    const bySource = Object.entries(agent.metrics.records_by_source || {})
      .map(([k, v]) => `<span class="pill">${escapeHtml(k)}: ${v}</span>`)
      .join(" ");
    liveSection = `
      <div style="margin-top:12px;">
        <strong>Live Sources:</strong>
        <div class="btn-row">${bySource || "<span class='muted'>No records yet</span>"}</div>
      </div>
    `;
  } else if (agent.status === "online" && agent.metrics && agent.id === "activity_forecasting_agent") {
    const trends = Object.entries(agent.metrics.forecasts_by_trend || {})
      .map(([k, v]) => `<span class="pill ${statusPillClass(k)}">${escapeHtml(k)}: ${v}</span>`)
      .join(" ");
    liveSection = `
      <div style="margin-top:12px;">
        <strong>Graph &amp; 7d Forecast Summary:</strong>
        <div class="btn-row">
          <span class="pill">Nodes: ${agent.metrics.total_nodes ?? 0}</span>
          <span class="pill">Edges: ${agent.metrics.total_edges ?? 0}</span>
          <span class="pill">Clusters: ${agent.metrics.total_clusters ?? 0}</span>
          <span class="pill">Pre-CVE: ${agent.metrics.pre_cve_clusters ?? 0}</span>
          ${trends}
        </div>
      </div>
    `;
  } else if (agent.status === "online" && agent.metrics && agent.id === "vuln_forecasting_agent") {
    const tiers = Object.entries(agent.metrics.by_priority_tier || {})
      .map(([k, v]) => `<span class="pill ${statusPillClass(k)}">${escapeHtml(k)}: ${v}</span>`)
      .join(" ");
    const queues = agent.metrics.by_queue_type || {};
    liveSection = `
      <div style="margin-top:12px;">
        <strong>CVE Exploitation Forecast Summary:</strong>
        <div class="btn-row">
          <span class="pill">CVEs: ${agent.metrics.latest_forecasts_total ?? 0}</span>
          <span class="pill pill-danger">Patch Now: ${queues.patch_now ?? 0}</span>
          <span class="pill pill-warn">Verify First: ${queues.verify_first ?? 0}</span>
          <span class="pill">EPSS Hist: ${agent.metrics.epss_history_rows ?? 0}</span>
          ${tiers}
        </div>
      </div>
    `;
  } else {
    liveSection = `
      <p class="muted" style="margin-top:12px;">
        Planned slot: implement this agent and update <code>ui/registry.py</code> to connect live telemetry.
      </p>
    `;
  }

  document.getElementById("inspector-body").innerHTML = `
    <p>${escapeHtml(agent.role)}</p>
    <div><strong>Layer:</strong> <code>${escapeHtml(agent.layer)}</code> &nbsp; <strong>Feeds into:</strong> ${flows}</div>
    <div style="margin-top:10px;"><strong>Capabilities:</strong><ul>${caps}</ul></div>
    ${liveSection}
  `;
}

function renderAgent1Telemetry(agent) {
  if (!agent || !agent.metrics) return;
  const m = agent.metrics;

  document.getElementById("llm-pill").textContent = `${m.llm_model} (${m.llm_configured ? "ready" : "no key"})`;
  document.getElementById("budget-pill").textContent =
    `Auto Budget: ${m.runs_today}/${m.max_runs_per_day} runs · ${m.tokens_today}/${m.max_tokens_per_day} tok`;

  const sched = document.getElementById("scheduler-pill");
  sched.textContent = m.scheduler_running ? "Scheduler: Running" : "Scheduler: Off";
  sched.className = `pill ${m.scheduler_running ? "pill-online" : "pill-planned"}`;

  document.getElementById("review-badge").textContent = m.needs_review_count ?? 0;

  const statuses = m.records_by_verification_status || {};
  document.getElementById("stats-grid").innerHTML = [
    ["Total Records", m.total_records ?? 0],
    ["Raw Snapshots", m.total_raw_snapshots ?? 0],
    ["Confirmed KEV", statuses.confirmed_exploited ?? 0],
    ["Corroborated", statuses.corroborated ?? 0],
    ["Unverified", statuses.unverified ?? 0],
    ["Needs Review", m.needs_review_count ?? 0],
  ]
    .map(
      ([label, val]) => `
      <div class="stat-card">
        <div class="stat-value">${val}</div>
        <div class="stat-label">${escapeHtml(label)}</div>
      </div>
    `
    )
    .join("");
}

function renderInvestigationCard(report, showReviewControls = false) {
  const findings = (report.findings || []).map((f) => `<li>${escapeHtml(f)}</li>`).join("");
  const evidence = (report.evidence_urls || [])
    .map((u) => {
      const safe = safeUrl(u);
      if (!safe) return "";
      const host = extractDomain(safe);
      return `<a href="${escapeHtml(safe)}" target="_blank" rel="noopener noreferrer">[${escapeHtml(host || "link")}] ${escapeHtml(safe)}</a>`;
    })
    .join("");
  const entities = (report.extracted_entities || [])
    .map((e) => `<span class="pill">${escapeHtml(e.entity_type)}: ${escapeHtml(e.value)}</span>`)
    .join(" ");
  const steps = (report.steps_taken || [])
    .map(
      (s) => `
      <div class="trace-step">
        <div><strong>Step ${s.step} · ${escapeHtml(s.tool_name)}</strong> <code>${escapeHtml(JSON.stringify(s.arguments))}</code></div>
        <div class="muted">${escapeHtml(s.error ? `Error: ${s.error}` : s.result_preview)}</div>
      </div>
    `
    )
    .join("");

  const reviewHtml =
    showReviewControls && report.status === "needs_review"
      ? `
      <div class="filter-bar" style="margin-top:10px;">
        <input type="text" class="review-notes" placeholder="Supervisor notes (optional)" />
        <input type="text" class="review-urls" placeholder="External proof URL(s), comma-separated (optional)" />
        <input type="number" class="review-confidence" min="0" max="1" step="0.05" placeholder="Trust (0-1)" style="width:110px;" />
        <select class="review-status-override">
          <option value="">Status: AI Rec</option>
          <option value="corroborated">corroborated</option>
          <option value="confirmed_exploited">confirmed_exploited</option>
          <option value="disputed">disputed</option>
          <option value="unverified">unverified</option>
        </select>
        <button class="btn btn-sm btn-approve" data-review="approve" data-id="${escapeHtml(report.investigation_id)}">Approve &amp; Apply</button>
        <button class="btn btn-sm btn-reject" data-review="reject" data-id="${escapeHtml(report.investigation_id)}">Reject</button>
      </div>
    `
      : "";

  return `
    <div class="item-card">
      <div class="item-header">
        <div>
          <strong>${escapeHtml(report.goal)}</strong>
          <div class="muted">
            Date: <code>${escapeHtml(formatDateLabel(report.created_at))}</code>
            ${report.cve_id ? `· CVE: <code>${escapeHtml(report.cve_id)}</code>` : ""}
            · Requester: ${escapeHtml(report.requester)}
            · Model: ${escapeHtml(report.model_used)} (${report.total_tokens} tok)
            · ID: <code>${escapeHtml(report.investigation_id)}</code>
          </div>
        </div>
        <div>
          <span class="pill ${statusPillClass(report.status)}">${escapeHtml(report.status)}</span>
          <span class="pill ${statusPillClass(report.recommended_verification_status)}">rec: ${escapeHtml(report.recommended_verification_status)} (${Math.round((report.recommended_confidence || 0) * 100)}%)</span>
        </div>
      </div>
      <p style="margin:6px 0;">${escapeHtml(report.summary)}</p>
      ${findings ? `<ul>${findings}</ul>` : ""}
      ${entities ? `<div class="btn-row">${entities}</div>` : ""}
      ${evidence ? `<div class="evidence-links">${evidence}</div>` : ""}
      ${steps ? `<details style="margin-top:8px;"><summary class="muted" style="cursor:pointer;">Reasoning Trace (${report.steps_taken.length} tool calls)</summary><div class="trace-list">${steps}</div></details>` : ""}
      ${reviewHtml}
    </div>
  `;
}

async function loadSystemAgents() {
  const data = await fetchJson("/api/v1/system/agents");
  state.agents = data.agents || [];
  state.authRequired = Boolean(data.auth_required);
  const tokenBtn = document.getElementById("api-token-btn");
  if (tokenBtn) {
    tokenBtn.classList.toggle("hidden", !state.authRequired);
    tokenBtn.textContent = state.apiToken ? "API Token (Set)" : "Set API Token";
  }
  document.getElementById("agents-online-pill").textContent = `${data.online_agents} / ${data.total_agents} Agents Online`;
  renderTopology();
  renderInspector();
  renderAgent1Telemetry(state.agents.find((a) => a.id === "intelligence_agent"));
}

function bindReviewButtons(container) {
  container.querySelectorAll("button[data-review]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const card = btn.closest(".item-card");
      const notes = card.querySelector(".review-notes")?.value.trim() || null;
      const rawUrls = card.querySelector(".review-urls")?.value || "";
      const evidenceUrls = rawUrls
        .split(",")
        .map((u) => u.trim())
        .filter((u) => u.startsWith("http://") || u.startsWith("https://"));
      const rawConf = card.querySelector(".review-confidence")?.value.trim();
      const overrideConf = rawConf !== "" && rawConf != null ? Number(rawConf) : null;
      const overrideStatus = card.querySelector(".review-status-override")?.value || null;
      const actionBtns = card.querySelectorAll("button[data-review]");
      const originalText = btn.textContent;
      actionBtns.forEach((b) => {
        b.disabled = true;
      });
      btn.textContent = btn.dataset.review === "approve" ? "Approving..." : "Rejecting...";
      try {
        const updatedReport = await fetchJson(
          `/api/v1/intelligence/investigations/${encodeURIComponent(btn.dataset.id)}/review`,
          {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({
              decision: btn.dataset.review,
              reviewer: "supervisor",
              notes,
              apply_to_record: true,
              evidence_urls: evidenceUrls,
              override_confidence: Number.isFinite(overrideConf) ? overrideConf : null,
              override_verification_status: overrideStatus,
            }),
          }
        );
        if (container.id === "investigate-result") {
          container.innerHTML = renderInvestigationCard(updatedReport, false);
        }
        await Promise.all([loadInvestigations(), loadSystemAgents(), loadRecords()]);
      } catch (err) {
        alert(`Review failed: ${err.message}`);
        actionBtns.forEach((b) => {
          b.disabled = false;
        });
        btn.textContent = originalText;
      }
    });
  });
}

async function loadInvestigations() {
  const status = document.getElementById("inv-filter-status").value;
  const qs = status ? `?status=${encodeURIComponent(status)}` : "";
  const items = await fetchJson(`/api/v1/intelligence/investigations${qs}`);
  const list = document.getElementById("investigations-list");
  if (!items.length) {
    list.innerHTML = `<div class="muted">No investigations found for this filter.</div>`;
    return;
  }
  list.innerHTML = items.map((item) => renderInvestigationCard(item, true)).join("");
  bindReviewButtons(list);
}

async function loadRecords() {
  const params = new URLSearchParams({ limit: "20" });
  const search = document.getElementById("rec-search").value.trim();
  const source = document.getElementById("rec-source").value;
  const status = document.getElementById("rec-status").value;
  if (search) params.set("search", search);
  if (source) params.set("source_name", source);
  if (status) params.set("verification_status", status);

  const page = await fetchJson(`/api/v1/intelligence/records?${params.toString()}`);
  const list = document.getElementById("records-list");
  if (!page.items.length) {
    list.innerHTML = `<div class="muted">No matching records.</div>`;
    return;
  }
  list.innerHTML = page.items
    .map((rec) => {
      const safe = safeUrl(rec.source_url);
      const host = extractDomain(rec.source_url);
      const primaryEv = (rec.evidence || [])[0];
      const originLabel = primaryEv?.source_label || `${rec.source_name}${host ? ` (${host})` : ""}`;
      const repTier = (primaryEv?.tags || [])[0] || rec.provenance?.source_trust_tier;
      const cve = rec.vulnerability_metrics?.cve_id;
      const pubDate = formatDateLabel(rec.provenance?.published_at);
      const colDate = formatDateLabel(rec.provenance?.collected_at);
      const allEvidenceLinks = (rec.evidence || [])
        .map((ev) => {
          const evSafe = safeUrl(ev.url);
          if (!evSafe) return "";
          const evLabel = ev.source_label || extractDomain(evSafe) || "source";
          return `<a href="${escapeHtml(evSafe)}" target="_blank" rel="noopener noreferrer">[${escapeHtml(evLabel)}] ${escapeHtml(evSafe)}</a>`;
        })
        .join("");
      return `
        <div class="item-card">
          <div class="item-header">
            <div>
              <strong>${escapeHtml(rec.title)}</strong>
              <div class="muted">
                Source: <code>${escapeHtml(rec.source_name)}</code>
                · Origin: <code>${escapeHtml(originLabel)}</code>
                ${repTier ? `· Tier: <code>${escapeHtml(repTier)}</code>` : ""}
              </div>
              <div class="muted">
                Published: <code>${escapeHtml(pubDate)}</code>
                · Collected: <code>${escapeHtml(colDate)}</code>
                ${cve ? `· <code>${escapeHtml(cve)}</code>` : ""}
                · ID: <code>${escapeHtml(rec.record_id)}</code>
              </div>
            </div>
            <div>
              <span class="pill ${statusPillClass(rec.verification_status)}">${escapeHtml(rec.verification_status)}</span>
              <span class="pill">conf ${Math.round(rec.confidence * 100)}% · v${rec.version}</span>
            </div>
          </div>
          <p class="muted">${escapeHtml(rec.description.slice(0, 320))}</p>
          ${allEvidenceLinks ? `<div class="evidence-links">${allEvidenceLinks}</div>` : (safe ? `<div class="evidence-links"><a href="${escapeHtml(safe)}" target="_blank" rel="noopener noreferrer">[${escapeHtml(host || "source")}] ${escapeHtml(safe)}</a></div>` : "")}
          <details style="margin-top:8px;">
            <summary class="muted" style="cursor:pointer;">Supervisor Verify / Attach External Link</summary>
            <div class="filter-bar" style="margin-top:8px;margin-bottom:0;">
              <input type="text" class="rec-verify-urls" placeholder="External proof URL(s), comma-separated" />
              <input type="number" class="rec-verify-conf" min="0" max="1" step="0.05" value="${rec.confidence.toFixed(2)}" style="width:100px;" />
              <select class="rec-verify-status">
                <option value="corroborated" ${rec.verification_status === "corroborated" ? "selected" : ""}>corroborated</option>
                <option value="confirmed_exploited" ${rec.verification_status === "confirmed_exploited" ? "selected" : ""}>confirmed_exploited</option>
                <option value="disputed" ${rec.verification_status === "disputed" ? "selected" : ""}>disputed</option>
                <option value="unverified" ${rec.verification_status === "unverified" ? "selected" : ""}>unverified</option>
              </select>
              <button class="btn btn-sm btn-approve" data-verify-record="${escapeHtml(rec.record_id)}" type="button">Save Verification</button>
            </div>
          </details>
        </div>
      `;
    })
    .join("");

  list.querySelectorAll("button[data-verify-record]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const card = btn.closest(".item-card");
      const rawUrls = card.querySelector(".rec-verify-urls")?.value || "";
      const evidenceUrls = rawUrls
        .split(",")
        .map((u) => u.trim())
        .filter((u) => u.startsWith("http://") || u.startsWith("https://"));
      const confidence = Number(card.querySelector(".rec-verify-conf")?.value ?? 0.5);
      const verificationStatus = card.querySelector(".rec-verify-status")?.value || "corroborated";
      btn.disabled = true;
      try {
        await fetchJson(`/api/v1/intelligence/records/${encodeURIComponent(btn.dataset.verifyRecord)}/verify`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            verification_status: verificationStatus,
            confidence,
            evidence_urls: evidenceUrls,
            reviewer: "supervisor",
          }),
        });
        await Promise.all([loadRecords(), loadSystemAgents()]);
      } catch (err) {
        alert(`Verification update failed: ${err.message}`);
      } finally {
        btn.disabled = false;
      }
    });
  });
}

function showFeedback(msg) {
  const box = document.getElementById("action-feedback");
  box.textContent = msg;
  box.classList.remove("hidden");
}

function setupEvents() {
  document.querySelectorAll(".tab").forEach((tabBtn) => {
    tabBtn.addEventListener("click", () => {
      document.querySelectorAll(".tab").forEach((b) => b.classList.remove("active"));
      document.querySelectorAll(".tab-content").forEach((c) => c.classList.remove("active"));
      tabBtn.classList.add("active");
      document.getElementById(tabBtn.dataset.tab).classList.add("active");
    });
  });

  document.getElementById("refresh-all-btn").addEventListener("click", () => {
    loadSystemAgents();
    loadInvestigations();
    loadRecords();
  });

  document.getElementById("api-token-btn")?.addEventListener("click", () => {
    const next = window.prompt(
      "Enter INTELLIGENCE_API_AUTH_TOKEN for remote POST actions (saved in browser localStorage):",
      state.apiToken
    );
    if (next !== null) {
      state.apiToken = next.trim();
      localStorage.setItem("agent1_api_token", state.apiToken);
      loadSystemAgents();
    }
  });

  document.querySelectorAll("button[data-collect]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const source = btn.dataset.collect;
      btn.disabled = true;
      showFeedback(`Running collector ${source}...`);
      try {
        let url = `/api/v1/intelligence/collect/${encodeURIComponent(source)}`;
        if (source === "dynamic_osint") {
          const topic = document.getElementById("dynamic-topic-input")?.value.trim();
          const trustedOnly = document.getElementById("dynamic-trusted-only")?.checked ?? true;
          const qs = new URLSearchParams({ trusted_only: String(trustedOnly) });
          if (topic) qs.set("topic", topic);
          url = `${url}?${qs.toString()}`;
        }
        const res = await fetchJson(url, { method: "POST" });
        showFeedback(`${source}: ${res.status} (fetched=${res.records_fetched}, created=${res.records_created}, updated=${res.records_updated}${res.error_message ? `, note=${res.error_message}` : ""})`);
        await Promise.all([loadSystemAgents(), loadRecords()]);
      } catch (err) {
        showFeedback(`Failed ${source}: ${err.message}`);
      } finally {
        btn.disabled = false;
      }
    });
  });

  document.getElementById("auto-investigate-btn").addEventListener("click", async (e) => {
    const btn = e.currentTarget;
    btn.disabled = true;
    showFeedback("Running budget-capped Auto-Investigate check...");
    try {
      const res = await fetchJson("/api/v1/intelligence/auto-investigate", { method: "POST" });
      showFeedback(`Auto-Investigate: ${res.status} — ${res.reason || res.investigation_id} (runs today: ${res.runs_today ?? "?"})`);
      await Promise.all([loadSystemAgents(), loadInvestigations()]);
    } catch (err) {
      showFeedback(`Auto-Investigate failed: ${err.message}`);
    } finally {
      btn.disabled = false;
    }
  });

  document.getElementById("investigate-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const submitBtn = document.getElementById("inv-submit");
    const out = document.getElementById("investigate-result");
    submitBtn.disabled = true;
    out.innerHTML = `<div class="muted">Agent 1 is thinking and querying tools via OpenRouter...</div>`;
    try {
      const payload = {
        goal: document.getElementById("inv-goal").value.trim(),
        cve_id: document.getElementById("inv-cve").value.trim() || null,
        record_id: document.getElementById("inv-record").value.trim() || null,
        allow_web_fetch: document.getElementById("inv-web").checked,
        requester: "dashboard_user",
      };
      const report = await fetchJson("/api/v1/intelligence/investigate", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload),
      });
      out.innerHTML = renderInvestigationCard(report, true);
      bindReviewButtons(out);
      await Promise.all([loadSystemAgents(), loadInvestigations()]);
    } catch (err) {
      out.innerHTML = `<div class="pill pill-danger">Error: ${escapeHtml(err.message)}</div>`;
    } finally {
      submitBtn.disabled = false;
    }
  });

  document.getElementById("inv-filter-status").addEventListener("change", loadInvestigations);
  document.getElementById("reload-investigations-btn").addEventListener("click", loadInvestigations);
  document.getElementById("rec-search-btn").addEventListener("click", loadRecords);

  document.getElementById("rec-export-csv-btn").addEventListener("click", async () => {
    const btn = document.getElementById("rec-export-csv-btn");
    const params = new URLSearchParams();
    const search = document.getElementById("rec-search").value.trim();
    const source = document.getElementById("rec-source").value;
    const status = document.getElementById("rec-status").value;
    if (search) params.set("search", search);
    if (source) params.set("source_name", source);
    if (status) params.set("verification_status", status);

    const qs = params.toString();
    const url = `/api/v1/intelligence/records/export.csv${qs ? `?${qs}` : ""}`;
    const originalText = btn.textContent;
    btn.disabled = true;
    btn.textContent = "Exporting CSV...";
    try {
      const resp = await fetch(url);
      if (!resp.ok) {
        throw new Error(`HTTP ${resp.status}`);
      }
      const blob = await resp.blob();
      const blobUrl = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = blobUrl;
      a.download = source ? `agent1_${source}_ist.csv` : "agent1_vulnerabilities_ist.csv";
      document.body.appendChild(a);
      a.click();
      a.remove();
      URL.revokeObjectURL(blobUrl);
    } catch (err) {
      alert(`CSV export failed: ${err.message}`);
    } finally {
      btn.disabled = false;
      btn.textContent = originalText;
    }
  });

  document.getElementById("cve-lookup-btn").addEventListener("click", async () => {
    const cve = document.getElementById("cve-lookup-input").value.trim().toUpperCase();
    const box = document.getElementById("cve-lookup-result");
    if (!cve) return;
    box.classList.remove("hidden");
    try {
      const v = await fetchJson(`/api/v1/intelligence/cves/${encodeURIComponent(cve)}`);
      const sourceDates = (v.records || [])
        .map((r) => `${r.source_name} (${formatDateLabel(r.provenance?.published_at)})`)
        .join(" · ");
      box.innerHTML = `
        <strong>${escapeHtml(v.cve_id)}</strong> · Sources (${v.independent_source_count}): <code>${escapeHtml(v.sources.join(", "))}</code>
        <div class="muted" style="margin-top:4px;">Timeline: ${escapeHtml(sourceDates || "n/a")}</div>
        <div class="btn-row" style="margin-top:6px;">
          <span class="pill ${v.is_kev ? "pill-online" : "pill-planned"}">KEV: ${v.is_kev}</span>
          <span class="pill">CVSS: ${v.cvss_v3_score ?? "n/a"}</span>
          <span class="pill">EPSS: ${v.epss_score ?? "n/a"}</span>
          <span class="pill">Products: ${escapeHtml((v.affected_products || []).slice(0, 5).join(", ") || "n/a")}</span>
          <span class="pill">Actors: ${escapeHtml((v.threat_actors || []).join(", ") || "none")}</span>
          <span class="pill">Malware: ${escapeHtml((v.malware_families || []).join(", ") || "none")}</span>
        </div>
      `;
    } catch (err) {
      box.innerHTML = `<span class="muted">${escapeHtml(err.message)}</span>`;
    }
  });

  document.getElementById("activity-filter-btn").addEventListener("click", loadActivityDashboard);
  document.getElementById("activity-entity-type").addEventListener("change", loadActivityDashboard);
  document.getElementById("activity-trend-label").addEventListener("change", loadActivityDashboard);
  document.getElementById("activity-uncertain-only").addEventListener("change", loadActivityDashboard);
  document.querySelectorAll('.tab[data-tab="activity-tab"]').forEach((tab) => {
    tab.addEventListener("click", loadActivityDashboard);
  });

  document.getElementById("activity-run-btn").addEventListener("click", async () => {
    const btn = document.getElementById("activity-run-btn");
    const fb = document.getElementById("activity-feedback");
    const horizonDays = document.getElementById("activity-horizon-days")?.value || "7";
    btn.disabled = true;
    fb.classList.remove("hidden");
    fb.textContent = `Correlating threat graph and computing ${horizonDays}d activity forecasts...`;
    try {
      const res = await fetchJson(`/api/v1/activity/run?horizon_days=${encodeURIComponent(horizonDays)}`, { method: "POST" });
      fb.textContent =
        `Done in ${res.duration_seconds}s: ${res.records_analyzed} records -> ` +
        `${res.nodes_upserted} nodes, ${res.edges_upserted} edges, ${res.clusters_detected} clusters, ` +
        `${res.forecasts_generated} forecasts (${res.surge_count} surges, ${res.elevated_count} elevated).`;
      await Promise.all([loadActivityDashboard(), loadSystemAgents()]);
    } catch (err) {
      fb.textContent = `Error: ${err.message}`;
    } finally {
      btn.disabled = false;
    }
  });

  const btBtn = document.getElementById("activity-backtest-btn");
  if (btBtn) {
    btBtn.addEventListener("click", async () => {
      const fb = document.getElementById("activity-feedback");
      const horizonDays = parseInt(document.getElementById("activity-horizon-days")?.value || "7", 10);
      btBtn.disabled = true;
      fb.classList.remove("hidden");
      fb.textContent = `Running look-ahead-free historical backtest (${horizonDays}d horizon, non-destructive)...`;
      try {
        const rep = await fetchJson("/api/v1/activity/backtest", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ horizon_days: horizonDays, max_cutoffs: 4 }),
        });
        fb.textContent =
          `Backtest complete: ${rep.total_evaluated} evaluated across ${rep.as_of_dates.length} cutoff(s) · ` +
          `MAE ${rep.mae.toFixed(2)} (skill ${(rep.skill_vs_baseline * 100).toFixed(1)}%) · ` +
          `80% cov ${(rep.coverage_80pct * 100).toFixed(0)}% · Surge F1 ${(rep.surge_f1 * 100).toFixed(1)}% · Brier ${rep.brier_score.toFixed(3)}.`;
        await loadActivityDashboard();
      } catch (err) {
        fb.textContent = `Backtest error: ${err.message}`;
      } finally {
        btBtn.disabled = false;
      }
    });
  }

  document.getElementById("activity-brief-btn").addEventListener("click", async () => {
    const btn = document.getElementById("activity-brief-btn");
    const fb = document.getElementById("activity-feedback");
    btn.disabled = true;
    fb.classList.remove("hidden");
    fb.textContent = "Synthesizing AI threat campaign hypothesis via OpenRouter...";
    try {
      const brief = await fetchJson("/api/v1/activity/brief", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({}),
      });
      fb.textContent = `Hypothesis ready for ${brief.title} (${brief.tokens_used} tokens, ${Math.round(brief.confidence * 100)}% conf).`;
      await Promise.all([loadActivityDashboard(), loadSystemAgents()]);
    } catch (err) {
      fb.textContent = `Error: ${err.message}`;
    } finally {
      btn.disabled = false;
    }
  });

  document.getElementById("activity-export-csv-btn").addEventListener("click", async () => {
    const params = new URLSearchParams();
    const et = document.getElementById("activity-entity-type").value;
    const tl = document.getElementById("activity-trend-label").value;
    const q = document.getElementById("activity-search").value.trim();
    if (et) params.set("entity_type", et);
    if (tl) params.set("trend_label", tl);
    if (q) params.set("search", q);
    const qs = params.toString();
    const resp = await fetch(`/api/v1/activity/forecasts/export.csv${qs ? `?${qs}` : ""}`);
    if (!resp.ok) {
      alert(`Export failed: HTTP ${resp.status}`);
      return;
    }
    const blob = await resp.blob();
    const blobUrl = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = blobUrl;
    a.download = "agent2_threat_activity_forecasts_ist.csv";
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(blobUrl);
  });

  document.getElementById("graph-explore-btn").addEventListener("click", async () => {
    const et = document.getElementById("graph-entity-type").value;
    const name = document.getElementById("graph-entity-name").value.trim();
    if (name) {
      await loadGraphNode(et, name);
    }
  });

  // Agent 3: Vulnerability Exploitation Forecasting events
  document.querySelectorAll('.tab[data-tab="vuln-tab"]').forEach((tab) => {
    tab.addEventListener("click", loadVulnDashboard);
  });
  ["vuln-filter-btn", "vuln-priority-tier", "vuln-queue-type", "vuln-exclude-kev"].forEach((id) => {
    const el = document.getElementById(id);
    if (el) el.addEventListener(id === "vuln-filter-btn" ? "click" : "change", loadVulnDashboard);
  });

  const vRunBtn = document.getElementById("vuln-run-btn");
  if (vRunBtn) {
    vRunBtn.addEventListener("click", async () => {
      const fb = document.getElementById("vuln-feedback");
      const horizon = document.getElementById("vuln-horizon-days")?.value || "14";
      vRunBtn.disabled = true;
      fb.classList.remove("hidden");
      fb.textContent = `Scoring CVEs for ${horizon}d exploitation probability...`;
      try {
        const res = await fetchJson(`/api/v1/vuln-forecasts/run?horizon_days=${encodeURIComponent(horizon)}`, { method: "POST" });
        fb.textContent =
          `Done in ${res.duration_seconds}s: ${res.cves_scored} CVEs scored -> ` +
          `${res.patch_now_count} Patch Now, ${res.verify_first_count} Verify First (${res.critical_count} critical, ${res.high_count} high).`;
        await Promise.all([loadVulnDashboard(), loadSystemAgents()]);
      } catch (err) {
        fb.textContent = `Error: ${err.message}`;
      } finally {
        vRunBtn.disabled = false;
      }
    });
  }

  const vBtBtn = document.getElementById("vuln-backtest-btn");
  if (vBtBtn) {
    vBtBtn.addEventListener("click", async () => {
      const fb = document.getElementById("vuln-feedback");
      const horizon = parseInt(document.getElementById("vuln-horizon-days")?.value || "14", 10);
      vBtBtn.disabled = true;
      fb.classList.remove("hidden");
      fb.textContent = `Running look-ahead-free 5-model ablation backtest (${horizon}d)...`;
      try {
        const rep = await fetchJson("/api/v1/vuln-forecasts/backtest", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ horizon_days: horizon, max_cutoffs: 3, label_mode: "kev_only" }),
        });
        fb.textContent = `Backtest done: ${rep.total_evaluated} evaluated (${rep.positive_count} KEV positives) across ${rep.as_of_dates.length} cutoff(s).`;
        await loadVulnDashboard();
      } catch (err) {
        fb.textContent = `Backtest error: ${err.message}`;
      } finally {
        vBtBtn.disabled = false;
      }
    });
  }

  const vCsvBtn = document.getElementById("vuln-export-csv-btn");
  if (vCsvBtn) {
    vCsvBtn.addEventListener("click", async () => {
      const params = new URLSearchParams();
      const pt = document.getElementById("vuln-priority-tier").value;
      const qt = document.getElementById("vuln-queue-type").value;
      const q = document.getElementById("vuln-search").value.trim();
      const exKev = document.getElementById("vuln-exclude-kev")?.checked;
      if (pt) params.set("priority_tier", pt);
      if (qt) params.set("queue_type", qt);
      if (q) params.set("search", q);
      if (exKev) params.set("exclude_kev", "true");
      const resp = await fetch(`/api/v1/vuln-forecasts/forecasts/export.csv?${params.toString()}`);
      if (!resp.ok) {
        alert(`Export failed: HTTP ${resp.status}`);
        return;
      }
      const blob = await resp.blob();
      const blobUrl = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = blobUrl;
      a.download = "agent3_cve_exploit_forecasts_ist.csv";
      document.body.appendChild(a);
      a.click();
      a.remove();
      URL.revokeObjectURL(blobUrl);
    });
  }
}

function clientToSvgPoint(svgEl, targetEl, clientX, clientY) {
  const ctm = targetEl.getScreenCTM();
  if (!ctm) return { x: 0, y: 0 };
  const pt = svgEl.createSVGPoint();
  pt.x = clientX;
  pt.y = clientY;
  const out = pt.matrixTransform(ctm.inverse());
  return { x: out.x, y: out.y };
}

const MITRE_ATTACK_NAMES = {
  T1003: "OS Credential Dumping",
  T1005: "Data from Local System",
  T1016: "System Network Config Discovery",
  T1021: "Remote Services",
  T1027: "Obfuscated Files or Info",
  "T1027.002": "Software Packing",
  T1033: "System Owner/User Discovery",
  T1036: "Masquerading",
  "T1036.005": "Match Legitimate Name",
  T1041: "Exfiltration Over C2",
  T1046: "Network Service Discovery",
  T1047: "WMI Execution",
  T1053: "Scheduled Task/Job",
  "T1053.005": "Scheduled Task",
  T1055: "Process Injection",
  T1056: "Input Capture",
  "T1056.001": "Keylogging",
  T1059: "Command & Scripting",
  "T1059.001": "PowerShell",
  "T1059.003": "Windows Cmd Shell",
  "T1059.004": "Unix Shell",
  T1070: "Indicator Removal",
  "T1070.004": "File Deletion",
  T1071: "App Layer Protocol C2",
  "T1071.001": "Web Protocols C2",
  T1078: "Valid Accounts",
  T1082: "System Info Discovery",
  T1083: "File & Dir Discovery",
  T1090: "Proxy / Relay",
  "T1090.003": "Multi-hop Proxy",
  T1105: "Ingress Tool Transfer",
  T1110: "Brute Force",
  T1133: "External Remote Services",
  T1140: "Deobfuscate/Decode",
  T1190: "Exploit Public App",
  T1203: "Client Exploitation",
  T1204: "User Execution",
  T1218: "System Binary Proxy",
  T1486: "Data Encrypted (Ransom)",
  T1489: "Service Stop",
  T1490: "Inhibit System Recovery",
  T1496: "Resource Hijacking (Mining)",
  T1543: "Create/Modify System Process",
  T1547: "Boot/Logon Autostart",
  T1562: "Impair Defenses",
  T1566: "Phishing",
  "T1566.001": "Spearphishing Attach.",
  "T1566.002": "Spearphishing Link",
  T1567: "Exfil Over Web Service",
  T1569: "System Services",
  T1572: "Protocol Tunneling",
  T1574: "Hijack Execution Flow",
  T1592: "Gather Victim Host Info",
};

function resolveMitreName(code) {
  const up = String(code || "").trim().toUpperCase();
  if (MITRE_ATTACK_NAMES[up]) return MITRE_ATTACK_NAMES[up];
  const parent = up.split(".")[0];
  return MITRE_ATTACK_NAMES[parent] || "";
}

function formatGraphNodeLabel(node) {
  if (node.entity_type === "attack_technique") {
    const desc = resolveMitreName(node.display_name);
    if (desc) return `${node.display_name} · ${desc}`.slice(0, 26);
  }
  return `${node.display_name}`.slice(0, 24);
}

function formatGraphNodeTitle(node) {
  const parts = [`${node.display_name} (${node.entity_type})`];
  if (node.entity_type === "attack_technique") {
    const desc = resolveMitreName(node.display_name);
    if (desc) parts.push(`MITRE ATT&CK: ${desc}`);
  }
  parts.push(`Records: ${node.record_count ?? 0} · Sources: ${node.source_count ?? 0}${node.kev_count ? ` · KEV: ${node.kev_count}` : ""}`);
  return parts.join("\n");
}

function selectBalancedGraphNeighbors(neighbors, maxCount = 16) {
  const list = neighbors || [];
  const picked = [];
  const seen = new Set();
  const nonTech = list.filter((n) => n.entity_type !== "attack_technique");
  const tech = list.filter((n) => n.entity_type === "attack_technique");
  // Prioritize actors/malware/CVEs/products/IOCs first, reserving up to 6 slots for top ATT&CK techniques
  for (const n of nonTech.slice(0, Math.max(0, maxCount - Math.min(6, tech.length)))) {
    if (!seen.has(n.node_id)) {
      picked.push(n);
      seen.add(n.node_id);
    }
  }
  for (const n of tech.slice(0, Math.max(0, maxCount - picked.length))) {
    if (!seen.has(n.node_id)) {
      picked.push(n);
      seen.add(n.node_id);
    }
  }
  for (const n of list) {
    if (picked.length >= maxCount) break;
    if (!seen.has(n.node_id)) {
      picked.push(n);
      seen.add(n.node_id);
    }
  }
  return picked;
}

function mountInteractiveGraph(wrapEl, view) {
  const width = 820;
  const height = 390;
  const cx = width / 2;
  const cy = height / 2 - 4;
  const allNodes = [view.center, ...selectBalancedGraphNeighbors(view.neighbors, 16)];
  const nodeIds = new Set(allNodes.map((n) => n.node_id));
  const edges = (view.edges || [])
    .filter((e) => nodeIds.has(e.source_node_id) && nodeIds.has(e.target_node_id))
    .slice(0, 28);

  const initialPos = (bloom = false) => {
    const pos = {
      [view.center.node_id]: { x: cx, y: cy, vx: 0, vy: 0 },
    };
    const neighbors = allNodes.slice(1);
    const rx = bloom ? 54 : 165;
    const ry = bloom ? 42 : 118;
    neighbors.forEach((n, idx) => {
      const angle = (2 * Math.PI * idx) / Math.max(1, neighbors.length) - Math.PI / 2;
      const cos = Math.cos(angle);
      const sin = Math.sin(angle);
      pos[n.node_id] = {
        x: cx + rx * cos,
        y: cy + ry * sin,
        vx: bloom ? cos * 4 : 0,
        vy: bloom ? sin * 4 : 0,
      };
    });
    return pos;
  };

  let posById = initialPos(true);
  let panX = 0;
  let panY = 0;
  let zoom = 1;
  let physicsOn = true;
  let rafId = null;

  const typeColor = {
    threat_actor: "#ef4444",
    malware: "#f59e0b",
    campaign: "#fb7185",
    cve: "#60a5fa",
    product: "#34d399",
    vendor: "#22d3ee",
    cwe: "#a78bfa",
    attack_technique: "#f472b6",
    ip: "#fb923c",
    domain: "#facc15",
    hash: "#94a3b8",
    url: "#a3e635",
  };

  const edgesHtml = edges
    .map((e, idx) => {
      const p1 = posById[e.source_node_id];
      const p2 = posById[e.target_node_id];
      const t = 0.44 + ((idx % 3) - 1) * 0.1;
      const lx = p1.x + (p2.x - p1.x) * t;
      const ly = p1.y + (p2.y - p1.y) * t;
      return `
        <g class="graph-edge-group" data-edge-idx="${idx}" data-source="${escapeHtml(e.source_node_id)}" data-target="${escapeHtml(e.target_node_id)}" data-t="${t.toFixed(2)}">
          <line class="graph-edge" x1="${p1.x.toFixed(1)}" y1="${p1.y.toFixed(1)}" x2="${p2.x.toFixed(1)}" y2="${p2.y.toFixed(1)}" stroke="#3b4659" stroke-width="1.5" />
          <text class="graph-edge-label" x="${lx.toFixed(1)}" y="${(ly - 3).toFixed(1)}" fill="#94a3b8" font-size="9" text-anchor="middle" paint-order="stroke" stroke="#0d1016" stroke-width="3.5" stroke-linejoin="round">${escapeHtml(e.relation_type)}</text>
        </g>
      `;
    })
    .join("");

  const nodesHtml = allNodes
    .map((n, idx) => {
      const p = posById[n.node_id];
      const color = typeColor[n.entity_type] || "#94a3b8";
      const r = idx === 0 ? 18 : 11;
      const label = formatGraphNodeLabel(n);
      const tooltip = formatGraphNodeTitle(n);
      return `
        <g class="graph-node" transform="translate(${p.x.toFixed(1)}, ${p.y.toFixed(1)})" data-node-id="${escapeHtml(n.node_id)}" data-graph-type="${escapeHtml(n.entity_type)}" data-graph-name="${escapeHtml(n.canonical_name)}">
          <title>${escapeHtml(tooltip)}</title>
          <circle r="${r}" fill="#0d1016" />
          <circle class="node-ring" r="${r}" fill="${color}" fill-opacity="0.22" stroke="${color}" stroke-width="2" />
          <text x="0" y="${r + 13}" fill="#e2e8f0" font-size="10" text-anchor="middle" paint-order="stroke" stroke="#0d1016" stroke-width="3.5" stroke-linejoin="round">${escapeHtml(label)}</text>
        </g>
      `;
    })
    .join("");

  wrapEl.innerHTML = `
    <div class="graph-controls">
      <button type="button" class="btn btn-sm btn-active" data-graph-action="physics" title="Toggle elastic force-directed drag animation">Physics: On</button>
      <button type="button" class="btn btn-sm" data-graph-action="zoom-in" title="Zoom in">+</button>
      <button type="button" class="btn btn-sm" data-graph-action="zoom-out" title="Zoom out">-</button>
      <button type="button" class="btn btn-sm" data-graph-action="reset" title="Reset node positions and zoom">Reset</button>
    </div>
    <svg class="graph-svg" viewBox="0 0 ${width} ${height}" width="100%" height="${height}">
      <g class="graph-viewport" transform="translate(0, 0) scale(1)">
        <g class="graph-edges">${edgesHtml}</g>
        <g class="graph-nodes">${nodesHtml}</g>
      </g>
    </svg>
    <div class="graph-hint">Drag nodes to move · Drag background to pan · Scroll to zoom · Click node to jump</div>
  `;

  const svgEl = wrapEl.querySelector(".graph-svg");
  const viewportEl = wrapEl.querySelector(".graph-viewport");
  const edgeEls = Array.from(wrapEl.querySelectorAll(".graph-edge-group")).map((g) => ({
    el: g,
    line: g.querySelector("line"),
    label: g.querySelector("text"),
    source: g.dataset.source,
    target: g.dataset.target,
    t: parseFloat(g.dataset.t || "0.5"),
  }));
  const nodeEls = new Map();
  wrapEl.querySelectorAll(".graph-node").forEach((g) => {
    nodeEls.set(g.dataset.nodeId, g);
  });

  function applyViewport() {
    viewportEl.setAttribute("transform", `translate(${panX.toFixed(2)}, ${panY.toFixed(2)}) scale(${zoom.toFixed(3)})`);
  }

  function syncPositions() {
    nodeEls.forEach((g, id) => {
      const p = posById[id];
      if (p) {
        g.setAttribute("transform", `translate(${p.x.toFixed(1)}, ${p.y.toFixed(1)})`);
      }
    });
    edgeEls.forEach((edge) => {
      const p1 = posById[edge.source];
      const p2 = posById[edge.target];
      if (!p1 || !p2) return;
      edge.line.setAttribute("x1", p1.x.toFixed(1));
      edge.line.setAttribute("y1", p1.y.toFixed(1));
      edge.line.setAttribute("x2", p2.x.toFixed(1));
      edge.line.setAttribute("y2", p2.y.toFixed(1));
      const lx = p1.x + (p2.x - p1.x) * edge.t;
      const ly = p1.y + (p2.y - p1.y) * edge.t;
      edge.label.setAttribute("x", lx.toFixed(1));
      edge.label.setAttribute("y", (ly - 3).toFixed(1));
    });
  }

  function highlightConnected(activeId) {
    const connectedIds = new Set();
    if (activeId) connectedIds.add(activeId);
    edgeEls.forEach((edge) => {
      const isConnected = Boolean(activeId && (edge.source === activeId || edge.target === activeId));
      if (isConnected) {
        connectedIds.add(edge.source);
        connectedIds.add(edge.target);
      }
      edge.el.classList.toggle("is-highlighted", isConnected);
      edge.el.classList.toggle("is-dimmed", Boolean(activeId && !isConnected));
      edge.line.setAttribute("stroke", isConnected ? "#93c5fd" : "#3b4659");
      edge.line.setAttribute("stroke-width", isConnected ? "2.1" : "1.4");
      edge.line.classList.toggle("is-active", isConnected);
      edge.label.setAttribute("fill", isConnected ? "#e2e8f0" : "#94a3b8");
    });
    nodeEls.forEach((g, id) => {
      g.classList.toggle("is-dimmed", Boolean(activeId && !connectedIds.has(id)));
    });
  }

  let dragState = null;

  nodeEls.forEach((g, nodeId) => {
    g.addEventListener("pointerenter", () => {
      if (!dragState) highlightConnected(nodeId);
    });
    g.addEventListener("pointerleave", () => {
      if (!dragState) highlightConnected(null);
    });
    g.addEventListener("pointerdown", (e) => {
      if (e.button !== 0) return;
      e.stopPropagation();
      g.setPointerCapture(e.pointerId);
      g.classList.add("is-dragging");
      highlightConnected(nodeId);
      const startSvg = clientToSvgPoint(svgEl, viewportEl, e.clientX, e.clientY);
      const startPos = posById[nodeId];
      dragState = {
        mode: "node",
        nodeId,
        el: g,
        pointerId: e.pointerId,
        startClientX: e.clientX,
        startClientY: e.clientY,
        offsetX: startPos.x - startSvg.x,
        offsetY: startPos.y - startSvg.y,
        moved: false,
      };
    });
    g.addEventListener("pointermove", (e) => {
      if (!dragState || dragState.mode !== "node" || dragState.nodeId !== nodeId) return;
      const dist = Math.hypot(e.clientX - dragState.startClientX, e.clientY - dragState.startClientY);
      if (dist > 4) dragState.moved = true;
      const pt = clientToSvgPoint(svgEl, viewportEl, e.clientX, e.clientY);
      const p = posById[nodeId];
      if (p) {
        const nextX = pt.x + dragState.offsetX;
        const nextY = pt.y + dragState.offsetY;
        p.vx = (nextX - p.x) * 0.55;
        p.vy = (nextY - p.y) * 0.55;
        p.x = nextX;
        p.y = nextY;
        syncPositions();
      }
    });
    const finishNodeDrag = () => {
      if (!dragState || dragState.mode !== "node" || dragState.nodeId !== nodeId) return;
      const moved = dragState.moved;
      dragState = null;
      g.classList.remove("is-dragging");
      highlightConnected(null);
      if (!moved) {
        const gt = g.dataset.graphType;
        const gn = g.dataset.graphName;
        if (gt && gn) {
          document.getElementById("graph-entity-type").value = gt;
          document.getElementById("graph-entity-name").value = gn;
          loadGraphNode(gt, gn);
        }
      }
    };
    g.addEventListener("pointerup", finishNodeDrag);
    g.addEventListener("pointercancel", finishNodeDrag);
  });

  svgEl.addEventListener("pointerdown", (e) => {
    if (e.button !== 0) return;
    svgEl.setPointerCapture(e.pointerId);
    svgEl.classList.add("is-panning");
    const startRoot = clientToSvgPoint(svgEl, svgEl, e.clientX, e.clientY);
    dragState = {
      mode: "pan",
      pointerId: e.pointerId,
      startRootX: startRoot.x,
      startRootY: startRoot.y,
      startPanX: panX,
      startPanY: panY,
      moved: false,
    };
  });

  svgEl.addEventListener("pointermove", (e) => {
    if (!dragState || dragState.mode !== "pan") return;
    const curRoot = clientToSvgPoint(svgEl, svgEl, e.clientX, e.clientY);
    panX = dragState.startPanX + (curRoot.x - dragState.startRootX);
    panY = dragState.startPanY + (curRoot.y - dragState.startRootY);
    applyViewport();
  });

  const finishPan = () => {
    if (!dragState || dragState.mode !== "pan") return;
    dragState = null;
    svgEl.classList.remove("is-panning");
  };
  svgEl.addEventListener("pointerup", finishPan);
  svgEl.addEventListener("pointercancel", finishPan);

  wrapEl.addEventListener(
    "wheel",
    (e) => {
      e.preventDefault();
      const before = clientToSvgPoint(svgEl, viewportEl, e.clientX, e.clientY);
      const rootPt = clientToSvgPoint(svgEl, svgEl, e.clientX, e.clientY);
      const factor = e.deltaY < 0 ? 1.12 : 0.89;
      zoom = Math.max(0.4, Math.min(3.0, zoom * factor));
      panX = rootPt.x - before.x * zoom;
      panY = rootPt.y - before.y * zoom;
      applyViewport();
    },
    { passive: false }
  );

  function zoomAroundCenter(factor) {
    const nextZoom = Math.max(0.4, Math.min(3.0, zoom * factor));
    const ratio = nextZoom / zoom;
    panX = cx - (cx - panX) * ratio;
    panY = cy - (cy - panY) * ratio;
    zoom = nextZoom;
    applyViewport();
  }

  function stepPhysics() {
    if (!physicsOn || !document.body.contains(svgEl)) {
      rafId = null;
      return;
    }
    const ids = allNodes.map((n) => n.node_id);
    const draggingId = dragState && dragState.mode === "node" ? dragState.nodeId : null;
    const centerId = view.center.node_id;

    // 1. Many-body repulsion (Coulomb-style forceManyBody so trailing nodes fan cleanly)
    for (let i = 0; i < ids.length; i += 1) {
      for (let j = i + 1; j < ids.length; j += 1) {
        const a = posById[ids[i]];
        const b = posById[ids[j]];
        let dx = b.x - a.x;
        let dy = b.y - a.y;
        if (dx === 0 && dy === 0) {
          dx = 0.5;
          dy = -0.5;
        }
        const d2 = Math.max(256, dx * dx + dy * dy);
        const d = Math.sqrt(d2);
        const repel = 4400 / d2;
        const fx = (dx / d) * repel;
        const fy = (dy / d) * repel;
        if (ids[i] !== draggingId) {
          a.vx -= fx;
          a.vy -= fy;
        }
        if (ids[j] !== draggingId) {
          b.vx += fx;
          b.vy += fy;
        }
      }
    }

    // 2. Elastic link springs (pulls neighbors naturally behind any dragged node)
    edges.forEach((edge) => {
      const a = posById[edge.source];
      const b = posById[edge.target];
      if (!a || !b) return;
      const dx = b.x - a.x;
      const dy = b.y - a.y;
      const dist = Math.hypot(dx, dy) || 0.1;
      const restLen = 112;
      const pull = (dist - restLen) * 0.082;
      const fx = (dx / dist) * pull;
      const fy = (dy / dist) * pull;
      if (edge.source !== draggingId) {
        a.vx += fx;
        a.vy += fy;
      }
      if (edge.target !== draggingId) {
        b.vx -= fx;
        b.vy -= fy;
      }
    });

    // 3. Soft canvas centering gravity + damped velocity integration
    ids.forEach((id) => {
      if (id === draggingId) return;
      const p = posById[id];
      const isCenter = id === centerId;
      const gravity = draggingId ? (isCenter ? 0.025 : 0.005) : isCenter ? 0.055 : 0.008;
      p.vx = (p.vx + (cx - p.x) * gravity) * 0.8;
      p.vy = (p.vy + (cy - p.y) * gravity) * 0.8;
      p.x += Math.max(-24, Math.min(24, p.vx));
      p.y += Math.max(-24, Math.min(24, p.vy));
    });

    syncPositions();
    rafId = window.requestAnimationFrame(stepPhysics);
  }

  wrapEl.querySelectorAll("[data-graph-action]").forEach((btn) => {
    btn.addEventListener("click", (e) => {
      e.stopPropagation();
      const action = btn.dataset.graphAction;
      if (action === "zoom-in") zoomAroundCenter(1.2);
      else if (action === "zoom-out") zoomAroundCenter(0.83);
      else if (action === "reset") {
        posById = initialPos(physicsOn);
        panX = 0;
        panY = 0;
        zoom = 1;
        applyViewport();
        syncPositions();
      } else if (action === "physics") {
        physicsOn = !physicsOn;
        btn.textContent = physicsOn ? "Physics: On" : "Physics: Off";
        btn.classList.toggle("btn-active", physicsOn);
        if (physicsOn && !rafId) {
          rafId = window.requestAnimationFrame(stepPhysics);
        }
      }
    });
  });

  if (physicsOn) {
    rafId = window.requestAnimationFrame(stepPhysics);
  }
}

async function loadGraphNode(entityType, name) {
  const box = document.getElementById("graph-explorer-box");
  box.classList.remove("hidden");
  box.innerHTML = `<div class="muted">Loading graph neighborhood...</div>`;
  try {
    const view = await fetchJson(
      `/api/v1/activity/graph/node?entity_type=${encodeURIComponent(entityType)}&name=${encodeURIComponent(name)}`
    );
    const cvePills = (view.linked_cves || [])
      .slice(0, 12)
      .map((c) => `<span class="pill">${escapeHtml(c)}</span>`)
      .join(" ");
    const sampleHtml = (view.sample_records || [])
      .slice(0, 5)
      .map(
        (r) =>
          `<div class="muted"><code>${escapeHtml(r.source_name)}</code> · ${escapeHtml(r.title)} (${escapeHtml(r.verification_status)})</div>`
      )
      .join("");

    box.innerHTML = `
      <div class="item-header">
        <div>
          <strong>${escapeHtml(view.center.display_name)}</strong>
          <span class="pill">${escapeHtml(view.center.entity_type)}</span>
          <span class="muted">Records: ${view.center.record_count} · Sources: ${view.center.source_count} · KEV: ${view.center.kev_count}</span>
        </div>
        <span class="muted">Last seen: ${escapeHtml(formatDateLabel(view.center.last_seen_at))}</span>
      </div>
      <div class="graph-svg-wrap"></div>
      <div class="graph-legend">
        <span><i class="legend-dot" style="background:#ef4444;"></i>threat_actor</span>
        <span><i class="legend-dot" style="background:#f59e0b;"></i>malware</span>
        <span><i class="legend-dot" style="background:#fb7185;"></i>campaign</span>
        <span><i class="legend-dot" style="background:#60a5fa;"></i>cve</span>
        <span><i class="legend-dot" style="background:#34d399;"></i>product</span>
        <span><i class="legend-dot" style="background:#22d3ee;"></i>vendor</span>
        <span><i class="legend-dot" style="background:#a78bfa;"></i>cwe</span>
        <span><i class="legend-dot" style="background:#f472b6;"></i>attack_technique</span>
        <span><i class="legend-dot" style="background:#fb923c;"></i>ip</span>
        <span><i class="legend-dot" style="background:#facc15;"></i>domain</span>
        <span><i class="legend-dot" style="background:#94a3b8;"></i>hash</span>
        <span class="muted" style="margin-left:auto;">Click node to jump · Drag nodes or canvas to explore</span>
      </div>
      ${cvePills ? `<div class="btn-row" style="margin-top:6px;margin-bottom:6px;">${cvePills}</div>` : ""}
      ${sampleHtml}
    `;
    const wrapEl = box.querySelector(".graph-svg-wrap");
    if (wrapEl) {
      mountInteractiveGraph(wrapEl, view);
    }
  } catch (err) {
    box.innerHTML = `<span class="muted">${escapeHtml(err.message)}</span>`;
  }
}

async function loadActivityDashboard() {
  const fb = document.getElementById("activity-feedback");
  try {
    const summary = await fetchJson("/api/v1/activity/summary");
    const lastRunEl = document.getElementById("activity-last-run");
    if (lastRunEl) {
      lastRunEl.textContent = summary.last_run
        ? `Last run: ${formatDateLabel(summary.last_run.as_of)} (${summary.last_run.duration_seconds}s)`
        : "No run yet";
    }
    const trends = summary.forecasts_by_trend || {};
    document.getElementById("activity-stats-grid").innerHTML = [
      ["Graph Nodes", summary.total_nodes ?? 0],
      ["Graph Edges", summary.total_edges ?? 0],
      ["Campaign Clusters", summary.total_clusters ?? 0],
      ["Pre-CVE Clusters", summary.pre_cve_clusters ?? 0],
      ["Surges", trends.surge ?? 0],
      ["Elevated", trends.elevated ?? 0],
      ["Approved Aliases", summary.approved_aliases_count ?? 0],
      ["Pending Aliases", summary.candidate_aliases_count ?? 0],
      ["Escalations", summary.escalations_count ?? 0],
      ["Backtests", summary.backtests_count ?? 0],
      ["Brief Tok (Today)", summary.brief_tokens_today ?? 0],
    ]
      .map(
        ([label, val]) => `
        <div class="stat-card">
          <div class="stat-value">${val}</div>
          <div class="stat-label">${escapeHtml(label)}</div>
        </div>
      `
      )
      .join("");

    const params = new URLSearchParams({ limit: "25" });
    const et = document.getElementById("activity-entity-type").value;
    const tl = document.getElementById("activity-trend-label").value;
    const q = document.getElementById("activity-search").value.trim();
    const uncOnly = document.getElementById("activity-uncertain-only")?.checked;
    if (et) params.set("entity_type", et);
    if (tl) params.set("trend_label", tl);
    if (q) params.set("search", q);
    if (uncOnly) params.set("needs_investigation_only", "true");

    const [forecastPage, clusters, briefs, backtests, aliases, escalations] = await Promise.all([
      fetchJson(`/api/v1/activity/forecasts?${params.toString()}`),
      fetchJson("/api/v1/activity/clusters?limit=15"),
      fetchJson("/api/v1/activity/briefs?limit=10"),
      fetchJson("/api/v1/activity/backtests?limit=5"),
      fetchJson("/api/v1/activity/aliases?limit=50"),
      fetchJson("/api/v1/activity/escalations?limit=15"),
    ]);

    const pendingAliasCount = aliases.filter((a) => !a.approved).length;
    const aliasBadge = document.getElementById("alias-pending-badge");
    if (aliasBadge) aliasBadge.textContent = String(pendingAliasCount);

    const bList = document.getElementById("activity-briefs-list");
    if (!briefs.length) {
      bList.innerHTML = `<div class="muted">No AI hypotheses yet — auto-generated on cron or click "Generate AI Hypothesis".</div>`;
    } else {
      bList.innerHTML = briefs
        .map(
          (b) => `
          <div class="item-card hypothesis-card">
            <div class="item-header">
              <strong>${escapeHtml(b.title)}</strong>
              <span class="pill pill-info">${Math.round((b.confidence || 0) * 100)}% conf · ${b.tokens_used} tok</span>
            </div>
            <p style="margin:6px 0;">${escapeHtml(b.hypothesis)}</p>
            <div class="muted">
              ${b.likely_attack_pattern ? `Pattern: <code>${escapeHtml(b.likely_attack_pattern)}</code> · ` : ""}
              Generated: <code>${escapeHtml(formatDateLabel(b.created_at))}</code>
            </div>
            ${b.recommended_focus ? `<div class="muted" style="margin-top:4px;">Next focus: ${escapeHtml(b.recommended_focus)}</div>` : ""}
          </div>
        `
        )
        .join("");
    }

    const fList = document.getElementById("activity-forecasts-list");
    if (!forecastPage.items.length) {
      fList.innerHTML = `<div class="muted">No Agent 2 forecasts match this filter.</div>`;
    } else {
      fList.innerHTML = forecastPage.items
        .map((f) => {
          const pct = Math.round(f.forecast_score * 100);
          const escalateBtn = f.needs_agent1_investigation
            ? `<button class="btn btn-sm btn-accent" data-escalate-type="${escapeHtml(f.entity_type)}" data-escalate-name="${escapeHtml(f.canonical_name)}" type="button">Ask Agent 1 to Verify</button>`
            : "";
          const horizon = f.horizon_days || 7;
          const lo = (f.predicted_lower_80 ?? 0).toFixed(1);
          const hi = (f.predicted_upper_80 ?? 0).toFixed(1);
          const dedupPart =
            f.deduped_count_7d && f.deduped_count_7d < f.count_7d
              ? ` (${f.deduped_count_7d} unique)`
              : "";
          const baseDaysPart =
            f.observed_baseline_days && f.observed_baseline_days < 20
              ? ` · Base: <code>${f.observed_baseline_days.toFixed(0)}d</code>`
              : "";
          return `
            <div class="item-card">
              <div class="item-header">
                <div>
                  <strong>${escapeHtml(f.display_name)}</strong>
                  <span class="pill">${escapeHtml(f.entity_type)}</span>
                </div>
                <div>
                  <span class="pill ${statusPillClass(f.trend_label)}">${escapeHtml(f.trend_label)} (${pct}%)</span>
                  <span class="pill">next ${horizon}d ~${f.predicted_next_7d_count.toFixed(1)} [${lo}–${hi}]</span>
                </div>
              </div>
              <div class="score-bar"><div class="score-fill ${escapeHtml(f.trend_label)}" style="width:${pct}%;"></div></div>
              <div class="muted">${escapeHtml(f.rationale)}</div>
              <div class="muted" style="margin-top:4px;">
                7d: <code>${f.count_7d}${dedupPart}</code> · 30d: <code>${f.count_30d}</code> · Z: <code>${f.poisson_z_score.toFixed(2)}</code> · Vel: <code>${f.velocity_ratio.toFixed(2)}x</code> · Unc: <code>${Math.round(f.uncertainty * 100)}%</code>${baseDaysPart}
              </div>
              <div class="btn-row" style="margin-top:8px;">
                <button class="btn btn-sm" data-view-graph-type="${escapeHtml(f.entity_type)}" data-view-graph-name="${escapeHtml(f.canonical_name)}" type="button">View Graph</button>
                ${escalateBtn}
              </div>
            </div>
          `;
        })
        .join("");

      fList.querySelectorAll("button[data-view-graph-type]").forEach((btn) => {
        btn.addEventListener("click", () => {
          document.getElementById("graph-entity-type").value = btn.dataset.viewGraphType;
          document.getElementById("graph-entity-name").value = btn.dataset.viewGraphName;
          loadGraphNode(btn.dataset.viewGraphType, btn.dataset.viewGraphName);
        });
      });

      fList.querySelectorAll("button[data-escalate-type]").forEach((btn) => {
        btn.addEventListener("click", async () => {
          btn.disabled = true;
          const orig = btn.textContent;
          btn.textContent = "Asking Agent 1...";
          try {
            const rep = await fetchJson("/api/v1/activity/escalate", {
              method: "POST",
              headers: { "Content-Type": "application/json" },
              body: JSON.stringify({
                entity_type: btn.dataset.escalateType,
                canonical_name: btn.dataset.escalateName,
                allow_web_fetch: true,
              }),
            });
            alert(`Agent 1 investigation ${rep.status}: ${rep.summary.slice(0, 180)}`);
            await Promise.all([loadInvestigations(), loadSystemAgents()]);
          } catch (err) {
            alert(`Escalation failed: ${err.message}`);
          } finally {
            btn.disabled = false;
            btn.textContent = orig;
          }
        });
      });
    }

    const cList = document.getElementById("activity-clusters-list");
    if (!clusters.length) {
      cList.innerHTML = `<div class="muted">No multi-source threat clusters detected yet.</div>`;
    } else {
      cList.innerHTML = clusters
        .map(
          (c) => `
          <div class="item-card">
            <div class="item-header">
              <strong>${escapeHtml(c.title)}</strong>
              <div>
                ${c.has_pre_cve_signals ? `<span class="pill pill-warn">Pre-CVE Signal</span>` : ""}
                <span class="pill pill-info">score ${Math.round(c.cluster_score * 100)}% · ${c.record_count} rec</span>
              </div>
            </div>
            <div class="muted">Sources (${c.source_count}): <code>${escapeHtml(c.sources.join(", "))}</code></div>
            ${c.cve_ids.length ? `<div class="muted">CVEs: <code>${escapeHtml(c.cve_ids.slice(0, 6).join(", "))}</code></div>` : ""}
            ${c.attack_techniques.length ? `<div class="muted">ATT&amp;CK: <code>${escapeHtml(c.attack_techniques.slice(0, 6).join(", "))}</code></div>` : ""}
            <div class="btn-row" style="margin-top:6px;">
              <button class="btn btn-sm" data-cluster-graph-type="${escapeHtml(c.primary_entity_type)}" data-cluster-graph-name="${escapeHtml(c.primary_entity)}" type="button">Explore Cluster Graph</button>
            </div>
          </div>
        `
        )
        .join("");

      cList.querySelectorAll("button[data-cluster-graph-type]").forEach((btn) => {
        btn.addEventListener("click", () => {
          document.getElementById("graph-entity-type").value = btn.dataset.clusterGraphType;
          document.getElementById("graph-entity-name").value = btn.dataset.clusterGraphName;
          loadGraphNode(btn.dataset.clusterGraphType, btn.dataset.clusterGraphName);
        });
      });
    }

    const btList = document.getElementById("activity-backtests-list");
    if (btList) {
      if (!backtests.length) {
        btList.innerHTML = `<div class="muted">No backtests run yet — click "Run Backtest ($0)" to evaluate calibration.</div>`;
      } else {
        btList.innerHTML = backtests
          .map(
            (r) => `
            <div class="item-card">
              <div class="item-header">
                <strong>${r.horizon_days}d Backtest (${r.as_of_dates.length} cutoff${r.as_of_dates.length === 1 ? "" : "s"})</strong>
                <span class="pill pill-info">${r.total_evaluated} eval</span>
              </div>
              <div class="muted">
                MAE: <code>${r.mae.toFixed(2)}</code> (base <code>${r.mean_baseline_mae.toFixed(2)}</code>, skill <code>${(r.skill_vs_baseline * 100).toFixed(1)}%</code>) · RMSE: <code>${r.rmse.toFixed(2)}</code>
              </div>
              <div class="muted" style="margin-top:3px;">
                80% Cov: <code>${(r.coverage_80pct * 100).toFixed(1)}%</code> · Surge P/R/F1: <code>${(r.surge_precision * 100).toFixed(0)}%/${(r.surge_recall * 100).toFixed(0)}%/${(r.surge_f1 * 100).toFixed(0)}%</code> · Brier: <code>${r.brier_score.toFixed(3)}</code>
              </div>
              <div class="muted" style="margin-top:3px;">Run: <code>${escapeHtml(formatDateLabel(r.created_at))}</code></div>
            </div>
          `
          )
          .join("");
      }
    }

    const alList = document.getElementById("activity-aliases-list");
    if (alList) {
      if (!aliases.length) {
        alList.innerHTML = `<div class="muted">No pending or custom aliases yet. LLM campaign briefs will propose candidates here.</div>`;
      } else {
        alList.innerHTML = aliases
          .slice(0, 12)
          .map(
            (a) => `
            <div class="item-card">
              <div class="item-header">
                <div>
                  <code>${escapeHtml(a.alias_name)}</code> → <strong>${escapeHtml(a.display_name)}</strong>
                  <span class="pill">${escapeHtml(a.entity_type)}</span>
                </div>
                <span class="pill ${a.approved ? "pill-ok" : "pill-warn"}">${a.approved ? "approved" : "pending"}</span>
              </div>
              <div class="muted">Source: <code>${escapeHtml(a.source)}</code></div>
              ${
                !a.approved
                  ? `<div class="btn-row" style="margin-top:6px;">
                      <button class="btn btn-sm btn-primary" data-alias-id="${escapeHtml(a.alias_id)}" data-alias-approve="true" type="button">Approve</button>
                      <button class="btn btn-sm" data-alias-id="${escapeHtml(a.alias_id)}" data-alias-approve="false" type="button">Keep Pending</button>
                    </div>`
                  : ""
              }
            </div>
          `
          )
          .join("");

        alList.querySelectorAll("button[data-alias-id]").forEach((btn) => {
          btn.addEventListener("click", async () => {
            btn.disabled = true;
            try {
              await fetchJson(`/api/v1/activity/aliases/${encodeURIComponent(btn.dataset.aliasId)}/review`, {
                method: "POST",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify({ approved: btn.dataset.aliasApprove === "true" }),
              });
              await loadActivityDashboard();
            } catch (err) {
              alert(`Alias review failed: ${err.message}`);
            } finally {
              btn.disabled = false;
            }
          });
        });
      }
    }

    const escList = document.getElementById("activity-escalations-list");
    if (escList) {
      if (!escalations.length) {
        escList.innerHTML = `<div class="muted">No structured escalations recorded yet.</div>`;
      } else {
        escList.innerHTML = escalations
          .map(
            (e) => `
            <div class="item-card">
              <div class="item-header">
                <div>
                  <strong>${escapeHtml(e.canonical_name)}</strong>
                  <span class="pill">${escapeHtml(e.entity_type)}</span>
                </div>
                <span class="pill ${statusPillClass(e.status)}">${escapeHtml(e.status)}</span>
              </div>
              ${e.outcome_summary ? `<div class="muted">${escapeHtml(e.outcome_summary.slice(0, 180))}</div>` : ""}
              <div class="muted" style="margin-top:3px;">Inv: <code>${escapeHtml(e.investigation_id.slice(0, 8))}</code> · ${escapeHtml(formatDateLabel(e.created_at))}</div>
            </div>
          `
          )
          .join("");
      }
    }

    // Auto-preview a graph node on first load so the SVG explorer is immediately visible
    const graphBox = document.getElementById("graph-explorer-box");
    if (graphBox && graphBox.classList.contains("hidden")) {
      const preferred =
        forecastPage.items.find((f) => ["product", "malware", "threat_actor"].includes(f.entity_type)) ||
        forecastPage.items[0];
      if (preferred) {
        document.getElementById("graph-entity-type").value = preferred.entity_type;
        document.getElementById("graph-entity-name").value = preferred.canonical_name;
        loadGraphNode(preferred.entity_type, preferred.canonical_name);
      } else if (clusters.length) {
        document.getElementById("graph-entity-type").value = clusters[0].primary_entity_type;
        document.getElementById("graph-entity-name").value = clusters[0].primary_entity;
        loadGraphNode(clusters[0].primary_entity_type, clusters[0].primary_entity);
      }
    }
  } catch (err) {
    if (fb) {
      fb.classList.remove("hidden");
      fb.textContent = `Failed loading Agent 2 dashboard: ${err.message}`;
    }
  }
}

async function loadVulnDashboard() {
  const fb = document.getElementById("vuln-feedback");
  const statsEl = document.getElementById("vuln-stats-grid");
  if (!statsEl) return;
  try {
    const summary = await fetchJson("/api/v1/vuln-forecasts/summary");
    const lrEl = document.getElementById("vuln-last-run");
    if (lrEl) {
      lrEl.textContent = summary.last_run
        ? `Last run: ${formatDateLabel(summary.last_run.as_of)} (${summary.last_run.duration_seconds}s)`
        : "No run yet";
    }
    const tiers = summary.by_priority_tier || {};
    const queues = summary.by_queue_type || {};
    statsEl.innerHTML = [
      ["CVEs Scored", summary.latest_forecasts_total ?? 0],
      ["Critical", tiers.critical ?? 0],
      ["High", tiers.high ?? 0],
      ["Patch Now", queues.patch_now ?? 0],
      ["Verify First", queues.verify_first ?? 0],
      ["EPSS Hist Rows", summary.epss_history_rows ?? 0],
      ["Escalations", summary.escalations_count ?? 0],
      ["Backtests", summary.backtests_count ?? 0],
    ]
      .map(
        ([label, val]) => `
        <div class="stat-card">
          <div class="stat-value">${val}</div>
          <div class="stat-label">${escapeHtml(label)}</div>
        </div>
      `
      )
      .join("");

    const params = new URLSearchParams({ limit: "30" });
    const pt = document.getElementById("vuln-priority-tier").value;
    const qt = document.getElementById("vuln-queue-type").value;
    const q = document.getElementById("vuln-search").value.trim();
    const exKev = document.getElementById("vuln-exclude-kev")?.checked;
    if (pt) params.set("priority_tier", pt);
    if (qt) params.set("queue_type", qt);
    if (q) params.set("search", q);
    if (exKev) params.set("exclude_kev", "true");

    const [page, verifyPage, backtests, escalations] = await Promise.all([
      fetchJson(`/api/v1/vuln-forecasts/forecasts?${params.toString()}`),
      fetchJson("/api/v1/vuln-forecasts/forecasts?queue_type=verify_first&exclude_kev=true&limit=10"),
      fetchJson("/api/v1/vuln-forecasts/backtests?limit=3"),
      fetchJson("/api/v1/vuln-forecasts/escalations?limit=15"),
    ]);

    const fList = document.getElementById("vuln-forecasts-list");
    if (!page.items.length) {
      fList.innerHTML = `<div class="muted">No Agent 3 CVE forecasts yet — click "Run CVE Forecast ($0)".</div>`;
    } else {
      fList.innerHTML = page.items
        .map((f) => {
          const pct = Math.round(f.exploit_probability * 100);
          const epssLabel = f.epss_baseline_prob != null ? `${(f.epss_baseline_prob * 100).toFixed(1)}%` : "missing";
          const deltaLabel = `${f.delta_vs_epss >= 0 ? "+" : ""}${(f.delta_vs_epss * 100).toFixed(1)}pp`;
          const driversHtml = (f.top_drivers || []).slice(0, 3).map((d) => `<span class="pill">${escapeHtml(d)}</span>`).join(" ");
          const escBtn = f.needs_agent1_investigation
            ? `<button class="btn btn-sm btn-accent" data-vuln-esc-cve="${escapeHtml(f.cve_id)}" type="button">Ask Agent 1 to Verify</button>`
            : "";
          return `
            <div class="item-card">
              <div class="item-header">
                <div>
                  <strong>${escapeHtml(f.cve_id)}</strong>
                  <span class="pill">${escapeHtml(f.edge_exposure_class)}</span>
                  <span class="pill">PoC T${f.exploit_maturity_tier}</span>
                </div>
                <div>
                  <span class="pill ${statusPillClass(f.priority_tier)}">${escapeHtml(f.priority_tier)} (${pct}%)</span>
                  <span class="pill ${statusPillClass(f.queue_type)}">${escapeHtml(f.queue_type)}</span>
                </div>
              </div>
              <div class="score-bar"><div class="score-fill ${f.priority_tier === "critical" ? "surge" : f.priority_tier === "high" ? "elevated" : "stable"}" style="width:${pct}%;"></div></div>
              <div class="muted">
                CVSS: <code>${f.cvss_effective.toFixed(1)}</code> · EPSS: <code>${epssLabel}</code> (${escapeHtml(deltaLabel)}) · Agent 2 Surge: <code>${Math.round(f.agent2_max_surge_score * 100)}%</code> · Unc: <code>${Math.round(f.uncertainty * 100)}%</code>
              </div>
              ${driversHtml ? `<div class="btn-row" style="margin-top:5px;">${driversHtml}</div>` : ""}
              ${escBtn ? `<div class="btn-row" style="margin-top:6px;">${escBtn}</div>` : ""}
            </div>
          `;
        })
        .join("");

      fList.querySelectorAll("button[data-vuln-esc-cve]").forEach((btn) => {
        btn.addEventListener("click", () => handleVulnEscalate(btn));
      });
    }

    const vList = document.getElementById("vuln-verify-list");
    if (!verifyPage.items.length) {
      vList.innerHTML = `<div class="muted">No borderline CVEs waiting for verification.</div>`;
    } else {
      vList.innerHTML = verifyPage.items
        .map(
          (f) => `
          <div class="item-card">
            <div class="item-header">
              <strong>${escapeHtml(f.cve_id)}</strong>
              <span class="pill pill-warn">CVSS ${f.cvss_effective.toFixed(1)} · ${Math.round(f.exploit_probability * 100)}%</span>
            </div>
            <div class="muted">${escapeHtml(f.rationale)}</div>
            <div class="btn-row" style="margin-top:6px;">
              <button class="btn btn-sm btn-accent" data-vuln-esc-cve="${escapeHtml(f.cve_id)}" type="button">Ask Agent 1 to Verify</button>
            </div>
          </div>
        `
        )
        .join("");
      vList.querySelectorAll("button[data-vuln-esc-cve]").forEach((btn) => {
        btn.addEventListener("click", () => handleVulnEscalate(btn));
      });
    }

    const btList = document.getElementById("vuln-backtests-list");
    if (!backtests.length) {
      btList.innerHTML = `<div class="muted">No ablation backtests yet — click "Run Ablation Backtest ($0)".</div>`;
    } else {
      btList.innerHTML = backtests
        .map((r) => {
          const rows = (r.ablation || [])
            .map(
              (m) => `
              <div class="muted" style="display:flex;justify-content:space-between;padding:2px 0;border-bottom:1px solid rgba(255,255,255,0.06);">
                <span><code>${escapeHtml(m.model_name)}</code></span>
                <span>PR: <code>${m.pr_auc.toFixed(3)}</code> · ROC: <code>${m.roc_auc.toFixed(3)}</code> · Brier: <code>${m.brier_score.toFixed(3)}</code> · P@25: <code>${(m.precision_at_25 * 100).toFixed(0)}%</code>${m.median_kev_lead_days != null ? ` · Lead: <code>${m.median_kev_lead_days}d</code>` : ""}</span>
              </div>
            `
            )
            .join("");
          return `
            <div class="item-card">
              <div class="item-header">
                <strong>${r.horizon_days}d Ablation (${escapeHtml(r.label_mode)})</strong>
                <span class="pill pill-info">${r.total_evaluated} eval · ${r.positive_count} KEV+</span>
              </div>
              ${rows}
              <div class="muted" style="margin-top:4px;">Run: <code>${escapeHtml(formatDateLabel(r.created_at))}</code></div>
            </div>
          `;
        })
        .join("");
    }

    const escList = document.getElementById("vuln-escalations-list");
    if (!escalations.length) {
      escList.innerHTML = `<div class="muted">No Agent 3 → Agent 1 escalations yet.</div>`;
    } else {
      escList.innerHTML = escalations
        .map(
          (e) => `
          <div class="item-card">
            <div class="item-header">
              <strong>${escapeHtml(e.cve_id)}</strong>
              <span class="pill ${statusPillClass(e.status)}">${escapeHtml(e.status)}</span>
            </div>
            ${e.outcome_summary ? `<div class="muted">${escapeHtml(e.outcome_summary.slice(0, 180))}</div>` : ""}
            <div class="muted" style="margin-top:3px;">Inv: <code>${escapeHtml(e.investigation_id.slice(0, 8))}</code> · ${escapeHtml(formatDateLabel(e.created_at))}</div>
          </div>
        `
        )
        .join("");
    }
  } catch (err) {
    if (fb) {
      fb.classList.remove("hidden");
      fb.textContent = `Failed loading Agent 3 dashboard: ${err.message}`;
    }
  }
}

async function handleVulnEscalate(btn) {
  btn.disabled = true;
  const orig = btn.textContent;
  btn.textContent = "Asking Agent 1...";
  try {
    const rep = await fetchJson("/api/v1/vuln-forecasts/escalate", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ cve_id: btn.dataset.vulnEscCve, allow_web_fetch: true }),
    });
    alert(`Agent 1 investigation ${rep.status}: ${rep.summary.slice(0, 180)}`);
    await Promise.all([loadVulnDashboard(), loadInvestigations(), loadSystemAgents()]);
  } catch (err) {
    alert(`Escalation failed: ${err.message}`);
  } finally {
    btn.disabled = false;
    btn.textContent = orig;
  }
}

setupEvents();
loadSystemAgents();
loadInvestigations();
loadRecords();
loadActivityDashboard();
loadVulnDashboard();
