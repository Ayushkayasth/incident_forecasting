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
  if (status === "online" || status === "approved" || status === "confirmed_exploited") {
    return "pill-online";
  }
  if (status === "needs_review" || status === "unverified") {
    return "pill-warn";
  }
  if (status === "rejected" || status === "failed" || status === "disputed") {
    return "pill-danger";
  }
  if (status === "corroborated" || status === "completed") {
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
      const recCount =
        agent.metrics && typeof agent.metrics.total_records === "number"
          ? `${agent.metrics.total_records} records`
          : agent.layer;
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
  if (agent.status === "online" && agent.metrics) {
    const bySource = Object.entries(agent.metrics.records_by_source || {})
      .map(([k, v]) => `<span class="pill">${escapeHtml(k)}: ${v}</span>`)
      .join(" ");
    liveSection = `
      <div style="margin-top:12px;">
        <strong>Live Sources:</strong>
        <div class="btn-row">${bySource || "<span class='muted'>No records yet</span>"}</div>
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
}

setupEvents();
loadSystemAgents();
loadInvestigations();
loadRecords();
