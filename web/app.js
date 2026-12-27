(() => {
  "use strict";

  const TOKEN_STORAGE_KEY = "disksage_session_token";

  const PROVIDER_DEFAULTS = {
    OpenAiCompat: {
      model: "gpt-4o-mini",
      baseUrl: "https://api.openai.com/v1",
      needsKey: true,
    },
    Gemini: {
      model: "gemini-2.5-flash",
      baseUrl: "https://generativelanguage.googleapis.com",
      needsKey: true,
    },
    Anthropic: {
      model: "claude-sonnet-4-20250514",
      baseUrl: "https://api.anthropic.com",
      needsKey: true,
    },
    Ollama: {
      model: "qwen2.5:14b",
      baseUrl: "http://127.0.0.1:11434",
      needsKey: false,
    },
  };

  const CATEGORY_META = {
    dev_cache: { label: "开发缓存", color: "#2563eb" },
    build_artifacts: { label: "构建产物", color: "#7c3aed" },
    docker: { label: "Docker 容器与镜像", color: "#0891b2" },
    ai_models: { label: "AI 模型与训练产物", color: "#db2777" },
    applications: { label: "应用程序", color: "#4f46e5" },
    documents: { label: "文档与媒体", color: "#059669" },
    system_app_data: { label: "系统与应用数据", color: "#d97706" },
    logs: { label: "大日志文件", color: "#dc2626" },
    other: { label: "其他文件", color: "#64748b" },
  };

  const state = {
    token: "",
    activeTab: "overview",
    eventSource: null,
    activityLog: [],
    scan: null,
    config: null,
    mcpSnippet: null,
    expandedTopDirPath: null,
    inspectCache: new Map(),
    inspectBreadcrumbs: new Map(),
    aiCleanupPlan: null,
    aiCleanupDiagnosis: null,
    manualCleanupItems: [],
    selectedCleanupKeys: new Set(),
    orgScan: null,
    orgPlan: null,
    orgMode: "idle", // "idle" | "scan" | "ai"
    orgRows: [],
    runs: [],
    busyCount: 0,
    modalConfirmFn: null,
  };

  function el(id) {
    return document.getElementById(id);
  }

  function escapeHtml(raw) {
    if (raw === null || raw === undefined) return "";
    return String(raw)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function formatBytes(bytes) {
    const n = Number(bytes) || 0;
    const GIB = 1024 * 1024 * 1024;
    const MIB = 1024 * 1024;
    const KIB = 1024;
    if (n >= GIB) return `${(n / GIB).toFixed(2)} GiB`;
    if (n >= MIB) return `${(n / MIB).toFixed(1)} MiB`;
    if (n >= KIB) return `${(n / KIB).toFixed(1)} KiB`;
    return `${Math.round(n)} B`;
  }

  function formatSignedBytes(delta) {
    const n = Number(delta) || 0;
    if (n > 0) return `+${formatBytes(n)}`;
    if (n < 0) return `-${formatBytes(Math.abs(n))}`;
    return "0 B";
  }

  function formatTs(unixSeconds) {
    const ts = Number(unixSeconds);
    if (!Number.isFinite(ts) || ts <= 0) return "—";
    const d = new Date(ts * 1000);
    if (Number.isNaN(d.getTime())) return "—";
    return d.toLocaleString("zh-CN", {
      year: "numeric",
      month: "2-digit",
      day: "2-digit",
      hour: "2-digit",
      minute: "2-digit",
    });
  }

  function formatIsoTime(isoStr) {
    if (!isoStr) return "—";
    const d = new Date(isoStr);
    if (Number.isNaN(d.getTime())) return String(isoStr);
    return d.toLocaleString("zh-CN", {
      year: "numeric",
      month: "2-digit",
      day: "2-digit",
      hour: "2-digit",
      minute: "2-digit",
      second: "2-digit",
    });
  }

  function nowTimeStr() {
    return new Date().toLocaleTimeString("zh-CN", { hour12: false });
  }

  function showToast(message, variant = "info") {
    const container = el("toast-container");
    const node = document.createElement("div");
    node.className = `toast toast-${variant}`;
    node.textContent = message;
    container.appendChild(node);
    setTimeout(() => {
      node.remove();
    }, 4200);
  }

  async function copyText(text, label = "内容") {
    try {
      if (navigator.clipboard && window.isSecureContext) {
        await navigator.clipboard.writeText(text);
      } else {
        const ta = document.createElement("textarea");
        ta.value = text;
        ta.style.position = "fixed";
        ta.style.left = "-9999px";
        document.body.appendChild(ta);
        ta.select();
        document.execCommand("copy");
        ta.remove();
      }
      showToast(`已复制${label}`, "safe");
    } catch (err) {
      showToast(`复制失败: ${err?.message || err}`, "danger");
    }
  }

  // ===========================================================================
  // Token Bootstrap & Authenticated Fetch
  // ===========================================================================

  function bootstrapToken() {
    const rawHash = window.location.hash || "";
    let hashToken = "";
    if (rawHash.startsWith("#")) {
      const params = new URLSearchParams(rawHash.slice(1));
      hashToken = (params.get("token") || "").trim();
    }
    if (hashToken) {
      sessionStorage.setItem(TOKEN_STORAGE_KEY, hashToken);
      history.replaceState(null, "", window.location.pathname + window.location.search);
      return hashToken;
    }
    return (sessionStorage.getItem(TOKEN_STORAGE_KEY) || "").trim();
  }

  function showAuthGate(errorMessage = "", allowCancel = false) {
    const gate = el("auth-gate");
    const errEl = el("auth-error");
    const cancelBtn = el("btn-auth-cancel");
    gate.classList.remove("hidden");
    if (errorMessage) {
      errEl.textContent = errorMessage;
      errEl.classList.remove("hidden");
    } else {
      errEl.textContent = "";
      errEl.classList.add("hidden");
    }
    cancelBtn.classList.toggle("hidden", !allowCancel);
    el("auth-token-input").focus();
  }

  function hideAuthGate() {
    el("auth-gate").classList.add("hidden");
    el("auth-error").classList.add("hidden");
  }

  async function apiFetch(path, options = {}) {
    if (!state.token) {
      showAuthGate("请先输入会话令牌。");
      throw new Error("未提供会话令牌");
    }
    const headers = new Headers(options.headers || {});
    headers.set("X-DiskSage-Token", state.token);
    if (options.body && !headers.has("Content-Type")) {
      headers.set("Content-Type", "application/json");
    }

    const resp = await fetch(path, {
      ...options,
      headers,
      credentials: "same-origin",
    });

    const text = await resp.text();
    let data = null;
    if (text) {
      try {
        data = JSON.parse(text);
      } catch {
        data = null;
      }
    }

    if (resp.status === 401) {
      disconnectSse();
      sessionStorage.removeItem(TOKEN_STORAGE_KEY);
      state.token = "";
      showAuthGate("会话令牌无效或服务已重启，请粘贴终端最新输出的 Token。");
      throw new Error(data?.error || "HTTP 401: 会话认证失败");
    }

    if (!resp.ok) {
      throw new Error(data?.error || text || `HTTP ${resp.status}`);
    }
    return data;
  }

  function setBusy(label) {
    state.busyCount += 1;
    el("live-progress-strip").classList.remove("hidden");
    if (label) el("live-progress-text").textContent = label;
  }

  function clearBusy() {
    state.busyCount = Math.max(0, state.busyCount - 1);
    if (state.busyCount === 0) {
      el("live-progress-strip").classList.add("hidden");
    }
  }

  // ===========================================================================
  // SSE Event Stream & Activity Log
  // ===========================================================================

  function pushActivity(eventName, detail, level = "info") {
    state.activityLog.unshift({
      time: nowTimeStr(),
      event: eventName,
      detail,
      level,
    });
    if (state.activityLog.length > 120) {
      state.activityLog.length = 120;
    }
    renderActivityLog();
  }

  function renderActivityLog() {
    el("activity-count").textContent = String(state.activityLog.length);
    const list = el("activity-log-list");
    if (state.activityLog.length === 0) {
      list.innerHTML = `<div class="muted empty-mini">暂无事件记录</div>`;
      return;
    }
    list.innerHTML = state.activityLog
      .map((item) => {
        const cls =
          item.level === "danger"
            ? "badge-danger"
            : item.level === "safe"
              ? "badge-safe"
              : item.level === "warn"
                ? "badge-warn"
                : "badge-neutral";
        return `
          <div class="activity-item">
            <span class="activity-time">${escapeHtml(item.time)}</span>
            <span class="badge ${cls}">${escapeHtml(item.event)}</span>
            <span>${escapeHtml(item.detail)}</span>
          </div>
        `;
      })
      .join("");
  }

  function setSseStatus(text, kind) {
    const pill = el("sse-status-pill");
    pill.textContent = text;
    pill.className = `status-pill status-${kind}`;
  }

  function disconnectSse() {
    if (state.eventSource) {
      state.eventSource.close();
      state.eventSource = null;
    }
    setSseStatus("SSE 未连接", "idle");
  }

  function connectSse() {
    disconnectSse();
    if (!state.token) return;

    const es = new EventSource(`/api/events?token=${encodeURIComponent(state.token)}`);
    state.eventSource = es;
    setSseStatus("SSE 连接中…", "warn");

    const parseJson = (ev) => {
      try {
        return JSON.parse(ev.data);
      } catch {
        return {};
      }
    };

    es.addEventListener("connected", () => {
      setSseStatus("SSE 已连接", "ok");
      pushActivity("connected", "实时事件流已连接", "safe");
    });

    es.addEventListener("lagged", (ev) => {
      const d = parseJson(ev);
      pushActivity("lagged", `跳过 ${d.skipped || 0} 条缓冲事件`, "warn");
    });

    es.addEventListener("scan_started", (ev) => {
      const d = parseJson(ev);
      el("live-progress-strip").classList.remove("hidden");
      el("live-progress-text").textContent = `正在扫描：${(d.roots || []).join(", ") || "macOS 默认根目录"}`;
      pushActivity("scan_started", `开始扫描 ${(d.roots || []).length} 个根目录`, "info");
    });

    es.addEventListener("scan_progress", (ev) => {
      const d = parseJson(ev);
      el("live-progress-strip").classList.remove("hidden");
      el("live-progress-text").textContent =
        `扫描中：${d.dirs_scanned || 0} 目录 · ${d.files_scanned || 0} 文件 · ${formatBytes(d.bytes_counted || 0)} (${d.current_root || ""})`;
    });

    es.addEventListener("scan_completed", (ev) => {
      const d = parseJson(ev);
      if (state.busyCount === 0) el("live-progress-strip").classList.add("hidden");
      pushActivity(
        "scan_completed",
        `扫描 ${d.scan_id} 完成 (${d.elapsed_ms} ms，${d.candidates_count} 候选，${d.blindspots_count} 盲区)`,
        "safe",
      );
    });

    es.addEventListener("scan_failed", (ev) => {
      const d = parseJson(ev);
      pushActivity("scan_failed", d.error || "扫描失败", "danger");
    });

    es.addEventListener("analyze_started", (ev) => {
      const d = parseJson(ev);
      el("live-progress-strip").classList.remove("hidden");
      el("live-progress-text").textContent = `正在准备 AI 语义诊断上下文 (${d.scope || "all"})…`;
      pushActivity("analyze_started", `开始 AI 分析 (${d.scan_id})`, "info");
    });

    es.addEventListener("analyze_progress", (ev) => {
      const d = parseJson(ev);
      el("live-progress-strip").classList.remove("hidden");
      if (d.stage === "scanning_organize_sources") {
        el("live-progress-text").textContent = "正在扫描微信与散落文件以生成脱敏摘要…";
        pushActivity("analyze_progress", "扫描待整理文件与重复组", "info");
      } else if (d.stage === "calling_ai") {
        el("live-progress-text").textContent =
          `正在调用 ${d.provider || ""} (${d.model || ""})：${d.unknown_dirs_count || 0} 个未知目录，${d.organize_items_count || 0} 个待归类项…`;
        pushActivity(
          "analyze_progress",
          `调用 ${d.provider}/${d.model}（仅传脱敏元数据，不传文件内容）`,
          "info",
        );
      }
    });

    es.addEventListener("analyze_completed", (ev) => {
      const d = parseJson(ev);
      pushActivity(
        "analyze_completed",
        `AI 诊断完成：清理建议 ${d.cleanup_count || 0} 项，归类建议 ${d.organize_count || 0} 项`,
        "safe",
      );
    });

    es.addEventListener("analyze_failed", (ev) => {
      const d = parseJson(ev);
      pushActivity("analyze_failed", d.error || "AI 分析失败", "danger");
    });

    es.addEventListener("clean_started", (ev) => {
      const d = parseJson(ev);
      const mode = d.dry_run ? "预览" : "执行";
      pushActivity("clean_started", `开始${mode}清理计划 ${d.plan_id} (${d.item_count} 项)`, "info");
    });

    es.addEventListener("clean_completed", (ev) => {
      const d = parseJson(ev);
      const mode = d.dry_run ? "预览" : "执行";
      pushActivity(
        "clean_completed",
        `${mode}完成 (run ${d.run_id})，空间净变化 ${formatSignedBytes(d.net_reclaimed_bytes)}`,
        "safe",
      );
    });

    es.addEventListener("clean_failed", (ev) => {
      const d = parseJson(ev);
      pushActivity("clean_failed", d.error || "清理失败", "danger");
    });

    es.addEventListener("organize_scan_started", (ev) => {
      const d = parseJson(ev);
      pushActivity("organize_scan_started", `扫描归档源 -> ${d.target_root}`, "info");
    });

    es.addEventListener("organize_scan_completed", (ev) => {
      const d = parseJson(ev);
      pushActivity(
        "organize_scan_completed",
        `发现 ${d.items_count} 项待整理，${d.duplicate_groups_count} 组重复文件 (可省 ${formatBytes(d.duplicates_reclaimable_bytes)})`,
        "safe",
      );
    });

    es.addEventListener("organize_scan_failed", (ev) => {
      const d = parseJson(ev);
      pushActivity("organize_scan_failed", d.error || "归档扫描失败", "danger");
    });

    es.addEventListener("organize_started", (ev) => {
      const d = parseJson(ev);
      const mode = d.dry_run ? "预览" : "执行";
      pushActivity("organize_started", `开始${mode}归档 (${d.proposal_count} 项 -> ${d.target_root})`, "info");
    });

    es.addEventListener("organize_completed", (ev) => {
      const d = parseJson(ev);
      const mode = d.dry_run ? "预览" : "执行";
      pushActivity(
        "organize_completed",
        `${mode}完成 (run ${d.run_id})：成功 ${d.succeeded_count} / 跳过 ${d.skipped_count} / 失败 ${d.failed_count}`,
        d.failed_count > 0 ? "warn" : "safe",
      );
    });

    es.addEventListener("organize_failed", (ev) => {
      const d = parseJson(ev);
      pushActivity("organize_failed", d.error || "归档失败", "danger");
    });

    es.addEventListener("undo_started", (ev) => {
      const d = parseJson(ev);
      pushActivity("undo_started", `开始回滚 ${d.run_id}`, "info");
    });

    es.addEventListener("undo_completed", (ev) => {
      const d = parseJson(ev);
      pushActivity(
        "undo_completed",
        `回滚 ${d.run_id} 完成：恢复 ${d.restored_count} / 跳过 ${d.skipped_count} / 失败 ${d.failed_count}`,
        d.failed_count > 0 ? "warn" : "safe",
      );
    });

    es.addEventListener("undo_failed", (ev) => {
      const d = parseJson(ev);
      pushActivity("undo_failed", d.error || "回滚失败", "danger");
    });

    es.addEventListener("config_updated", (ev) => {
      const d = parseJson(ev);
      pushActivity("config_updated", `已更新设置：${d.ai_provider} / ${d.ai_model}`, "info");
    });

    es.onerror = () => {
      if (state.eventSource === es) {
        setSseStatus("SSE 重连中…", "warn");
      }
    };
  }

  // ===========================================================================
  // Navigation & Modal Helpers
  // ===========================================================================

  function switchTab(tabName) {
    state.activeTab = tabName;
    document.querySelectorAll(".nav-tab").forEach((btn) => {
      btn.classList.toggle("is-active", btn.dataset.tab === tabName);
    });
    ["overview", "cleanup", "organize", "settings"].forEach((name) => {
      el(`view-${name}`).classList.toggle("hidden", name !== tabName);
    });
    window.scrollTo(0, 0);
    if (tabName === "organize") {
      loadRuns();
    } else if (tabName === "settings") {
      loadConfig();
      loadMcpSnippet();
    }
  }

  function openModal({ title, bodyHtml, confirmLabel, confirmVariant = "btn-primary", onConfirm }) {
    el("modal-title").textContent = title;
    el("modal-body").innerHTML = bodyHtml;
    const confirmBtn = el("btn-modal-confirm");
    if (confirmLabel && typeof onConfirm === "function") {
      confirmBtn.textContent = confirmLabel;
      confirmBtn.className = `btn ${confirmVariant}`;
      confirmBtn.classList.remove("hidden");
      state.modalConfirmFn = onConfirm;
    } else {
      confirmBtn.classList.add("hidden");
      state.modalConfirmFn = null;
    }
    el("modal-backdrop").classList.remove("hidden");
  }

  function closeModal() {
    el("modal-backdrop").classList.add("hidden");
    state.modalConfirmFn = null;
  }

  // ===========================================================================
  // Telemetry & Overview View
  // ===========================================================================

  function renderTelemetry() {
    const bar = el("volume-summary-line");
    const scan = state.scan;
    if (!scan) {
      bar.innerHTML = `<span class="muted">尚未加载扫描数据 — 点击右侧运行本地只读扫描</span>`;
      return;
    }
    const v = scan.volume || {};
    const total = Number(v.total_bytes) || 0;
    const used = Number(v.used_bytes) || 0;
    const free = Number(v.free_bytes) || 0;
    const pct = total > 0 ? Math.round((used / total) * 100) : 0;
    const snaps = Array.isArray(v.tm_snapshots) ? v.tm_snapshots.length : 0;

    bar.innerHTML = `
      <span><strong>SSD:</strong> ${escapeHtml(formatBytes(total))}</span>
      <span class="telemetry-sep">|</span>
      <span><strong>已用:</strong> ${escapeHtml(formatBytes(used))} (${pct}%)</span>
      <span class="telemetry-sep">|</span>
      <span><strong>可用:</strong> ${escapeHtml(formatBytes(free))}</span>
      <span class="telemetry-sep">|</span>
      <span><strong>TM 快照:</strong> ${snaps}</span>
      <span class="telemetry-sep">|</span>
      <span class="muted">扫出 ${escapeHtml(formatBytes(v.accounted_bytes || 0))} · 耗时 ${Number(scan.elapsed_ms || 0)} ms</span>
    `;
  }

  function renderOverview() {
    renderTelemetry();
    const scan = state.scan;
    if (!scan) {
      el("overview-empty").classList.remove("hidden");
      el("overview-content").classList.add("hidden");
      return;
    }
    el("overview-empty").classList.add("hidden");
    el("overview-content").classList.remove("hidden");

    const v = scan.volume || {};
    const total = Number(v.total_bytes) || 0;
    const used = Number(v.used_bytes) || 0;
    const free = Number(v.free_bytes) || 0;
    const accounted = Math.min(Number(v.accounted_bytes) || 0, used || Number(v.accounted_bytes) || 0);
    const gap = Number(v.unaccounted_gap_bytes) || Math.max(0, used - accounted);
    const denom = total > 0 ? total : Math.max(1, accounted + gap + free);
    const accountedPct = Math.min(100, (accounted / denom) * 100);
    const gapPct = Math.min(100 - accountedPct, (gap / denom) * 100);

    el("overview-scan-meta").textContent =
      `Scan ID: ${scan.scan_id} · 挂载点 ${v.mount_point || "/"} · 创建于 ${formatIsoTime(scan.created_at)}`;

    const snaps = Array.isArray(v.tm_snapshots) ? v.tm_snapshots : [];
    const snapPill = el("tm-snapshot-pill");
    snapPill.textContent = `Time Machine 本地快照: ${snaps.length}`;
    snapPill.className = snaps.length > 0 ? "pill pill-warn" : "pill pill-neutral";

    const snapDetails = el("tm-snapshots-details");
    if (snaps.length > 0) {
      snapDetails.classList.remove("hidden");
      el("tm-snapshots-list").innerHTML = snaps.map((s) => `<li>${escapeHtml(s)}</li>`).join("");
    } else {
      snapDetails.classList.add("hidden");
      el("tm-snapshots-list").innerHTML = "";
    }

    el("capacity-gauge").innerHTML = `
      <div class="gauge-seg seg-accounted" style="width:${accountedPct.toFixed(2)}%" title="已扫描计入"></div>
      <div class="gauge-seg seg-gap" style="width:${gapPct.toFixed(2)}%" title="未计入 / 系统保留 / 权限盲区"></div>
    `;
    el("capacity-legend").innerHTML = `
      <span class="legend-item"><span class="legend-swatch seg-accounted"></span>已扫描计入: <strong>${escapeHtml(formatBytes(v.accounted_bytes || 0))}</strong></span>
      <span class="legend-item"><span class="legend-swatch seg-gap"></span>未计入差值 (系统/快照/TCC盲区): <strong>${escapeHtml(formatBytes(v.unaccounted_gap_bytes || 0))}</strong></span>
      <span class="legend-item"><span class="legend-swatch" style="background:var(--surface-alt);border:1px solid var(--border-strong)"></span>可用空间: <strong>${escapeHtml(formatBytes(free))}</strong></span>
    `;

    // Blindspots
    const blindspots = Array.isArray(scan.blindspots) ? scan.blindspots : [];
    const banner = el("blindspots-banner");
    if (blindspots.length > 0) {
      banner.classList.remove("hidden");
      el("blindspots-title").textContent = `权限盲区 (${blindspots.length} 处路径受限)`;
      el("blindspots-list").innerHTML = blindspots
        .map(
          (b) => `
          <li>
            <span class="badge badge-warn">${escapeHtml(b.kind)}</span>
            <code>${escapeHtml(b.path)}</code>
            <span class="muted">— ${escapeHtml(b.guidance || b.error)}</span>
          </li>
        `,
        )
        .join("");
    } else {
      banner.classList.add("hidden");
      el("blindspots-list").innerHTML = "";
    }

    // Category breakdown
    const catEntries = Object.entries(scan.category_bytes || {}).sort((a, b) => b[1] - a[1]);
    const catTotal = catEntries.reduce((acc, [, bytes]) => acc + (Number(bytes) || 0), 0);
    const catMax = catEntries.length > 0 ? Math.max(1, Number(catEntries[0][1]) || 1) : 1;
    const catWrap = el("category-bars");
    if (catEntries.length === 0) {
      catWrap.innerHTML = `<div class="muted empty-mini">无分类统计数据</div>`;
    } else {
      catWrap.innerHTML = catEntries
        .map(([key, bytes]) => {
          const meta = CATEGORY_META[key] || { label: key, color: "#64748b" };
          const pctOfCat = catTotal > 0 ? ((bytes / catTotal) * 100).toFixed(1) : "0.0";
          const barW = Math.max(2, (bytes / catMax) * 100).toFixed(1);
          return `
            <div class="cat-row">
              <div class="cat-label">
                <span>${escapeHtml(meta.label)}</span>
                <span class="muted">${pctOfCat}%</span>
              </div>
              <div class="cat-track">
                <div class="cat-fill" style="width:${barW}%;background:${escapeHtml(meta.color)}"></div>
              </div>
              <div class="num"><strong>${escapeHtml(formatBytes(bytes))}</strong></div>
            </div>
          `;
        })
        .join("");
    }

    renderTopDirsTable();
  }

  function renderTopDirsTable() {
    const tbody = el("top-dirs-tbody");
    const scan = state.scan;
    if (!scan || !Array.isArray(scan.top_dirs) || scan.top_dirs.length === 0) {
      tbody.innerHTML = `<tr><td colspan="6" class="muted empty-mini">未发现大目录</td></tr>`;
      return;
    }

    const filter = (el("top-dirs-filter").value || "").trim().toLowerCase();
    const dirs = scan.top_dirs
      .slice(0, 50)
      .filter((d) => !filter || String(d.path || "").toLowerCase().includes(filter));

    if (dirs.length === 0) {
      tbody.innerHTML = `<tr><td colspan="6" class="muted empty-mini">无匹配“${escapeHtml(filter)}”的目录</td></tr>`;
      return;
    }

    const rowsHtml = [];
    dirs.forEach((dir, idx) => {
      const pathStr = String(dir.path || "");
      const isExpanded = state.expandedTopDirPath === pathStr;
      const sparseBadge = dir.sparse ? `<span class="badge badge-warn">稀疏文件</span>` : "";
      rowsHtml.push(`
        <tr class="dir-row ${isExpanded ? "is-expanded" : ""}" data-top-idx="${idx}">
          <td class="path-cell">
            <span class="path-main">${isExpanded ? "▾" : "▸"} ${escapeHtml(pathStr)}</span>
            ${sparseBadge}
          </td>
          <td class="num"><strong>${escapeHtml(formatBytes(dir.physical_bytes))}</strong></td>
          <td class="num muted">${escapeHtml(formatBytes(dir.logical_bytes))}</td>
          <td class="num">${Number(dir.file_count || 0).toLocaleString("zh-CN")}</td>
          <td>${escapeHtml(formatTs(dir.last_modified_ts))}</td>
          <td class="actions-col">
            <div class="row-actions">
              <button type="button" class="btn btn-ghost btn-xs" data-dir-action="inspect" data-top-idx="${idx}">下钻</button>
              <button type="button" class="btn btn-secondary btn-xs" data-dir-action="queue" data-top-idx="${idx}">加入清理</button>
              <button type="button" class="btn btn-ai btn-xs" data-dir-action="ai" data-top-idx="${idx}">AI 诊断</button>
            </div>
          </td>
        </tr>
      `);

      if (isExpanded) {
        rowsHtml.push(renderDrilldownRowHtml(pathStr));
      }
    });

    tbody.innerHTML = rowsHtml.join("");
    // Attach current filtered slice so delegated handlers resolve safely by index.
    tbody._visibleDirs = dirs;
  }

  function renderDrilldownRowHtml(rootPath) {
    const trail = state.inspectBreadcrumbs.get(rootPath) || [rootPath];
    const currentPath = trail[trail.length - 1];
    const cacheKey = `${state.scan?.scan_id || ""}:${currentPath}`;
    const entry = state.inspectCache.get(cacheKey);

    let bodyHtml = "";
    if (!entry || entry.loading) {
      bodyHtml = `<div class="muted">正在调用 <code>/api/inspect</code> 读取子目录结构…</div>`;
    } else if (entry.error) {
      bodyHtml = `<div class="inline-alert alert-danger">下钻失败：${escapeHtml(entry.error)}</div>`;
    } else {
      const summary = entry.data;
      const children = Array.isArray(summary.children) ? summary.children : [];
      const backBtn =
        trail.length > 1
          ? `<button type="button" class="btn btn-ghost btn-xs" data-drill-action="up" data-root="${escapeHtml(rootPath)}">← 返回上一级</button>`
          : "";
      const childrenHtml =
        children.length === 0
          ? `<div class="muted">该目录下无子目录（包含 ${Number(summary.file_count || 0)} 个文件，共 ${escapeHtml(formatBytes(summary.physical_bytes))}）</div>`
          : children
              .map(
                (child, cIdx) => `
              <div class="drilldown-child">
                <div class="drilldown-child-info">
                  <span class="mono">${escapeHtml(child.path)}</span>
                  ${child.sparse ? `<span class="badge badge-warn">稀疏</span>` : ""}
                </div>
                <div class="row-actions">
                  <span class="num"><strong>${escapeHtml(formatBytes(child.physical_bytes))}</strong></span>
                  <span class="muted num">${Number(child.file_count || 0)} 文件</span>
                  <button type="button" class="btn btn-ghost btn-xs" data-drill-action="into" data-root="${escapeHtml(rootPath)}" data-cidx="${cIdx}">继续下钻</button>
                  <button type="button" class="btn btn-secondary btn-xs" data-drill-action="queue-child" data-root="${escapeHtml(rootPath)}" data-cidx="${cIdx}">加入清理</button>
                </div>
              </div>
            `,
              )
              .join("");

      bodyHtml = `
        <div class="drilldown-head">
          <div>
            <strong>实时下钻：</strong><code>${escapeHtml(summary.path)}</code>
            <span class="muted">（物理 ${escapeHtml(formatBytes(summary.physical_bytes))} · 逻辑 ${escapeHtml(formatBytes(summary.logical_bytes))} · ${Number(summary.file_count || 0)} 文件 · 已写入溯源）</span>
          </div>
          <div class="row-actions">
            ${backBtn}
            <button type="button" class="btn btn-ghost btn-xs" data-drill-action="refresh" data-root="${escapeHtml(rootPath)}">刷新</button>
            <button type="button" class="btn btn-secondary btn-xs" data-drill-action="queue-current" data-root="${escapeHtml(rootPath)}">将当前目录加入清理</button>
            <button type="button" class="btn btn-ai btn-xs" data-drill-action="ai-current" data-root="${escapeHtml(rootPath)}">AI 诊断</button>
          </div>
        </div>
        <div class="drilldown-children">${childrenHtml}</div>
      `;
    }

    return `
      <tr class="drilldown-row">
        <td colspan="6">
          <div class="drilldown-box">${bodyHtml}</div>
        </td>
      </tr>
    `;
  }

  async function inspectPath(rootPath, targetPath, force = false) {
    if (!state.scan) return;
    const cacheKey = `${state.scan.scan_id}:${targetPath}`;
    if (!force && state.inspectCache.has(cacheKey) && !state.inspectCache.get(cacheKey).error) {
      renderTopDirsTable();
      return;
    }
    state.inspectCache.set(cacheKey, { loading: true });
    renderTopDirsTable();

    try {
      const qs = new URLSearchParams({
        path: targetPath,
        scan_id: state.scan.scan_id,
        max_depth: "2",
      });
      const data = await apiFetch(`/api/inspect?${qs.toString()}`);
      state.inspectCache.set(cacheKey, { loading: false, data });
    } catch (err) {
      state.inspectCache.set(cacheKey, { loading: false, error: err.message });
    }
    renderTopDirsTable();
  }

  function toggleTopDirDrilldown(pathStr) {
    if (state.expandedTopDirPath === pathStr) {
      state.expandedTopDirPath = null;
      renderTopDirsTable();
      return;
    }
    state.expandedTopDirPath = pathStr;
    if (!state.inspectBreadcrumbs.has(pathStr)) {
      state.inspectBreadcrumbs.set(pathStr, [pathStr]);
    }
    const trail = state.inspectBreadcrumbs.get(pathStr);
    inspectPath(pathStr, trail[trail.length - 1]);
  }

  async function queueDirectoryForCleanup(targetPath, estimatedBytes = 0, lastModifiedTs = 0) {
    if (!state.scan) {
      showToast("请先运行磁盘扫描", "warn");
      return;
    }
    // Ensure targetPath is registered in scan provenance and inspect safety flags are loaded.
    const cacheKey = `${state.scan.scan_id}:${targetPath}`;
    const cached = state.inspectCache.get(cacheKey);
    let inspectData =
      cached && !cached.loading && !cached.error && cached.data ? cached.data : null;
    if (!inspectData || typeof inspectData.is_blacklisted !== "boolean") {
      try {
        const qs = new URLSearchParams({
          path: targetPath,
          scan_id: state.scan.scan_id,
          max_depth: "1",
        });
        inspectData = await apiFetch(`/api/inspect?${qs.toString()}`);
        state.inspectCache.set(cacheKey, { loading: false, data: inspectData });
      } catch (err) {
        showToast(`无法验证目录溯源: ${err.message}`, "danger");
        return;
      }
    }
    if (!estimatedBytes) estimatedBytes = inspectData.physical_bytes || 0;
    if (!lastModifiedTs) lastModifiedTs = inspectData.last_modified_ts || 0;

    if (inspectData.is_blacklisted || inspectData.running_conflict) {
      const reason = inspectData.is_blacklisted
        ? "该目录受系统或数据保护，禁止加入清理"
        : `该目录关联进程正在运行 (${inspectData.running_process || "运行中"})，禁止加入清理`;
      showToast(reason, "danger");
      return;
    }

    const existingRule = (state.scan.candidates || []).find((c) => c.path === targetPath);
    if (existingRule) {
      const key = `rule:${existingRule.id}`;
      if (!isCandidateLocked(existingRule)) {
        state.selectedCleanupKeys.add(key);
      }
      renderCleanup();
      showToast(`已在候选列表中选中：${targetPath}`, "safe");
      switchTab("cleanup");
      return;
    }

    const existingAi = (state.aiCleanupPlan?.items || []).find((c) => c.path === targetPath);
    if (existingAi) {
      const key = `ai:${existingAi.id}`;
      if (!isCandidateLocked(existingAi)) {
        state.selectedCleanupKeys.add(key);
      }
      renderCleanup();
      showToast(`已在 AI 建议中选中：${targetPath}`, "safe");
      switchTab("cleanup");
      return;
    }

    const safetyFlags = {
      git_dirty: Boolean(inspectData.git_dirty),
      advisory_only: Boolean(inspectData.advisory_only),
      running_conflict: Boolean(inspectData.running_conflict),
      running_process: inspectData.running_process || null,
    };
    const isAdvisory = safetyFlags.advisory_only;
    const shellSafePath = /^[A-Za-z0-9/._:+-]+$/.test(targetPath)
      ? targetPath
      : `'${targetPath.replace(/'/g, "'\\''")}'`;

    const existingManual = state.manualCleanupItems.find((m) => m.path === targetPath);
    if (!existingManual) {
      const leaf = targetPath.split("/").filter(Boolean).pop() || targetPath;
      const item = {
        uiKey: `manual:${targetPath}`,
        kind: "manual",
        id: `manual:${targetPath}`,
        path: targetPath,
        title: `手动加入 (${leaf})`,
        category: "manual",
        tier: isAdvisory ? "Tier3Protected" : "Tier2Review",
        action: isAdvisory
          ? { AdvisoryOnly: { suggested_command: `sudo rm -rf ${shellSafePath}` } }
          : "Trash",
        estimated_bytes: Number(estimatedBytes) || 0,
        last_modified_ts: Number(lastModifiedTs) || 0,
        reason: isAdvisory
          ? "当前用户无写权限，仅提供终端只读命令建议。"
          : "从总览下钻手动加入清理计划（默认移入系统废纸篓，执行前再次校验安全边界与 git 状态）。",
        safety: safetyFlags,
        source: "Manual",
      };
      state.manualCleanupItems.push(item);
      if (!isCandidateLocked(item)) {
        state.selectedCleanupKeys.add(item.uiKey);
      }
    } else {
      existingManual.safety = safetyFlags;
      existingManual.tier = isAdvisory ? "Tier3Protected" : "Tier2Review";
      if (isAdvisory) {
        existingManual.action = {
          AdvisoryOnly: { suggested_command: `sudo rm -rf ${shellSafePath}` },
        };
        state.selectedCleanupKeys.delete(existingManual.uiKey);
      } else if (!isCandidateLocked(existingManual)) {
        state.selectedCleanupKeys.add(existingManual.uiKey);
      }
    }

    renderCleanup();
    if (isAdvisory) {
      showToast(`该目录无写权限，已以只读建议 (Tier 3) 加入：${targetPath}`, "warn");
    } else {
      showToast(`已加入清理队列：${targetPath}`, "safe");
    }
    switchTab("cleanup");
  }

  async function runScan(customPaths = null) {
    setBusy("正在启动本地并行扫描…");
    el("btn-rescan").disabled = true;
    try {
      const payload = {};
      if (Array.isArray(customPaths) && customPaths.length > 0) {
        payload.paths = customPaths;
      }
      const report = await apiFetch("/api/scan", {
        method: "POST",
        body: JSON.stringify(payload),
      });
      applyScanReport(report);
      showToast(
        `扫描完成 (${report.elapsed_ms} ms)：发现 ${report.candidates.length} 个清理候选项`,
        "safe",
      );
    } catch (err) {
      showToast(`扫描失败：${err.message}`, "danger");
    } finally {
      el("btn-rescan").disabled = false;
      clearBusy();
    }
  }

  function applyScanReport(report) {
    const prevScanId = state.scan?.scan_id;
    state.scan = report;
    if (!report || report.scan_id !== prevScanId) {
      state.expandedTopDirPath = null;
      state.inspectCache.clear();
      state.inspectBreadcrumbs.clear();
      state.manualCleanupItems = [];
      state.selectedCleanupKeys.clear();
      state.aiCleanupPlan = null;
      state.aiCleanupDiagnosis = null;
    }
    renderOverview();
    renderCleanup();
  }

  async function loadLatestScan() {
    try {
      const report = await apiFetch("/api/scan/latest");
      if (report) {
        applyScanReport(report);
      } else {
        state.scan = null;
        renderOverview();
        renderCleanup();
      }
    } catch (err) {
      showToast(`读取最近扫描失败：${err.message}`, "danger");
    }
  }

  // ===========================================================================
  // Cleanup View
  // ===========================================================================

  function describeCleanupAction(action) {
    if (typeof action === "string") {
      if (action === "Remove") return { label: "直接清理", advisoryCmd: null };
      if (action === "Trash") return { label: "移入废纸篓", advisoryCmd: null };
      if (action === "Truncate") return { label: "截断大日志", advisoryCmd: null };
      return { label: action, advisoryCmd: null };
    }
    if (action && typeof action === "object") {
      if (action.AdvisoryOnly) {
        return {
          label: "只读建议 (AdvisoryOnly)",
          advisoryCmd: action.AdvisoryOnly.suggested_command || "",
        };
      }
      if (action.DockerPrune) {
        return {
          label: `Docker Prune (${action.DockerPrune.scope || "All"})`,
          advisoryCmd: null,
        };
      }
      if (action.CliCommand) {
        const c = action.CliCommand;
        return {
          label: `CLI: ${c.program} ${(c.args || []).join(" ")}`,
          advisoryCmd: null,
        };
      }
      if (action.SurgicalIntelBrew) {
        return {
          label: "精准清理 Intel Homebrew Cellar",
          advisoryCmd: null,
        };
      }
    }
    return { label: "清理", advisoryCmd: null };
  }

  function isCandidateLocked(cand) {
    return (
      cand.tier === "Tier3Protected" ||
      Boolean(cand.safety?.running_conflict) ||
      Boolean(cand.safety?.advisory_only) ||
      Boolean(cand.action && typeof cand.action === "object" && cand.action.AdvisoryOnly)
    );
  }

  function getUnifiedCleanupItems() {
    const items = [];
    const seenPaths = new Set();

    const ruleCands = state.scan?.candidates || [];
    for (const c of ruleCands) {
      seenPaths.add(c.path);
      items.push({
        ...c,
        uiKey: `rule:${c.id}`,
        kind: "rule",
      });
    }

    const aiCands = state.aiCleanupPlan?.items || [];
    for (const c of aiCands) {
      if (seenPaths.has(c.path)) continue;
      seenPaths.add(c.path);
      items.push({
        ...c,
        uiKey: `ai:${c.id}`,
        kind: "ai",
      });
    }

    for (const m of state.manualCleanupItems) {
      if (seenPaths.has(m.path)) continue;
      seenPaths.add(m.path);
      items.push(m);
    }

    return items;
  }

  function renderCleanup() {
    const allItems = getUnifiedCleanupItems();
    const tier1 = allItems.filter((c) => !isCandidateLocked(c) && c.tier === "Tier1Safe");
    const tier2 = allItems.filter((c) => !isCandidateLocked(c) && c.tier === "Tier2Review");
    const tier3 = allItems.filter((c) => isCandidateLocked(c));

    const actionableCount = tier1.length + tier2.length;
    const navBadge = el("nav-cleanup-badge");
    if (actionableCount > 0) {
      navBadge.textContent = String(actionableCount);
      navBadge.classList.remove("hidden");
    } else {
      navBadge.classList.add("hidden");
    }

    // Blindspot reminder inside Cleanup
    const blindspots = state.scan?.blindspots || [];
    const bsNote = el("cleanup-blindspot-note");
    if (blindspots.length > 0) {
      bsNote.classList.remove("hidden");
      bsNote.innerHTML = `⚠ 检测到 <strong>${blindspots.length}</strong> 个权限盲区（如 <code>${escapeHtml(blindspots[0].path)}</code>），可在「总览」页查看完全磁盘访问权限指引。`;
    } else {
      bsNote.classList.add("hidden");
    }

    // AI summary banner
    const aiBanner = el("cleanup-ai-summary");
    if (state.aiCleanupPlan) {
      aiBanner.classList.remove("hidden");
      aiBanner.innerHTML = `✦ AI 语义诊断已生成 <strong>${state.aiCleanupPlan.items.length}</strong> 条清理建议（Plan ID: <code>${escapeHtml(state.aiCleanupPlan.plan_id)}</code>），已并入下方分层列表。`;
    } else {
      aiBanner.classList.add("hidden");
    }

    const isEmpty = allItems.length === 0;
    el("cleanup-empty").classList.toggle("hidden", !isEmpty);
    el("cleanup-groups").classList.toggle("hidden", isEmpty);

    const sumBytes = (list) => list.reduce((acc, c) => acc + (Number(c.estimated_bytes) || 0), 0);

    el("tier1-meta").textContent = `${tier1.length} 项 · 预估 ${formatBytes(sumBytes(tier1))}`;
    el("tier2-meta").textContent = `${tier2.length} 项 · 预估 ${formatBytes(sumBytes(tier2))}`;
    el("tier3-meta").textContent = `${tier3.length} 项 · 预估 ${formatBytes(sumBytes(tier3))}`;

    el("apfs-caveat-banner").classList.toggle(
      "hidden",
      !tier1.some((c) => c.safety?.apfs_clone_caveat),
    );

    renderCandidateList(el("tier1-list"), tier1, false);
    renderCandidateList(el("tier2-list"), tier2, false);
    renderCandidateList(el("tier3-list"), tier3, true);

    updateCleanupSelectionSummary(allItems);
  }

  function renderCandidateList(container, list, lockedTier) {
    if (list.length === 0) {
      container.innerHTML = `<div class="muted empty-mini">本梯队暂无项目</div>`;
      return;
    }

    container.innerHTML = list
      .map((c, idx) => {
        const locked = lockedTier || isCandidateLocked(c);
        const checked = !locked && state.selectedCleanupKeys.has(c.uiKey);
        const actionInfo = describeCleanupAction(c.action);
        const badges = [];

        if (c.source === "Ai") {
          badges.push(`<span class="badge badge-ai">AI</span>`);
        } else if (c.source === "Manual") {
          badges.push(`<span class="badge badge-manual">手动加入</span>`);
        } else {
          badges.push(`<span class="badge badge-rule">规则</span>`);
        }

        if (c.safety?.git_dirty) {
          badges.push(`<span class="badge badge-danger">⚠ git dirty</span>`);
        }
        if (c.safety?.apfs_clone_caveat) {
          badges.push(`<span class="badge badge-warn">APFS 克隆</span>`);
        }
        if (c.safety?.recent_active) {
          badges.push(`<span class="badge badge-warn">近7天活跃</span>`);
        }
        if (c.safety?.sparse_file) {
          badges.push(`<span class="badge badge-neutral">稀疏文件</span>`);
        }
        if (c.safety?.running_conflict) {
          badges.push(
            `<span class="badge badge-danger">🔒 ${escapeHtml(c.safety.running_process || "进程正在运行")}</span>`,
          );
        }

        const advisoryHtml = actionInfo.advisoryCmd
          ? `
            <div class="advisory-cmd-box">
              <code>${escapeHtml(actionInfo.advisoryCmd)}</code>
              <button type="button" class="btn btn-ghost btn-xs" data-copy-idx="${idx}">复制命令</button>
            </div>
          `
          : "";

        return `
          <div class="candidate-row ${checked ? "is-selected" : ""} ${locked ? "is-disabled" : ""}">
            <div class="candidate-left">
              <input
                type="checkbox"
                data-clean-idx="${idx}"
                ${checked ? "checked" : ""}
                ${locked ? "disabled" : ""}
                aria-label="${escapeHtml(c.title || c.path)}"
              />
              <div class="candidate-body">
                <div class="candidate-title-line">
                  <strong>${escapeHtml(c.title || c.path)}</strong>
                  ${badges.join("")}
                  <span class="badge badge-neutral">${escapeHtml(actionInfo.label)}</span>
                </div>
                <div class="candidate-path">${escapeHtml(c.path)}</div>
                <div class="candidate-reason">${escapeHtml(c.reason)}</div>
                ${advisoryHtml}
              </div>
            </div>
            <div class="candidate-right">
              <div class="size-strong">${escapeHtml(formatBytes(c.estimated_bytes))}</div>
              <div class="muted">${escapeHtml(formatTs(c.last_modified_ts))}</div>
            </div>
          </div>
        `;
      })
      .join("");

    container._renderedItems = list;
  }

  function updateCleanupSelectionSummary(allItems = getUnifiedCleanupItems()) {
    const selected = allItems.filter(
      (c) => !isCandidateLocked(c) && state.selectedCleanupKeys.has(c.uiKey),
    );
    const totalEst = selected.reduce((acc, c) => acc + (Number(c.estimated_bytes) || 0), 0);
    const hasDirty = selected.some((c) => Boolean(c.safety?.git_dirty));

    el("opt-allow-dirty-wrap").classList.toggle("hidden", !hasDirty);
    if (!hasDirty) {
      el("opt-allow-dirty").checked = false;
    }

    el("cleanup-selection-summary").textContent =
      `已选 ${selected.length} 项 · 预估 ${formatBytes(totalEst)}`;
    el("btn-clean-preview").disabled = selected.length === 0;
    const allowDirtyOk = !hasDirty || el("opt-allow-dirty").checked;
    el("btn-clean-execute").disabled = selected.length === 0 || !allowDirtyOk;
    el("btn-clean-execute").textContent = `执行已选 (${selected.length} 项)`;
  }

  function selectAllTier1Safe() {
    const allItems = getUnifiedCleanupItems();
    let added = 0;
    for (const c of allItems) {
      if (
        c.tier === "Tier1Safe" &&
        !isCandidateLocked(c) &&
        !c.safety?.git_dirty
      ) {
        state.selectedCleanupKeys.add(c.uiKey);
        added += 1;
      }
    }
    renderCleanup();
    if (added > 0) {
      showToast(`已勾选 ${added} 个 Tier 1 安全可重建项`, "safe");
    } else {
      showToast("当前扫描中没有可选的 Tier 1 安全项", "warn");
    }
  }

  async function runCleanupAiDiagnosis() {
    if (!state.scan) {
      openModal({
        title: "需要先运行一次磁盘扫描",
        bodyHtml: `<p>AI 语义诊断需要基于最新的本地扫描快照（绝不读取文件内容）。是否立即运行只读扫描并在完成后自动启动诊断？</p>`,
        confirmLabel: "扫描并诊断",
        confirmVariant: "btn-ai",
        onConfirm: async () => {
          closeModal();
          await runScan(parseCustomScanPaths());
          if (state.scan) await runCleanupAiDiagnosis();
        },
      });
      return;
    }
    setBusy("正在执行 AI 语义诊断…");
    el("btn-cleanup-ai").disabled = true;
    try {
      const resp = await apiFetch("/api/analyze", {
        method: "POST",
        body: JSON.stringify({
          scan_id: state.scan.scan_id,
          scope: "clean",
        }),
      });
      state.aiCleanupPlan = resp.cleanup_plan || null;
      state.aiCleanupDiagnosis = resp.diagnosis || null;
      renderCleanup();
      const count = resp.summary?.cleanup_materialized_count || 0;
      showToast(`AI 语义诊断完成：新增 ${count} 条清理建议`, "safe");
    } catch (err) {
      showToast(`AI 诊断失败：${err.message}`, "danger");
    } finally {
      el("btn-cleanup-ai").disabled = false;
      clearBusy();
    }
  }

  const CLEANUP_OK_STATUSES = new Set([
    "removed",
    "trashed",
    "truncated",
    "intel_brew_cleaned",
    "command_executed",
    "docker_pruned",
  ]);
  const CLEANUP_NEUTRAL_STATUSES = new Set([
    "already_clean",
    "skipped_not_found",
    "dry_run",
  ]);

  function isCleanupDoneStatus(status) {
    return (
      CLEANUP_OK_STATUSES.has(status) ||
      status === "already_clean" ||
      status === "skipped_not_found"
    );
  }

  function cleanupOutcomeBadgeClass(status) {
    if (CLEANUP_OK_STATUSES.has(status)) return "badge-safe";
    if (CLEANUP_NEUTRAL_STATUSES.has(status)) return "badge-neutral";
    if (
      status &&
      (status.startsWith("refused_") || status === "failed" || status === "not_found")
    ) {
      return "badge-danger";
    }
    return "badge-warn";
  }

  async function runCleanupAction(dryRun) {
    if (!state.scan) {
      showToast("请先运行磁盘扫描", "warn");
      return;
    }
    const allItems = getUnifiedCleanupItems();
    const selected = allItems.filter(
      (c) => !isCandidateLocked(c) && state.selectedCleanupKeys.has(c.uiKey),
    );
    if (selected.length === 0) return;

    const hasDirty = selected.some((c) => Boolean(c.safety?.git_dirty));
    const allowDirty = el("opt-allow-dirty").checked;
    if (hasDirty && !allowDirty && !dryRun) {
      showToast("选中的项目包含 git dirty 工作区，请先勾选危险确认框", "warn");
      return;
    }

    const permanentTier2 = el("opt-permanent-tier2").checked;
    const thinSnapshots = el("opt-thin-snapshots").checked;

    const aiItems = selected.filter((c) => c.kind === "ai");
    const ruleItems = selected.filter((c) => c.kind === "rule");
    const manualItems = selected.filter((c) => c.kind === "manual");

    const batches = [];
    if (ruleItems.length > 0 || manualItems.length > 0) {
      batches.push({
        scan_id: state.scan.scan_id,
        item_ids: ruleItems.map((c) => c.id),
        paths: manualItems.map((c) => c.path),
        allow_dirty: allowDirty,
        permanent_tier2: permanentTier2,
        thin_snapshots: thinSnapshots,
      });
    }
    if (aiItems.length > 0 && state.aiCleanupPlan) {
      batches.push({
        plan_id: state.aiCleanupPlan.plan_id,
        item_ids: aiItems.map((c) => c.id),
        allow_dirty: allowDirty,
        permanent_tier2: permanentTier2,
        thin_snapshots: thinSnapshots,
      });
    }

    const endpoint = dryRun ? "/api/clean/preview" : "/api/clean/execute";
    setBusy(dryRun ? "正在生成清理预览 Plan…" : "正在执行清理计划…");
    el("btn-clean-preview").disabled = true;
    el("btn-clean-execute").disabled = true;

    try {
      const results = [];
      for (const payload of batches) {
        const res = await apiFetch(endpoint, {
          method: "POST",
          body: JSON.stringify(payload),
        });
        results.push(res);
      }

      const combinedOutcomes = results.flatMap((r) => r.outcomes || []);
      const freeBefore = results[0]?.free_before_bytes || 0;
      const freeAfter = results[results.length - 1]?.free_after_bytes || freeBefore;
      const netReclaimed = results.reduce(
        (acc, r) => acc + (Number(r.net_reclaimed_bytes) || 0),
        0,
      );
      const tmMsg = results.map((r) => r.snapshots_thinned).filter(Boolean).join("；") || null;
      const runIds = results.map((r) => r.run_id).filter(Boolean);

      if (dryRun) {
        const totalEst = combinedOutcomes.reduce(
          (acc, o) => acc + (Number(o.reclaimed_estimate) || 0),
          0,
        );
        const rowsHtml = combinedOutcomes
          .map((o) => {
            const errPart = o.error ? ` <span class="muted">(${escapeHtml(o.error)})</span>` : "";
            return `
              <div class="outcome-row">
                <div class="mono" style="word-break:break-all">
                  <span class="badge badge-neutral">${escapeHtml(o.status)}</span>
                  ${escapeHtml(o.path || o.item_id)}${errPart}
                </div>
                <strong class="num">${escapeHtml(formatBytes(o.reclaimed_estimate))}</strong>
              </div>
            `;
          })
          .join("");

        const dirtyNotice =
          hasDirty && !allowDirty
            ? `<div class="inline-alert alert-danger">包含 <strong>git dirty</strong> 未提交工作区；请先关闭此弹窗并勾选底部危险确认框后再执行。</div>`
            : "";

        openModal({
          title: `清理计划预览 (Dry-Run · ${combinedOutcomes.length} 项)`,
          bodyHtml: `
            <div class="inline-alert alert-info">
              预计释放上限：<strong>${escapeHtml(formatBytes(totalEst))}</strong>
              · Tier 2 处理方式：<strong>${permanentTier2 ? "永久删除" : "优先移入废纸篓"}</strong>
              · Time Machine 薄化：<strong>${thinSnapshots ? "开启" : "关闭"}</strong>
            </div>
            ${dirtyNotice}
            <div class="outcomes-list">${rowsHtml}</div>
          `,
          confirmLabel: hasDirty && !allowDirty ? null : "确认并执行清理",
          confirmVariant: "btn-danger",
          onConfirm:
            hasDirty && !allowDirty
              ? null
              : async () => {
                  closeModal();
                  await runCleanupAction(false);
                },
        });
      } else {
        const succeededIds = new Set();
        const succeededPaths = new Set();
        for (const o of combinedOutcomes) {
          if (isCleanupDoneStatus(o.status)) {
            if (o.item_id) succeededIds.add(o.item_id);
            if (o.path) succeededPaths.add(o.path);
          }
        }
        for (const item of selected) {
          if (succeededIds.has(item.id) || succeededPaths.has(item.path)) {
            state.selectedCleanupKeys.delete(item.uiKey);
          }
        }
        state.manualCleanupItems = state.manualCleanupItems.filter(
          (m) => !succeededPaths.has(m.path),
        );
        renderCleanup();
        renderCleanupResultCard({
          runIds,
          freeBefore,
          freeAfter,
          netReclaimed,
          tmMsg,
          outcomes: combinedOutcomes,
        });
        showToast(`清理完成：净空间变化 ${formatSignedBytes(netReclaimed)}`, "safe");
      }
    } catch (err) {
      showToast(`清理${dryRun ? "预览" : "执行"}失败：${err.message}`, "danger");
    } finally {
      clearBusy();
      updateCleanupSelectionSummary();
    }
  }

  function renderCleanupResultCard({ runIds, freeBefore, freeAfter, netReclaimed, tmMsg, outcomes }) {
    const card = el("cleanup-result-card");
    card.classList.remove("hidden");
    const tmHtml = tmMsg
      ? `<div class="inline-alert alert-neutral" style="margin-top:8px"><strong>Time Machine 快照：</strong>${escapeHtml(tmMsg)}</div>`
      : "";
    const outcomesHtml = outcomes
      .map((o) => {
        const badgeCls = cleanupOutcomeBadgeClass(o.status);
        return `
          <div class="outcome-row">
            <div class="mono" style="word-break:break-all">
              <span class="badge ${badgeCls}">${escapeHtml(o.status)}</span>
              ${escapeHtml(o.path || o.item_id)}
              ${o.error ? `<span class="muted">(${escapeHtml(o.error)})</span>` : ""}
            </div>
            <span class="num">${escapeHtml(formatBytes(o.reclaimed_estimate))}</span>
          </div>
        `;
      })
      .join("");

    card.innerHTML = `
      <div class="card-header">
        <div>
          <h3>清理执行结果 · Run ID: <code>${escapeHtml(runIds.join(", "))}</code></h3>
          <p class="muted">以下为操作系统 <code>statvfs</code> 实测前后可用空间对比</p>
        </div>
        <button type="button" id="btn-result-rescan" class="btn btn-secondary btn-sm">立即重新扫描盘情</button>
      </div>
      <div class="inline-alert alert-safe">
        执行前可用：<strong>${escapeHtml(formatBytes(freeBefore))}</strong>
        → 执行后可用：<strong>${escapeHtml(formatBytes(freeAfter))}</strong>
        · <strong>真实净释放：${escapeHtml(formatSignedBytes(netReclaimed))}</strong>
      </div>
      ${tmHtml}
      <div class="outcomes-list">${outcomesHtml}</div>
    `;
    el("btn-result-rescan").addEventListener("click", () => {
      runScan(parseCustomScanPaths());
    });
  }

  // ===========================================================================
  // Organize View (WeChat & Scattered)
  // ===========================================================================

  function getOrganizeTargetRootInput() {
    const val = (el("org-target-root").value || "").trim();
    return val || state.config?.organize_target_root || "~/Documents";
  }

  function getOrganizeExtraWechatDirs() {
    return (el("org-extra-wechat").value || "")
      .split(/[\n,]/)
      .map((s) => s.trim())
      .filter(Boolean);
  }

  function isBuiltinScatteredSource(rawPath) {
    const norm = String(rawPath || "").trim().replace(/\/+$/, "");
    if (!norm) return false;
    if (norm === "~/Downloads" || norm === "~/Desktop" || norm === "~/Documents") {
      return true;
    }
    const home = String(state.config?.home || "").trim().replace(/\/+$/, "");
    if (home) {
      return (
        norm === `${home}/Downloads` ||
        norm === `${home}/Desktop` ||
        norm === `${home}/Documents`
      );
    }
    return false;
  }

  function getCheckedScatteredSources() {
    const out = [];
    const seen = new Set();
    const pushUnique = (p) => {
      if (p && !seen.has(p)) {
        seen.add(p);
        out.push(p);
      }
    };

    if (el("org-src-downloads").checked) pushUnique("~/Downloads");
    if (el("org-src-desktop").checked) pushUnique("~/Desktop");
    if (el("org-src-documents").checked) pushUnique("~/Documents");

    for (const src of state.config?.organize_sources || []) {
      const cleaned = String(src || "").trim().replace(/\/+$/, "");
      if (cleaned && !isBuiltinScatteredSource(cleaned)) {
        pushUnique(cleaned);
      }
    }
    return out;
  }

  function isOrganizeSourceEnabled(source) {
    if (source === "WeChat") return el("org-src-wechat").checked;
    if (source === "Downloads") return el("org-src-downloads").checked;
    if (source === "Desktop") return el("org-src-desktop").checked;
    if (source === "DocumentsRoot") return el("org-src-documents").checked;
    return true;
  }

  function filterScanItemsBySourceToggles(items) {
    return (items || []).filter((item) => isOrganizeSourceEnabled(item.source));
  }

  function stripTargetPrefix(destDir, targetRoot) {
    const normRoot = String(targetRoot || "").replace(/\/+$/, "");
    const normDest = String(destDir || "").replace(/\/+$/, "");
    if (!normRoot) return normDest;
    if (normDest === normRoot) return ".";
    if (normDest.startsWith(`${normRoot}/`)) {
      return normDest.slice(normRoot.length + 1);
    }
    return normDest;
  }

  function orgActionLabel(action) {
    if (action === "CopyVerify" || action === "copy_verify") return "复制 + SHA-256 校验";
    if (action === "Move" || action === "move") return "原子移动";
    if (action === "Copy" || action === "copy") return "复制";
    if (action && typeof action === "object" && action.TrashDuplicate) {
      return "冗余副本移入废纸篓";
    }
    if (action === "trash_duplicate") return "冗余副本移入废纸篓";
    return String(action || "Move");
  }

  function orgActionToSpecStr(action) {
    if (action === "CopyVerify") return "copy_verify";
    if (action === "Move") return "move";
    if (action === "Copy") return "copy";
    if (action && typeof action === "object" && action.TrashDuplicate) return "trash_duplicate";
    return String(action || "move").toLowerCase();
  }

  function orgSourceLabel(src) {
    switch (src) {
      case "WeChat":
        return "微信";
      case "Downloads":
        return "Downloads";
      case "Desktop":
        return "Desktop";
      case "DocumentsRoot":
        return "Documents";
      default:
        return "自定义";
    }
  }

  function orgKindLabel(kind) {
    switch (kind) {
      case "MacPackageBundle":
        return "macOS 包";
      case "AtomicFolder":
        return "原子文件夹";
      default:
        return "文件";
    }
  }

  function buildOrgRowsFromAiPlan(plan, scanRes) {
    const itemsById = new Map((scanRes?.items || []).map((i) => [i.id, i]));
    const proposals = plan?.proposals || [];
    const primaryRows = [];
    const dupByDep = new Map();

    for (const p of proposals) {
      if (p.action && typeof p.action === "object" && p.action.TrashDuplicate) {
        const dep = p.action.TrashDuplicate.depends_on_item_id;
        if (!dupByDep.has(dep)) dupByDep.set(dep, []);
        dupByDep.get(dep).push(p);
      } else {
        const item = itemsById.get(p.item_id);
        const relDest = stripTargetPrefix(p.dest_dir, plan.target_root);
        const isWechat = item?.source === "WeChat" || p.action === "CopyVerify";
        const source = item?.source || (isWechat ? "WeChat" : "Custom");
        if (!isOrganizeSourceEnabled(source)) continue;
        const actionStr = isWechat ? "copy_verify" : orgActionToSpecStr(p.action);
        primaryRows.push({
          rowType: "ai_primary",
          id: p.id,
          itemId: p.item_id,
          sourcePath: p.source_path,
          name: item?.name || p.source_path.split("/").pop() || p.item_id,
          source,
          kind: item?.kind || "RegularFile",
          sizeBytes: item?.size_bytes || 0,
          isWechat,
          destDir: relDest,
          originalDestDir: relDest,
          destName: p.dest_path ? p.dest_path.split("/").pop() : "",
          actionStr,
          originalActionStr: actionStr,
          createsNewDir: Boolean(p.creates_new_dir),
          reason: p.reason || "",
          confidence: p.confidence ?? 1.0,
          checked: true,
          dependents: [],
        });
      }
    }

    for (const row of primaryRows) {
      const deps = dupByDep.get(row.itemId) || [];
      row.dependents = deps
        .filter((d) => {
          const dupItem = itemsById.get(d.item_id);
          return isOrganizeSourceEnabled(dupItem?.source || "Custom");
        })
        .map((d) => {
          const dupItem = itemsById.get(d.item_id);
          return {
            id: d.id,
            itemId: d.item_id,
            sourcePath: d.source_path,
            dependsOnItemId: row.itemId,
            sizeBytes: dupItem?.size_bytes || 0,
            reason: d.reason || "",
            checked: true,
          };
        });
      dupByDep.delete(row.itemId);
    }

    // In case any standalone TrashDuplicate remains
    for (const [dep, deps] of dupByDep.entries()) {
      for (const d of deps) {
        const dupItem = itemsById.get(d.item_id);
        const dupSource = dupItem?.source || "Custom";
        if (!isOrganizeSourceEnabled(dupSource)) continue;
        primaryRows.push({
          rowType: "ai_dup_orphan",
          id: d.id,
          itemId: d.item_id,
          sourcePath: d.source_path,
          name: dupItem?.name || d.source_path.split("/").pop(),
          source: dupSource,
          kind: dupItem?.kind || "RegularFile",
          sizeBytes: dupItem?.size_bytes || 0,
          isWechat: false,
          destDir: stripTargetPrefix(d.dest_dir, plan.target_root),
          originalDestDir: stripTargetPrefix(d.dest_dir, plan.target_root),
          destName: "",
          actionStr: "trash_duplicate",
          dependsOnItemId: dep,
          createsNewDir: false,
          reason: d.reason || "",
          confidence: 1.0,
          checked: false,
          dependents: [],
        });
      }
    }

    return primaryRows;
  }

  function buildOrgRowsFromScan(scanRes) {
    const filtered = filterScanItemsBySourceToggles(scanRes?.items || []);
    return filtered.map((item) => {
      const isWechat = item.source === "WeChat";
      return {
        rowType: "manual_item",
        id: item.id,
        itemId: item.id,
        sourcePath: item.path,
        name: item.name,
        source: item.source,
        kind: item.kind,
        sizeBytes: item.size_bytes || 0,
        isWechat,
        destDir: "",
        originalDestDir: "",
        destName: item.name,
        actionStr: isWechat ? "copy_verify" : "move",
        createsNewDir: false,
        reason: item.summary_hint
          ? `手动归档 · ${item.summary_hint}`
          : item.duplicate_group
            ? `手动归档 · 重复组 ${item.duplicate_group}`
            : "手动指定目标子目录归档",
        confidence: 1.0,
        checked: false,
        dependents: [],
      };
    });
  }

  function renderOrganize() {
    const scanRes = state.orgScan;
    const summaryCard = el("org-summary-card");
    const skeletonDatalist = el("target-skeleton-datalist");

    if (scanRes) {
      summaryCard.classList.remove("hidden");
      const items = filterScanItemsBySourceToggles(scanRes.items || []);
      const wechatCount = items.filter((i) => i.source === "WeChat").length;
      const wechatBytes = items
        .filter((i) => i.source === "WeChat")
        .reduce((a, b) => a + (b.size_bytes || 0), 0);
      const otherCount = items.length - wechatCount;
      el("org-summary-text").textContent =
        `共发现 ${items.length} 个可整理单元（微信 ${wechatCount} 个 / ${formatBytes(wechatBytes)}，散落源 ${otherCount} 个）`;

      const itemsById = new Map((scanRes.items || []).map((i) => [i.id, i]));
      const filteredDupEntries = Object.entries(scanRes.duplicate_groups || {})
        .map(([gid, ids]) => {
          const activeMembers = ids
            .map((id) => itemsById.get(id))
            .filter((it) => it && isOrganizeSourceEnabled(it.source));
          return [gid, activeMembers];
        })
        .filter(([, members]) => members.length >= 2);

      const filteredDupReclaimable = filteredDupEntries.reduce((acc, [, members]) => {
        const unitBytes = Number(members[0]?.size_bytes) || 0;
        return acc + Math.max(0, members.length - 1) * unitBytes;
      }, 0);

      const dupBadge = el("org-dup-badge");
      const dupDetails = el("org-dup-details");
      if (filteredDupEntries.length > 0) {
        dupBadge.textContent = `发现 ${filteredDupEntries.length} 组重复文件 · 可省 ${formatBytes(filteredDupReclaimable)}`;
        dupBadge.classList.remove("hidden");
        dupDetails.classList.remove("hidden");
        el("org-dup-summary").textContent =
          `查看 ${filteredDupEntries.length} 组精确 SHA-256 重复文件（可省 ${formatBytes(filteredDupReclaimable)}）`;

        el("org-dup-groups-list").innerHTML = filteredDupEntries
          .map(([gid, members]) => {
            const membersHtml = members
              .map(
                (it) =>
                  `<li><span class="badge badge-neutral">${escapeHtml(orgSourceLabel(it.source))}</span> <code>${escapeHtml(it.path)}</code> (${escapeHtml(formatBytes(it.size_bytes))})</li>`,
              )
              .join("");
            return `
              <div class="dup-group-card">
                <strong>重复组 ${escapeHtml(gid)}</strong>
                <ul class="mono-list">${membersHtml}</ul>
              </div>
            `;
          })
          .join("");
      } else {
        dupBadge.classList.add("hidden");
        dupDetails.classList.add("hidden");
      }

      const bs = scanRes.blindspots || [];
      const bsBox = el("org-blindspots");
      if (bs.length > 0) {
        bsBox.classList.remove("hidden");
        bsBox.innerHTML = bs
          .map(
            (b) =>
              `<div>⚠ <strong>${escapeHtml(b.kind)}</strong>: <code>${escapeHtml(b.path)}</code> — ${escapeHtml(b.guidance || b.error)}</div>`,
          )
          .join("");
      } else {
        bsBox.classList.add("hidden");
      }

      const skel = scanRes.target_skeleton || [];
      const skelWrap = el("org-skeleton-wrap");
      if (skel.length > 0) {
        skelWrap.classList.remove("hidden");
        el("org-skeleton-tags").innerHTML = skel
          .slice(0, 30)
          .map((s) => `<span class="badge badge-neutral">${escapeHtml(s)}</span>`)
          .join("");
        skeletonDatalist.innerHTML = skel
          .map((s) => `<option value="${escapeHtml(s)}"></option>`)
          .join("");
      } else {
        skelWrap.classList.add("hidden");
        skeletonDatalist.innerHTML = "";
      }
    } else {
      summaryCard.classList.add("hidden");
      skeletonDatalist.innerHTML = "";
    }

    const rows = state.orgRows;
    const emptyEl = el("org-empty");
    const tableWrap = el("org-table-wrap");
    const tbody = el("org-proposals-tbody");

    if (state.orgMode === "ai" && state.orgPlan) {
      el("org-table-title").textContent = `AI 归档建议 (${rows.length} 项)`;
      el("org-table-subtitle").textContent =
        `Plan ID: ${state.orgPlan.plan_id} · 目标根 ${getOrganizeTargetRootInput()} · 修改目标目录可直接编辑右侧输入框`;
    } else if (state.orgMode === "scan") {
      el("org-table-title").textContent = `已发现待整理文件 (${rows.length} 项)`;
      el("org-table-subtitle").textContent =
        "你可以点击「AI 智能归类建议」自动匹配目录，或直接勾选并填写目标子目录手动归档。";
    } else {
      el("org-table-title").textContent = "归档建议清单";
    }

    if (rows.length === 0) {
      emptyEl.classList.remove("hidden");
      tableWrap.classList.add("hidden");
      tbody.innerHTML = "";
      updateOrganizeSelectionSummary();
      return;
    }

    emptyEl.classList.add("hidden");
    tableWrap.classList.remove("hidden");

    const htmlParts = [];
    rows.forEach((row, idx) => {
      const srcBadge = row.isWechat
        ? `<span class="badge badge-safe">微信 · 复制校验 🔒</span>`
        : `<span class="badge badge-rule">${escapeHtml(orgSourceLabel(row.source))}</span>`;
      const kindBadge =
        row.kind !== "RegularFile"
          ? `<span class="badge badge-neutral">${escapeHtml(orgKindLabel(row.kind))}</span>`
          : "";
      const newDirBadge = row.createsNewDir
        ? `<span class="badge badge-warn">新建目录</span>`
        : "";

      const actionControl = row.isWechat
        ? `<span class="badge badge-safe">${escapeHtml(orgActionLabel("CopyVerify"))}</span>`
        : row.rowType === "ai_dup_orphan"
          ? `<span class="badge badge-warn">冗余副本移入废纸篓</span>`
          : `
            <select class="input input-sm" data-org-action-idx="${idx}" aria-label="归档方式">
              <option value="move" ${row.actionStr === "move" ? "selected" : ""}>原子移动 (Move)</option>
              <option value="copy_verify" ${row.actionStr === "copy_verify" ? "selected" : ""}>复制+校验 (CopyVerify)</option>
              <option value="copy" ${row.actionStr === "copy" ? "selected" : ""}>复制 (Copy)</option>
            </select>
          `;

      htmlParts.push(`
        <tr>
          <td class="check-col">
            <input type="checkbox" data-org-check-idx="${idx}" ${row.checked ? "checked" : ""} aria-label="选择 ${escapeHtml(row.name)}" />
          </td>
          <td class="path-cell">
            <div><strong>${escapeHtml(row.name)}</strong> ${srcBadge} ${kindBadge}</div>
            <div class="candidate-path">${escapeHtml(row.sourcePath)}</div>
          </td>
          <td class="num">${escapeHtml(formatBytes(row.sizeBytes))}</td>
          <td>
            <div class="dest-input-wrap">
              <input
                type="text"
                class="input input-sm"
                list="target-skeleton-datalist"
                data-org-dest-idx="${idx}"
                value="${escapeHtml(row.destDir)}"
                placeholder="输入相对子目录，如 合同归档"
              />
              ${newDirBadge}
            </div>
          </td>
          <td>
            <div class="row-actions" style="margin-bottom:4px">${actionControl}</div>
            <div class="muted">${escapeHtml(row.reason)}</div>
          </td>
        </tr>
      `);

      (row.dependents || []).forEach((dep, dIdx) => {
        const depEnabled = row.checked;
        const depChecked = depEnabled && dep.checked;
        htmlParts.push(`
          <tr class="dup-subrow">
            <td class="check-col">
              <input
                type="checkbox"
                data-org-dup-parent="${idx}"
                data-org-dup-idx="${dIdx}"
                ${depChecked ? "checked" : ""}
                ${depEnabled ? "" : "disabled"}
                aria-label="冗余副本移入废纸篓"
              />
            </td>
            <td colspan="4">
              <span class="badge badge-warn">精确重复副本 · 仅主文件校验成功后移入废纸篓 (省 ${escapeHtml(formatBytes(dep.sizeBytes))})</span>
              <code class="mono">${escapeHtml(dep.sourcePath)}</code>
              <span class="muted">— ${escapeHtml(dep.reason)}</span>
            </td>
          </tr>
        `);
      });
    });

    tbody.innerHTML = htmlParts.join("");
    updateOrganizeSelectionSummary();
  }

  function updateOrganizeSelectionSummary() {
    const checkedRows = state.orgRows.filter((r) => r.checked);
    const dupChecked = checkedRows.reduce(
      (acc, r) => acc + (r.dependents || []).filter((d) => d.checked).length,
      0,
    );
    const allChecked = state.orgRows.length > 0 && checkedRows.length === state.orgRows.length;
    el("org-select-all").checked = allChecked;

    const summary =
      dupChecked > 0
        ? `已选 ${checkedRows.length} 项（含 ${dupChecked} 个冗余副本回收）`
        : `已选 ${checkedRows.length} 项`;
    el("org-selection-summary").textContent = summary;
    el("btn-org-preview").disabled = checkedRows.length === 0;
    el("btn-org-execute").disabled = checkedRows.length === 0;
  }

  async function runOrganizeScan() {
    const targetRoot = getOrganizeTargetRootInput();
    const includeWechat = el("org-src-wechat").checked;
    const extraWechat = includeWechat ? getOrganizeExtraWechatDirs() : [];
    const scattered = getCheckedScatteredSources();

    setBusy("正在扫描微信接收文件与散落文件…");
    el("btn-org-scan").disabled = true;
    try {
      const payload = {
        target_root: targetRoot,
        include_wechat: includeWechat,
        extra_wechat_dirs: extraWechat,
        scattered_sources: scattered,
      };
      const res = await apiFetch("/api/organize/scan", {
        method: "POST",
        body: JSON.stringify(payload),
      });
      state.orgScan = res;
      state.orgPlan = null;
      state.orgMode = "scan";
      state.orgRows = buildOrgRowsFromScan(res);
      renderOrganize();
      showToast(`整理扫描完成：发现 ${state.orgRows.length} 个项目`, "safe");
    } catch (err) {
      showToast(`扫描整理源失败：${err.message}`, "danger");
    } finally {
      el("btn-org-scan").disabled = false;
      clearBusy();
    }
  }

  async function runOrganizeAi() {
    if (!state.scan) {
      openModal({
        title: "需要先运行一次磁盘扫描",
        bodyHtml: `<p>AI 归类分析需要基于最新的本地扫描快照。是否立即运行一次只读扫描并在完成后生成归档建议？</p>`,
        confirmLabel: "扫描并生成归档建议",
        confirmVariant: "btn-ai",
        onConfirm: async () => {
          closeModal();
          await runScan(parseCustomScanPaths());
          if (state.scan) await runOrganizeAi();
        },
      });
      return;
    }
    const targetRoot = getOrganizeTargetRootInput();
    const includeWechat = el("org-src-wechat").checked;
    const extraWechat = includeWechat ? getOrganizeExtraWechatDirs() : [];
    const scattered = getCheckedScatteredSources();

    setBusy("正在运行 AI 归类分析…");
    el("btn-org-ai").disabled = true;
    try {
      const scanPayload = {
        target_root: targetRoot,
        include_wechat: includeWechat,
        extra_wechat_dirs: extraWechat,
        scattered_sources: scattered,
      };
      const payload = {
        scan_id: state.scan?.scan_id || undefined,
        scope: "organize",
        include_wechat: includeWechat,
        target_root: targetRoot,
        extra_wechat_dirs: extraWechat,
        scattered_sources: scattered,
      };

      const resp = await apiFetch("/api/analyze", {
        method: "POST",
        body: JSON.stringify(payload),
      });

      state.orgScan = await apiFetch("/api/organize/scan", {
        method: "POST",
        body: JSON.stringify(scanPayload),
      });

      state.orgPlan = resp.organize_plan || null;
      if (state.orgPlan) {
        state.orgMode = "ai";
        state.orgRows = buildOrgRowsFromAiPlan(state.orgPlan, state.orgScan);
        renderOrganize();
        showToast(
          `AI 归类建议就绪：${state.orgPlan.proposals.length} 条方案`,
          "safe",
        );
      } else {
        showToast("AI 分析完成，但未返回可执行的归档建议", "warn");
      }
    } catch (err) {
      showToast(`AI 归类失败：${err.message}`, "danger");
    } finally {
      el("btn-org-ai").disabled = false;
      clearBusy();
    }
  }

  function resolveExpectedDestPath(root, destDir, destName) {
    const cleanRoot = String(root || "").replace(/\/+$/, "");
    const cleanSub = String(destDir || "").trim().replace(/\/+$/, "");
    const cleanName = String(destName || "").trim();
    if (!cleanName) return "";
    if (!cleanSub || cleanSub === ".") {
      return cleanRoot ? `${cleanRoot}/${cleanName}` : cleanName;
    }
    if (cleanSub.startsWith("/") || cleanSub.startsWith("~/")) {
      return `${cleanSub}/${cleanName}`;
    }
    return cleanRoot ? `${cleanRoot}/${cleanSub}/${cleanName}` : `${cleanSub}/${cleanName}`;
  }

  async function runOrganizeAction(dryRun) {
    const targetRoot = getOrganizeTargetRootInput();
    const checkedRows = state.orgRows.filter((r) => r.checked);
    if (checkedRows.length === 0) return;

    for (const row of checkedRows) {
      if (!row.destDir || !row.destDir.trim()) {
        showToast(`请为「${row.name}」填写目标子目录`, "warn");
        return;
      }
    }

    const allowDupTrash = el("org-auto-trash-dups").checked;

    // Decide whether we can pass unmodified plan_id + proposal_ids or need explicit proposals specs.
    const anyEdited =
      state.orgMode !== "ai" ||
      !state.orgPlan ||
      checkedRows.some(
        (r) =>
          r.destDir !== r.originalDestDir ||
          r.actionStr !== r.originalActionStr,
      );

    let payload;
    if (!anyEdited && state.orgPlan) {
      const proposalIds = [];
      for (const r of checkedRows) {
        proposalIds.push(r.id);
        if (allowDupTrash) {
          for (const dep of r.dependents || []) {
            if (dep.checked) proposalIds.push(dep.id);
          }
        }
      }
      payload = {
        plan_id: state.orgPlan.plan_id,
        proposal_ids: proposalIds,
        target_root: targetRoot,
      };
    } else {
      const specs = [];
      for (const r of checkedRows) {
        specs.push({
          item_id: r.itemId,
          source_path: r.sourcePath,
          dest_dir: r.destDir.trim(),
          dest_name: r.destName || undefined,
          action: r.isWechat ? "copy_verify" : r.actionStr,
          depends_on_item_id: r.dependsOnItemId || undefined,
          reason: r.reason || "Web UI organize",
          confidence: r.confidence ?? 1.0,
        });
        if (allowDupTrash) {
          for (const dep of r.dependents || []) {
            if (dep.checked) {
              specs.push({
                item_id: dep.itemId,
                source_path: dep.sourcePath,
                dest_dir: r.destDir.trim(),
                dest_name: r.destName || undefined,
                action: "trash_duplicate",
                depends_on_item_id: r.itemId,
                reason: dep.reason || "Exact duplicate cleanup",
                confidence: 1.0,
              });
            }
          }
        }
      }
      payload = {
        target_root: targetRoot,
        proposals: specs,
        auto_trash_duplicates: state.orgMode === "scan" ? allowDupTrash : false,
      };
    }

    const endpoint = dryRun ? "/api/organize/preview" : "/api/organize/execute";
    setBusy(dryRun ? "正在生成归档预览…" : "正在执行文件归档与 SHA-256 校验…");
    el("btn-org-preview").disabled = true;
    el("btn-org-execute").disabled = true;

    try {
      const res = await apiFetch(endpoint, {
        method: "POST",
        body: JSON.stringify(payload),
      });

      if (dryRun) {
        const rowsHtml = (res.outcomes || [])
          .map(
            (o) => `
            <div class="outcome-row">
              <div class="mono" style="word-break:break-all">
                <span class="badge badge-neutral">${escapeHtml(o.status)}</span>
                ${escapeHtml(o.path || o.item_id)}
                ${o.error ? `<span class="muted">(${escapeHtml(o.error)})</span>` : ""}
              </div>
            </div>
          `,
          )
          .join("");
        openModal({
          title: `归档计划预览 (Dry-Run · ${(res.outcomes || []).length} 项)`,
          bodyHtml: `
            <div class="inline-alert alert-safe">
              目标根目录：<code>${escapeHtml(res.target_root)}</code>
              · 微信源文件保持只读安全复制，非微信文件支持 <code>undo</code> 回滚。
            </div>
            <div class="outcomes-list">${rowsHtml}</div>
          `,
          confirmLabel: "确认并执行归档",
          confirmVariant: "btn-primary",
          onConfirm: async () => {
            closeModal();
            await runOrganizeAction(false);
          },
        });
      } else {
        await loadRuns();
        const okSet = new Set(["copied_verified", "moved", "copied", "trashed", "already_archived"]);
        const okIds = new Set();
        const okPaths = new Set();
        for (const o of res.outcomes || []) {
          if (okSet.has(o.status)) {
            if (o.item_id) okIds.add(o.item_id);
            if (o.path) okPaths.add(o.path);
          }
        }
        const executedRun = (state.runs || []).find((run) => run.run_id === res.run_id);
        for (const entry of executedRun?.entries || []) {
          if (entry.status === "ok" || entry.status === "already_archived") {
            if (entry.source_path) okPaths.add(entry.source_path);
            if (entry.dest_path) okPaths.add(entry.dest_path);
          }
        }
        const effectiveRoot = res.target_root || targetRoot;
        state.orgRows.forEach((r) => {
          const expectedDest = resolveExpectedDestPath(
            effectiveRoot,
            r.destDir,
            r.destName || r.name,
          );
          if (
            okPaths.has(r.sourcePath) ||
            (expectedDest && okPaths.has(expectedDest)) ||
            okIds.has(r.id) ||
            okIds.has(r.itemId)
          ) {
            r.checked = false;
          }
          (r.dependents || []).forEach((d) => {
            if (
              okPaths.has(d.sourcePath) ||
              okIds.has(d.id) ||
              okIds.has(d.itemId)
            ) {
              d.checked = false;
            }
          });
        });
        renderOrganize();
        renderOrganizeResultCard(res);
        showToast(
          `归档完成：成功 ${res.succeeded_count} 项，跳过 ${res.skipped_count} 项，失败 ${res.failed_count} 项`,
          res.failed_count > 0 ? "warn" : "safe",
        );
      }
    } catch (err) {
      showToast(`归档${dryRun ? "预览" : "执行"}失败：${err.message}`, "danger");
    } finally {
      clearBusy();
      updateOrganizeSelectionSummary();
    }
  }

  function renderOrganizeResultCard(res) {
    const card = el("org-result-card");
    card.classList.remove("hidden");
    const outcomesHtml = (res.outcomes || [])
      .map((o) => {
        const ok = ["copied_verified", "moved", "copied", "trashed", "already_archived"].includes(
          o.status,
        );
        const cls = ok ? "badge-safe" : "badge-warn";
        return `
          <div class="outcome-row">
            <div class="mono" style="word-break:break-all">
              <span class="badge ${cls}">${escapeHtml(o.status)}</span>
              ${escapeHtml(o.path || o.item_id)}
              ${o.error ? `<span class="muted">(${escapeHtml(o.error)})</span>` : ""}
            </div>
            <span class="num">${o.reclaimed_estimate ? escapeHtml(formatBytes(o.reclaimed_estimate)) : ""}</span>
          </div>
        `;
      })
      .join("");

    card.innerHTML = `
      <div class="card-header">
        <div>
          <h3>归档执行结果 · Run ID: <code>${escapeHtml(res.run_id)}</code></h3>
          <p class="muted">目标根目录：<code>${escapeHtml(res.target_root)}</code></p>
        </div>
      </div>
      <div class="inline-alert alert-safe">
        成功 <strong>${Number(res.succeeded_count || 0)}</strong> 项 ·
        跳过 <strong>${Number(res.skipped_count || 0)}</strong> 项 ·
        失败 <strong>${Number(res.failed_count || 0)}</strong> 项 ·
        空间净变化 <strong>${escapeHtml(formatSignedBytes(res.net_reclaimed_bytes || 0))}</strong>
      </div>
      <div class="outcomes-list">${outcomesHtml}</div>
    `;
  }

  async function loadRuns() {
    try {
      const data = await apiFetch("/api/runs?limit=30");
      state.runs = data?.runs || [];
      renderRuns();
    } catch (err) {
      el("runs-list").innerHTML = `<div class="inline-alert alert-danger">加载运行历史失败：${escapeHtml(err.message)}</div>`;
    }
  }

  function renderRuns() {
    const list = el("runs-list");
    if (!state.runs || state.runs.length === 0) {
      list.innerHTML = `<div class="empty-mini muted">暂无已执行的清理或归档事务日志</div>`;
      return;
    }

    list.innerHTML = state.runs
      .map((run, idx) => {
        const kindsSet = Array.from(new Set(run.kinds || []));
        const entriesHtml = (run.entries || [])
          .slice(0, 40)
          .map(
            (e) => `
            <div>
              #${e.seq} [${escapeHtml(e.kind)} / ${escapeHtml(e.status)}]
              ${escapeHtml(e.source_path)}
              ${e.dest_path ? ` → ${escapeHtml(e.dest_path)}` : ""}
              ${e.error ? ` (${escapeHtml(e.error)})` : ""}
            </div>
          `,
          )
          .join("");

        return `
          <div class="run-item">
            <div class="run-head">
              <div>
                <code class="mono">${escapeHtml(run.run_id)}</code>
                <span class="muted">${escapeHtml(formatIsoTime(run.created_at))}</span>
                <span class="badge badge-neutral">${escapeHtml(kindsSet.join(", ") || "run")}</span>
                <span class="badge badge-safe">成功 ${Number(run.ok_count || 0)}</span>
                ${run.failed_count > 0 ? `<span class="badge badge-danger">失败 ${Number(run.failed_count)}</span>` : ""}
              </div>
              <div class="row-actions">
                <button type="button" class="btn btn-secondary btn-xs" data-undo-idx="${idx}">一键回滚</button>
              </div>
            </div>
            <details style="margin-top:6px">
              <summary class="muted" style="cursor:pointer;font-size:12px">展开 ${Number(run.entry_count || 0)} 条事务日志</summary>
              <div class="run-entries">${entriesHtml}</div>
            </details>
          </div>
        `;
      })
      .join("");
  }

  async function undoRunById(runId) {
    openModal({
      title: `确认回滚 Run ${runId}`,
      bodyHtml: `
        <p>将按逆序回放 <code>${escapeHtml(runId)}.jsonl</code> 事务日志：</p>
        <ul>
          <li>把本次 <code>Move</code> 的文件/目录恢复回原位置；</li>
          <li>校验 <code>CopyVerify</code> / <code>Copy</code> 目标文件未被修改后移除归档副本，并清理本次新建的空目录；</li>
          <li>对已移入废纸篓或不可逆清理项给出状态提示。</li>
        </ul>
      `,
      confirmLabel: "执行一键回滚",
      confirmVariant: "btn-primary",
      onConfirm: async () => {
        closeModal();
        setBusy(`正在回滚 ${runId}…`);
        try {
          const res = await apiFetch(`/api/undo/${encodeURIComponent(runId)}`, {
            method: "POST",
            body: "{}",
          });
          const banner = el("undo-result-banner");
          banner.className = "inline-alert alert-safe";
          banner.classList.remove("hidden");
          const notices = (res.notices || []).length
            ? `<div class="muted" style="margin-top:4px">${res.notices.map((n) => escapeHtml(n)).join("；")}</div>`
            : "";
          banner.innerHTML = `
            回滚 <code>${escapeHtml(res.run_id)}</code> 完成：恢复 <strong>${res.restored_count}</strong> 项，
            跳过 <strong>${res.skipped_count}</strong> 项，失败 <strong>${res.failed_count}</strong> 项，
            清理空目录 ${res.removed_dirs?.length || 0} 个。${notices}
          `;
          showToast(`已回滚 ${res.run_id} (恢复 ${res.restored_count} 项)`, "safe");
          await loadRuns();
        } catch (err) {
          showToast(`回滚失败：${err.message}`, "danger");
        } finally {
          clearBusy();
        }
      },
    });
  }

  // ===========================================================================
  // Settings & MCP View
  // ===========================================================================

  function applyConfigToUi(cfg) {
    state.config = cfg;
    el("cfg-provider").value = cfg.ai_provider || "OpenAiCompat";
    el("cfg-model").value = cfg.ai_model || "";
    el("cfg-base-url").value = cfg.ai_base_url || "";
    el("cfg-api-key").value = ""; // Never populate plaintext or placeholder value into password input
    el("cfg-redact-home").checked = cfg.redact_home_paths !== false;
    el("cfg-target-root").value = cfg.organize_target_root || "";
    el("cfg-min-bytes").value = String(cfg.min_organize_file_bytes ?? 1048576);
    el("cfg-org-sources").value = (cfg.organize_sources || []).join("\n");
    el("cfg-extra-wechat").value = (cfg.extra_wechat_dirs || []).join("\n");
    el("cfg-max-snapshots").value = String(cfg.max_scan_snapshots ?? 10);
    el("cfg-store-root").value = cfg.store_root || "";

    const badge = el("cfg-api-key-badge");
    const hint = el("cfg-api-key-hint");
    if (cfg.has_api_key) {
      badge.textContent = "API Key: 已配置";
      badge.className = "pill pill-safe";
      hint.textContent = "已安全存储 API Key（0600 权限）；留空保存会保留现有密钥。";
    } else {
      badge.textContent = "API Key: 未配置";
      badge.className = "pill pill-neutral";
      hint.textContent = "当前未保存 API Key（也可使用环境变量或本地 Ollama / MCP 模式）。";
    }

    if (!el("org-target-root").value.trim() && cfg.organize_target_root) {
      el("org-target-root").value = cfg.organize_target_root;
    }
    updateProviderPlaceholders();
  }

  function updateProviderPlaceholders() {
    const provider = el("cfg-provider").value;
    const def = PROVIDER_DEFAULTS[provider] || PROVIDER_DEFAULTS.OpenAiCompat;
    el("cfg-model").placeholder = def.model;
    el("cfg-base-url").placeholder = def.baseUrl;
  }

  async function loadConfig() {
    try {
      const cfg = await apiFetch("/api/config");
      applyConfigToUi(cfg);
    } catch (err) {
      showToast(`读取配置失败：${err.message}`, "danger");
    }
  }

  async function saveConfig(ev) {
    ev.preventDefault();
    const feedback = el("settings-feedback");
    feedback.classList.add("hidden");

    const splitLines = (raw) =>
      String(raw || "")
        .split(/[\n,]/)
        .map((s) => s.trim())
        .filter(Boolean);

    const baseUrlRaw = el("cfg-base-url").value.trim();
    const apiKeyRaw = el("cfg-api-key").value.trim();

    const payload = {
      ai_provider: el("cfg-provider").value,
      ai_model: el("cfg-model").value.trim(),
      redact_home_paths: el("cfg-redact-home").checked,
      organize_target_root: el("cfg-target-root").value.trim(),
      min_organize_file_bytes: Number(el("cfg-min-bytes").value) || 0,
      max_scan_snapshots: Math.max(1, Number(el("cfg-max-snapshots").value) || 10),
      organize_sources: splitLines(el("cfg-org-sources").value),
      extra_wechat_dirs: splitLines(el("cfg-extra-wechat").value),
    };

    if (baseUrlRaw) {
      payload.ai_base_url = baseUrlRaw;
    } else {
      payload.clear_base_url = true;
    }

    if (apiKeyRaw) {
      payload.ai_api_key = apiKeyRaw;
    }

    el("btn-save-settings").disabled = true;
    try {
      const updated = await apiFetch("/api/config", {
        method: "PUT",
        body: JSON.stringify(payload),
      });
      applyConfigToUi(updated);
      if (updated.organize_target_root) {
        el("org-target-root").value = updated.organize_target_root;
      }
      feedback.className = "inline-alert alert-safe";
      feedback.textContent = "设置已保存至本地 config.json (0600)。";
      feedback.classList.remove("hidden");
      showToast("设置已保存", "safe");
    } catch (err) {
      feedback.className = "inline-alert alert-danger";
      feedback.textContent = `保存失败：${err.message}`;
      feedback.classList.remove("hidden");
    } finally {
      el("btn-save-settings").disabled = false;
    }
  }

  async function clearSavedApiKey() {
    try {
      const updated = await apiFetch("/api/config", {
        method: "PUT",
        body: JSON.stringify({ clear_api_key: true }),
      });
      applyConfigToUi(updated);
      showToast("已清除保存的 API Key", "safe");
    } catch (err) {
      showToast(`清除失败：${err.message}`, "danger");
    }
  }

  async function loadMcpSnippet() {
    try {
      const data = await apiFetch("/api/mcp-snippet");
      state.mcpSnippet = data;
      renderMcpSnippets();
    } catch (err) {
      el("mcp-snippets-container").innerHTML =
        `<div class="inline-alert alert-danger">获取 MCP 配置片段失败：${escapeHtml(err.message)}</div>`;
    }
  }

  function renderMcpSnippets() {
    const data = state.mcpSnippet;
    if (!data) return;

    el("mcp-binary-info").innerHTML = `
      可执行路径：<code>${escapeHtml(data.command)}</code> · 启动参数：<code>${escapeHtml((data.args || ["mcp"]).join(" "))}</code>
    `;

    const clients = data.clients || {};
    const orderedKeys = ["claude_code", "cursor", "antigravity"];
    const cards = orderedKeys
      .filter((k) => clients[k])
      .map((key) => {
        const c = clients[key];
        const jsonStr = JSON.stringify(c.snippet, null, 2);
        const cliCmdHtml = c.cli_command
          ? `
            <div class="input-with-action">
              <code style="flex:1;overflow-x:auto">${escapeHtml(c.cli_command)}</code>
              <button type="button" class="btn btn-ghost btn-xs" data-mcp-copy-cli="${escapeHtml(key)}">复制 CLI 命令</button>
            </div>
          `
          : "";
        return `
          <div class="mcp-card">
            <div class="mcp-card-head">
              <div>
                <strong>${escapeHtml(c.name)}</strong>
                <span class="muted">· <code>${escapeHtml(c.config_path)}</code></span>
              </div>
              <button type="button" class="btn btn-secondary btn-xs" data-mcp-copy-json="${escapeHtml(key)}">一键复制 JSON</button>
            </div>
            ${cliCmdHtml}
            <pre><code>${escapeHtml(jsonStr)}</code></pre>
          </div>
        `;
      });

    el("mcp-snippets-container").innerHTML = cards.join("");
  }

  // ===========================================================================
  // Initialization & Event Wiring
  // ===========================================================================

  function parseCustomScanPaths() {
    return (el("custom-scan-paths").value || "")
      .split(/[\n,]/)
      .map((s) => s.trim())
      .filter(Boolean);
  }

  async function initializeSession() {
    hideAuthGate();
    connectSse();
    await Promise.all([loadConfig(), loadLatestScan(), loadMcpSnippet()]);
    if (state.config?.organize_target_root && !el("org-target-root").value.trim()) {
      el("org-target-root").value = state.config.organize_target_root;
    }
  }

  function wireEvents() {
    // Tabs
    document.querySelectorAll(".nav-tab").forEach((btn) => {
      btn.addEventListener("click", () => switchTab(btn.dataset.tab));
    });

    // Activity drawer
    el("btn-toggle-activity").addEventListener("click", () => {
      el("activity-drawer").classList.toggle("hidden");
    });
    el("btn-close-activity").addEventListener("click", () => {
      el("activity-drawer").classList.add("hidden");
    });
    el("btn-clear-activity").addEventListener("click", () => {
      state.activityLog = [];
      renderActivityLog();
    });

    // Auth gate
    el("btn-auth-manage").addEventListener("click", () => {
      el("auth-token-input").value = "";
      showAuthGate("", Boolean(state.token));
    });
    el("btn-auth-cancel").addEventListener("click", hideAuthGate);
    el("auth-form").addEventListener("submit", async (ev) => {
      ev.preventDefault();
      const candidate = el("auth-token-input").value.trim();
      if (!candidate) return;
      state.token = candidate;
      try {
        await apiFetch("/api/config");
        sessionStorage.setItem(TOKEN_STORAGE_KEY, candidate);
        await initializeSession();
        showToast("会话认证成功", "safe");
      } catch (err) {
        showAuthGate(`令牌验证失败：${err.message}`, false);
      }
    });

    // Global scan triggers
    el("btn-rescan").addEventListener("click", () => runScan(parseCustomScanPaths()));
    el("btn-empty-scan").addEventListener("click", () => runScan(parseCustomScanPaths()));
    el("btn-empty-go-settings").addEventListener("click", () => switchTab("settings"));

    // Overview FDA guide & Top-50 table
    el("btn-toggle-fda-guide").addEventListener("click", () => {
      el("fda-guide-box").classList.toggle("hidden");
    });
    el("top-dirs-filter").addEventListener("input", renderTopDirsTable);

    el("top-dirs-tbody").addEventListener("click", (ev) => {
      const target = ev.target;
      if (!(target instanceof Element)) return;

      const drillBtn = target.closest("[data-drill-action]");
      if (drillBtn) {
        ev.stopPropagation();
        const action = drillBtn.dataset.drillAction;
        const rootPath = drillBtn.dataset.root;
        const trail = state.inspectBreadcrumbs.get(rootPath) || [rootPath];
        const currentPath = trail[trail.length - 1];
        const cacheEntry = state.inspectCache.get(`${state.scan?.scan_id || ""}:${currentPath}`);
        const summary = cacheEntry?.data;

        if (action === "refresh") {
          inspectPath(rootPath, currentPath, true);
        } else if (action === "up" && trail.length > 1) {
          trail.pop();
          state.inspectBreadcrumbs.set(rootPath, trail);
          inspectPath(rootPath, trail[trail.length - 1]);
        } else if (action === "into") {
          const cIdx = Number(drillBtn.dataset.cidx);
          const child = summary?.children?.[cIdx];
          if (child) {
            trail.push(child.path);
            state.inspectBreadcrumbs.set(rootPath, trail);
            inspectPath(rootPath, child.path);
          }
        } else if (action === "queue-child") {
          const cIdx = Number(drillBtn.dataset.cidx);
          const child = summary?.children?.[cIdx];
          if (child) {
            queueDirectoryForCleanup(child.path, child.physical_bytes, child.last_modified_ts);
          }
        } else if (action === "queue-current" && summary) {
          queueDirectoryForCleanup(summary.path, summary.physical_bytes, summary.last_modified_ts);
        } else if (action === "ai-current") {
          switchTab("cleanup");
          runCleanupAiDiagnosis();
        }
        return;
      }

      const dirBtn = target.closest("[data-dir-action]");
      const dirs = el("top-dirs-tbody")._visibleDirs || [];
      if (dirBtn) {
        ev.stopPropagation();
        const d = dirs[Number(dirBtn.dataset.topIdx)];
        if (!d) return;
        const act = dirBtn.dataset.dirAction;
        if (act === "inspect") {
          toggleTopDirDrilldown(d.path);
        } else if (act === "queue") {
          queueDirectoryForCleanup(d.path, d.physical_bytes, d.last_modified_ts);
        } else if (act === "ai") {
          switchTab("cleanup");
          runCleanupAiDiagnosis();
        }
        return;
      }

      const row = target.closest("tr.dir-row");
      if (row) {
        const d = dirs[Number(row.dataset.topIdx)];
        if (d) toggleTopDirDrilldown(d.path);
      }
    });

    // Cleanup view events
    el("btn-cleanup-ai").addEventListener("click", runCleanupAiDiagnosis);
    el("btn-select-tier1").addEventListener("click", selectAllTier1Safe);
    el("btn-tier1-inline-select").addEventListener("click", selectAllTier1Safe);
    el("btn-clear-cleanup-sel").addEventListener("click", () => {
      state.selectedCleanupKeys.clear();
      renderCleanup();
    });

    ["tier1-list", "tier2-list", "tier3-list"].forEach((listId) => {
      const container = el(listId);
      container.addEventListener("change", (ev) => {
        const cb = ev.target;
        if (!(cb instanceof HTMLInputElement) || !cb.dataset.cleanIdx) return;
        const item = container._renderedItems?.[Number(cb.dataset.cleanIdx)];
        if (!item || isCandidateLocked(item)) return;
        if (cb.checked) {
          state.selectedCleanupKeys.add(item.uiKey);
        } else {
          state.selectedCleanupKeys.delete(item.uiKey);
        }
        const row = cb.closest(".candidate-row");
        if (row) row.classList.toggle("is-selected", cb.checked);
        updateCleanupSelectionSummary();
      });

      container.addEventListener("click", (ev) => {
        const btn = ev.target instanceof Element ? ev.target.closest("[data-copy-idx]") : null;
        if (!btn) return;
        const item = container._renderedItems?.[Number(btn.dataset.copyIdx)];
        const cmd = item?.action?.AdvisoryOnly?.suggested_command;
        if (cmd) copyText(cmd, "终端建议命令");
      });
    });

    el("opt-allow-dirty").addEventListener("change", () => updateCleanupSelectionSummary());
    el("btn-clean-preview").addEventListener("click", () => runCleanupAction(true));
    el("btn-clean-execute").addEventListener("click", () => runCleanupAction(false));

    // Organize view events
    el("btn-org-scan").addEventListener("click", runOrganizeScan);
    el("btn-org-ai").addEventListener("click", runOrganizeAi);
    el("btn-org-refresh-runs").addEventListener("click", loadRuns);
    el("btn-runs-reload").addEventListener("click", loadRuns);
    el("btn-org-preview").addEventListener("click", () => runOrganizeAction(true));
    el("btn-org-execute").addEventListener("click", () => runOrganizeAction(false));

    ["org-src-wechat", "org-src-downloads", "org-src-desktop", "org-src-documents"].forEach((id) => {
      el(id).addEventListener("change", () => {
        if (state.orgMode === "scan" && state.orgScan) {
          state.orgRows = buildOrgRowsFromScan(state.orgScan);
          renderOrganize();
        } else if (state.orgMode === "ai" && state.orgPlan) {
          state.orgRows = buildOrgRowsFromAiPlan(state.orgPlan, state.orgScan);
          renderOrganize();
        }
      });
    });

    el("org-select-all").addEventListener("change", (ev) => {
      const checked = ev.target.checked;
      state.orgRows.forEach((r) => {
        r.checked = checked;
      });
      renderOrganize();
    });

    const orgBody = el("org-proposals-tbody");
    orgBody.addEventListener("change", (ev) => {
      const t = ev.target;
      if (t instanceof HTMLInputElement && t.dataset.orgCheckIdx !== undefined) {
        const row = state.orgRows[Number(t.dataset.orgCheckIdx)];
        if (row) {
          row.checked = t.checked;
          renderOrganize();
        }
      } else if (t instanceof HTMLInputElement && t.dataset.orgDupParent !== undefined) {
        const pRow = state.orgRows[Number(t.dataset.orgDupParent)];
        const dep = pRow?.dependents?.[Number(t.dataset.orgDupIdx)];
        if (dep) {
          dep.checked = t.checked;
          updateOrganizeSelectionSummary();
        }
      } else if (t instanceof HTMLSelectElement && t.dataset.orgActionIdx !== undefined) {
        const row = state.orgRows[Number(t.dataset.orgActionIdx)];
        if (row && !row.isWechat) {
          row.actionStr = t.value;
        }
      }
    });

    orgBody.addEventListener("input", (ev) => {
      const t = ev.target;
      if (t instanceof HTMLInputElement && t.dataset.orgDestIdx !== undefined) {
        const row = state.orgRows[Number(t.dataset.orgDestIdx)];
        if (row) {
          row.destDir = t.value;
        }
      }
    });

    el("runs-list").addEventListener("click", (ev) => {
      const btn = ev.target instanceof Element ? ev.target.closest("[data-undo-idx]") : null;
      if (!btn) return;
      const run = state.runs[Number(btn.dataset.undoIdx)];
      if (run) undoRunById(run.run_id);
    });

    // Settings & MCP
    el("cfg-provider").addEventListener("change", () => {
      const newProv = el("cfg-provider").value;
      const curModel = el("cfg-model").value.trim();
      const knownDefaults = Object.values(PROVIDER_DEFAULTS).map((d) => d.model);
      if (!curModel || knownDefaults.includes(curModel)) {
        el("cfg-model").value = PROVIDER_DEFAULTS[newProv]?.model || curModel;
      }
      el("cfg-base-url").value =
        newProv === "Ollama" ? PROVIDER_DEFAULTS.Ollama.baseUrl : "";
      updateProviderPlaceholders();
    });

    el("btn-clear-base-url").addEventListener("click", () => {
      el("cfg-base-url").value = "";
    });
    el("btn-clear-api-key").addEventListener("click", clearSavedApiKey);
    el("settings-form").addEventListener("submit", saveConfig);
    el("btn-reload-mcp").addEventListener("click", loadMcpSnippet);

    el("mcp-snippets-container").addEventListener("click", (ev) => {
      const target = ev.target;
      if (!(target instanceof Element)) return;
      const jsonBtn = target.closest("[data-mcp-copy-json]");
      if (jsonBtn) {
        const key = jsonBtn.dataset.mcpCopyJson;
        const client = state.mcpSnippet?.clients?.[key];
        if (client?.snippet) {
          copyText(JSON.stringify(client.snippet, null, 2), `${client.name} MCP JSON`);
        }
        return;
      }
      const cliBtn = target.closest("[data-mcp-copy-cli]");
      if (cliBtn) {
        const key = cliBtn.dataset.mcpCopyCli;
        const client = state.mcpSnippet?.clients?.[key];
        if (client?.cli_command) {
          copyText(client.cli_command, `${client.name} CLI 命令`);
        }
      }
    });

    // Modal
    el("btn-modal-close").addEventListener("click", closeModal);
    el("btn-modal-cancel").addEventListener("click", closeModal);
    el("modal-backdrop").addEventListener("click", (ev) => {
      if (ev.target === el("modal-backdrop")) closeModal();
    });
    el("btn-modal-confirm").addEventListener("click", async () => {
      if (typeof state.modalConfirmFn === "function") {
        await state.modalConfirmFn();
      }
    });
    document.addEventListener("keydown", (ev) => {
      if (ev.key === "Escape" && !el("modal-backdrop").classList.contains("hidden")) {
        closeModal();
      }
    });
  }

  document.addEventListener("DOMContentLoaded", () => {
    wireEvents();
    state.token = bootstrapToken();
    if (state.token) {
      initializeSession();
    } else {
      showAuthGate("", false);
    }
  });
})();
