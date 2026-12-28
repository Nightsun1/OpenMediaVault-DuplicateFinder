(() => {
  "use strict";

  const PAGE_SIZE = 40;
  const POLL_RUNNING_MS = 1000;
  const POLL_IDLE_MS = 6000;
  const BASE_TITLE = "Ricerca Duplicati v1.3.0 — OpenMediaVault";

  const API_ENDPOINT = window.location.pathname.startsWith("/duplicatefinder")
    ? "/duplicatefinder/api.php"
    : "/api.php";

  const state = {
    serviceEnabled: true,
    dfToken: localStorage.getItem("omv_df_token") || "",
    mustChangePassword: false,
    authenticatedUser: null,
    algorithms: [],
    selectedAlgorithm: "size_partial_sha256",
    selectedPaths: [],
    omvLocations: [],
    currentJobId: null,
    lastStatus: null,
    pollTimer: null,
    allGroups: [],         // Full group list for accurate selection/space/all-copies tracking
    directories: [],
    resultsMeta: null,
    selectedFiles: new Set(), // Normalized file paths checked for deletion
    fileByPath: new Map(),    // path -> file entry
    groupByPath: new Map(),   // path -> group object
    page: 0,
    filterSearch: "",
    filterDirectory: "",
    filterSort: "wasted_desc",
    filterOnlyAtRisk: false,
    lastNotifIdSeen: localStorage.getItem("omv_df_last_notif") || "",
    dirBrowserPath: "/",
    dirBrowserParent: "",
    progressDismissedJobId: null,
    desktopNotifEnabled: localStorage.getItem("omv_df_desktop_notif") === "1",
  };

  // ---------- Helpers ----------
  function $(id) {
    return document.getElementById(id);
  }

  function escapeHtml(value) {
    return String(value ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function formatBytes(bytes) {
    let val = Math.max(0, Number(bytes) || 0);
    const units = ["B", "KB", "MB", "GB", "TB", "PB"];
    for (let i = 0; i < units.length; i++) {
      if (val < 1024 || i === units.length - 1) {
        return i === 0 ? `${Math.round(val)} B` : `${val.toFixed(2)} ${units[i]}`;
      }
      val /= 1024;
    }
    return "0 B";
  }

  function formatEta(seconds) {
    if (seconds === null || seconds === undefined || Number.isNaN(Number(seconds))) return "—";
    const s = Math.max(0, Math.round(Number(seconds)));
    if (s < 60) return `${s}s`;
    const m = Math.floor(s / 60);
    const remS = s % 60;
    if (m < 60) return `${m}m ${remS}s`;
    const h = Math.floor(m / 60);
    return `${h}h ${m % 60}m`;
  }

  function formatDate(isoStr) {
    if (!isoStr) return "—";
    try {
      const d = new Date(isoStr);
      return d.toLocaleString("it-IT", {
        year: "numeric", month: "2-digit", day: "2-digit",
        hour: "2-digit", minute: "2-digit",
      });
    } catch {
      return isoStr;
    }
  }

  function statusLabel(st) {
    switch (st) {
      case "running": return "In corso";
      case "completed": return "Completata";
      case "cancelled": return "Annullata";
      case "error": return "Errore";
      default: return "In attesa";
    }
  }

  function showToast(message, level = "info", title = "") {
    const stack = $("toastStack");
    const el = document.createElement("div");
    el.className = `toast ${level}`;
    el.innerHTML = title
      ? `<strong>${escapeHtml(title)}</strong><div class="small">${escapeHtml(message)}</div>`
      : escapeHtml(message);
    stack.appendChild(el);
    setTimeout(() => {
      el.style.opacity = "0";
      el.style.transition = "opacity 0.25s";
      setTimeout(() => el.remove(), 260);
    }, 4500);
  }

  function sendDesktopNotification(title, body) {
    if (!state.desktopNotifEnabled) return;
    if (!("Notification" in window) || Notification.permission !== "granted") return;
    try {
      new Notification(title, { body });
    } catch {
      // Ignore browser restrictions
    }
  }

  // ---------- DuplicateFinder API Client ----------
  async function rpcCall(service, method, params = null) {
    const headers = { "Content-Type": "application/json" };
    if (state.dfToken) {
      headers["X-DF-TOKEN"] = state.dfToken;
    }
    const res = await fetch(API_ENDPOINT, {
      method: "POST",
      credentials: "same-origin",
      headers,
      body: JSON.stringify({ service, method, params }),
    });

    let json = null;
    try {
      json = await res.json();
    } catch {
      throw new Error(`Risposta non valida dal server (HTTP ${res.status})`);
    }

    if (res.status === 401 || (json && json.error && json.error.code === 401)) {
      if (method !== "authLogin" && method !== "authStatus") {
        state.dfToken = "";
        localStorage.removeItem("omv_df_token");
        updateAuthHeaderButtons(false);
        openModal("modalLogin");
      }
      throw new Error((json && json.error && json.error.message) || "Autenticazione richiesta.");
    }
    if (res.status === 403 && json && json.error && json.error.code === 4031) {
      openChangePasswordModal(true);
      throw new Error(json.error.message);
    }
    if (!res.ok || (json && json.error)) {
      const msg = (json && json.error && json.error.message) || `Errore API (HTTP ${res.status})`;
      throw new Error(msg);
    }
    return json.response;
  }

  function updateAuthHeaderButtons(isAuth, unlocked = false) {
    $("btnChangePassHeader").classList.toggle("hidden", !isAuth);
    $("btnLogout").classList.toggle("hidden", !isAuth);
    $("mainTabsBar").classList.toggle("hidden", !unlocked);
    $("mainContentArea").classList.toggle("hidden", !unlocked);
    if (!unlocked) {
      $("selectionBar").classList.add("hidden");
    }
  }

  function openChangePasswordModal(forced) {
    state.mustChangePassword = !!forced;
    $("cpModalTitle").textContent = forced ? "Cambio Password Obbligatorio" : "Cambia Password";
    $("cpForcedNotice").classList.toggle("hidden", !forced);
    $("btnCloseChangePass").classList.toggle("hidden", !!forced);
    $("btnCancelChangePass").classList.toggle("hidden", !!forced);
    $("cpError").classList.add("hidden");
    $("cpCurrentPass").value = "";
    $("cpNewPass").value = "";
    $("cpConfirmPass").value = "";
    openModal("modalChangePassword");
  }

  // ---------- Theme ----------
  function initTheme() {
    const saved = localStorage.getItem("omv_df_theme");
    const theme = saved || (window.matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light");
    document.documentElement.setAttribute("data-theme", theme);
  }

  function toggleTheme() {
    const cur = document.documentElement.getAttribute("data-theme");
    const next = cur === "dark" ? "light" : "dark";
    document.documentElement.setAttribute("data-theme", next);
    localStorage.setItem("omv_df_theme", next);
  }

  // ---------- Tabs & Modals ----------
  function switchTab(tabName) {
    document.querySelectorAll(".tab-btn").forEach((btn) => {
      const active = btn.dataset.tab === tabName;
      btn.classList.toggle("active", active);
      btn.setAttribute("aria-selected", active ? "true" : "false");
    });
    document.querySelectorAll(".tab-panel").forEach((panel) => {
      panel.classList.toggle("active", panel.id === `tab-${tabName}`);
    });
    if (tabName === "history") loadHistory();
  }

  function openModal(id) { $(id).classList.remove("hidden"); }
  function closeModal(id) { $(id).classList.add("hidden"); }

  // ---------- Algorithms ----------
  async function loadAlgorithms() {
    const data = await rpcCall("DuplicateFinder", "getAlgorithms", {});
    state.algorithms = data.algorithms || [];
    renderAlgorithms();
  }

  function renderAlgorithms() {
    const grid = $("algorithmGrid");
    if (!state.algorithms.length) {
      grid.innerHTML = `<div class="empty-inline">Nessun algoritmo disponibile.</div>`;
      return;
    }
    grid.innerHTML = state.algorithms
      .map((algo) => {
        const selected = algo.id === state.selectedAlgorithm;
        const riskLabel = {
          none: "Sicuro 100%",
          low: "Legacy",
          medium: "Euristico",
          high: "Solo nome/size",
        }[algo.risk] || algo.risk;
        return `
          <div class="algo-card ${selected ? "selected" : ""}" data-algo-id="${escapeHtml(algo.id)}">
            <div class="algo-top">
              <strong>${escapeHtml(algo.name)}</strong>
              ${algo.recommended ? `<span class="pill pill-rec">Consigliato</span>` : ""}
            </div>
            <p class="algo-desc">${escapeHtml(algo.description)}</p>
            <div class="algo-meta">
              <span class="pill">Velocità: ${escapeHtml(algo.speed)}</span>
              <span class="pill pill-risk-${escapeHtml(algo.risk)}">${escapeHtml(riskLabel)}</span>
            </div>
          </div>
        `;
      })
      .join("");
    grid.querySelectorAll(".algo-card").forEach((card) => {
      card.addEventListener("click", () => {
        state.selectedAlgorithm = card.dataset.algoId;
        renderAlgorithms();
      });
    });
  }

  // ---------- Paths Selection ----------
  function addPath(rawPath) {
    const p = (rawPath || "").trim().replace(/[\\/]+$/, (m) => (rawPath.trim().length <= 3 ? m : ""));
    if (!p) return;
    if (state.selectedPaths.includes(p)) {
      showToast("Questo percorso è già nella lista.", "warning");
      return;
    }
    state.selectedPaths.push(p);
    renderSelectedPaths();
  }

  function removePath(p) {
    state.selectedPaths = state.selectedPaths.filter((item) => item !== p);
    renderSelectedPaths();
  }

  function renderSelectedPaths() {
    const list = $("selectedPathsList");
    const btnStart = $("btnStartScan");
    const hint = $("scanReadyHint");
    const overlapBox = $("overlapWarning");

    if (!state.selectedPaths.length) {
      list.innerHTML = `<div class="empty-inline">Nessun percorso selezionato. Aggiungi almeno una directory.</div>`;
      btnStart.disabled = true;
      hint.textContent = "Seleziona almeno una directory per iniziare.";
      overlapBox.classList.add("hidden");
      return;
    }

    list.innerHTML = state.selectedPaths
      .map(
        (p) => `
        <div class="path-item">
          <span>${escapeHtml(p)}</span>
          <button type="button" data-remove-path="${escapeHtml(p)}" title="Rimuovi percorso">&times;</button>
        </div>`
      )
      .join("");

    list.querySelectorAll("[data-remove-path]").forEach((btn) => {
      btn.addEventListener("click", () => removePath(btn.dataset.removePath));
    });

    // Check parent/child overlap
    const overlaps = [];
    for (let i = 0; i < state.selectedPaths.length; i++) {
      for (let j = 0; j < state.selectedPaths.length; j++) {
        if (i === j) continue;
        const a = state.selectedPaths[i];
        const b = state.selectedPaths[j];
        const sep = a.includes("\\") ? "\\" : "/";
        const prefix = a.endsWith(sep) ? a : a + sep;
        if (b.startsWith(prefix)) {
          overlaps.push(`${b} è già contenuto in ${a}`);
        }
      }
    }
    if (overlaps.length) {
      overlapBox.textContent = `Nota: ${overlaps[0]}. Il motore evita comunque di indicizzare due volte lo stesso file.`;
      overlapBox.classList.remove("hidden");
    } else {
      overlapBox.classList.add("hidden");
    }

    const isRunning = state.lastStatus && state.lastStatus.status === "running";
    btnStart.disabled = !state.serviceEnabled || !!isRunning;
    if (!state.serviceEnabled) {
      hint.textContent = "Servizio disabilitato nelle impostazioni di OpenMediaVault.";
    } else if (isRunning) {
      hint.textContent = "Scansione già in esecuzione in background.";
    } else {
      hint.textContent = `${state.selectedPaths.length} percorsi pronti per la scansione.`;
    }
  }

  async function loadSharedFolders() {
    try {
      const data = await rpcCall("DuplicateFinder", "getSharedFolders", {});
      state.omvLocations = data.locations || [];
      if (state.omvLocations.length) {
        $("quickOmvShortcuts").classList.remove("hidden");
        $("quickOmvChips").innerHTML = state.omvLocations
          .map(
            (loc) =>
              `<button type="button" class="chip-btn" data-quick-path="${escapeHtml(loc.path)}" title="${escapeHtml(loc.description || loc.path)}">${escapeHtml(loc.label)}</button>`
          )
          .join("");
        $("quickOmvChips").querySelectorAll("[data-quick-path]").forEach((btn) => {
          btn.addEventListener("click", () => addPath(btn.dataset.quickPath));
        });
      }
    } catch {
      // Optional shortcuts
    }
  }

  // ---------- Directory Browser Modal ----------
  async function browseDirectory(path) {
    const showHidden = $("dirShowHidden").checked;
    try {
      const data = await rpcCall("DuplicateFinder", "listDirectories", {
        path: path || "/",
        show_hidden: showHidden,
      });
      state.dirBrowserPath = data.current;
      state.dirBrowserParent = data.parent || "";
      $("dirBrowserCurrent").value = data.current;
      $("btnDirUp").disabled = !state.dirBrowserParent;

      const quickItems = [
        ...(data.quick_paths || []).map((q) => ({ label: q.label, path: q.path })),
        ...(data.omv_locations || []).map((o) => ({ label: `OMV: ${o.label}`, path: o.path })),
      ];
      $("dirBrowserQuick").innerHTML = quickItems
        .map(
          (q) =>
            `<button type="button" class="chip-btn" data-browse-quick="${escapeHtml(q.path)}">${escapeHtml(q.label)}</button>`
        )
        .join("");
      $("dirBrowserQuick").querySelectorAll("[data-browse-quick]").forEach((btn) => {
        btn.addEventListener("click", () => browseDirectory(btn.dataset.browseQuick));
      });

      const listEl = $("dirBrowserList");
      if (data.error) {
        listEl.innerHTML = `<div class="empty-inline">Errore: ${escapeHtml(data.error)}</div>`;
      } else if (!data.directories || !data.directories.length) {
        listEl.innerHTML = `<div class="empty-inline">Nessuna sottodirectory trovata.</div>`;
      } else {
        listEl.innerHTML = data.directories
          .map(
            (d) => `
            <div class="dir-entry">
              <div class="dir-entry-name" data-open-dir="${escapeHtml(d.path)}">
                <span>📁</span>
                <span>${escapeHtml(d.name)}${d.is_symlink ? " (symlink)" : ""}</span>
              </div>
              <button type="button" class="btn btn-secondary btn-xs" data-pick-dir="${escapeHtml(d.path)}">Aggiungi</button>
            </div>`
          )
          .join("");
        listEl.querySelectorAll("[data-open-dir]").forEach((el) => {
          el.addEventListener("click", () => browseDirectory(el.dataset.openDir));
        });
        listEl.querySelectorAll("[data-pick-dir]").forEach((btn) => {
          btn.addEventListener("click", () => {
            addPath(btn.dataset.pickDir);
            showToast(`Percorso aggiunto: ${btn.dataset.pickDir}`, "success");
          });
        });
      }
    } catch (err) {
      showToast(err.message, "error", "Errore lettura directory");
    }
  }

  // ---------- Start / Cancel / Poll Scan ----------
  async function startScan() {
    if (!state.selectedPaths.length) return;
    const excludesRaw = $("optExcludes").value || "";
    const excludePatterns = excludesRaw
      .split(",")
      .map((s) => s.trim())
      .filter(Boolean);
    const maxMb = Number($("optMaxSizeMb").value) || 0;

    const payload = {
      paths: state.selectedPaths,
      algorithm: state.selectedAlgorithm,
      options: {
        min_size: Math.max(0, Number($("optMinSize").value) || 0),
        max_size: maxMb > 0 ? Math.round(maxMb * 1024 * 1024) : 0,
        exclude_patterns: excludePatterns,
        include_hidden: $("optIncludeHidden").checked,
        ignore_hardlinks: $("optIgnoreHardlinks").checked,
        same_device_only: $("optSameDevice").checked,
        verify_byte_by_byte: $("optVerifyBytes").checked,
        follow_symlinks: $("optFollowSymlinks").checked,
      },
    };

    try {
      const st = await rpcCall("DuplicateFinder", "startScan", payload);
      state.progressDismissedJobId = null;
      state.lastStatus = st;
      renderProgress(st);
      renderSelectedPaths();
      showToast("La ricerca dei duplicati è partita in background.", "info", "Scansione avviata");
      schedulePoll(POLL_RUNNING_MS);
    } catch (err) {
      showToast(err.message, "error", "Impossibile avviare la scansione");
    }
  }

  async function cancelScan() {
    if (!state.lastStatus || !state.lastStatus.job_id) return;
    try {
      await rpcCall("DuplicateFinder", "cancelScan", { job_id: state.lastStatus.job_id });
      showToast("Richiesta di annullamento inviata…", "warning");
      schedulePoll(500);
    } catch (err) {
      showToast(err.message, "error");
    }
  }

  function schedulePoll(delay) {
    if (state.pollTimer) clearTimeout(state.pollTimer);
    state.pollTimer = setTimeout(pollStatusAndNotifications, delay);
  }

  async function pollStatusAndNotifications() {
    try {
      const prev = state.lastStatus;
      const st = await rpcCall("DuplicateFinder", "getStatus", {});
      state.lastStatus = st;
      renderProgress(st);
      renderSelectedPaths();

      // Detect transition running -> completed/cancelled/error
      if (prev && prev.status === "running" && st.status !== "running") {
        if (st.status === "completed") {
          await loadResults(st.job_id);
          const msg = `Trovati ${st.groups_found || 0} gruppi duplicati (${st.wasted_bytes_human || "0 B"} recuperabili).`;
          showToast(msg, "success", "Ricerca duplicati completata");
          sendDesktopNotification("Ricerca duplicati completata", msg);
        } else if (st.status === "cancelled") {
          showToast("La scansione è stata annullata.", "warning");
        } else if (st.status === "error") {
          showToast(st.phase_label || "Errore durante la scansione.", "error", "Errore scansione");
        }
      }

      await loadNotifications(true);
      schedulePoll(st.status === "running" ? POLL_RUNNING_MS : POLL_IDLE_MS);
    } catch {
      schedulePoll(POLL_IDLE_MS);
    }
  }

  function renderProgress(st) {
    const card = $("progressCard");
    const pill = $("bgStatusPill");

    if (!st || !st.job_id || st.status === "idle") {
      card.classList.add("hidden");
      pill.classList.add("hidden");
      document.title = BASE_TITLE;
      return;
    }

    const isRunning = st.status === "running";
    const pct = Math.max(0, Math.min(100, Number(st.percent) || 0));

    if (isRunning) {
      pill.classList.remove("hidden");
      $("bgStatusPillText").textContent = `Scansione: ${pct.toFixed(1)}%`;
      document.title = `(${pct.toFixed(0)}%) ${BASE_TITLE}`;
    } else {
      pill.classList.add("hidden");
      document.title = st.status === "completed" ? `✓ ${BASE_TITLE}` : BASE_TITLE;
    }

    if (!isRunning && state.progressDismissedJobId === st.job_id) {
      card.classList.add("hidden");
      return;
    }

    card.classList.remove("hidden");
    const badge = $("progressStatusBadge");
    badge.className = `status-chip status-${st.status}`;
    badge.textContent = statusLabel(st.status);

    $("progressTitle").textContent =
      isRunning
        ? `Ricerca duplicati in corso (${st.algorithm_name || st.algorithm})`
        : `${statusLabel(st.status)} — ${st.algorithm_name || st.algorithm}`;
    $("progressPhaseLabel").textContent = st.phase_label || "";
    $("progressPercent").textContent = `${pct.toFixed(1)}%`;
    $("progressBar").style.width = `${pct}%`;
    $("progFilesScanned").textContent = Number(st.files_scanned || 0).toLocaleString("it-IT");
    $("progCandidates").textContent = Number(st.candidates || 0).toLocaleString("it-IT");
    $("progSpeed").textContent = st.speed_bps > 0 ? `${formatBytes(st.speed_bps)}/s` : "—";
    $("progEta").textContent = isRunning ? formatEta(st.eta_seconds) : "—";
    $("progGroups").textContent = Number(st.groups_found || 0).toLocaleString("it-IT");
    $("progWasted").textContent = st.wasted_bytes_human || formatBytes(st.wasted_bytes || 0);
    $("progCurrentFile").textContent = isRunning && st.current_file ? `File: ${st.current_file}` : "";

    $("btnCancelScan").classList.toggle("hidden", !isRunning);
    $("btnViewProgressResults").classList.toggle("hidden", st.status !== "completed");
    $("btnHideProgress").classList.toggle("hidden", isRunning);
  }

  // ---------- Notifications ----------
  async function loadNotifications(checkNew = false) {
    try {
      const data = await rpcCall("DuplicateFinder", "getNotifications", {});
      const items = data.items || [];
      const unread = Number(data.unread_count || 0);

      const badge = $("notifBadge");
      if (unread > 0) {
        badge.textContent = unread > 99 ? "99+" : String(unread);
        badge.classList.remove("hidden");
      } else {
        badge.classList.add("hidden");
      }

      if (checkNew && items.length) {
        const newest = items[0];
        if (!newest.read && newest.id !== state.lastNotifIdSeen) {
          state.lastNotifIdSeen = newest.id;
          localStorage.setItem("omv_df_last_notif", newest.id);
        }
      }

      const listEl = $("notifList");
      if (!items.length) {
        listEl.innerHTML = `<div class="empty-inline">Nessuna notifica.</div>`;
      } else {
        listEl.innerHTML = items
          .slice(0, 20)
          .map(
            (n) => `
            <div class="notif-item ${n.read ? "" : "unread"}">
              <div class="notif-title">${escapeHtml(n.title)}</div>
              <div class="notif-msg">${escapeHtml(n.message)}</div>
              <div class="notif-time">${escapeHtml(formatDate(n.created_at))}</div>
            </div>`
          )
          .join("");
      }
    } catch {
      // Non-fatal
    }
  }

  // ---------- Results Loading & Selection Analysis ----------
  async function loadResults(jobId = null) {
    try {
      const data = await rpcCall("DuplicateFinder", "getResults", {
        job_id: jobId || null,
        include_all: true,
      });
      if (!data.has_results) {
        state.currentJobId = null;
        state.allGroups = [];
        state.directories = [];
        state.resultsMeta = null;
        state.selectedFiles.clear();
        rebuildIndexMaps();
        $("resultsEmpty").classList.remove("hidden");
        $("resultsContainer").classList.add("hidden");
        $("tabResultsBadge").classList.add("hidden");
        updateSelectionBar();
        return;
      }

      state.currentJobId = data.job_id;
      state.resultsMeta = data;
      state.allGroups = data.groups || [];
      state.directories = data.directories || [];
      state.page = 0;

      // Remove selections that no longer exist
      const existing = new Set();
      state.allGroups.forEach((g) => g.files.forEach((f) => existing.add(f.path)));
      for (const p of Array.from(state.selectedFiles)) {
        if (!existing.has(p)) state.selectedFiles.delete(p);
      }

      rebuildIndexMaps();
      populateDirectoryFilter();
      renderResultsHeader();
      renderGroups();
      updateSelectionBar();

      $("resultsEmpty").classList.add("hidden");
      $("resultsContainer").classList.remove("hidden");
      const badge = $("tabResultsBadge");
      badge.textContent = String(state.allGroups.length);
      badge.classList.toggle("hidden", state.allGroups.length === 0);
    } catch (err) {
      showToast(err.message, "error", "Errore caricamento risultati");
    }
  }

  function rebuildIndexMaps() {
    state.fileByPath.clear();
    state.groupByPath.clear();
    for (const g of state.allGroups) {
      for (const f of g.files) {
        state.fileByPath.set(f.path, f);
        state.groupByPath.set(f.path, g);
      }
    }
  }

  function populateDirectoryFilter() {
    const sel = $("filterDirectory");
    const prev = sel.value;
    sel.innerHTML = `<option value="">Tutte le directory (${state.directories.length})</option>` +
      state.directories
        .map(
          (d) =>
            `<option value="${escapeHtml(d.directory)}">${escapeHtml(d.directory)} (${d.file_count} file, ${escapeHtml(d.total_bytes_human)})</option>`
        )
        .join("");
    if (state.directories.some((d) => d.directory === prev)) {
      sel.value = prev;
    } else {
      sel.value = "";
      state.filterDirectory = "";
    }
  }

  function renderResultsHeader() {
    const meta = state.resultsMeta;
    if (!meta) return;
    const sum = meta.summary || { groups_found: 0, duplicate_files_found: 0, wasted_bytes_human: "0 B" };
    $("kpiGroups").textContent = Number(sum.groups_found || 0).toLocaleString("it-IT");
    $("kpiFiles").textContent = Number(sum.duplicate_files_found || 0).toLocaleString("it-IT");
    $("kpiWasted").textContent = sum.wasted_bytes_human || "0 B";
    $("kpiAlgo").textContent = meta.algorithm_name || meta.algorithm || "—";

    const riskBanner = $("algoRiskBanner");
    if (meta.algorithm_risk === "medium") {
      riskBanner.textContent = "Attenzione: questa scansione ha usato solo hash parziale (inizio/centro/fine). Verifica i file prima di eliminare tutte le copie.";
      riskBanner.classList.remove("hidden");
    } else if (meta.algorithm_risk === "high") {
      riskBanner.textContent = "Attenzione: questa scansione confronta SOLO nome e dimensione, senza leggere il contenuto dei file. Possibili falsi positivi!";
      riskBanner.classList.remove("hidden");
    } else {
      riskBanner.classList.add("hidden");
    }
  }

  function getGroupSelectionStats(group) {
    let selectedCount = 0;
    for (const f of group.files) {
      if (state.selectedFiles.has(f.path)) selectedCount++;
    }
    return {
      selectedCount,
      totalCount: group.files.length,
      allSelected: group.files.length > 0 && selectedCount === group.files.length,
    };
  }

  function getSelectionSummary() {
    const selectedPaths = Array.from(state.selectedFiles);
    let freedBytes = 0;
    let hasHardlinks = false;
    const allCopiesGroups = [];

    // Estimate freed bytes accounting for hardlinks sharing inode_id
    for (const g of state.allGroups) {
      const stats = getGroupSelectionStats(g);
      if (stats.selectedCount === 0) continue;
      if (stats.allSelected) {
        allCopiesGroups.push(g);
      }

      const byInode = new Map();
      for (const f of g.files) {
        const key = f.inode_id || f.path;
        if (!byInode.has(key)) byInode.set(key, { total: 0, selected: 0, size: Number(f.size) || 0 });
        const rec = byInode.get(key);
        rec.total += 1;
        if (state.selectedFiles.has(f.path)) rec.selected += 1;
      }
      for (const rec of byInode.values()) {
        if (rec.total > 1 && rec.selected > 0) hasHardlinks = true;
        if (rec.selected === rec.total) freedBytes += rec.size;
      }
    }

    return {
      count: selectedPaths.length,
      paths: selectedPaths,
      freedBytes,
      freedBytesHuman: formatBytes(freedBytes),
      allCopiesGroups,
      hasHardlinks,
    };
  }

  function updateSelectionBar() {
    const bar = $("selectionBar");
    const sum = getSelectionSummary();
    if (sum.count === 0) {
      bar.classList.add("hidden");
      return;
    }
    bar.classList.remove("hidden");
    $("selCount").textContent = String(sum.count);
    $("selFreed").textContent = sum.freedBytesHuman;

    const alertBtn = $("selAllCopiesAlert");
    if (sum.allCopiesGroups.length > 0) {
      alertBtn.classList.remove("hidden");
      $("selAllCopiesAlertText").textContent =
        `Attenzione: ${sum.allCopiesGroups.length} ${sum.allCopiesGroups.length === 1 ? "gruppo ha" : "gruppi hanno"} TUTTE le copie selezionate!`;
    } else {
      alertBtn.classList.add("hidden");
    }
  }

  function getFilteredGroups() {
    const search = state.filterSearch.trim().toLowerCase();
    const dir = state.filterDirectory;
    let list = state.allGroups.filter((g) => {
      if (state.filterOnlyAtRisk && !getGroupSelectionStats(g).allSelected) return false;
      if (dir && !g.files.some((f) => f.directory === dir)) return false;
      if (search && !g.files.some((f) => f.name.toLowerCase().includes(search) || f.path.toLowerCase().includes(search))) {
        return false;
      }
      return true;
    });

    switch (state.filterSort) {
      case "size_desc":
        list = [...list].sort((a, b) => b.size - a.size || b.wasted_bytes - a.wasted_bytes);
        break;
      case "size_asc":
        list = [...list].sort((a, b) => a.size - b.size || b.count - a.count);
        break;
      case "count_desc":
        list = [...list].sort((a, b) => b.count - a.count || b.wasted_bytes - a.wasted_bytes);
        break;
      case "name_asc":
        list = [...list].sort((a, b) => a.files[0].name.localeCompare(b.files[0].name));
        break;
      default:
        list = [...list].sort((a, b) => b.wasted_bytes - a.wasted_bytes || b.size - a.size);
    }
    return list;
  }

  function countDupFilesInDirectory(dir, recursive = false) {
    const sep = dir.includes("\\") ? "\\" : "/";
    const prefix = dir.endsWith(sep) ? dir : dir + sep;
    let count = 0;
    for (const f of state.fileByPath.values()) {
      if (f.directory === dir || (recursive && f.directory.startsWith(prefix))) count++;
    }
    return count;
  }

  function selectFilesInDirectory(dir, recursive = false, select = true) {
    const sep = dir.includes("\\") ? "\\" : "/";
    const prefix = dir.endsWith(sep) ? dir : dir + sep;
    let changed = 0;
    for (const f of state.fileByPath.values()) {
      const match = f.directory === dir || (recursive && f.directory.startsWith(prefix));
      if (!match) continue;
      if (select && !state.selectedFiles.has(f.path)) {
        state.selectedFiles.add(f.path);
        changed++;
      } else if (!select && state.selectedFiles.has(f.path)) {
        state.selectedFiles.delete(f.path);
        changed++;
      }
    }
    renderGroups();
    updateSelectionBar();
    const sum = getSelectionSummary();
    if (select) {
      if (sum.allCopiesGroups.length > 0) {
        showToast(
          `Selezionati ${changed} file in "${dir}". ATTENZIONE: in ${sum.allCopiesGroups.length} gruppi sono ora selezionate TUTTE le copie!`,
          "warning",
          "Verifica copie selezionate"
        );
      } else {
        showToast(`Selezionati ${changed} file nella directory.`, "info");
      }
    } else {
      showToast(`Deselezionati ${changed} file dalla directory.`, "info");
    }
  }

  function renderGroups() {
    const container = $("groupsList");
    const filtered = getFilteredGroups();
    const total = filtered.length;
    const totalPages = Math.max(1, Math.ceil(total / PAGE_SIZE));
    if (state.page >= totalPages) state.page = totalPages - 1;

    $("resultsCountLabel").textContent = `${total} gruppi visualizzati (di ${state.allGroups.length})`;

    if (!total) {
      container.innerHTML = `<div class="card empty-inline">Nessun gruppo corrisponde ai filtri attuali.</div>`;
      $("resultsPagination").classList.add("hidden");
      return;
    }

    const start = state.page * PAGE_SIZE;
    const slice = filtered.slice(start, start + PAGE_SIZE);

    container.innerHTML = slice
      .map((g) => {
        const gStats = getGroupSelectionStats(g);
        const filesHtml = g.files
          .map((f) => {
            const isChecked = state.selectedFiles.has(f.path);
            const dirCount = countDupFilesInDirectory(f.directory, false);
            return `
              <div class="file-row ${isChecked ? "selected-row" : ""}">
                <input type="checkbox" data-file-check="${escapeHtml(f.path)}" ${isChecked ? "checked" : ""}>
                <div class="file-info">
                  <div class="file-name">
                    ${escapeHtml(f.name)}
                    ${f.is_hardlink_in_group ? `<span class="pill pill-risk-medium" title="Condivide lo stesso inode con un altro file del gruppo">Hardlink</span>` : ""}
                  </div>
                  <div class="file-dir">${escapeHtml(f.directory)}</div>
                </div>
                <div class="file-date">${escapeHtml(formatDate(f.mtime_iso))}</div>
                <div class="file-actions">
                  <button type="button" class="btn btn-secondary btn-xs" data-select-dir="${escapeHtml(f.directory)}" title="Seleziona tutti i ${dirCount} file duplicati presenti in questa directory">
                    Seleziona files in questa directory (${dirCount})
                  </button>
                </div>
              </div>
            `;
          })
          .join("");

        return `
          <div class="group-card ${gStats.allSelected ? "at-risk" : ""}">
            <div class="group-header">
              <div class="group-meta">
                <span class="group-title">${escapeHtml(g.size_human)} × ${g.count} copie</span>
                <span class="pill">Recuperabili: ${escapeHtml(g.wasted_bytes_human)}</span>
                ${
                  gStats.allSelected
                    ? `<span class="pill pill-risk-high">⚠ TUTTE le copie selezionate!</span>`
                    : gStats.selectedCount > 0
                      ? `<span class="pill pill-risk-none">${gStats.selectedCount}/${g.count} sel. (sicuro)</span>`
                      : ""
                }
                <span class="group-hash" title="${escapeHtml(g.signature)}">${escapeHtml(g.signature)}</span>
              </div>
              <div class="btn-group">
                <button type="button" class="btn btn-ghost btn-xs" data-group-keep-one="${escapeHtml(g.id)}">Tieni 1 copia</button>
                <button type="button" class="btn btn-ghost btn-xs" data-group-clear="${escapeHtml(g.id)}">Deseleziona</button>
              </div>
            </div>
            <div class="group-files">${filesHtml}</div>
          </div>
        `;
      })
      .join("");

    container.querySelectorAll("[data-file-check]").forEach((cb) => {
      cb.addEventListener("change", () => {
        const p = cb.dataset.fileCheck;
        if (cb.checked) state.selectedFiles.add(p);
        else state.selectedFiles.delete(p);
        renderGroups();
        updateSelectionBar();
      });
    });

    container.querySelectorAll("[data-select-dir]").forEach((btn) => {
      btn.addEventListener("click", () => selectFilesInDirectory(btn.dataset.selectDir, false, true));
    });

    container.querySelectorAll("[data-group-keep-one]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const g = state.allGroups.find((x) => x.id === btn.dataset.groupKeepOne);
        if (!g) return;
        g.files.forEach((f, idx) => {
          if (idx === 0) state.selectedFiles.delete(f.path);
          else state.selectedFiles.add(f.path);
        });
        renderGroups();
        updateSelectionBar();
      });
    });

    container.querySelectorAll("[data-group-clear]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const g = state.allGroups.find((x) => x.id === btn.dataset.groupClear);
        if (!g) return;
        g.files.forEach((f) => state.selectedFiles.delete(f.path));
        renderGroups();
        updateSelectionBar();
      });
    });

    const pag = $("resultsPagination");
    if (totalPages > 1) {
      pag.classList.remove("hidden");
      $("pageInfo").textContent = `Pagina ${state.page + 1} di ${totalPages}`;
      $("btnPagePrev").disabled = state.page === 0;
      $("btnPageNext").disabled = state.page >= totalPages - 1;
    } else {
      pag.classList.add("hidden");
    }
  }

  // Smart bulk selectors
  function smartSelectKeep(strategy) {
    state.selectedFiles.clear();
    for (const g of state.allGroups) {
      const sorted = [...g.files].sort((a, b) => {
        if (strategy === "oldest") return a.mtime - b.mtime || a.path.localeCompare(b.path);
        if (strategy === "newest") return b.mtime - a.mtime || a.path.localeCompare(b.path);
        return a.path.length - b.path.length || a.mtime - b.mtime;
      });
      sorted.forEach((f, idx) => {
        if (idx > 0) state.selectedFiles.add(f.path);
      });
    }
    renderGroups();
    updateSelectionBar();
  }

  // Directory Selection Modal
  function openDirSelectModal() {
    const tbody = $("dirSelectTableBody");
    if (!state.directories.length) {
      tbody.innerHTML = `<tr><td colspan="4" class="empty-inline">Nessuna directory disponibile.</td></tr>`;
    } else {
      tbody.innerHTML = state.directories
        .map(
          (d) => `
          <tr>
            <td class="mono-cell">${escapeHtml(d.directory)}</td>
            <td>${d.file_count}</td>
            <td>${escapeHtml(d.total_bytes_human)}</td>
            <td>
              <div class="btn-group wrap">
                <button type="button" class="btn btn-primary btn-xs" data-ds-exact="${escapeHtml(d.directory)}">Seleziona</button>
                <button type="button" class="btn btn-secondary btn-xs" data-ds-rec="${escapeHtml(d.directory)}">+ Sottodir</button>
                <button type="button" class="btn btn-ghost btn-xs" data-ds-clear="${escapeHtml(d.directory)}">Deseleziona</button>
              </div>
            </td>
          </tr>`
        )
        .join("");

      tbody.querySelectorAll("[data-ds-exact]").forEach((btn) => {
        btn.addEventListener("click", () => selectFilesInDirectory(btn.dataset.dsExact, false, true));
      });
      tbody.querySelectorAll("[data-ds-rec]").forEach((btn) => {
        btn.addEventListener("click", () => selectFilesInDirectory(btn.dataset.dsRec, true, true));
      });
      tbody.querySelectorAll("[data-ds-clear]").forEach((btn) => {
        btn.addEventListener("click", () => selectFilesInDirectory(btn.dataset.dsClear, true, false));
      });
    }
    openModal("modalDirSelect");
  }

  // ---------- Delete Confirmation & All-Copies Guard ----------
  function openDeleteModal() {
    const sum = getSelectionSummary();
    if (sum.count === 0) return;

    $("delModalCount").textContent = String(sum.count);
    $("delModalBytes").textContent = sum.freedBytesHuman;
    $("chkAcceptDeleteAllCopies").checked = false;

    const hlNote = $("delHardlinkNote");
    if (sum.hasHardlinks) {
      hlNote.textContent = "Nota: alcuni file selezionati sono hardlink. Lo spazio su disco viene liberato solo quando l'ultimo hardlink allo stesso inode viene eliminato.";
      hlNote.classList.remove("hidden");
    } else {
      hlNote.classList.add("hidden");
    }

    const hasAllCopies = sum.allCopiesGroups.length > 0;
    $("delSafeNotice").classList.toggle("hidden", hasAllCopies);
    $("delAllCopiesWarning").classList.toggle("hidden", !hasAllCopies);

    const execBtn = $("btnConfirmDeleteExec");
    if (hasAllCopies) {
      $("delModalTitle").textContent = "⚠ Conferma eliminazione di TUTTE le copie";
      $("delAllCopiesList").innerHTML = sum.allCopiesGroups
        .map(
          (g) => `
          <div class="all-copy-group">
            <strong>${escapeHtml(g.files[0].name)}</strong> (${escapeHtml(g.size_human)} — ${g.files.length} copie su ${g.files.length} selezionate)
            <ul>${g.files.map((f) => `<li>${escapeHtml(f.path)}</li>`).join("")}</ul>
          </div>`
        )
        .join("");
      execBtn.textContent = "Elimina comunque TUTTE le copie";
      execBtn.disabled = true;
    } else {
      $("delModalTitle").textContent = "Conferma eliminazione duplicati";
      execBtn.textContent = "Elimina definitivamente";
      execBtn.disabled = false;
    }

    openModal("modalDeleteConfirm");
  }

  async function executeDeletion() {
    const sum = getSelectionSummary();
    if (sum.count === 0 || !state.currentJobId) return;
    const allowAll = $("chkAcceptDeleteAllCopies").checked;

    const execBtn = $("btnConfirmDeleteExec");
    execBtn.disabled = true;
    try {
      const res = await rpcCall("DuplicateFinder", "deleteFiles", {
        job_id: state.currentJobId,
        paths: sum.paths,
        allow_delete_all_copies: allowAll,
      });

      if (res.status === "confirmation_required") {
        // Server double-guard caught it
        openDeleteModal();
        showToast(res.message, "warning");
        return;
      }

      closeModal("modalDeleteConfirm");
      state.selectedFiles.clear();
      const msg = `Eliminati ${res.deleted_count} file (${res.freed_bytes_human} liberati).` +
        (res.failed_count > 0 ? ` ${res.failed_count} errori.` : "");
      showToast(msg, res.failed_count > 0 ? "warning" : "success", "Eliminazione completata");
      await loadResults(state.currentJobId);
      await loadNotifications(false);
    } catch (err) {
      showToast(err.message, "error", "Errore eliminazione");
    } finally {
      execBtn.disabled = false;
    }
  }

  // ---------- History ----------
  async function loadHistory() {
    try {
      const data = await rpcCall("DuplicateFinder", "getHistory", {});
      const jobs = data.jobs || [];
      const tbody = $("historyTableBody");
      if (!jobs.length) {
        tbody.innerHTML = `<tr><td colspan="8" class="empty-inline">Nessuna scansione registrata.</td></tr>`;
      } else {
        tbody.innerHTML = jobs
          .map(
            (j) => `
            <tr>
              <td>${escapeHtml(formatDate(j.started_at))}</td>
              <td><span class="status-chip status-${escapeHtml(j.status)}">${escapeHtml(statusLabel(j.status))}</span></td>
              <td>${escapeHtml(j.algorithm_name || j.algorithm)}</td>
              <td class="mono-cell">${escapeHtml((j.paths || []).join(", "))}</td>
              <td>${Number(j.percent || 0).toFixed(1)}%</td>
              <td>${Number(j.groups_found || 0)}</td>
              <td>${escapeHtml(j.wasted_bytes_human || "0 B")}</td>
              <td>
                <div class="btn-group">
                  ${j.status === "completed" ? `<button class="btn btn-primary btn-xs" data-open-job="${escapeHtml(j.job_id)}" type="button">Apri</button>` : ""}
                  ${j.status !== "running" ? `<button class="btn btn-danger-outline btn-xs" data-clear-job="${escapeHtml(j.job_id)}" type="button">Rimuovi</button>` : ""}
                </div>
              </td>
            </tr>`
          )
          .join("");

        tbody.querySelectorAll("[data-open-job]").forEach((btn) => {
          btn.addEventListener("click", async () => {
            await loadResults(btn.dataset.openJob);
            switchTab("results");
          });
        });
        tbody.querySelectorAll("[data-clear-job]").forEach((btn) => {
          btn.addEventListener("click", async () => {
            if (!confirm("Rimuovere questa scansione e i relativi risultati?")) return;
            try {
              await rpcCall("DuplicateFinder", "clearJob", { job_id: btn.dataset.clearJob });
              showToast("Job rimosso dalla cronologia.", "info");
              loadHistory();
            } catch (err) {
              showToast(err.message, "error");
            }
          });
        });
      }

      const deletions = data.deletions || [];
      const dtbody = $("deletionsTableBody");
      if (!deletions.length) {
        dtbody.innerHTML = `<tr><td colspan="5" class="empty-inline">Nessuna eliminazione effettuata.</td></tr>`;
      } else {
        dtbody.innerHTML = deletions
          .map(
            (d) => `
            <tr>
              <td>${escapeHtml(formatDate(d.deleted_at))}</td>
              <td>${Number(d.deleted_count || 0)}</td>
              <td>${Number(d.failed_count || 0)}</td>
              <td>${escapeHtml(d.freed_bytes_human || "0 B")}</td>
              <td>${d.all_copies_allowed && d.all_copies_groups_count > 0 ? `Sì (${d.all_copies_groups_count} gruppi)` : "No"}</td>
            </tr>`
          )
          .join("");
      }
    } catch (err) {
      showToast(err.message, "error", "Errore caricamento cronologia");
    }
  }

  // ---------- Event Binding ----------
  function bindEvents() {
    $("btnAboutOpenSource").addEventListener("click", () => openModal("modalAbout"));
    $("btnOpenAboutFooter").addEventListener("click", () => openModal("modalAbout"));
    $("btnThemeToggle").addEventListener("click", toggleTheme);

    $("btnBrowserNotif").addEventListener("click", async () => {
      if (!("Notification" in window)) {
        showToast("Il browser non supporta le notifiche desktop.", "warning");
        return;
      }
      if (Notification.permission === "granted") {
        state.desktopNotifEnabled = !state.desktopNotifEnabled;
        localStorage.setItem("omv_df_desktop_notif", state.desktopNotifEnabled ? "1" : "0");
        showToast(
          state.desktopNotifEnabled ? "Notifiche desktop abilitate." : "Notifiche desktop disabilitate.",
          "info"
        );
        return;
      }
      const perm = await Notification.requestPermission();
      if (perm === "granted") {
        state.desktopNotifEnabled = true;
        localStorage.setItem("omv_df_desktop_notif", "1");
        showToast("Notifiche desktop abilitate!", "success");
      } else {
        showToast("Permesso notifiche desktop negato.", "warning");
      }
    });

    $("btnNotifPanel").addEventListener("click", (e) => {
      e.stopPropagation();
      $("notifPanel").classList.toggle("hidden");
    });
    document.addEventListener("click", (e) => {
      if (!$("notifPanel").contains(e.target) && e.target !== $("btnNotifPanel")) {
        $("notifPanel").classList.add("hidden");
      }
    });
    $("btnDismissAllNotif").addEventListener("click", async () => {
      await rpcCall("DuplicateFinder", "dismissNotification", { all: true });
      loadNotifications(false);
    });

    document.querySelectorAll(".tab-btn").forEach((btn) => {
      btn.addEventListener("click", () => switchTab(btn.dataset.tab));
    });
    document.querySelectorAll("[data-goto-tab]").forEach((btn) => {
      btn.addEventListener("click", () => switchTab(btn.dataset.gotoTab));
    });

    document.querySelectorAll("[data-close-modal]").forEach((btn) => {
      btn.addEventListener("click", () => closeModal(btn.dataset.closeModal));
    });

    $("bgStatusPill").addEventListener("click", () => {
      $("progressCard").scrollIntoView({ behavior: "smooth", block: "start" });
    });

    // Scan paths
    $("btnAddManualPath").addEventListener("click", () => {
      addPath($("manualPathInput").value);
      $("manualPathInput").value = "";
    });
    $("manualPathInput").addEventListener("keydown", (e) => {
      if (e.key === "Enter") {
        e.preventDefault();
        addPath($("manualPathInput").value);
        $("manualPathInput").value = "";
      }
    });
    $("btnOpenDirBrowser").addEventListener("click", () => {
      openModal("modalDirBrowser");
      browseDirectory(state.dirBrowserPath || "/");
    });
    $("btnDirUp").addEventListener("click", () => {
      if (state.dirBrowserParent) browseDirectory(state.dirBrowserParent);
    });
    $("btnDirGo").addEventListener("click", () => browseDirectory($("dirBrowserCurrent").value));
    $("dirShowHidden").addEventListener("change", () => browseDirectory(state.dirBrowserPath));
    $("btnDirSelectCurrent").addEventListener("click", () => {
      addPath(state.dirBrowserPath);
      closeModal("modalDirBrowser");
    });

    // Scan lifecycle
    $("btnStartScan").addEventListener("click", startScan);
    $("btnCancelScan").addEventListener("click", cancelScan);
    $("btnViewProgressResults").addEventListener("click", async () => {
      if (state.lastStatus && state.lastStatus.job_id) {
        await loadResults(state.lastStatus.job_id);
      }
      switchTab("results");
    });
    $("btnHideProgress").addEventListener("click", () => {
      if (state.lastStatus) state.progressDismissedJobId = state.lastStatus.job_id;
      $("progressCard").classList.add("hidden");
    });

    // Filters & sorting
    $("filterSearch").addEventListener("input", (e) => {
      state.filterSearch = e.target.value;
      state.page = 0;
      renderGroups();
    });
    $("filterDirectory").addEventListener("change", (e) => {
      state.filterDirectory = e.target.value;
      state.page = 0;
      renderGroups();
    });
    $("filterSort").addEventListener("change", (e) => {
      state.filterSort = e.target.value;
      state.page = 0;
      renderGroups();
    });
    $("filterOnlyAtRisk").addEventListener("change", (e) => {
      state.filterOnlyAtRisk = e.target.checked;
      state.page = 0;
      renderGroups();
    });
    $("btnPagePrev").addEventListener("click", () => {
      if (state.page > 0) { state.page--; renderGroups(); }
    });
    $("btnPageNext").addEventListener("click", () => {
      state.page++;
      renderGroups();
    });

    // Bulk selection buttons
    $("btnSelectKeepOldest").addEventListener("click", () => smartSelectKeep("oldest"));
    $("btnSelectKeepNewest").addEventListener("click", () => smartSelectKeep("newest"));
    $("btnSelectKeepShortest").addEventListener("click", () => smartSelectKeep("shortest"));
    $("btnOpenDirSelectModal").addEventListener("click", openDirSelectModal);
    $("btnDeselectAll").addEventListener("click", () => {
      state.selectedFiles.clear();
      renderGroups();
      updateSelectionBar();
    });
    $("btnClearSelBar").addEventListener("click", () => {
      state.selectedFiles.clear();
      renderGroups();
      updateSelectionBar();
    });

    // Jump to at-risk groups
    $("selAllCopiesAlert").addEventListener("click", () => {
      state.filterOnlyAtRisk = true;
      $("filterOnlyAtRisk").checked = true;
      state.page = 0;
      renderGroups();
      switchTab("results");
    });

    // Deletion modal
    $("btnDeleteSelected").addEventListener("click", openDeleteModal);
    $("chkAcceptDeleteAllCopies").addEventListener("change", (e) => {
      $("btnConfirmDeleteExec").disabled = !e.target.checked;
    });
    $("btnChoiceManualDeselect").addEventListener("click", () => {
      closeModal("modalDeleteConfirm");
      state.filterOnlyAtRisk = true;
      $("filterOnlyAtRisk").checked = true;
      state.page = 0;
      renderGroups();
      switchTab("results");
      showToast("Mostrati solo i gruppi a rischio: deseleziona manualmente almeno una copia per gruppo.", "info");
    });
    $("btnChoiceAutoKeepOne").addEventListener("click", () => {
      const sum = getSelectionSummary();
      for (const g of sum.allCopiesGroups) {
        const oldest = [...g.files].sort((a, b) => a.mtime - b.mtime || a.path.localeCompare(b.path))[0];
        if (oldest) state.selectedFiles.delete(oldest.path);
      }
      renderGroups();
      updateSelectionBar();
      openDeleteModal();
    });
    $("btnConfirmDeleteExec").addEventListener("click", executeDeletion);

    // History
    $("btnRefreshHistory").addEventListener("click", loadHistory);
    $("btnExportHistory").addEventListener("click", async () => {
      try {
        const res = await rpcCall("DuplicateFinder", "exportHistory", {});
        const blob = new Blob([res.content || ""], { type: "text/plain;charset=utf-8" });
        const url = URL.createObjectURL(blob);
        const a = document.createElement("a");
        a.href = url;
        a.download = res.filename || "omv-duplicatefinder-cronologia.txt";
        document.body.appendChild(a);
        a.click();
        a.remove();
        URL.revokeObjectURL(url);
      } catch (err) {
        showToast(err.message, "error", "Errore esportazione cronologia");
      }
    });
    $("btnClearAllHistory").addEventListener("click", async () => {
      if (!confirm("Eliminare tutta la cronologia delle scansioni e il registro eliminazioni?")) return;
      try {
        await rpcCall("DuplicateFinder", "clearAllHistory", {});
        showToast("Cronologia eliminata.", "info");
        loadHistory();
      } catch (err) {
        showToast(err.message, "error", "Errore eliminazione cronologia");
      }
    });

    // Auth header buttons & modals
    $("btnChangePassHeader").addEventListener("click", () => openChangePasswordModal(false));
    $("btnLogout").addEventListener("click", async () => {
      try {
        await rpcCall("DuplicateFinder", "authLogout", {});
      } catch {
        // ignore
      }
      state.dfToken = "";
      localStorage.removeItem("omv_df_token");
      if (state.pollTimer) clearTimeout(state.pollTimer);
      updateAuthHeaderButtons(false);
      openModal("modalLogin");
    });

    $("loginForm").addEventListener("submit", async (e) => {
      e.preventDefault();
      $("loginError").classList.add("hidden");
      try {
        const res = await rpcCall("DuplicateFinder", "authLogin", {
          username: $("loginUser").value,
          password: $("loginPass").value,
        });
        if (res && res.token) {
          state.dfToken = res.token;
          localStorage.setItem("omv_df_token", res.token);
          state.authenticatedUser = res.username || "admin";
          closeModal("modalLogin");
          if (res.must_change_password) {
            updateAuthHeaderButtons(true, false);
            openChangePasswordModal(true);
          } else {
            updateAuthHeaderButtons(true, true);
            bootstrap();
          }
        }
      } catch (err) {
        $("loginError").textContent = err.message;
        $("loginError").classList.remove("hidden");
      }
    });

    $("changePasswordForm").addEventListener("submit", async (e) => {
      e.preventDefault();
      $("cpError").classList.add("hidden");
      const curPw = $("cpCurrentPass").value;
      const newPw = $("cpNewPass").value;
      const confPw = $("cpConfirmPass").value;
      if (newPw !== confPw) {
        $("cpError").textContent = "Le due nuove password non coincidono.";
        $("cpError").classList.remove("hidden");
        return;
      }
      try {
        await rpcCall("DuplicateFinder", "authChangePassword", {
          current_password: curPw,
          new_password: newPw,
        });
        const wasForced = state.mustChangePassword;
        state.mustChangePassword = false;
        closeModal("modalChangePassword");
        showToast("Password aggiornata con successo.", "success");
        if (wasForced) {
          bootstrap();
        }
      } catch (err) {
        $("cpError").textContent = err.message;
        $("cpError").classList.remove("hidden");
      }
    });
  }

  async function loadServiceSettings() {
    try {
      const cfg = await rpcCall("DuplicateFinder", "getSettings", {});
      state.serviceEnabled = cfg && cfg.enable !== undefined ? !!cfg.enable : true;
    } catch {
      state.serviceEnabled = true;
    }
    $("serviceDisabledBanner").classList.toggle("hidden", state.serviceEnabled);
    renderSelectedPaths();
  }

  async function bootstrap() {
    try {
      const auth = await rpcCall("DuplicateFinder", "authStatus", {});
      if (!auth || !auth.authenticated) {
        updateAuthHeaderButtons(false, false);
        openModal("modalLogin");
        return;
      }
      state.authenticatedUser = auth.username || "admin";
      if (auth.must_change_password) {
        updateAuthHeaderButtons(true, false);
        openChangePasswordModal(true);
        return;
      }

      updateAuthHeaderButtons(true, true);
      await loadServiceSettings();
      await loadAlgorithms();
      await loadSharedFolders();
      await loadResults();
      await loadNotifications(false);
      await pollStatusAndNotifications();
    } catch (err) {
      if (!state.dfToken) {
        updateAuthHeaderButtons(false, false);
        openModal("modalLogin");
      } else if (err && err.message) {
        showToast(err.message, "error");
      }
    }
  }

  initTheme();
  bindEvents();
  bootstrap();
})();
