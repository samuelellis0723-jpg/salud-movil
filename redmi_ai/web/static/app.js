/* SaludMovil Web Cockpit Application (7-View Stitch Edition) */
(() => {
  "use strict";

  const tokenMeta = document.querySelector('meta[name="saludmovil-token"]');
  const TOKEN = tokenMeta ? tokenMeta.getAttribute("content") || "" : "";

  const VIEW_META = {
    dashboard: ["Dashboard", "Telemetría en vivo y estado general del dispositivo"],
    optimizer: ["Optimizador", "Gestión controlada de paquetes, RAM/CPU y permisos"],
    ads: ["Anuncios", "Investigación multi-señal y vigilancia en tiempo real"],
    installer: ["Instalador APK", "Instalación local o desde GitHub Releases vía ADB"],
    history: ["Historial", "Bitácora auditable con reversión en un clic"],
    terminal: ["Terminal IA", "Sesión PTY real con ANDROID_SERIAL heredado"],
    settings: ["Ajustes", "Tema, intervalo de telemetría y accesos rápidos"],
  };

  const ARC_LENGTH = 188.5;

  const state = {
    activeView: "dashboard",
    deviceId: null,
    devices: [],
    inspection: null,
    optimizer: [],
    telemetry: null,
    history: [],
    optFilter: "all",
    optQuery: "",
    adsConfidence: "all",
    historyFilter: "all",
    historyQuery: "",
    selectedApkFile: null,
    githubPreviewUrl: null,
    telemetryWs: null,
    adsWatchWs: null,
    adsWatching: false,
    terminalManager: null,
  };

  const $ = (id) => document.getElementById(id);

  function showToast(message, kind = "info") {
    const container = $("toast-container");
    if (!container) return;
    const item = document.createElement("div");
    item.className = `toast${kind === "error" ? " is-error" : kind === "success" ? " is-success" : ""}`;
    item.textContent = message;
    container.appendChild(item);
    setTimeout(() => item.remove(), 4500);
  }

  async function apiFetch(url, options = {}) {
    const headers = Object.assign({}, options.headers || {}, {
      "X-SaludMovil-Token": TOKEN,
    });
    if (options.body && typeof options.body === "string" && !headers["Content-Type"]) {
      headers["Content-Type"] = "application/json";
    }
    const resp = await fetch(url, Object.assign({}, options, { headers }));
    const data = await resp.json().catch(() => ({}));
    if (!resp.ok) {
      throw new Error(data.error || `Error HTTP ${resp.status}`);
    }
    return data;
  }

  function makeBadge(text, variant = "info") {
    const span = document.createElement("span");
    span.className = `badge badge-${variant}`;
    span.textContent = text;
    return span;
  }

  function makeBtn(label, className, onClick) {
    const btn = document.createElement("button");
    btn.type = "button";
    btn.className = className;
    btn.textContent = label;
    btn.addEventListener("click", onClick);
    return btn;
  }

  function applyTheme(choice) {
    const root = document.documentElement;
    if (choice === "light" || choice === "dark") {
      root.setAttribute("data-theme", choice);
    } else {
      root.removeAttribute("data-theme");
      choice = "system";
    }
    try {
      localStorage.setItem("saludmovil_theme", choice);
    } catch (_) {}
    document.querySelectorAll("[data-theme-choice]").forEach((btn) => {
      btn.classList.toggle("is-active", btn.dataset.themeChoice === choice);
    });
  }

  function mountTerminalInto(stageId) {
    const stage = $(stageId);
    const mount = $("terminal-mount");
    if (!stage || !mount) return;
    mount.hidden = false;
    if (mount.parentElement !== stage) {
      stage.appendChild(mount);
    }
    if (state.terminalManager) {
      state.terminalManager.openDefaultIfEmpty();
      requestAnimationFrame(() => state.terminalManager.fitActive());
    }
  }

  function switchView(viewName) {
    if (!VIEW_META[viewName]) viewName = "dashboard";
    state.activeView = viewName;

    document.querySelectorAll(".nav-item[data-view]").forEach((btn) => {
      btn.classList.toggle("is-active", btn.dataset.view === viewName);
    });
    document.querySelectorAll("[data-view-panel]").forEach((panel) => {
      panel.hidden = panel.dataset.viewPanel !== viewName;
    });

    const [title, subtitle] = VIEW_META[viewName];
    $("topbar-title").textContent = title;
    $("topbar-subtitle").textContent = subtitle;

    const sidebar = $("sidebar");
    if (sidebar) sidebar.classList.remove("is-open");

    if (viewName === "terminal") {
      $("terminal-drawer").hidden = true;
      mountTerminalInto("terminal-page-stage");
    } else if (viewName === "history") {
      loadHistory();
    }
  }

  function setGauge(arcId, valueId, badgeId, percent) {
    const clamped = Math.max(0, Math.min(100, Number.isFinite(percent) ? percent : 0));
    const offset = ARC_LENGTH * (1 - clamped / 100);
    const arc = $(arcId);
    if (arc) {
      arc.setAttribute("stroke-dashoffset", offset.toFixed(1));
    }
    const display = Number.isFinite(percent) ? `${Math.round(clamped)}%` : "--%";
    if ($(valueId)) $(valueId).textContent = display;
    if ($(badgeId)) $(badgeId).textContent = display;
  }

  function renderTelemetry(t) {
    if (!t) return;
    state.telemetry = t;

    const batPct = t.battery_level != null ? `${t.battery_level}%` : "--%";
    const batTemp = t.battery_temp_c != null ? `${t.battery_temp_c} °C` : "-- °C";
    const batStatus = t.battery_status ? ` · ${t.battery_status}` : "";
    $("metric-battery").textContent = batPct;
    $("metric-battery-sub").textContent = `${batTemp}${batStatus}`;

    setGauge("gauge-ram-arc", "gauge-ram-value", "gauge-ram-badge", t.ram_used_percent);
    $("gauge-ram-sub").textContent =
      t.ram_used_mb != null && t.ram_total_mb != null
        ? `${t.ram_used_mb} MB / ${t.ram_total_mb} MB`
        : "RAM no disponible";

    setGauge("gauge-zram-arc", "gauge-zram-value", "gauge-zram-badge", t.zram_used_percent);
    $("gauge-zram-sub").textContent =
      t.zram_used_mb != null && t.zram_total_mb != null
        ? `${t.zram_used_mb} MB / ${t.zram_total_mb} MB`
        : "ZRAM sin datos";

    setGauge("gauge-cpu-arc", "gauge-cpu-value", "gauge-cpu-badge", t.cpu_usage_percent);
    const topProc = Array.isArray(t.top_cpu) && t.top_cpu.length > 0 ? t.top_cpu[0] : null;
    $("gauge-cpu-sub").textContent = topProc
      ? `Top: ${topProc.process || topProc.name || "proceso"}`
      : "Procesos activos en vivo";
  }

  function renderDevices(devices) {
    state.devices = devices || [];
    const select = $("device-select");
    const opts = [];

    if (state.devices.length === 0) {
      const opt = document.createElement("option");
      opt.value = "";
      opt.textContent = "Sin dispositivos ADB";
      opts.push(opt);
      state.deviceId = null;
    } else {
      for (const dev of state.devices) {
        const opt = document.createElement("option");
        opt.value = dev.device_id;
        opt.textContent = `${dev.model || "Android"} (${dev.serial}) · ${dev.state}`;
        opts.push(opt);
      }
      if (!state.deviceId || !state.devices.some((d) => d.device_id === state.deviceId)) {
        const authDev = state.devices.find((d) => d.state === "device");
        state.deviceId = authDev ? authDev.device_id : state.devices[0].device_id;
      }
    }
    select.replaceChildren(...opts);
    if (state.deviceId) {
      select.value = state.deviceId;
    }

    const active = state.devices.find((d) => d.device_id === state.deviceId) || null;
    const dot = $("sidebar-status-dot");
    if (active && active.state === "device") {
      dot.classList.add("is-online");
      $("sidebar-device-state").textContent = "Conectado";
      $("sidebar-device-model").textContent = active.model || "Android";
      $("sidebar-device-meta").textContent = `Serial: ${active.serial}`;
      $("hero-device-name").textContent = active.model || "Dispositivo Android";
      $("hero-device-meta").textContent = `Serial ${active.serial} · Estado: ${active.state}`;
      if (state.terminalManager) state.terminalManager.setSerialDisplay(active.serial);
    } else {
      dot.classList.remove("is-online");
      $("sidebar-device-state").textContent = active ? active.state : "Sin dispositivo";
      $("sidebar-device-model").textContent = active ? active.model || "Pendiente" : "Conecta un Android por USB";
      $("sidebar-device-meta").textContent = "Depuración USB requerida";
      $("hero-device-name").textContent = active ? `${active.model || "Dispositivo"} (${active.state})` : "Esperando dispositivo ADB…";
      $("hero-device-meta").textContent = "Conecta tu teléfono con Depuración USB activada o pulsa Re-escanear.";
      if (state.terminalManager) state.terminalManager.setSerialDisplay("—");
    }
  }

  function buildActionButtons(item) {
    const wrap = document.createElement("div");
    wrap.className = "action-btn-row";
    if (item.is_protected) {
      wrap.appendChild(makeBadge("Protegido", "info"));
      return wrap;
    }
    const actions = Array.isArray(item.allowed_actions) ? item.allowed_actions : [];
    if (actions.includes("disable")) {
      wrap.appendChild(
        makeBtn("Deshabilitar", "btn btn-secondary btn-sm", () =>
          previewAndRunAction("disable", item.package)
        )
      );
    }
    if (actions.includes("enable")) {
      wrap.appendChild(
        makeBtn("Habilitar", "btn btn-emerald btn-sm", () =>
          previewAndRunAction("enable", item.package)
        )
      );
    }
    if (actions.includes("uninstall_user")) {
      wrap.appendChild(
        makeBtn("Desinstalar", "btn btn-danger btn-sm", () =>
          previewAndRunAction("uninstall_user", item.package)
        )
      );
    }
    if (actions.includes("uninstall_system")) {
      wrap.appendChild(
        makeBtn("Quitar (user 0)", "btn btn-danger btn-sm", () =>
          previewAndRunAction("uninstall_system", item.package)
        )
      );
    }
    return wrap;
  }

  function renderDashboardTopAndStorage() {
    const tbody = $("dashboard-top-table");
    const topItems = (state.optimizer || []).slice(0, 6);
    if (topItems.length === 0) {
      const tr = document.createElement("tr");
      const td = document.createElement("td");
      td.colSpan = 4;
      td.className = "empty-cell";
      td.textContent = "Sin datos de paquetes aún.";
      tr.appendChild(td);
      tbody.replaceChildren(tr);
    } else {
      const rows = topItems.map((item) => {
        const tr = document.createElement("tr");
        const tdPkg = document.createElement("td");
        const spanPkg = document.createElement("span");
        spanPkg.className = "pkg-name";
        spanPkg.textContent = item.package;
        tdPkg.appendChild(spanPkg);

        const tdRes = document.createElement("td");
        tdRes.textContent = `${item.ram_mb ?? 0} MB · ${item.cpu_percent ?? 0}%`;

        const tdSig = document.createElement("td");
        if (item.known_ad_related) {
          tdSig.appendChild(makeBadge(`Ad: ${item.ad_confidence || "Sí"}`, "warn"));
        } else if (item.has_overlay) {
          tdSig.appendChild(makeBadge("Overlay", "warn"));
        } else {
          tdSig.appendChild(makeBadge(item.is_system ? "Sistema" : "Usuario", "info"));
        }

        const tdAct = document.createElement("td");
        tdAct.appendChild(buildActionButtons(item));

        tr.append(tdPkg, tdRes, tdSig, tdAct);
        return tr;
      });
      tbody.replaceChildren(...rows);
    }

    const storageHost = $("dashboard-storage-list");
    const partitions = state.inspection?.storage?.partitions || [];
    if (partitions.length === 0) {
      const empty = document.createElement("div");
      empty.className = "empty-cell";
      empty.textContent = "Sin datos de almacenamiento disponibles.";
      storageHost.replaceChildren(empty);
    } else {
      const cards = partitions.slice(0, 4).map((p) => {
        const card = document.createElement("div");
        card.className = "list-card";
        const left = document.createElement("div");
        const title = document.createElement("strong");
        title.textContent = p.mount || p.filesystem || "Partición";
        const sub = document.createElement("div");
        sub.className = "muted-text";
        sub.textContent = `${p.used || "?"} usado de ${p.size || "?"}`;
        left.append(title, sub);
        const badge = makeBadge(p.use_percent || "OK", "info");
        card.append(left, badge);
        return card;
      });
      storageHost.replaceChildren(...cards);
    }
  }

  function renderOptimizerTable() {
    const tbody = $("optimizer-table");
    const q = state.optQuery.trim().toLowerCase();
    const filtered = (state.optimizer || []).filter((item) => {
      if (q && !String(item.package || "").toLowerCase().includes(q)) return false;
      if (state.optFilter === "ads") return Boolean(item.known_ad_related || item.has_overlay);
      if (state.optFilter === "heavy") return (item.ram_mb || 0) >= 40 || (item.cpu_percent || 0) >= 5;
      if (state.optFilter === "user") return !item.is_system;
      if (state.optFilter === "disabled") return !item.is_enabled;
      return true;
    });

    $("optimizer-count").textContent = `${filtered.length} paquetes`;

    if (filtered.length === 0) {
      const tr = document.createElement("tr");
      const td = document.createElement("td");
      td.colSpan = 5;
      td.className = "empty-cell";
      td.textContent = "No hay paquetes que coincidan con el filtro actual.";
      tr.appendChild(td);
      tbody.replaceChildren(tr);
      return;
    }

    const rows = filtered.map((item) => {
      const tr = document.createElement("tr");

      const tdPkg = document.createElement("td");
      const pkg = document.createElement("div");
      pkg.className = "pkg-name";
      pkg.textContent = item.package;
      tdPkg.appendChild(pkg);
      if (Array.isArray(item.notes) && item.notes.length > 0) {
        const note = document.createElement("div");
        note.className = "muted-text";
        note.textContent = item.notes.join(" · ");
        tdPkg.appendChild(note);
      }

      const tdType = document.createElement("td");
      tdType.appendChild(makeBadge(item.is_system ? "Sistema" : "Usuario", item.is_system ? "info" : "emerald"));
      if (!item.is_enabled) {
        tdType.appendChild(document.createTextNode(" "));
        tdType.appendChild(makeBadge("Deshabilitado", "warn"));
      }

      const tdRes = document.createElement("td");
      tdRes.textContent = `${item.ram_mb ?? 0} MB · ${item.cpu_percent ?? 0}%`;

      const tdSig = document.createElement("td");
      if (item.known_ad_related) {
        tdSig.appendChild(makeBadge(`Anuncios (${item.ad_confidence || "Media"})`, "warn"));
      } else if (item.has_overlay) {
        tdSig.appendChild(makeBadge("Overlay", "warn"));
      } else {
        tdSig.appendChild(makeBadge(`Score ${item.score ?? 0}`, "info"));
      }

      const tdAct = document.createElement("td");
      tdAct.appendChild(buildActionButtons(item));

      tr.append(tdPkg, tdType, tdRes, tdSig, tdAct);
      return tr;
    });
    tbody.replaceChildren(...rows);
  }

  function renderAdsView() {
    const sysHost = $("ads-system-settings");
    const settings = state.inspection?.ads?.system_ad_settings || {};
    const entries = Object.entries(settings);
    if (entries.length === 0) {
      const empty = document.createElement("div");
      empty.className = "empty-cell";
      empty.textContent = "Sin ajustes de anuncios leídos aún.";
      sysHost.replaceChildren(empty);
    } else {
      const items = entries.map(([key, val]) => {
        const box = document.createElement("div");
        box.className = "kv-item";
        const label = document.createElement("span");
        label.textContent = key;
        const strong = document.createElement("strong");
        strong.textContent = String(val);
        box.append(label, strong);
        return box;
      });
      sysHost.replaceChildren(...items);
    }

    const listHost = $("ads-findings-list");
    const findings = (state.inspection?.ads?.findings || []).filter((f) => {
      if (state.adsConfidence === "all") return true;
      return f.confidence === state.adsConfidence;
    });

    if (findings.length === 0) {
      const empty = document.createElement("div");
      empty.className = "empty-cell";
      empty.textContent = "Sin hallazgos para el nivel de confianza seleccionado.";
      listHost.replaceChildren(empty);
      return;
    }

    const cards = findings.map((f) => {
      const card = document.createElement("div");
      card.className = "list-card";

      const left = document.createElement("div");
      const title = document.createElement("div");
      title.className = "pkg-name";
      title.textContent = f.package || f.title || "Paquete detectado";
      const summary = document.createElement("div");
      summary.className = "muted-text";
      summary.textContent = f.evidence || f.recommended_action || f.risks || "Señal publicitaria detectada";
      left.append(title, summary);

      const right = document.createElement("div");
      right.className = "action-btn-row";
      const conf = f.confidence || "Media";
      right.appendChild(makeBadge(conf, conf === "Alta" ? "danger" : conf === "Media" ? "warn" : "info"));
      if (f.package) {
        right.appendChild(
          makeBtn("Deshabilitar", "btn btn-secondary btn-sm", () =>
            previewAndRunAction("disable", f.package)
          )
        );
      }

      card.append(left, right);
      return card;
    });
    listHost.replaceChildren(...cards);
  }

  function renderHistoryList() {
    const host = $("history-list");
    const q = state.historyQuery.trim().toLowerCase();
    const filtered = (state.history || []).filter((entry) => {
      if (q) {
        const hay = `${entry.target || ""} ${entry.command || ""} ${entry.event_type || ""}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      if (state.historyFilter === "reversible") return Boolean(entry.can_rollback && entry.rollback_command);
      if (state.historyFilter === "failed") return entry.status !== "ok" && entry.status !== "success";
      return true;
    });

    if (filtered.length === 0) {
      const empty = document.createElement("div");
      empty.className = "empty-cell";
      empty.textContent = "No hay eventos que coincidan con el filtro.";
      host.replaceChildren(empty);
      return;
    }

    const cards = filtered.map((entry) => {
      const card = document.createElement("div");
      card.className = "list-card";

      const left = document.createElement("div");
      const title = document.createElement("strong");
      title.textContent = `${entry.event_type || "acción"} · ${entry.target || "sistema"}`;
      const meta = document.createElement("div");
      meta.className = "muted-text";
      meta.textContent = `${entry.timestamp || ""} · ${entry.command || ""}`;
      left.append(title, meta);

      const right = document.createElement("div");
      right.className = "action-btn-row";
      const ok = entry.status === "ok" || entry.status === "success";
      right.appendChild(makeBadge(entry.status || "unknown", ok ? "emerald" : "danger"));

      if (entry.command) {
        right.appendChild(
          makeBtn("Copiar", "btn btn-ghost btn-sm", async () => {
            try {
              await navigator.clipboard.writeText(entry.command);
              showToast("Comando copiado al portapapeles.", "success");
            } catch (_) {
              showToast("No se pudo copiar el comando.", "error");
            }
          })
        );
      }
      if (entry.can_rollback && entry.rollback_command) {
        right.appendChild(
          makeBtn("Deshacer", "btn btn-secondary btn-sm", () => runRollback(entry))
        );
      }

      card.append(left, right);
      return card;
    });
    host.replaceChildren(...cards);
  }

  async function loadHistory() {
    try {
      const data = await apiFetch("/api/history");
      state.history = data.history || [];
      renderHistoryList();
    } catch (err) {
      showToast(err.message, "error");
    }
  }

  function openConfirmDialog({ title, what, command, rollback, warning, requireTyped }) {
    const dialog = $("confirm-dialog");
    dialog.returnValue = "";
    $("confirm-title").textContent = title || "Confirmar acción";
    $("confirm-what").textContent = what || "";
    $("confirm-command").textContent = command || "";
    $("confirm-rollback").textContent = rollback || "No reversible automáticamente";

    const warnEl = $("confirm-warning");
    if (warning) {
      warnEl.textContent = warning;
      warnEl.hidden = false;
    } else {
      warnEl.hidden = true;
    }

    const reinfWrap = $("confirm-reinforced-wrap");
    const reinfInput = $("confirm-reinforced-input");
    const acceptBtn = $("confirm-accept-btn");
    reinfInput.value = "";
    if (requireTyped) {
      reinfWrap.hidden = false;
      acceptBtn.disabled = true;
      reinfInput.oninput = () => {
        acceptBtn.disabled = reinfInput.value.trim().toUpperCase() !== "DESINSTALAR";
      };
    } else {
      reinfWrap.hidden = true;
      acceptBtn.disabled = false;
      reinfInput.oninput = null;
    }

    return new Promise((resolve) => {
      const cleanup = () => {
        $("confirm-cancel-btn").removeEventListener("click", onCancel);
        $("confirm-accept-btn").removeEventListener("click", onAccept);
        dialog.removeEventListener("close", onClose);
      };
      const onCancel = () => {
        cleanup();
        dialog.close("cancel");
        resolve(false);
      };
      const onAccept = () => {
        cleanup();
        dialog.close("confirm");
        resolve(true);
      };
      const onClose = () => {
        cleanup();
        resolve(dialog.returnValue === "confirm");
      };
      $("confirm-cancel-btn").addEventListener("click", onCancel);
      $("confirm-accept-btn").addEventListener("click", onAccept);
      dialog.addEventListener("close", onClose);
      dialog.showModal();
    });
  }

  async function previewAndRunAction(action, target, permission = null) {
    try {
      const preview = await apiFetch("/api/actions/preview", {
        method: "POST",
        body: JSON.stringify({
          device_id: state.deviceId,
          action,
          target,
          permission,
        }),
      });
      if (!preview.allowed) {
        showToast(preview.policy_reason || "Acción bloqueada por política de seguridad.", "error");
        return;
      }
      const ok = await openConfirmDialog({
        title: `Confirmar: ${action}`,
        what: preview.what_changes || `Se ejecutará ${action} sobre ${target}.`,
        command: preview.command,
        rollback: preview.rollback_command,
        warning: preview.warning || preview.reinforced_warning,
        requireTyped: Boolean(preview.reinforced_warning),
      });
      if (!ok) return;

      const res = await apiFetch("/api/actions/execute", {
        method: "POST",
        body: JSON.stringify({
          device_id: state.deviceId,
          action,
          target,
          permission,
          confirmed: true,
        }),
      });
      showToast(res.message || "Acción ejecutada correctamente.", "success");
      await runInspect();
      await loadHistory();
    } catch (err) {
      showToast(err.message, "error");
    }
  }

  async function runRollback(entry) {
    const ok = await openConfirmDialog({
      title: "Confirmar reversión (Rollback)",
      what: `Revertir la acción sobre ${entry.target || "el dispositivo"}.`,
      command: entry.rollback_command,
      rollback: "Restaura el estado previo",
      warning: "Verifica que el dispositivo correcto siga conectado antes de revertir.",
      requireTyped: false,
    });
    if (!ok) return;
    try {
      const res = await apiFetch("/api/rollback", {
        method: "POST",
        body: JSON.stringify({
          device_id: state.deviceId,
          rollback_command: entry.rollback_command,
          confirmed: true,
        }),
      });
      showToast(res.message || "Reversión aplicada.", "success");
      await runInspect();
      await loadHistory();
    } catch (err) {
      showToast(err.message, "error");
    }
  }

  async function runInspect() {
    try {
      const data = await apiFetch("/api/inspect", {
        method: "POST",
        body: JSON.stringify({ device_id: state.deviceId }),
      });
      state.deviceId = data.device_id || state.deviceId;
      state.inspection = data.inspection || null;
      state.optimizer = data.optimizer?.items || [];
      if (data.telemetry) renderTelemetry(data.telemetry);
      renderDashboardTopAndStorage();
      renderOptimizerTable();
      renderAdsView();
      showToast("Escaneo completado.", "success");
    } catch (err) {
      showToast(err.message, "error");
    }
  }

  async function refreshDevicesAndMaybeInspect() {
    try {
      const data = await apiFetch("/api/devices");
      renderDevices(data.devices || []);
      if ((data.devices || []).some((d) => d.state === "device")) {
        await runInspect();
      }
    } catch (err) {
      showToast(err.message, "error");
    }
  }

  function connectTelemetryWs() {
    if (state.telemetryWs) {
      try {
        state.telemetryWs.close();
      } catch (_) {}
    }
    const proto = window.location.protocol === "https:" ? "wss:" : "ws:";
    const ws = new WebSocket(`${proto}//${window.location.host}/ws/telemetry`);
    state.telemetryWs = ws;

    ws.addEventListener("open", () => {
      ws.send(JSON.stringify({ type: "auth", token: TOKEN, device_id: state.deviceId }));
    });

    ws.addEventListener("message", (ev) => {
      let msg;
      try {
        msg = JSON.parse(ev.data);
      } catch {
        return;
      }
      if (msg.type === "auth_ok") {
        $("ws-status-badge").textContent = "En vivo";
        const savedInterval = Number(localStorage.getItem("saludmovil_interval") || "3");
        if (savedInterval >= 1 && savedInterval <= 30) {
          ws.send(JSON.stringify({ type: "set_interval", seconds: savedInterval }));
        }
      } else if (msg.type === "telemetry") {
        if (msg.devices) renderDevices(msg.devices);
        if (msg.telemetry) renderTelemetry(msg.telemetry);
      } else if (msg.type === "devices_changed" || msg.type === "devices_status") {
        if (msg.devices) renderDevices(msg.devices);
      } else if (msg.type === "error") {
        $("ws-status-badge").textContent = "Aviso ADB";
      }
    });

    ws.addEventListener("close", () => {
      $("ws-status-badge").textContent = "Reconectando…";
      setTimeout(connectTelemetryWs, 3000);
    });
  }

  function toggleAdsWatch() {
    const btn = $("btn-ads-watch-toggle");
    const status = $("ads-watch-status");
    const log = $("ads-watch-log");

    if (state.adsWatching && state.adsWatchWs) {
      state.adsWatchWs.close();
      state.adsWatchWs = null;
      state.adsWatching = false;
      btn.textContent = "Iniciar vigilancia";
      status.textContent = "Detenido";
      return;
    }

    const proto = window.location.protocol === "https:" ? "wss:" : "ws:";
    const ws = new WebSocket(`${proto}//${window.location.host}/ws/ads-watch`);
    state.adsWatchWs = ws;
    state.adsWatching = true;
    btn.textContent = "Detener vigilancia";
    status.textContent = "Vigilando actividad en vivo…";

    ws.addEventListener("open", () => {
      ws.send(JSON.stringify({ type: "auth", token: TOKEN, device_id: state.deviceId }));
    });
    ws.addEventListener("message", (ev) => {
      let msg;
      try {
        msg = JSON.parse(ev.data);
      } catch {
        return;
      }
      if (msg.type === "ads_watch_sample" || msg.type === "ad_window") {
        const line = document.createElement("div");
        line.textContent = `[${new Date().toLocaleTimeString()}] ${msg.window || msg.package || JSON.stringify(msg)}`;
        log.prepend(line);
      } else if (msg.type === "error") {
        status.textContent = msg.message || "Error de vigilancia";
      }
    });
    ws.addEventListener("close", () => {
      state.adsWatching = false;
      btn.textContent = "Iniciar vigilancia";
      status.textContent = "Inactivo";
    });
  }

  function setSelectedApk(file) {
    state.selectedApkFile = file || null;
    $("selected-apk-info").textContent = file
      ? `${file.name} (${(file.size / (1024 * 1024)).toFixed(2)} MB)`
      : "Ningún archivo seleccionado";
    $("btn-install-local-apk").disabled = !file;
  }

  async function installLocalApk() {
    const file = state.selectedApkFile;
    if (!file) return;
    const ok = await openConfirmDialog({
      title: "Instalar APK local",
      what: `Se instalará ${file.name} en el dispositivo seleccionado.`,
      command: `adb install -r ${file.name}`,
      rollback: "adb uninstall <paquete>",
      warning: "Asegúrate de confiar en el origen del APK.",
      requireTyped: false,
    });
    if (!ok) return;

    try {
      $("install-status-box").textContent = `Instalando ${file.name}…`;
      const query = state.deviceId ? `?device_id=${encodeURIComponent(state.deviceId)}` : "";
      const data = await apiFetch(`/api/install${query}`, {
        method: "POST",
        headers: {
          "Content-Type": "application/octet-stream",
          "X-Apk-Filename": file.name,
          "X-SaludMovil-Confirmed": "true",
        },
        body: file,
      });
      $("install-status-box").textContent = data.message || "APK instalado correctamente.";
      showToast(data.message || "APK instalado.", "success");
      await loadHistory();
    } catch (err) {
      $("install-status-box").textContent = err.message;
      showToast(err.message, "error");
    }
  }

  async function previewGithubApk() {
    const url = $("github-apk-url").value.trim();
    if (!url) return;
    try {
      const data = await apiFetch("/api/install", {
        method: "POST",
        body: JSON.stringify({ mode: "preview", github_url: url, device_id: state.deviceId }),
      });
      state.githubPreviewUrl = url;
      $("github-preview-box").textContent = data.asset_name
        ? `APK encontrado: ${data.asset_name} (${data.size_mb ?? "?"} MB)`
        : data.message || "Release verificado.";
      $("btn-install-github-apk").disabled = false;
    } catch (err) {
      state.githubPreviewUrl = null;
      $("github-preview-box").textContent = err.message;
      $("btn-install-github-apk").disabled = true;
      showToast(err.message, "error");
    }
  }

  async function installGithubApk() {
    if (!state.githubPreviewUrl) return;
    const ok = await openConfirmDialog({
      title: "Descargar e instalar APK desde GitHub",
      what: `Descargar e instalar release desde ${state.githubPreviewUrl}`,
      command: "adb install -r <release.apk>",
      rollback: "adb uninstall <paquete>",
      warning: "SaludMovil verificará que la URL pertenezca a GitHub Releases.",
      requireTyped: false,
    });
    if (!ok) return;
    try {
      $("install-status-box").textContent = "Descargando e instalando APK…";
      const data = await apiFetch("/api/install", {
        method: "POST",
        body: JSON.stringify({
          mode: "execute",
          github_url: state.githubPreviewUrl,
          device_id: state.deviceId,
          confirmed: true,
        }),
      });
      $("install-status-box").textContent = data.message || "APK instalado desde GitHub.";
      showToast("APK instalado correctamente.", "success");
      await loadHistory();
    } catch (err) {
      $("install-status-box").textContent = err.message;
      showToast(err.message, "error");
    }
  }

  async function triggerHelper(endpoint, payload = {}) {
    try {
      const res = await apiFetch(endpoint, {
        method: "POST",
        body: JSON.stringify(Object.assign({ device_id: state.deviceId }, payload)),
      });
      showToast(res.message || "Operación iniciada.", "success");
    } catch (err) {
      showToast(err.message, "error");
    }
  }

  function wireEvents() {
    document.querySelectorAll(".nav-item[data-view]").forEach((btn) => {
      btn.addEventListener("click", () => switchView(btn.dataset.view));
    });

    $("btn-sidebar-open").addEventListener("click", () => $("sidebar").classList.add("is-open"));
    $("btn-sidebar-close").addEventListener("click", () => $("sidebar").classList.remove("is-open"));

    $("device-select").addEventListener("change", (ev) => {
      state.deviceId = ev.target.value || null;
      if (state.telemetryWs && state.telemetryWs.readyState === WebSocket.OPEN) {
        state.telemetryWs.send(JSON.stringify({ type: "select_device", device_id: state.deviceId }));
      }
      runInspect();
    });

    $("btn-rescan").addEventListener("click", refreshDevicesAndMaybeInspect);
    $("btn-go-optimizer").addEventListener("click", () => switchView("optimizer"));
    $("btn-scrcpy").addEventListener("click", () => triggerHelper("/api/scrcpy"));
    $("btn-settings-scrcpy").addEventListener("click", () => triggerHelper("/api/scrcpy"));
    $("btn-hyperos-mem").addEventListener("click", () => triggerHelper("/api/hyperos/memory-extension"));
    $("btn-settings-mem").addEventListener("click", () => triggerHelper("/api/hyperos/memory-extension"));

    const handleWifi = async () => {
      const ok = await openConfirmDialog({
        title: "Activar ADB por Wi-Fi",
        what: "Cambiará el demonio ADB del dispositivo a modo TCP/IP en el puerto 5555.",
        command: "adb tcpip 5555",
        rollback: "adb usb",
        warning: "Tu PC y el teléfono deben estar en la misma red Wi-Fi.",
        requireTyped: false,
      });
      if (ok) triggerHelper("/api/wifi", { confirmed: true });
    };
    $("btn-wifi").addEventListener("click", handleWifi);
    $("btn-settings-wifi").addEventListener("click", handleWifi);

    $("btn-toggle-drawer").addEventListener("click", () => {
      if (state.activeView === "terminal") return;
      const drawer = $("terminal-drawer");
      drawer.hidden = !drawer.hidden;
      if (!drawer.hidden) {
        mountTerminalInto("terminal-drawer-stage");
      }
    });
    $("btn-close-drawer").addEventListener("click", () => {
      $("terminal-drawer").hidden = true;
    });
    $("btn-drawer-expand").addEventListener("click", () => switchView("terminal"));
    $("btn-terminal-clear").addEventListener("click", () => {
      if (state.terminalManager) state.terminalManager.clearActive();
    });

    document.querySelectorAll(".quick-terminal-btn[data-preset]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const preset = btn.dataset.preset;
        switchView("terminal");
        if (state.terminalManager) {
          state.terminalManager.openTab(preset, btn.textContent.trim());
        }
      });
    });

    document.querySelectorAll("[data-opt-filter]").forEach((chip) => {
      chip.addEventListener("click", () => {
        state.optFilter = chip.dataset.optFilter;
        document.querySelectorAll("[data-opt-filter]").forEach((c) => c.classList.remove("is-active"));
        chip.classList.add("is-active");
        renderOptimizerTable();
      });
    });
    $("optimizer-search").addEventListener("input", (ev) => {
      state.optQuery = ev.target.value;
      renderOptimizerTable();
    });

    $("btn-ads-watch-toggle").addEventListener("click", toggleAdsWatch);
    $("ads-confidence-filter").addEventListener("change", (ev) => {
      state.adsConfidence = ev.target.value;
      renderAdsView();
    });
    $("btn-export-ads").addEventListener("click", () => {
      const payload = JSON.stringify(state.inspection?.ads || {}, null, 2);
      const blob = new Blob([payload], { type: "application/json" });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = "saludmovil-ads-report.json";
      a.click();
      URL.revokeObjectURL(url);
    });

    const dropzone = $("apk-dropzone");
    const fileInput = $("apk-file-input");
    $("btn-pick-apk").addEventListener("click", (ev) => {
      ev.stopPropagation();
      fileInput.click();
    });
    dropzone.addEventListener("click", () => fileInput.click());
    fileInput.addEventListener("change", () => setSelectedApk(fileInput.files[0]));
    dropzone.addEventListener("dragover", (ev) => {
      ev.preventDefault();
      dropzone.classList.add("is-dragover");
    });
    dropzone.addEventListener("dragleave", () => dropzone.classList.remove("is-dragover"));
    dropzone.addEventListener("drop", (ev) => {
      ev.preventDefault();
      dropzone.classList.remove("is-dragover");
      if (ev.dataTransfer.files && ev.dataTransfer.files[0]) {
        setSelectedApk(ev.dataTransfer.files[0]);
      }
    });
    $("btn-install-local-apk").addEventListener("click", installLocalApk);
    $("btn-preview-github-apk").addEventListener("click", previewGithubApk);
    $("btn-install-github-apk").addEventListener("click", installGithubApk);

    document.querySelectorAll("[data-history-filter]").forEach((chip) => {
      chip.addEventListener("click", () => {
        state.historyFilter = chip.dataset.historyFilter;
        document.querySelectorAll("[data-history-filter]").forEach((c) => c.classList.remove("is-active"));
        chip.classList.add("is-active");
        renderHistoryList();
      });
    });
    $("history-search").addEventListener("input", (ev) => {
      state.historyQuery = ev.target.value;
      renderHistoryList();
    });
    $("btn-refresh-history").addEventListener("click", loadHistory);

    document.querySelectorAll("[data-theme-choice]").forEach((btn) => {
      btn.addEventListener("click", () => applyTheme(btn.dataset.themeChoice));
    });

    const intervalSlider = $("setting-interval");
    const savedInterval = localStorage.getItem("saludmovil_interval") || "3";
    intervalSlider.value = savedInterval;
    $("setting-interval-label").textContent = `${savedInterval} s`;
    intervalSlider.addEventListener("input", (ev) => {
      const secs = Number(ev.target.value);
      $("setting-interval-label").textContent = `${secs} s`;
      try {
        localStorage.setItem("saludmovil_interval", String(secs));
      } catch (_) {}
      if (state.telemetryWs && state.telemetryWs.readyState === WebSocket.OPEN) {
        state.telemetryWs.send(JSON.stringify({ type: "set_interval", seconds: secs }));
      }
    });
  }

  function init() {
    applyTheme(localStorage.getItem("saludmovil_theme") || "system");
    if (window.SaludMovilTerminal) {
      state.terminalManager = new window.SaludMovilTerminal({
        token: TOKEN,
        tabsEl: $("terminal-tabs-bar"),
        presetBars: [$("terminal-page-presets"), $("drawer-presets-bar")],
        viewportEl: $("terminal-mount"),
        serialBadges: [$("terminal-serial-badge"), $("drawer-serial-badge")],
        getDeviceId: () => state.deviceId,
      });
      state.terminalManager.loadPresets();
    }
    wireEvents();
    refreshDevicesAndMaybeInspect();
    connectTelemetryWs();
  }

  document.addEventListener("DOMContentLoaded", init);
})();
