/* SaludMovil Cockpit Main Application Logic */
(() => {
  "use strict";

  const tokenMeta = document.querySelector('meta[name="saludmovil-token"]');
  const TOKEN = tokenMeta ? tokenMeta.getAttribute("content") || "" : "";

  if (window.location.search.includes("token=")) {
    window.history.replaceState({}, document.title, window.location.pathname);
  }

  const state = {
    deviceId: null,
    devices: [],
    inspection: null,
    optimizer: [],
    cpuHistory: [],
    telemetryWs: null,
    watchWs: null,
  };

  const els = {
    deviceSelect: document.getElementById("device-select"),
    connBadge: document.getElementById("conn-badge"),
    statusBanner: document.getElementById("status-banner"),
    workspace: document.getElementById("workspace"),
    terminalDrawer: document.getElementById("terminal-drawer"),
    deviceMeta: document.getElementById("device-meta"),
    batBadge: document.getElementById("bat-badge"),
    batBar: document.getElementById("bat-bar"),
    batDetail: document.getElementById("bat-detail"),
    ramBadge: document.getElementById("ram-badge"),
    ramBar: document.getElementById("ram-bar"),
    ramDetail: document.getElementById("ram-detail"),
    zramBar: document.getElementById("zram-bar"),
    zramDetail: document.getElementById("zram-detail"),
    cpuBadge: document.getElementById("cpu-badge"),
    cpuSparkline: document.getElementById("cpu-sparkline"),
    cpuDetail: document.getElementById("cpu-detail"),
    topCpuBody: document.getElementById("top-cpu-body"),
    storagePartitions: document.getElementById("storage-partitions"),
    storageUnavailable: document.getElementById("storage-unavailable"),
    optSearch: document.getElementById("opt-search"),
    optFilter: document.getElementById("opt-filter"),
    optimizerBody: document.getElementById("optimizer-body"),
    adsFindingsBody: document.getElementById("ads-findings-body"),
    watchEvents: document.getElementById("watch-events"),
    btnWatchStart: document.getElementById("btn-watch-start"),
    btnWatchStop: document.getElementById("btn-watch-stop"),
    historyBody: document.getElementById("history-body"),
    confirmDialog: document.getElementById("confirm-dialog"),
    confirmTitle: document.getElementById("confirm-title"),
    confirmWarning: document.getElementById("confirm-warning"),
    confirmTarget: document.getElementById("confirm-target"),
    confirmChanges: document.getElementById("confirm-changes"),
    confirmRisk: document.getElementById("confirm-risk"),
    confirmCommand: document.getElementById("confirm-command"),
    confirmRollback: document.getElementById("confirm-rollback"),
  };

  function showBanner(msg) {
    if (!msg) {
      els.statusBanner.hidden = true;
      els.statusBanner.textContent = "";
      return;
    }
    els.statusBanner.textContent = msg;
    els.statusBanner.hidden = false;
  }

  async function apiFetch(path, options = {}) {
    const headers = new Headers(options.headers || {});
    headers.set("X-SaludMovil-Token", TOKEN);
    if (options.body && !headers.has("Content-Type")) {
      headers.set("Content-Type", "application/json");
    }
    const resp = await fetch(path, { ...options, headers });
    const data = await resp.json().catch(() => ({}));
    if (!resp.ok) {
      throw new Error(data.error || data.message || `Error HTTP ${resp.status}`);
    }
    return data;
  }

  function openConfirmModal(details) {
    return new Promise((resolve) => {
      els.confirmTitle.textContent = details.title || "Confirmar acción";
      els.confirmTarget.textContent = details.target || "--";
      els.confirmChanges.textContent = details.what_changes || "--";
      els.confirmRisk.textContent = details.risk || "Bajo";
      els.confirmCommand.textContent = details.command || "--";
      els.confirmRollback.textContent = details.rollback_command || "No reversible automáticamente";

      if (details.warning) {
        els.confirmWarning.textContent = details.warning;
        els.confirmWarning.className = details.reinforced_warning ? "warn-box danger" : "warn-box";
        els.confirmWarning.hidden = false;
      } else {
        els.confirmWarning.hidden = true;
        els.confirmWarning.textContent = "";
      }

      const onClose = () => {
        els.confirmDialog.removeEventListener("close", onClose);
        const choice = els.confirmDialog.returnValue;
        els.confirmDialog.returnValue = "";
        resolve(choice === "confirm");
      };
      els.confirmDialog.addEventListener("close", onClose);
      els.confirmDialog.showModal();
    });
  }

  function setupTabs() {
    const tabs = Array.from(document.querySelectorAll('.tablist [role="tab"]'));
    const panels = Array.from(document.querySelectorAll('[role="tabpanel"]'));
    tabs.forEach((tab) => {
      tab.addEventListener("click", () => {
        tabs.forEach((t) => t.setAttribute("aria-selected", String(t === tab)));
        const targetId = tab.id.replace("tab-", "panel-");
        panels.forEach((p) => {
          p.hidden = p.id !== targetId;
        });
      });
    });
  }

  function renderDevices(devices) {
    state.devices = devices || [];
    const options = [];
    for (const d of state.devices) {
      const opt = document.createElement("option");
      opt.value = d.device_id;
      opt.textContent = `${d.model || "Android"} (${d.serial}) [${d.state}]`;
      options.push(opt);
    }
    if (options.length === 0) {
      const opt = document.createElement("option");
      opt.value = "";
      opt.textContent = "Sin dispositivos USB detectados";
      options.push(opt);
    }
    els.deviceSelect.replaceChildren(...options);

    const authorized = state.devices.filter((d) => d.state === "device");
    if (authorized.length > 0) {
      if (!state.deviceId || !authorized.some((d) => d.device_id === state.deviceId)) {
        state.deviceId = authorized[0].device_id;
      }
      els.deviceSelect.value = state.deviceId;
      els.connBadge.textContent = "Conectado";
      els.connBadge.className = "badge badge-ok";
    } else if (state.devices.length > 0) {
      els.connBadge.textContent = state.devices[0].state;
      els.connBadge.className = "badge badge-warn";
    } else {
      state.deviceId = null;
      els.connBadge.textContent = "Desconectado";
      els.connBadge.className = "badge badge-danger";
    }
  }

  function renderTelemetry(t) {
    if (!t) return;
    if (typeof t.battery_level === "number") {
      els.batBadge.textContent = `${t.battery_level}%`;
      els.batBar.style.width = `${Math.min(100, Math.max(0, t.battery_level))}%`;
      const tempTxt = typeof t.battery_temp_c === "number" ? ` · ${t.battery_temp_c} °C` : "";
      els.batDetail.textContent = `${t.battery_status || "Desconocido"}${tempTxt}`;
    }

    if (typeof t.ram_used_percent === "number") {
      els.ramBadge.textContent = `${t.ram_used_percent}%`;
      els.ramBar.style.width = `${Math.min(100, t.ram_used_percent)}%`;
      els.ramDetail.textContent = `${t.ram_used_mb} MB usados / ${t.ram_total_mb} MB totales (${t.ram_available_mb} MB libres)`;
    }

    if (typeof t.zram_used_percent === "number") {
      els.zramBar.style.width = `${Math.min(100, t.zram_used_percent)}%`;
      els.zramDetail.textContent = `${t.zram_used_mb} MB usados / ${t.zram_total_mb} MB ZRAM (${t.zram_used_percent}%)`;
    } else {
      els.zramDetail.textContent = "ZRAM no reportado";
    }

    if (typeof t.cpu_usage_percent === "number") {
      els.cpuBadge.textContent = `${t.cpu_usage_percent}%`;
      state.cpuHistory.push(t.cpu_usage_percent);
      if (state.cpuHistory.length > 30) state.cpuHistory.shift();
      renderCpuSparkline();
    }

    const rows = [];
    for (const proc of t.top_cpu || []) {
      const tr = document.createElement("tr");
      const tdName = document.createElement("td");
      tdName.textContent = proc.process || "--";
      const tdPid = document.createElement("td");
      tdPid.textContent = proc.pid != null ? String(proc.pid) : "--";
      const tdCpu = document.createElement("td");
      tdCpu.textContent = `${proc.cpu_percent ?? "--"}%`;
      const tdMem = document.createElement("td");
      tdMem.textContent = `${proc.mem_percent ?? "--"}%`;
      tr.append(tdName, tdPid, tdCpu, tdMem);
      rows.push(tr);
    }
    els.topCpuBody.replaceChildren(...rows);
  }

  function renderCpuSparkline() {
    const svg = els.cpuSparkline;
    const pts = state.cpuHistory;
    if (pts.length === 0) return;
    const w = 240;
    const h = 56;
    const step = pts.length > 1 ? w / (pts.length - 1) : w;
    const coords = pts.map((v, i) => `${(i * step).toFixed(1)},${(h - (Math.min(100, Math.max(0, v)) / 100) * (h - 6) - 3).toFixed(1)}`);
    const poly = document.createElementNS("http://www.w3.org/2000/svg", "polyline");
    poly.setAttribute("fill", "none");
    poly.setAttribute("stroke", "currentColor");
    poly.setAttribute("stroke-width", "2");
    poly.setAttribute("points", coords.join(" "));
    svg.style.color = "var(--accent)";
    svg.replaceChildren(poly);
  }

  function renderInspection(data) {
    state.inspection = data;
    const dev = data.device || {};
    const kvPairs = [
      ["Modelo", `${dev.manufacturer || ""} ${dev.model || ""} (${dev.device || ""})`.trim()],
      ["Sistema", `${dev.os_flavor || "Android"} ${dev.os_version || dev.android_version || ""} (SDK ${dev.sdk_int || "?"})`],
      ["Hardware", dev.hardware || "--"],
      ["Serial", data.serial || "--"],
    ];
    const dlNodes = [];
    for (const [k, v] of kvPairs) {
      const dt = document.createElement("dt");
      dt.textContent = k;
      const dd = document.createElement("dd");
      dd.textContent = v || "--";
      dlNodes.push(dt, dd);
    }
    els.deviceMeta.replaceChildren(...dlNodes);

    const stor = data.storage || {};
    const partNodes = [];
    for (const p of stor.partitions || []) {
      const dt = document.createElement("dt");
      dt.textContent = p.mountpoint || p.filesystem || "Partición";
      const dd = document.createElement("dd");
      dd.textContent = `${p.used_mb} / ${p.total_mb} MB (${p.use_percent}%)`;
      partNodes.push(dt, dd);
    }
    els.storagePartitions.replaceChildren(...partNodes);

    const unavail = stor.unavailable || [];
    if (unavail.length > 0) {
      els.storageUnavailable.textContent = `Degradación controlada: ${unavail.join(" | ")}`;
      els.storageUnavailable.hidden = false;
    } else {
      els.storageUnavailable.hidden = true;
    }

    renderAdsFindings((data.ads && data.ads.findings) || []);
  }

  function renderAdsFindings(findings) {
    const rows = [];
    for (const f of findings) {
      const tr = document.createElement("tr");
      const tdPkg = document.createElement("td");
      tdPkg.textContent = f.package || "--";
      const tdConf = document.createElement("td");
      tdConf.textContent = f.confidence || "--";
      const tdOrg = document.createElement("td");
      tdOrg.textContent = f.origin || "--";
      const tdEv = document.createElement("td");
      tdEv.textContent = (f.evidence || []).join(" ");
      const tdRec = document.createElement("td");
      tdRec.textContent = f.recommended_action || "--";
      tr.append(tdPkg, tdConf, tdOrg, tdEv, tdRec);
      rows.push(tr);
    }
    els.adsFindingsBody.replaceChildren(...rows);
  }

  function renderOptimizer() {
    const q = (els.optSearch.value || "").trim().toLowerCase();
    const filter = els.optFilter.value;
    const rows = [];

    for (const item of state.optimizer) {
      if (q && !item.package.toLowerCase().includes(q)) continue;
      if (filter === "ads" && !item.known_ad_related && !item.ad_confidence) continue;
      if (filter === "heavy" && item.ram_mb < 50 && item.cpu_percent < 5) continue;
      if (filter === "user" && item.is_system) continue;
      if (filter === "system" && !item.is_system) continue;

      const tr = document.createElement("tr");
      const tdPkg = document.createElement("td");
      tdPkg.textContent = item.package;
      const tdType = document.createElement("td");
      tdType.textContent = item.is_system ? "Sistema" : "Usuario";
      const tdRam = document.createElement("td");
      tdRam.textContent = String(item.ram_mb || 0);
      const tdCpu = document.createElement("td");
      tdCpu.textContent = `${item.cpu_percent || 0}%`;
      const tdSignals = document.createElement("td");
      const sigs = [];
      if (item.known_ad_related) sigs.push("Adware conocido");
      if (item.ad_confidence) sigs.push(`Confianza ${item.ad_confidence}`);
      if (item.has_overlay) sigs.push("Superposición");
      tdSignals.textContent = sigs.join(" · ") || "Normal";

      const tdAct = document.createElement("td");
      if (item.is_protected) {
        const badge = document.createElement("span");
        badge.className = "badge badge-warn";
        badge.textContent = "Protegido";
        tdAct.appendChild(badge);
      } else {
        const wrap = document.createElement("div");
        wrap.className = "btn-row";
        wrap.style.marginTop = "0";
        const actionLabels = {
          disable: "Deshabilitar",
          enable: "Habilitar",
          revoke_overlay: "Revocar overlay",
          revoke_permission: "Revocar permiso",
          uninstall_user: "Desinstalar",
          uninstall_system_user0: "Desinstalar (user 0)",
        };
        for (const act of item.allowed_actions || []) {
          const btn = document.createElement("button");
          btn.type = "button";
          btn.className = act.startsWith("uninstall") ? "btn btn-sm btn-danger" : "btn btn-sm";
          btn.textContent = actionLabels[act] || act;
          btn.addEventListener("click", () => handleOptimizerAction(act, item));
          wrap.appendChild(btn);
        }
        tdAct.appendChild(wrap);
      }

      tr.append(tdPkg, tdType, tdRam, tdCpu, tdSignals, tdAct);
      rows.push(tr);
    }
    els.optimizerBody.replaceChildren(...rows);
  }

  async function handleOptimizerAction(action, item) {
    try {
      const preview = await apiFetch("/api/actions/preview", {
        method: "POST",
        body: JSON.stringify({
          action,
          package: item.package,
          is_system: item.is_system,
          reason: `Optimización desde SaludMovil (${action})`,
        }),
      });
      if (!preview.allowed) {
        showBanner(`Bloqueado por política: ${preview.policy_reason}`);
        return;
      }
      const ok = await openConfirmModal({
        title: `Confirmar: ${action}`,
        target: preview.target,
        what_changes: preview.what_changes,
        risk: `${preview.risk_level} — ${preview.policy_reason}`,
        command: preview.command,
        rollback_command: preview.rollback_command,
        warning: preview.warning,
        reinforced_warning: preview.reinforced_warning,
      });
      if (!ok) return;

      const res = await apiFetch("/api/actions/execute", {
        method: "POST",
        body: JSON.stringify({
          device_id: state.deviceId,
          action,
          package: item.package,
          reason: `Optimización desde SaludMovil (${action})`,
          confirmed: true,
        }),
      });
      showBanner(res.message);
      await loadHistory();
      await runFullScan();
    } catch (err) {
      showBanner(`Error: ${err.message}`);
    }
  }

  async function loadHistory() {
    const data = await apiFetch("/api/history");
    const rows = [];
    for (const h of data.history || []) {
      const tr = document.createElement("tr");
      const tdTime = document.createElement("td");
      tdTime.textContent = (h.timestamp || "").slice(0, 19).replace("T", " ");
      const tdEv = document.createElement("td");
      tdEv.textContent = h.event_type || "--";
      const tdTgt = document.createElement("td");
      tdTgt.textContent = h.target || "--";
      const tdStatus = document.createElement("td");
      tdStatus.textContent = h.status || "--";
      const tdRb = document.createElement("td");

      if (h.can_rollback && h.rollback_command) {
        const btn = document.createElement("button");
        btn.type = "button";
        btn.className = "btn btn-sm btn-accent";
        btn.textContent = "Deshacer";
        btn.addEventListener("click", async () => {
          const ok = await openConfirmModal({
            title: "Confirmar Rollback",
            target: h.target,
            what_changes: `Se revertirá la operación '${h.event_type}' sobre '${h.target}'.`,
            risk: "Bajo — operación de recuperación.",
            command: h.rollback_command,
            rollback_command: h.command,
          });
          if (!ok) return;
          try {
            const res = await apiFetch("/api/rollback", {
              method: "POST",
              body: JSON.stringify({
                device_id: state.deviceId,
                rollback_command: h.rollback_command,
                confirmed: true,
              }),
            });
            showBanner(res.message);
            await loadHistory();
            await runFullScan();
          } catch (err) {
            showBanner(`Error en rollback: ${err.message}`);
          }
        });
        tdRb.appendChild(btn);
      } else {
        tdRb.textContent = h.rollback_command || "No reversible";
      }

      tr.append(tdTime, tdEv, tdTgt, tdStatus, tdRb);
      rows.push(tr);
    }
    els.historyBody.replaceChildren(...rows);
  }

  async function runFullScan() {
    if (!state.deviceId) {
      showBanner("Conecta un teléfono Android autorizado por USB para iniciar el escaneo.");
      return;
    }
    showBanner("Escaneando dispositivo…");
    try {
      const data = await apiFetch("/api/inspect", {
        method: "POST",
        body: JSON.stringify({ device_id: state.deviceId }),
      });
      renderInspection(data.inspection);
      renderTelemetry(data.telemetry);
      state.optimizer = (data.optimizer && data.optimizer.items) || [];
      renderOptimizer();
      showBanner("");
    } catch (err) {
      showBanner(`Error en escaneo: ${err.message}`);
    }
  }

  function connectTelemetryWs() {
    const proto = location.protocol === "https:" ? "wss:" : "ws:";
    const ws = new WebSocket(`${proto}//${location.host}/ws/telemetry`);
    state.telemetryWs = ws;

    ws.addEventListener("open", () => {
      ws.send(JSON.stringify({ type: "auth", token: TOKEN, device_id: state.deviceId }));
    });

    ws.addEventListener("message", (event) => {
      let msg;
      try {
        msg = JSON.parse(event.data);
      } catch {
        return;
      }
      if (msg.type === "telemetry") {
        if (msg.devices) renderDevices(msg.devices);
        renderTelemetry(msg.telemetry);
      } else if (msg.type === "devices_changed") {
        renderDevices(msg.devices || []);
        if (state.deviceId) runFullScan();
      } else if (msg.type === "devices_status") {
        renderDevices(msg.devices || []);
      }
    });

    ws.addEventListener("close", () => {
      setTimeout(connectTelemetryWs, 4000);
    });
  }

  function startAdsWatch() {
    if (state.watchWs) return;
    const proto = location.protocol === "https:" ? "wss:" : "ws:";
    const ws = new WebSocket(`${proto}//${location.host}/ws/ads-watch`);
    state.watchWs = ws;
    els.btnWatchStart.disabled = true;
    els.btnWatchStop.disabled = false;

    ws.addEventListener("open", () => {
      ws.send(JSON.stringify({ type: "auth", token: TOKEN, device_id: state.deviceId }));
    });
    ws.addEventListener("message", (event) => {
      let msg;
      try {
        msg = JSON.parse(event.data);
      } catch {
        return;
      }
      if (msg.type === "focus_transition") {
        const li = document.createElement("li");
        li.textContent = `[${new Date().toLocaleTimeString()}] ${msg.package} -> ${msg.activity}`;
        els.watchEvents.prepend(li);
      } else if (msg.type === "error") {
        showBanner(`Vigilante: ${msg.message}`);
      }
    });
    ws.addEventListener("close", () => {
      state.watchWs = null;
      els.btnWatchStart.disabled = false;
      els.btnWatchStop.disabled = true;
    });
  }

  function stopAdsWatch() {
    if (!state.watchWs) return;
    if (state.watchWs.readyState === WebSocket.OPEN) {
      state.watchWs.send(JSON.stringify({ type: "stop" }));
      state.watchWs.close();
    }
    state.watchWs = null;
  }

  async function init() {
    setupTabs();

    const termMgr = new window.SaludMovilTerminalManager({
      token: TOKEN,
      tabsEl: document.getElementById("terminal-tabs"),
      presetsEl: document.getElementById("terminal-presets"),
      viewportEl: document.getElementById("terminal-viewport"),
      serialBadgeEl: document.getElementById("terminal-serial-badge"),
      getDeviceId: () => state.deviceId,
    });
    await termMgr.loadPresets();

    document.getElementById("btn-toggle-terminal").addEventListener("click", () => {
      const hidden = els.terminalDrawer.hidden;
      els.terminalDrawer.hidden = !hidden;
      els.workspace.classList.toggle("with-terminal", hidden);
      if (hidden) termMgr.openDefaultIfEmpty();
    });

    document.getElementById("btn-rescan").addEventListener("click", runFullScan);
    document.getElementById("btn-refresh-history").addEventListener("click", loadHistory);
    els.optSearch.addEventListener("input", renderOptimizer);
    els.optFilter.addEventListener("change", renderOptimizer);
    els.btnWatchStart.addEventListener("click", startAdsWatch);
    els.btnWatchStop.addEventListener("click", stopAdsWatch);

    els.deviceSelect.addEventListener("change", () => {
      state.deviceId = els.deviceSelect.value || null;
      if (state.telemetryWs && state.telemetryWs.readyState === WebSocket.OPEN) {
        state.telemetryWs.send(JSON.stringify({ type: "select_device", device_id: state.deviceId }));
      }
      if (state.watchWs && state.watchWs.readyState === WebSocket.OPEN) {
        state.watchWs.send(JSON.stringify({ type: "select_device", device_id: state.deviceId }));
      }
      runFullScan();
    });

    document.getElementById("btn-memory-ext").addEventListener("click", async () => {
      try {
        const res = await apiFetch("/api/hyperos/memory-extension", {
          method: "POST",
          body: JSON.stringify({ device_id: state.deviceId }),
        });
        showBanner(res.message);
      } catch (err) {
        showBanner(err.message);
      }
    });

    document.getElementById("btn-scrcpy").addEventListener("click", async () => {
      try {
        const res = await apiFetch("/api/scrcpy", {
          method: "POST",
          body: JSON.stringify({ device_id: state.deviceId }),
        });
        showBanner(res.message);
      } catch (err) {
        showBanner(err.message);
      }
    });

    document.getElementById("btn-wifi").addEventListener("click", async () => {
      const ok = await openConfirmModal({
        title: "Cambiar a ADB por Wi-Fi",
        target: "Puerto TCP 5555",
        what_changes: "Reiniciará el demonio ADB del teléfono en modo TCP/IP (puerto 5555) y conectará por Wi-Fi.",
        risk: "Bajo — cualquier equipo en la misma red Wi-Fi podría intentar conectar mientras TCP/IP esté activo.",
        command: "adb tcpip 5555 && adb connect <IP>:5555",
        rollback_command: "adb -s <IP>:5555 usb",
      });
      if (!ok) return;
      try {
        const res = await apiFetch("/api/wifi", {
          method: "POST",
          body: JSON.stringify({ device_id: state.deviceId, port: 5555, confirmed: true }),
        });
        showBanner(res.message);
        await loadHistory();
      } catch (err) {
        showBanner(err.message);
      }
    });

    document.getElementById("btn-install-local").addEventListener("click", async () => {
      const fileInput = document.getElementById("apk-file-input");
      const file = fileInput.files && fileInput.files[0];
      if (!file) {
        showBanner("Selecciona un archivo .apk primero.");
        return;
      }
      const ok = await openConfirmModal({
        title: "Instalar APK local",
        target: file.name,
        what_changes: `Se instalará '${file.name}' en el dispositivo seleccionado.`,
        risk: "Medio — solo instala APKs de fuentes confiables.",
        command: `adb install -r ${file.name}`,
        rollback_command: "Desinstalar desde Optimizador",
      });
      if (!ok) return;
      try {
        const query = state.deviceId ? `?device_id=${encodeURIComponent(state.deviceId)}` : "";
        const res = await apiFetch(`/api/install${query}`, {
          method: "POST",
          headers: {
            "Content-Type": "application/octet-stream",
            "X-Apk-Filename": encodeURIComponent(file.name),
            "X-SaludMovil-Confirmed": "true",
          },
          body: file,
        });
        showBanner(res.message);
        await loadHistory();
      } catch (err) {
        showBanner(`Error instalando APK: ${err.message}`);
      }
    });

    document.getElementById("btn-install-github").addEventListener("click", async () => {
      const url = (document.getElementById("apk-github-url").value || "").trim();
      if (!url) {
        showBanner("Ingresa una URL HTTPS de GitHub Releases.");
        return;
      }
      try {
        const preview = await apiFetch("/api/install", {
          method: "POST",
          body: JSON.stringify({ mode: "preview", github_url: url }),
        });
        const ok = await openConfirmModal({
          title: "Instalar APK desde GitHub",
          target: preview.filename || url,
          what_changes: `Se descargará '${preview.filename}' desde GitHub y se instalará vía ADB.`,
          risk: "Medio — verifica que el repositorio sea oficial.",
          command: `adb install -r ${preview.filename}`,
          rollback_command: "Desinstalar desde Optimizador",
        });
        if (!ok) return;
        const res = await apiFetch("/api/install", {
          method: "POST",
          body: JSON.stringify({ device_id: state.deviceId, github_url: url, confirmed: true }),
        });
        showBanner(res.message);
        await loadHistory();
      } catch (err) {
        showBanner(err.message);
      }
    });

    try {
      const devData = await apiFetch("/api/devices");
      renderDevices(devData.devices || []);
      await loadHistory();
      if (state.deviceId) await runFullScan();
    } catch (err) {
      showBanner(err.message);
    }
    connectTelemetryWs();
  }

  document.addEventListener("DOMContentLoaded", init);
})();
