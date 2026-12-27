/* SaludMovil Web Cockpit Application (Exact 7-View Stitch Edition) */
(() => {
  "use strict";

  const tokenMeta = document.querySelector('meta[name="saludmovil-token"]');
  const TOKEN = tokenMeta ? tokenMeta.getAttribute("content") || "" : "";
  const ARC_LEN = 188.5;

  const state = {
    activeView: "dashboard",
    deviceId: null,
    devices: [],
    inspection: null,
    optimizer: [],
    suggestions: [],
    telemetry: null,
    history: [],
    analyses: [],
    selectedAnalysisId: null,
    selectedAnalysisDetail: null,
    selectedOpId: null,
    optFilter: "todas",
    sugFilter: "todas",
    optQuery: "",
    liveMonitor: null,
    lmPaused: false,
    lmIntervalSec: 3,
    lmLimit: 50,
    lmFilter: "all",
    lmSort: "ram",
    lmQuery: "",
    lmTimer: null,
    lmInFlight: false,
    adsConfidence: "todas",
    historyFilter: "all",
    historyQuery: "",
    selectedApkFile: null,
    githubPreviewUrl: null,
    recentInstalls: [],
    telemetryWs: null,
    adsWatchWs: null,
    adsWatching: false,
    terminalManager: null,
    toastTimer: null,
    expertMode: false,
    osCompat: null,
    osVerifiedFile: null,
    lastAuthorizedId: null,
  };

  const $ = (id) => document.getElementById(id);

  function showToast(message) {
    const toast = $("app-toast");
    const text = $("app-toast-text");
    if (!toast || !text) return;
    text.textContent = message;
    toast.hidden = false;
    if (state.toastTimer) clearTimeout(state.toastTimer);
    state.toastTimer = setTimeout(() => {
      toast.hidden = true;
    }, 4200);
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

  function makeIcon(name, className) {
    const span = document.createElement("span");
    span.className = `material-symbols-outlined ${className || "text-[20px]"}`;
    span.setAttribute("aria-hidden", "true");
    span.textContent = name;
    return span;
  }

  function applyTheme(choice) {
    const dark = choice === "dark";
    document.documentElement.classList.toggle("dark", dark);
    try {
      localStorage.setItem("saludmovil_theme", dark ? "dark" : "light");
    } catch (_) {}
    document.querySelectorAll("[data-theme-choice]").forEach((btn) => {
      const active = btn.dataset.themeChoice === (dark ? "dark" : "light");
      btn.className = active
        ? "px-2.5 py-1 rounded-md bg-light-primary text-light-on-primary font-label text-label-sm"
        : "px-2.5 py-1 rounded-md bg-light-surface-container-low text-light-on-surface font-label text-label-sm";
    });
  }

  function switchView(viewName, opts = {}) {
    state.activeView = viewName;
    document.querySelectorAll(".nav-link[data-view]").forEach((btn) => {
      const active = btn.dataset.view === viewName;
      btn.setAttribute("aria-current", active ? "page" : "false");
      btn.className = active
        ? "nav-link w-full text-left flex items-center gap-gutter-sm px-3 py-2.5 rounded-md bg-light-on-primary/20 text-light-on-primary transition-colors duration-state-change"
        : "nav-link w-full text-left flex items-center gap-gutter-sm px-3 py-2.5 rounded-md text-light-on-primary/80 hover:bg-light-on-primary/10 hover:text-light-on-primary transition-colors duration-state-change";
    });

    document.querySelectorAll("[data-view-panel]").forEach((panel) => {
      panel.hidden = panel.dataset.viewPanel !== viewName;
    });

    if (viewName === "terminal" && state.terminalManager) {
      if (!opts.skipDefault) {
        state.terminalManager.openDefaultIfEmpty();
      }
      requestAnimationFrame(() => state.terminalManager.fitActive());
    } else if (viewName === "history") {
      loadHistory();
    } else if (viewName === "analyses") {
      loadAnalyses();
    } else if (viewName === "os-flasher") {
      loadOsCompatibility();
    }
    if (viewName === "live-monitor") {
      startLiveMonitorLoop();
    } else {
      stopLiveMonitorLoop();
    }
  }

  function setGaugeArc(arcId, pctId, percent) {
    const valid = typeof percent === "number" && Number.isFinite(percent);
    const clamped = valid ? Math.max(0, Math.min(100, percent)) : 0;
    const offset = ARC_LEN * (1 - clamped / 100);
    const arc = $(arcId);
    if (arc) arc.setAttribute("stroke-dashoffset", offset.toFixed(1));
    if ($(pctId)) $(pctId).textContent = valid ? `${Math.round(clamped)}%` : "--%";
  }

  function renderTelemetry(t) {
    if (!t) return;
    state.telemetry = t;

    setGaugeArc("gauge-ram-arc", "gauge-ram-pct", t.ram_used_percent);
    $("gauge-ram-sub").textContent =
      t.ram_used_mb != null && t.ram_total_mb != null
        ? `${t.ram_used_mb} / ${t.ram_total_mb} MB`
        : "-- / -- MB";

    setGaugeArc("gauge-cpu-arc", "gauge-cpu-pct", t.cpu_usage_percent);
    const topProc = Array.isArray(t.top_cpu) && t.top_cpu.length > 0 ? t.top_cpu[0] : null;
    $("gauge-cpu-sub").textContent = topProc
      ? `Top: ${topProc.process || topProc.name || "proceso"}`
      : "Procesos activos";

    $("dash-zram-footer").textContent =
      t.zram_used_mb != null && t.zram_total_mb != null
        ? `ZRAM activa: ${t.zram_used_mb} / ${t.zram_total_mb} MB`
        : "ZRAM activa: sin datos";

    $("device-ram-summary").textContent =
      t.ram_used_mb != null && t.ram_total_mb != null
        ? `${t.ram_used_mb} / ${t.ram_total_mb} MB (${Math.round(t.ram_used_percent || 0)}%)`
        : "-- / -- MB";
    $("device-zram-summary").textContent =
      t.zram_used_mb != null && t.zram_total_mb != null
        ? `ZRAM: ${t.zram_used_mb} / ${t.zram_total_mb} MB`
        : "ZRAM: -- / -- MB";

    $("dash-battery-level").textContent = t.battery_level != null ? `${t.battery_level}%` : "--%";
    $("dash-battery-status").textContent = `Batería • ${t.battery_status || "--"}`;
    $("dash-battery-temp").textContent = t.battery_temp_c != null ? `${t.battery_temp_c}°C` : "--°C";
    const tempGood = t.battery_temp_c == null || t.battery_temp_c < 42;
    $("dash-battery-health-text").textContent = tempGood ? "Salud: Excelente" : "Temperatura alta";

    const optFreeRam = $("opt-free-ram-now");
    if (optFreeRam) {
      optFreeRam.textContent =
        t.ram_available_mb != null && t.ram_total_mb != null
          ? `${t.ram_available_mb} MB libres de ${t.ram_total_mb} MB`
          : "-- MB";
    }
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
        opt.textContent = `${dev.model || "Android"} (${dev.serial}) • ${dev.state}`;
        opts.push(opt);
      }
      if (!state.deviceId || !state.devices.some((d) => d.device_id === state.deviceId)) {
        const authDev = state.devices.find((d) => d.state === "device");
        state.deviceId = authDev ? authDev.device_id : state.devices[0].device_id;
      }
    }
    select.replaceChildren(...opts);
    if (state.deviceId) select.value = state.deviceId;

    const active = state.devices.find((d) => d.device_id === state.deviceId) || null;
    const dot = $("badge-dot");
    const sideDot = $("sidebar-status-dot");
    const tBadge = $("header-transport-badge");
    const banner = $("usb-assistant-banner");
    const stepsList = $("usb-assistant-steps");

    if (active && active.state === "device") {
      dot.className = "inline-block w-2.5 h-2.5 rounded-full bg-accent-emerald shrink-0";
      sideDot.className = "absolute bottom-0 right-0 w-3 h-3 rounded-full bg-accent-emerald border-2 border-sidebar-top";
      $("header-device-title").textContent = active.model || "Dispositivo Android";
      $("header-device-subtitle").textContent = `Conectado vía USB • Serial ${active.serial} • Sin Root`;
      $("sidebar-env-title").textContent = active.model || "redmi-ai";
      $("sidebar-env-subtitle").textContent = `${active.serial} • ADB OK`;
      if (tBadge) {
        tBadge.textContent = "ADB";
        tBadge.className = "px-2.5 py-0.5 rounded-full bg-success-container text-on-success-container font-label text-label-sm";
        tBadge.hidden = false;
      }
      if (banner) banner.hidden = true;
      if (state.terminalManager) state.terminalManager.setSerialDisplay(active.serial);
      if (state.lastAuthorizedId !== active.device_id) {
        state.lastAuthorizedId = active.device_id;
        runInspect();
      }
    } else if (active && active.transport === "fastboot") {
      state.lastAuthorizedId = null;
      dot.className = "inline-block w-2.5 h-2.5 rounded-full bg-warning shrink-0";
      sideDot.className = "absolute bottom-0 right-0 w-3 h-3 rounded-full bg-warning border-2 border-sidebar-top";
      const fb = active.fastboot_info || {};
      $("header-device-title").textContent = active.model || "Dispositivo en Fastboot";
      $("header-device-subtitle").textContent = `Fastboot • Codename: ${fb.codename || "?"} • Bootloader: ${fb.bootloader_state || "unknown"}`;
      $("sidebar-env-title").textContent = fb.codename || "Fastboot";
      $("sidebar-env-subtitle").textContent = `${active.serial} • Bootloader`;
      if (tBadge) {
        tBadge.textContent = "Fastboot";
        tBadge.className = "px-2.5 py-0.5 rounded-full bg-warning-container text-on-warning-container font-label text-label-sm";
        tBadge.hidden = false;
      }
      if (banner && stepsList) {
        $("usb-assistant-title").textContent = `Dispositivo en modo Fastboot (${fb.codename || active.serial})`;
        $("usb-assistant-subtitle").textContent = `Bootloader: ${fb.bootloader_state || "unknown"} • Ranura activa: ${fb.slot_suffix || "N/A"} • Solo lectura (fastboot getvar all)`;
        $("usb-assistant-badge").textContent = "Fastboot";
        const items = [
          `Codename (product): ${fb.codename || "no reportado"}`,
          `Estado bootloader (unlocked): ${fb.unlocked || fb.bootloader_state || "unknown"}`,
          `Ranura activa (current-slot): ${fb.slot_suffix || "N/A"} • Secure: ${fb.secure || "N/A"}`,
        ].map((t) => {
          const li = document.createElement("li");
          li.textContent = t;
          return li;
        });
        stepsList.replaceChildren(...items);
        banner.hidden = false;
      }
      if (state.terminalManager) state.terminalManager.setSerialDisplay(active.serial);
    } else if (active && (active.transport === "usb_only" || active.state === "unauthorized" || active.state === "offline")) {
      state.lastAuthorizedId = null;
      dot.className = "inline-block w-2.5 h-2.5 rounded-full bg-warning shrink-0";
      sideDot.className = "absolute bottom-0 right-0 w-3 h-3 rounded-full bg-warning border-2 border-sidebar-top";
      const label = active.transport === "usb_only" ? "Sin Depuración USB" : active.state === "unauthorized" ? "No autorizado" : active.state;
      $("header-device-title").textContent = `${active.brand || "Android"} ${active.model || ""}`.trim();
      $("header-device-subtitle").textContent = `${label} • ${active.serial}`;
      $("sidebar-env-title").textContent = active.brand || "USB Android";
      $("sidebar-env-subtitle").textContent = label;
      if (tBadge) {
        tBadge.textContent = active.transport === "usb_only" ? "USB sin ADB" : label;
        tBadge.className = "px-2.5 py-0.5 rounded-full bg-warning-container text-on-warning-container font-label text-label-sm";
        tBadge.hidden = false;
      }
      if (banner && stepsList) {
        $("usb-assistant-title").textContent = `${active.brand || "Android"} ${active.model || ""} — ${label}`;
        $("usb-assistant-subtitle").textContent = "Sigue estos 3 pasos en tu teléfono; en cuanto autorices ADB, SaludMovil lo escaneará automáticamente:";
        $("usb-assistant-badge").textContent = label;
        const steps = Array.isArray(active.debug_steps) ? active.debug_steps : [];
        stepsList.replaceChildren(
          ...steps.map((s) => {
            const li = document.createElement("li");
            li.textContent = s;
            return li;
          })
        );
        banner.hidden = false;
      }
      if (state.terminalManager) state.terminalManager.setSerialDisplay("—");
    } else {
      state.lastAuthorizedId = null;
      dot.className = "inline-block w-2.5 h-2.5 rounded-full bg-light-outline shrink-0";
      sideDot.className = "absolute bottom-0 right-0 w-3 h-3 rounded-full bg-warning border-2 border-sidebar-top";
      $("header-device-title").textContent = "Esperando dispositivo…";
      $("header-device-subtitle").textContent = "Conecta tu teléfono por USB (ADB, Fastboot o MTP) • 127.0.0.1";
      $("sidebar-env-title").textContent = "redmi-ai";
      $("sidebar-env-subtitle").textContent = "Linux Mint • Py 3.12";
      if (tBadge) tBadge.hidden = true;
      if (banner) banner.hidden = true;
      if (state.terminalManager) state.terminalManager.setSerialDisplay("—");
    }
  }

  function renderDashboardCardsAndStorage() {
    const dev = state.inspection?.device;
    if (dev) {
      const osLabel = dev.hyperos_version
        ? `Android ${dev.android_version || "?"} • HyperOS ${dev.hyperos_version}`
        : `Android ${dev.android_version || "?"}`;
      const extraParts = [];
      if (dev.device) extraParts.push(dev.device);
      if (dev.abi) extraParts.push(dev.abi);
      if (dev.ab_partitions === true) extraParts.push(`A/B${dev.slot_suffix || ""}`);
      if (dev.bootloader_state && dev.bootloader_state !== "unknown") extraParts.push(`BL: ${dev.bootloader_state}`);
      $("device-card-os").textContent = extraParts.length ? `${osLabel} • ${extraParts.join(" • ")}` : osLabel;
    }

    const partitions = state.inspection?.storage?.partitions || [];
    const dataPart = partitions.find((p) => p.mount === "/data" || p.mount === "/storage/emulated") || partitions[0];
    if (dataPart) {
      $("device-storage-free").textContent = `${dataPart.available || dataPart.free || "--"} libres`;
      const pct = String(dataPart.use_percent || "0%").replace("%", "");
      const num = Math.max(0, Math.min(100, Number(pct) || 0));
      $("device-storage-bar").style.width = `${num}%`;
      $("device-storage-pct").textContent = `${num}% almacenamiento usado (${dataPart.mount || "/data"})`;
    }

    const grid = $("dashboard-apps-grid");
    const items = (state.optimizer || []).slice(0, 6);
    $("dash-apps-summary").textContent = `${state.optimizer.length} aplicaciones analizadas • Priorizadas por consumo y señales`;

    if (items.length === 0) {
      const empty = document.createElement("article");
      empty.className = "col-span-1 sm:col-span-3 bg-light-surface-container-lowest rounded-lg p-gutter-lg border border-light-outline-variant/40 text-center text-body-sm text-light-on-surface-variant";
      empty.textContent = "Ejecuta un escaneo para priorizar aplicaciones y señales.";
      grid.replaceChildren(empty);
      return;
    }

    const cards = items.map((item) => {
      const card = document.createElement("article");
      card.className = "bg-light-surface-container-lowest rounded-lg p-gutter-md border border-light-outline-variant/40 shadow-[0_4px_16px_-4px_rgba(11,28,48,0.05)] flex flex-col justify-between gap-gutter-sm h-full";

      const top = document.createElement("div");
      top.className = "flex items-center justify-between gap-gutter-sm";

      const iconWrap = document.createElement("div");
      if (item.is_protected) {
        iconWrap.className = "w-9 h-9 rounded-md bg-success-container text-success flex items-center justify-center shrink-0";
        iconWrap.appendChild(makeIcon("verified_user", "text-[20px]"));
      } else if (item.known_ad_related) {
        iconWrap.className = "w-9 h-9 rounded-md bg-light-error-container text-light-on-error-container flex items-center justify-center shrink-0";
        iconWrap.appendChild(makeIcon("ad_units", "text-[20px]"));
      } else {
        iconWrap.className = "w-9 h-9 rounded-md bg-warning-container text-on-warning-container flex items-center justify-center shrink-0";
        iconWrap.appendChild(makeIcon(item.is_system ? "settings_applications" : "android", "text-[20px]"));
      }
      top.appendChild(iconWrap);

      if (item.is_protected) {
        const lockPill = document.createElement("span");
        lockPill.className = "inline-flex items-center gap-1 px-2 py-0.5 rounded-full bg-success-container text-on-success-container";
        lockPill.appendChild(makeIcon("lock", "text-[14px]"));
        const lbl = document.createElement("span");
        lbl.className = "font-label text-label-sm";
        lbl.textContent = "Protegida";
        lockPill.appendChild(lbl);
        top.appendChild(lockPill);
      } else {
        const enabled = item.is_enabled !== false;
        const toggle = document.createElement("button");
        toggle.type = "button";
        toggle.setAttribute("role", "switch");
        toggle.setAttribute("aria-checked", String(enabled));
        toggle.setAttribute("aria-label", `${enabled ? "Deshabilitar" : "Habilitar"} ${item.package}`);
        toggle.className = enabled
          ? "relative inline-flex h-6 w-11 shrink-0 cursor-pointer rounded-full border-2 border-transparent bg-light-primary transition-colors duration-state-change focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-light-primary"
          : "relative inline-flex h-6 w-11 shrink-0 cursor-pointer rounded-full border-2 border-transparent bg-light-outline-variant transition-colors duration-state-change focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-light-primary";
        const knob = document.createElement("span");
        knob.className = enabled
          ? "pointer-events-none inline-block h-5 w-5 translate-x-5 rounded-full bg-light-surface-container-lowest shadow-sm transition-transform duration-state-change"
          : "pointer-events-none inline-block h-5 w-5 translate-x-0 rounded-full bg-light-surface-container-lowest shadow-sm transition-transform duration-state-change";
        toggle.appendChild(knob);
        toggle.addEventListener("click", () =>
          previewAndRunAction(enabled ? "disable" : "enable", item.package)
        );
        top.appendChild(toggle);
      }

      const info = document.createElement("div");
      const title = document.createElement("h3");
      title.className = "font-title text-title-md text-light-on-surface truncate";
      title.title = item.package;
      title.textContent = item.package.split(".").slice(-1)[0] || item.package;

      const sub = document.createElement("p");
      sub.className = item.known_ad_related
        ? "font-body text-body-sm text-light-error truncate"
        : "font-body text-body-sm text-light-on-surface-variant truncate";
      sub.textContent = item.known_ad_related
        ? `Anuncios (${item.ad_confidence || "Media"}) • ${item.ram_mb ?? 0} MB`
        : `${item.ram_mb ?? 0} MB • ${item.cpu_percent ?? 0}% CPU`;
      info.append(title, sub);

      card.append(top, info);
      return card;
    });
    grid.replaceChildren(...cards);
  }

  function renderOptimizerTable() {
    const tbody = $("optimizer-rows");
    const q = state.optQuery.trim().toLowerCase();
    const totalRam = (state.optimizer || []).reduce((acc, it) => acc + (Number(it.ram_mb) || 0), 0);
    $("optimizer-ram-summary").textContent = `${Math.round(totalRam)} MB analizados`;

    const filtered = (state.optimizer || []).filter((item) => {
      if (q && !String(item.package || "").toLowerCase().includes(q)) return false;
      if (state.optFilter === "usuario") return !item.is_system;
      if (state.optFilter === "sistema") return Boolean(item.is_system);
      if (state.optFilter === "publicidad") return Boolean(item.known_ad_related || item.has_overlay);
      if (state.optFilter === "deshabilitadas") return item.is_enabled === false;
      return true;
    });

    $("visible-count").textContent = `Mostrando ${filtered.length} de ${state.optimizer.length} procesos`;

    if (filtered.length === 0) {
      const tr = document.createElement("tr");
      const td = document.createElement("td");
      td.colSpan = 5;
      td.className = "py-8 px-gutter-lg text-center font-body text-body-sm text-light-on-surface-variant";
      td.textContent = "No hay paquetes que coincidan con el filtro.";
      tr.appendChild(td);
      tbody.replaceChildren(tr);
      return;
    }

    const rows = filtered.map((item) => {
      const tr = document.createElement("tr");
      tr.className = "hover:bg-light-surface-container-low/40 transition-colors duration-state-change";

      // Col 1: App / Paquete
      const tdPkg = document.createElement("td");
      tdPkg.className = "py-3.5 px-gutter-lg";
      const wrap = document.createElement("div");
      wrap.className = "flex items-center gap-gutter-sm";
      const iconBox = document.createElement("div");
      iconBox.className = item.is_protected
        ? "w-9 h-9 rounded-md bg-success-container text-success flex items-center justify-center shrink-0"
        : item.known_ad_related
        ? "w-9 h-9 rounded-md bg-light-error-container text-light-on-error-container flex items-center justify-center shrink-0"
        : "w-9 h-9 rounded-md bg-light-secondary-container text-light-on-secondary-container flex items-center justify-center shrink-0";
      iconBox.appendChild(makeIcon(item.is_protected ? "verified_user" : item.known_ad_related ? "ad_units" : "android"));
      const txt = document.createElement("div");
      const name = document.createElement("p");
      name.className = "font-title text-title-md text-light-on-surface";
      name.textContent = item.package.split(".").slice(-1)[0] || item.package;
      const code = document.createElement("code");
      code.className = "font-mono text-mono-sm text-light-on-surface-variant";
      code.textContent = item.package;
      txt.append(name, code);
      wrap.append(iconBox, txt);
      tdPkg.appendChild(wrap);

      // Col 2: Categoría
      const tdCat = document.createElement("td");
      tdCat.className = "py-3.5 px-gutter-md";
      const catBadge = document.createElement("span");
      if (item.is_protected) {
        catBadge.className = "inline-flex items-center px-2.5 py-0.5 rounded-full bg-success-container text-on-success-container font-label text-label-sm";
        catBadge.textContent = "Crítica protegida";
      } else if (item.known_ad_related) {
        catBadge.className = "inline-flex items-center px-2.5 py-0.5 rounded-full bg-light-error-container text-light-on-error-container font-label text-label-sm";
        catBadge.textContent = `Publicidad • ${item.ad_confidence || "Media"}`;
      } else if (item.is_system) {
        catBadge.className = "inline-flex items-center px-2.5 py-0.5 rounded-full bg-warning-container text-on-warning-container font-label text-label-sm";
        catBadge.textContent = "Sistema no crítica";
      } else {
        catBadge.className = "inline-flex items-center px-2.5 py-0.5 rounded-full bg-light-secondary-container text-light-on-secondary-container font-label text-label-sm";
        catBadge.textContent = "Usuario";
      }
      tdCat.appendChild(catBadge);

      // Col 3: RAM / CPU
      const tdRes = document.createElement("td");
      tdRes.className = "py-3.5 px-gutter-md";
      const resP = document.createElement("p");
      resP.className = "font-body text-body-md text-light-on-surface tabular-nums";
      resP.textContent = `${item.ram_mb ?? 0} MB • ${item.cpu_percent ?? 0}%`;
      tdRes.appendChild(resP);

      // Col 4: Permisos / Señal
      const tdSig = document.createElement("td");
      tdSig.className = "py-3.5 px-gutter-md";
      const sigBadge = document.createElement("span");
      sigBadge.className = item.has_overlay
        ? "inline-flex items-center px-2.5 py-0.5 rounded-full bg-warning-container text-on-warning-container font-label text-label-sm"
        : "inline-flex items-center px-2.5 py-0.5 rounded-full bg-light-surface-container text-light-on-surface-variant font-label text-label-sm";
      sigBadge.textContent = item.has_overlay
        ? "Superposición"
        : Array.isArray(item.notes) && item.notes.length > 0
        ? item.notes[0]
        : `Score ${item.score ?? 0}`;
      tdSig.appendChild(sigBadge);

      // Col 5: Acciones
      const tdAct = document.createElement("td");
      tdAct.className = "py-3.5 px-gutter-lg";
      const actWrap = document.createElement("div");
      actWrap.className = "flex items-center justify-end gap-gutter-xs";

      if (item.is_protected) {
        const lockSpan = document.createElement("span");
        lockSpan.className = "inline-flex items-center gap-1 px-2.5 py-1 rounded-full bg-success-container text-on-success-container font-label text-label-sm";
        lockSpan.appendChild(makeIcon("lock", "text-[14px]"));
        const lbl = document.createElement("span");
        lbl.textContent = "Bloqueada";
        lockSpan.appendChild(lbl);
        actWrap.appendChild(lockSpan);
      } else {
        const actions = Array.isArray(item.allowed_actions) ? item.allowed_actions : [];
        if (actions.includes("revoke_overlay")) {
          const btn = document.createElement("button");
          btn.type = "button";
          btn.className = "px-2.5 py-1.5 rounded-md bg-light-surface-container-low text-light-on-surface hover:bg-light-surface-container font-label text-label-sm transition-colors duration-state-change";
          btn.textContent = "Revocar";
          btn.addEventListener("click", () =>
            previewAndRunAction("revoke_overlay", item.package)
          );
          actWrap.appendChild(btn);
        }
        if (actions.includes("disable")) {
          const btn = document.createElement("button");
          btn.type = "button";
          btn.className = "px-2.5 py-1.5 rounded-md bg-light-primary text-light-on-primary hover:bg-light-primary-container font-label text-label-sm transition-colors duration-state-change";
          btn.textContent = "Deshabilitar";
          btn.addEventListener("click", () => previewAndRunAction("disable", item.package));
          actWrap.appendChild(btn);
        }
        if (actions.includes("enable")) {
          const btn = document.createElement("button");
          btn.type = "button";
          btn.className = "px-2.5 py-1.5 rounded-md bg-accent-emerald text-on-accent-emerald hover:opacity-90 font-label text-label-sm transition-opacity duration-state-change";
          btn.textContent = "Habilitar";
          btn.addEventListener("click", () => previewAndRunAction("enable", item.package));
          actWrap.appendChild(btn);
        }
        if (actions.includes("uninstall_user") || actions.includes("uninstall_system_user0")) {
          const act = actions.includes("uninstall_user") ? "uninstall_user" : "uninstall_system_user0";
          const btn = document.createElement("button");
          btn.type = "button";
          btn.className = "px-2.5 py-1.5 rounded-md bg-light-error-container text-light-on-error-container hover:opacity-90 font-label text-label-sm transition-opacity duration-state-change";
          btn.textContent = "Desinstalar";
          btn.addEventListener("click", () => previewAndRunAction(act, item.package));
          actWrap.appendChild(btn);
        }
      }
      tdAct.appendChild(actWrap);
      tr.append(tdPkg, tdCat, tdRes, tdSig, tdAct);
      return tr;
    });
    tbody.replaceChildren(...rows);
  }

  function renderAdsView() {
    const pillsHost = $("ads-system-pills");
    const sysSettings = state.inspection?.ads?.system_ad_settings || {};
    const pills = Object.entries(sysSettings).map(([k, v]) => {
      const span = document.createElement("span");
      span.className = "px-2.5 py-1 rounded-full bg-light-surface-container-low text-light-on-surface-variant font-mono text-mono-sm";
      span.textContent = `${k}: ${v}`;
      return span;
    });
    pillsHost.replaceChildren(...pills);

    const list = $("ad-sources-list");
    const findings = (state.inspection?.ads?.findings || []).filter((f) => {
      if (state.adsConfidence === "todas") return true;
      return String(f.confidence || "").toLowerCase() === state.adsConfidence;
    });

    if (findings.length === 0) {
      const empty = document.createElement("article");
      empty.className = "bg-light-surface-container-lowest rounded-lg p-gutter-lg border border-light-outline-variant/40 shadow-[0_8px_24px_-4px_rgba(11,28,48,0.06)] text-body-sm text-light-on-surface-variant";
      empty.textContent = "Sin hallazgos para el nivel de confianza seleccionado.";
      list.replaceChildren(empty);
      return;
    }

    const cards = findings.map((f) => {
      const conf = String(f.confidence || "Media");
      const isAlta = conf.toLowerCase() === "alta";
      const isMedia = conf.toLowerCase() === "media";

      const card = document.createElement("article");
      card.className = "bg-light-surface-container-lowest rounded-lg p-gutter-lg border border-light-outline-variant/40 shadow-[0_8px_24px_-4px_rgba(11,28,48,0.06)] flex flex-col gap-gutter-sm";

      const header = document.createElement("header");
      header.className = "flex items-start justify-between gap-gutter-md";

      const left = document.createElement("div");
      left.className = "flex items-center gap-gutter-sm";
      const iconBox = document.createElement("div");
      iconBox.className = isAlta
        ? "w-10 h-10 rounded-md bg-light-error-container text-light-on-error-container flex items-center justify-center shrink-0"
        : isMedia
        ? "w-10 h-10 rounded-md bg-warning-container text-on-warning-container flex items-center justify-center shrink-0"
        : "w-10 h-10 rounded-md bg-light-secondary-container text-light-on-secondary-container flex items-center justify-center shrink-0";
      iconBox.appendChild(makeIcon("ad_units", "text-[22px]"));

      const titleWrap = document.createElement("div");
      const h3 = document.createElement("h3");
      h3.className = "font-title text-title-md text-light-on-surface";
      h3.textContent = (f.package || f.title || "Paquete").split(".").slice(-1)[0];
      const pkg = document.createElement("code");
      pkg.className = "font-mono text-mono-sm text-light-on-surface-variant";
      pkg.textContent = f.package || "";
      titleWrap.append(h3, pkg);
      left.append(iconBox, titleWrap);

      const badge = document.createElement("span");
      badge.className = isAlta
        ? "inline-flex items-center gap-1 px-3 py-1 rounded-full bg-light-error-container text-light-on-error-container font-label text-label-sm shrink-0"
        : isMedia
        ? "inline-flex items-center gap-1 px-3 py-1 rounded-full bg-warning-container text-on-warning-container font-label text-label-sm shrink-0"
        : "inline-flex items-center gap-1 px-3 py-1 rounded-full bg-light-secondary-container text-light-on-secondary-container font-label text-label-sm shrink-0";
      badge.textContent = `Confianza: ${conf}`;
      header.append(left, badge);

      const box = document.createElement("div");
      box.className = "rounded-md bg-light-surface-container-low/70 p-gutter-md flex flex-col gap-1";
      const evP = document.createElement("p");
      evP.className = "font-body text-body-sm text-light-on-surface";
      evP.textContent = `Evidencia: ${f.evidence || "Señales múltiples detectadas"}`;
      const rkP = document.createElement("p");
      rkP.className = "font-body text-body-sm text-light-on-surface-variant";
      rkP.textContent = `Riesgo: ${f.risks || "Reversible mediante pm enable"}`;
      box.append(evP, rkP);

      const footer = document.createElement("footer");
      footer.className = "flex items-center justify-between gap-gutter-sm pt-1";
      const rec = document.createElement("span");
      rec.className = "font-body text-body-sm text-light-primary";
      rec.textContent = f.recommended_action || "Recomendado: Deshabilitar paquete";
      footer.appendChild(rec);

      if (f.package) {
        const btn = document.createElement("button");
        btn.type = "button";
        btn.className = "px-gutter-md py-2 rounded-md bg-light-primary text-light-on-primary hover:bg-light-primary-container font-label text-label-sm transition-colors duration-state-change";
        btn.textContent = "Deshabilitar ahora";
        btn.addEventListener("click", () => previewAndRunAction("disable", f.package));
        footer.appendChild(btn);
      }

      card.append(header, box, footer);
      return card;
    });
    list.replaceChildren(...cards);
  }

  function selectHistoryOp(entry) {
    state.selectedOpId = entry ? entry.id : null;
    if (!entry) return;
    $("detail-title").textContent = entry.target || entry.event_type || "Operación";
    $("detail-subtitle").textContent = `${entry.timestamp || ""} • ${entry.status || ""}`;
    $("detail-badge").textContent = entry.can_rollback ? "Reversible" : entry.status || "Registrada";
    $("detail-exec-cmd").textContent = entry.command || "—";
    $("detail-rollback-cmd").textContent = entry.rollback_command || "Sin comando de reversión automático";
    $("detail-jsonl").textContent = JSON.stringify(entry, null, 2);

    const btn = $("inspector-rollback-btn");
    btn.disabled = !(entry.can_rollback && entry.rollback_command);
    btn.onclick = null;
    if (!btn.disabled) {
      btn.replaceWith(btn.cloneNode(true));
      $("inspector-rollback-btn").addEventListener("click", () => runRollback(entry));
    }
    renderHistoryTable();
  }

  function _isHistorySuccess(status) {
    return status === "executed" || status === "ok" || status === "success";
  }

  function _buildHistoryStatusBadge(entry) {
    const status = String(entry.status || "");
    const errText =
      entry.error ||
      (entry.previous_state && (entry.previous_state.error || entry.previous_state.policy_reason)) ||
      "";
    const span = document.createElement("span");
    const base = "inline-flex items-center gap-1 px-2.5 py-1 rounded-full font-label text-label-sm whitespace-nowrap";

    if (_isHistorySuccess(status)) {
      span.className = `${base} bg-success-container text-on-success-container`;
      span.appendChild(makeIcon("check_circle", "text-[16px]"));
      const txt = document.createElement("span");
      txt.textContent = "Completada";
      span.appendChild(txt);
      return span;
    }

    if (status === "failed") {
      span.className = `${base} bg-light-error-container text-light-on-error-container`;
      if (errText) span.title = String(errText);
      span.appendChild(makeIcon("warning", "text-[16px]"));
      const txt = document.createElement("span");
      txt.textContent = "Fallida";
      span.appendChild(txt);
      return span;
    }

    if (status === "blocked_by_policy") {
      span.className = `${base} bg-warning-container text-on-warning-container`;
      if (errText) span.title = String(errText);
      span.appendChild(makeIcon("lock", "text-[16px]"));
      const txt = document.createElement("span");
      txt.textContent = "Bloqueada";
      span.appendChild(txt);
      return span;
    }

    if (status === "aborted_non_interactive") {
      span.className = `${base} bg-warning-container text-on-warning-container`;
      if (errText) span.title = String(errText);
      span.appendChild(makeIcon("warning", "text-[16px]"));
      const txt = document.createElement("span");
      txt.textContent = "Abortada (sin TTY)";
      span.appendChild(txt);
      return span;
    }

    if (status === "skipped") {
      span.className = `${base} bg-light-surface-container text-light-on-surface-variant`;
      span.appendChild(makeIcon("info", "text-[16px]"));
      const txt = document.createElement("span");
      txt.textContent = "Omitida";
      span.appendChild(txt);
      return span;
    }

    if (status === "confirmation_required") {
      span.className = `${base} bg-warning-container text-on-warning-container`;
      span.appendChild(makeIcon("info", "text-[16px]"));
      const txt = document.createElement("span");
      txt.textContent = "Sin confirmar";
      span.appendChild(txt);
      return span;
    }

    span.className = `${base} bg-light-surface-container text-light-on-surface-variant`;
    if (errText) span.title = String(errText);
    span.appendChild(makeIcon("info", "text-[16px]"));
    const txt = document.createElement("span");
    txt.textContent = status || "—";
    span.appendChild(txt);
    return span;
  }

  function renderHistoryTable() {
    const tbody = $("operations-tbody");
    const q = state.historyQuery.trim().toLowerCase();
    const filtered = (state.history || []).filter((entry) => {
      if (q) {
        const hay = `${entry.target || ""} ${entry.command || ""} ${entry.event_type || ""}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      if (state.historyFilter === "reversible") return Boolean(entry.can_rollback && entry.rollback_command);
      if (state.historyFilter === "failed") return !_isHistorySuccess(entry.status);
      return true;
    });

    $("history-visible-count").textContent = String(filtered.length);
    if (filtered.length === 0) {
      const tr = document.createElement("tr");
      const td = document.createElement("td");
      td.colSpan = 4;
      td.className = "py-8 px-gutter-lg text-center font-body text-body-sm text-light-on-surface-variant";
      td.textContent = "No hay operaciones registradas para este filtro.";
      tr.appendChild(td);
      tbody.replaceChildren(tr);
      return;
    }

    if (!state.selectedOpId || !filtered.some((e) => e.id === state.selectedOpId)) {
      state.selectedOpId = filtered[0].id;
    }

    const rows = filtered.map((entry) => {
      const selected = entry.id === state.selectedOpId;
      const tr = document.createElement("tr");
      tr.className = selected
        ? "op-row bg-light-surface-container-low/70 cursor-pointer hover:bg-light-surface-container-low transition-colors duration-state-change"
        : "op-row cursor-pointer hover:bg-light-surface-container-low transition-colors duration-state-change";
      tr.addEventListener("click", () => selectHistoryOp(entry));

      const tdTime = document.createElement("td");
      tdTime.className = "py-3.5 px-3 font-mono text-mono-sm text-light-on-surface-variant tabular-nums whitespace-nowrap";
      tdTime.textContent = String(entry.timestamp || "").slice(11, 19) || String(entry.timestamp || "");

      const tdOp = document.createElement("td");
      tdOp.className = "py-3.5 px-3";
      const ok = _isHistorySuccess(entry.status);
      const badge = document.createElement("span");
      badge.className = ok
        ? "inline-flex items-center px-2.5 py-0.5 rounded-full bg-success-container text-on-success-container font-label text-label-sm whitespace-nowrap"
        : "inline-flex items-center px-2.5 py-0.5 rounded-full bg-light-error-container text-light-on-error-container font-label text-label-sm whitespace-nowrap";
      badge.textContent = entry.event_type || entry.status || "acción";
      tdOp.appendChild(badge);

      const tdPkg = document.createElement("td");
      tdPkg.className = "py-3.5 px-3";
      const pTitle = document.createElement("p");
      pTitle.className = "font-title text-title-md text-light-on-surface";
      pTitle.textContent = entry.target || "sistema";
      const pCmd = document.createElement("code");
      pCmd.className = "font-mono text-mono-sm text-light-on-surface-variant";
      pCmd.textContent = entry.command || "";
      tdPkg.append(pTitle, pCmd);

      const tdAct = document.createElement("td");
      tdAct.className = "py-3.5 px-3 text-right whitespace-nowrap";
      const actWrap = document.createElement("div");
      actWrap.className = "inline-flex items-center justify-end gap-2";
      actWrap.appendChild(_buildHistoryStatusBadge(entry));
      if (entry.can_rollback && entry.rollback_command) {
        const btn = document.createElement("button");
        btn.type = "button";
        btn.className = "rollback-trigger inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md bg-light-surface-container-lowest border border-light-outline-variant/60 text-light-primary hover:bg-light-surface-container font-label text-label-sm transition-colors duration-state-change";
        btn.appendChild(makeIcon("undo", "text-[16px]"));
        const lbl = document.createElement("span");
        lbl.textContent = "Revertir";
        btn.appendChild(lbl);
        btn.addEventListener("click", (ev) => {
          ev.stopPropagation();
          runRollback(entry);
        });
        actWrap.appendChild(btn);
      }
      tdAct.appendChild(actWrap);

      tr.append(tdTime, tdOp, tdPkg, tdAct);
      return tr;
    });
    tbody.replaceChildren(...rows);
  }

  async function loadHistory() {
    try {
      const data = await apiFetch("/api/history");
      state.history = data.history || [];
      renderHistoryTable();
      const sel = state.history.find((e) => e.id === state.selectedOpId) || state.history[0];
      if (sel) {
        $("detail-title").textContent = sel.target || sel.event_type || "Operación";
        $("detail-subtitle").textContent = `${sel.timestamp || ""} • ${sel.status || ""}`;
        $("detail-badge").textContent = sel.can_rollback ? "Reversible" : sel.status || "Registrada";
        $("detail-exec-cmd").textContent = sel.command || "—";
        $("detail-rollback-cmd").textContent = sel.rollback_command || "Sin comando de reversión automático";
        $("detail-jsonl").textContent = JSON.stringify(sel, null, 2);
        const btn = $("inspector-rollback-btn");
        btn.disabled = !(sel.can_rollback && sel.rollback_command);
      }
    } catch (err) {
      showToast(err.message);
    }
  }

  function _uninstallWarningText(action, appName, pkg) {
    const label = appName || pkg || "esta app";
    if (action === "uninstall_user") {
      return `⚠️ Esto desinstalará la aplicación ${label} (${pkg}) y borrará sus datos de forma permanente.`;
    }
    if (action === "uninstall_system_user0") {
      return `⚠️ Esto quitará la app del sistema ${label} (${pkg}) para tu usuario (reversible desde Historial).`;
    }
    return "";
  }

  function openConfirmDialog({ title, what, command, rollback, risk, requireTyped, isUninstall = false, irreversible = false }) {
    const dialog = $("confirm-dialog");
    dialog.returnValue = "";
    $("modal-title").textContent = title || "Confirmación Segura";
    $("modal-change").textContent = what || "";
    const riskEl = $("modal-risk");
    riskEl.textContent = risk || "";
    riskEl.className = isUninstall
      ? "rounded-md bg-light-error-container text-light-on-error-container px-2.5 py-2 font-body text-body-sm font-medium"
      : "font-body text-body-sm text-on-warning-container";
    $("modal-command").textContent = command || "";
    $("modal-rollback").textContent = irreversible
      ? "⚠️ ACCIÓN IRREVERSIBLE (no se puede deshacer desde Historial; requiere reinstalar el APK)"
      : rollback || "No requiere reversión (no deshabilita ni borra datos)";

    const reinfWrap = $("modal-reinforced-wrap");
    const reinfInput = $("modal-reinforced-input");
    const acceptBtn = $("modal-confirm");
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
        $("modal-cancel").removeEventListener("click", onCancel);
        $("modal-confirm").removeEventListener("click", onAccept);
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
      $("modal-cancel").addEventListener("click", onCancel);
      $("modal-confirm").addEventListener("click", onAccept);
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
          package: target,
          permission,
        }),
      });
      if (!preview.allowed) {
        showToast(preview.policy_reason || "Acción bloqueada por política de seguridad.");
        return;
      }
      const isUninstall = action === "uninstall_user" || action === "uninstall_system_user0";
      const explicitWarn = _uninstallWarningText(action, preview.app_name || target, target);
      const ok = await openConfirmDialog({
        title: `Confirmación Segura (${action})`,
        what: preview.what_changes || `Se ejecutará ${action} sobre ${target}.`,
        risk: explicitWarn || preview.warning || `Nivel de riesgo: ${preview.risk_level || "Bajo"}`,
        command: preview.command,
        rollback: preview.rollback_command,
        requireTyped: Boolean(preview.reinforced_warning),
        isUninstall,
        irreversible: Boolean(preview.irreversible || action === "uninstall_user"),
      });
      if (!ok) return;

      const res = await apiFetch("/api/actions/execute", {
        method: "POST",
        body: JSON.stringify({
          device_id: state.deviceId,
          action,
          package: target,
          permission,
          confirmed: true,
        }),
      });
      showToast(res.message || "Acción ejecutada correctamente.");
      await runInspect();
      await loadHistory();
    } catch (err) {
      showToast(err.message);
    }
  }

  async function runRollback(entry) {
    const ok = await openConfirmDialog({
      title: "Confirmar Rollback",
      what: `Revertir cambio sobre ${entry.target || "el dispositivo"}.`,
      risk: "Restaura el estado previo y registra la operación en logs/operations.jsonl.",
      command: entry.rollback_command,
      rollback: "Reversible",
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
      showToast(res.message || "Rollback aplicado.");
      await runInspect();
      await loadHistory();
    } catch (err) {
      showToast(err.message);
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
      state.suggestions = data.suggestions || [];
      if (data.telemetry) renderTelemetry(data.telemetry);
      renderDashboardCardsAndStorage();
      renderOptimizerSuggestions();
      renderOptimizerTable();
      renderAdsView();
      showToast("Escaneo completo actualizado.");
    } catch (err) {
      showToast(err.message);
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
      showToast(err.message);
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
        $("telemetry-health-label").textContent = "En vivo";
        const saved = Number(localStorage.getItem("saludmovil_interval") || "4");
        if (saved >= 1 && saved <= 30) {
          ws.send(JSON.stringify({ type: "set_interval", seconds: saved }));
          $("telemetry-interval-caption").textContent = `Telemetría en tiempo real (${saved}s)`;
        }
      } else if (msg.type === "telemetry") {
        if (msg.devices) renderDevices(msg.devices);
        if (msg.telemetry) renderTelemetry(msg.telemetry);
      } else if (msg.type === "devices_changed" || msg.type === "devices_status") {
        if (msg.devices) renderDevices(msg.devices);
      }
    });

    ws.addEventListener("close", () => {
      $("telemetry-health-label").textContent = "Reconectando";
      setTimeout(connectTelemetryWs, 3000);
    });
  }

  function toggleAdsWatch() {
    const btn = $("watch-toggle-btn");
    const lbl = $("watch-toggle-label");
    const dot = $("watch-dot");
    const pill = $("watch-status-pill");
    const feed = $("ads-watch-feed");

    if (state.adsWatching && state.adsWatchWs) {
      state.adsWatchWs.close();
      state.adsWatchWs = null;
      state.adsWatching = false;
      btn.setAttribute("aria-pressed", "false");
      lbl.textContent = "Iniciar vigilancia (ads --watch)";
      dot.className = "inline-block w-2.5 h-2.5 rounded-full bg-light-outline shrink-0";
      pill.textContent = "Inactivo";
      return;
    }

    const proto = window.location.protocol === "https:" ? "wss:" : "ws:";
    const ws = new WebSocket(`${proto}//${window.location.host}/ws/ads-watch`);
    state.adsWatchWs = ws;
    state.adsWatching = true;
    btn.setAttribute("aria-pressed", "true");
    lbl.textContent = "Detener vigilancia (ads --watch)";
    dot.className = "inline-block w-2.5 h-2.5 rounded-full bg-accent-emerald shrink-0";
    pill.textContent = "Escuchando";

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
      if (msg.type === "focus_transition") {
        const entry = document.createElement("div");
        entry.className = "flex flex-col gap-0.5 pb-2 border-b border-light-on-primary/15";
        const head = document.createElement("span");
        head.className = "text-accent-emerald";
        head.textContent = `${new Date().toLocaleTimeString()} • EVENTO DETECTADO`;
        const body = document.createElement("span");
        body.className = "text-light-on-primary";
        body.textContent = `${msg.package || "desconocido"} / ${msg.activity || ""}`;
        entry.append(head, body);
        feed.prepend(entry);
      } else if (msg.type === "error") {
        const entry = document.createElement("div");
        entry.className = "flex flex-col gap-0.5 pb-2 border-b border-light-on-primary/15";
        const errSpan = document.createElement("span");
        errSpan.className = "text-light-error";
        errSpan.textContent = msg.message || "Error de vigilancia ADB";
        entry.appendChild(errSpan);
        feed.prepend(entry);
      }
    });
    ws.addEventListener("close", () => {
      state.adsWatching = false;
      btn.setAttribute("aria-pressed", "false");
      lbl.textContent = "Iniciar vigilancia (ads --watch)";
      dot.className = "inline-block w-2.5 h-2.5 rounded-full bg-light-outline shrink-0";
      pill.textContent = "Inactivo";
    });
  }

  function pushRecentInstall(name, statusText) {
    state.recentInstalls.unshift({ name, statusText, time: new Date().toLocaleTimeString() });
    const host = $("install-recent-list");
    const cards = state.recentInstalls.slice(0, 4).map((it) => {
      const card = document.createElement("div");
      card.className = "rounded-md bg-light-surface-container-low p-gutter-md flex items-center justify-between gap-gutter-sm";
      const left = document.createElement("div");
      left.className = "flex items-center gap-gutter-sm";
      left.appendChild(makeIcon("check_circle", "text-[20px] text-success"));
      const txt = document.createElement("div");
      const p1 = document.createElement("p");
      p1.className = "font-body text-body-md text-light-on-surface font-medium";
      p1.textContent = it.name;
      const p2 = document.createElement("p");
      p2.className = "font-body text-body-sm text-light-on-surface-variant tabular-nums";
      p2.textContent = `${it.statusText} • ${it.time}`;
      txt.append(p1, p2);
      left.appendChild(txt);
      const badge = document.createElement("span");
      badge.className = "font-label text-label-sm text-success";
      badge.textContent = "OK";
      card.append(left, badge);
      return card;
    });
    host.replaceChildren(...cards);
  }

  function setSelectedApk(file) {
    state.selectedApkFile = file || null;
    $("selected-apk-name").textContent = file ? file.name : "Ningún archivo seleccionado";
    $("selected-apk-meta").textContent = file
      ? `${(file.size / (1024 * 1024)).toFixed(2)} MB • Listo para adb install`
      : "Selecciona un paquete .apk para continuar";
    $("install-local-btn").disabled = !file;
  }

  async function installLocalApk() {
    const file = state.selectedApkFile;
    if (!file) return;
    const ok = await openConfirmDialog({
      title: "Instalar APK local",
      what: `Instalar ${file.name} en el dispositivo seleccionado.`,
      risk: "Se registrará en logs/operations.jsonl.",
      command: `adb install -r ${file.name}`,
      rollback: "adb uninstall <paquete>",
      requireTyped: false,
    });
    if (!ok) return;

    try {
      $("install-status-badge").textContent = "Instalando…";
      $("adb-cmd-line").textContent = `$ adb install -r ${file.name}`;
      $("adb-out-line1").textContent = "Performing Streamed Install…";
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
      $("install-status-badge").textContent = "Listo";
      $("adb-out-line2").textContent = data.message || "Success • Registrado en operations.jsonl";
      pushRecentInstall(file.name, "Instalado vía USB");
      showToast(data.message || "APK instalado correctamente.");
      await loadHistory();
    } catch (err) {
      $("install-status-badge").textContent = "Error";
      $("adb-out-line2").textContent = err.message;
      showToast(err.message);
    }
  }

  async function previewGithubApk() {
    const url = $("github-url-input").value.trim();
    if (!url) return;
    try {
      const data = await apiFetch("/api/install", {
        method: "POST",
        body: JSON.stringify({ mode: "preview", github_url: url, device_id: state.deviceId }),
      });
      state.githubPreviewUrl = url;
      const sizeMb =
        typeof data.size_bytes === "number"
          ? (data.size_bytes / (1024 * 1024)).toFixed(1)
          : "?";
      $("gh-release-title").textContent = data.filename || data.tag || "Release detectado";
      $("gh-release-meta").textContent = `${sizeMb} MB • ${url}`;
      $("install-gh-btn").disabled = false;
    } catch (err) {
      state.githubPreviewUrl = null;
      $("gh-release-title").textContent = "Error al verificar";
      $("gh-release-meta").textContent = err.message;
      $("install-gh-btn").disabled = true;
      showToast(err.message);
    }
  }

  async function installGithubApk() {
    if (!state.githubPreviewUrl) return;
    const ok = await openConfirmDialog({
      title: "Instalar desde GitHub Releases",
      what: `Descargar e instalar APK desde ${state.githubPreviewUrl}`,
      risk: "Verifica que confíes en el repositorio antes de instalar.",
      command: "adb install -r <release.apk>",
      rollback: "adb uninstall <paquete>",
      requireTyped: false,
    });
    if (!ok) return;

    try {
      $("install-status-badge").textContent = "Descargando…";
      const data = await apiFetch("/api/install", {
        method: "POST",
        body: JSON.stringify({
          mode: "execute",
          github_url: state.githubPreviewUrl,
          device_id: state.deviceId,
          confirmed: true,
        }),
      });
      $("install-status-badge").textContent = "Listo";
      $("adb-out-line2").textContent = data.message || "Success";
      pushRecentInstall($("gh-release-title").textContent, "Instalado desde GitHub");
      showToast(data.message || "APK instalado desde GitHub.");
      await loadHistory();
    } catch (err) {
      $("install-status-badge").textContent = "Error";
      $("adb-out-line2").textContent = err.message;
      showToast(err.message);
    }
  }

  async function triggerHelper(endpoint, payload = {}) {
    try {
      const res = await apiFetch(endpoint, {
        method: "POST",
        body: JSON.stringify(Object.assign({ device_id: state.deviceId }, payload)),
      });
      showToast(res.message || "Operación ejecutada.");
    } catch (err) {
      showToast(err.message);
    }
  }

  function wireEvents() {
    document.querySelectorAll(".nav-link[data-view]").forEach((btn) => {
      btn.addEventListener("click", () => switchView(btn.dataset.view));
    });

    $("device-select").addEventListener("change", (ev) => {
      state.deviceId = ev.target.value || null;
      if (state.telemetryWs && state.telemetryWs.readyState === WebSocket.OPEN) {
        state.telemetryWs.send(JSON.stringify({ type: "select_device", device_id: state.deviceId }));
      }
      runInspect();
    });

    $("global-search").addEventListener("input", (ev) => {
      const val = ev.target.value;
      state.optQuery = val;
      $("search-apps").value = val;
      renderOptimizerTable();
      if (val.trim() && state.activeView === "dashboard") {
        switchView("optimizer");
      }
    });

    $("button-icon").addEventListener("click", () => switchView("history"));
    $("button-icon-menu").addEventListener("click", refreshDevicesAndMaybeInspect);
    $("btn-quick-rescan").addEventListener("click", refreshDevicesAndMaybeInspect);
    $("dash-go-optimizer").addEventListener("click", () => switchView("optimizer"));
    $("btn-quick-scrcpy").addEventListener("click", () => triggerHelper("/api/scrcpy"));
    $("btn-settings-scrcpy").addEventListener("click", () => triggerHelper("/api/scrcpy"));
    $("btn-hyperos-extension").addEventListener("click", () => triggerHelper("/api/hyperos/memory-extension"));
    $("btn-vigilante").addEventListener("click", () => switchView("ads"));

    const handleWifi = async () => {
      const ok = await openConfirmDialog({
        title: "Activar ADB por Wi-Fi",
        what: "Cambia el demonio ADB a modo TCP/IP en el puerto 5555.",
        risk: "Tu PC y el teléfono deben estar en la misma red local.",
        command: "adb tcpip 5555",
        rollback: "adb usb",
        requireTyped: false,
      });
      if (ok) triggerHelper("/api/wifi", { confirmed: true });
    };
    $("btn-quick-wifi").addEventListener("click", handleWifi);
    $("btn-settings-wifi").addEventListener("click", handleWifi);

    $("terminal-toggle").addEventListener("click", () => switchView("terminal"));
    document.querySelectorAll("[data-agent-tab]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const preset = btn.dataset.agentTab;
        switchView("terminal", { skipDefault: true });
        if (state.terminalManager) {
          state.terminalManager.openTab(preset, btn.textContent.trim());
        }
      });
    });

    // Optimizador filters
    document.querySelectorAll("[data-opt-filter]").forEach((tab) => {
      tab.addEventListener("click", () => {
        state.optFilter = tab.dataset.optFilter;
        document.querySelectorAll("[data-opt-filter]").forEach((t) => {
          const active = t === tab;
          t.setAttribute("aria-selected", String(active));
          t.className = active
            ? "px-3.5 py-1.5 rounded-full bg-light-primary text-light-on-primary font-label text-label-sm transition-colors duration-state-change"
            : "px-3.5 py-1.5 rounded-full bg-light-surface-container-lowest text-light-on-surface border border-light-outline-variant/50 hover:bg-light-surface-container-low font-label text-label-sm transition-colors duration-state-change";
        });
        renderOptimizerTable();
      });
    });
    $("search-apps").addEventListener("input", (ev) => {
      state.optQuery = ev.target.value;
      renderOptimizerTable();
    });

    // Anuncios
    $("watch-toggle-btn").addEventListener("click", toggleAdsWatch);
    document.querySelectorAll("[data-conf-filter]").forEach((tab) => {
      tab.addEventListener("click", () => {
        state.adsConfidence = tab.dataset.confFilter;
        document.querySelectorAll("[data-conf-filter]").forEach((t) => {
          const active = t === tab;
          t.setAttribute("aria-selected", String(active));
          t.className = active
            ? "px-3.5 py-1.5 rounded-full bg-light-primary text-light-on-primary font-label text-label-sm transition-colors duration-state-change"
            : "px-3.5 py-1.5 rounded-full bg-light-surface-container-lowest text-light-on-surface border border-light-outline-variant/50 hover:bg-light-surface-container-low font-label text-label-sm transition-colors duration-state-change";
        });
        renderAdsView();
      });
    });
    $("btn-export-ads-json").addEventListener("click", () => {
      const payload = JSON.stringify(state.inspection?.ads || {}, null, 2);
      const blob = new Blob([payload], { type: "application/json" });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = "saludmovil-ads-report.json";
      a.click();
      URL.revokeObjectURL(url);
    });

    // Instalador APK
    const dropzone = $("apk-dropzone");
    const fileInput = $("apk-file-input");
    fileInput.addEventListener("change", () => setSelectedApk(fileInput.files[0]));
    dropzone.addEventListener("dragover", (ev) => {
      ev.preventDefault();
      dropzone.classList.add("border-light-primary");
    });
    dropzone.addEventListener("dragleave", () => dropzone.classList.remove("border-light-primary"));
    dropzone.addEventListener("drop", (ev) => {
      ev.preventDefault();
      dropzone.classList.remove("border-light-primary");
      if (ev.dataTransfer.files && ev.dataTransfer.files[0]) {
        setSelectedApk(ev.dataTransfer.files[0]);
      }
    });
    $("install-local-btn").addEventListener("click", installLocalApk);
    $("fetch-gh-btn").addEventListener("click", previewGithubApk);
    $("install-gh-btn").addEventListener("click", installGithubApk);
    $("btn-install-go-history").addEventListener("click", () => switchView("history"));

    // Historial
    document.querySelectorAll("[data-history-filter]").forEach((pill) => {
      pill.addEventListener("click", () => {
        state.historyFilter = pill.dataset.historyFilter;
        document.querySelectorAll("[data-history-filter]").forEach((p) => {
          const active = p === pill;
          p.className = active
            ? "filter-pill px-3.5 py-1.5 rounded-full bg-light-primary text-light-on-primary font-label text-label-sm transition-colors duration-state-change"
            : "filter-pill px-3.5 py-1.5 rounded-full bg-light-surface-container-low text-light-on-surface-variant hover:bg-light-surface-container font-label text-label-sm transition-colors duration-state-change";
        });
        renderHistoryTable();
      });
    });
    $("history-search").addEventListener("input", (ev) => {
      state.historyQuery = ev.target.value;
      renderHistoryTable();
    });
    $("copy-rollback-btn").addEventListener("click", async () => {
      const cmd = $("detail-rollback-cmd").textContent || "";
      if (!cmd || cmd.startsWith("Sin ")) return;
      try {
        await navigator.clipboard.writeText(cmd);
        showToast("Comando de reversión copiado.");
      } catch (_) {
        showToast("No se pudo copiar al portapapeles.");
      }
    });

    // Ajustes
    document.querySelectorAll("[data-theme-choice]").forEach((btn) => {
      btn.addEventListener("click", () => applyTheme(btn.dataset.themeChoice));
    });
    const intervalSel = $("setting-interval-select");
    const savedInterval = localStorage.getItem("saludmovil_interval") || "4";
    if ([...intervalSel.options].some((o) => o.value === savedInterval)) {
      intervalSel.value = savedInterval;
    }
    $("save-settings-btn").addEventListener("click", () => {
      const secs = Number(intervalSel.value || "4");
      try {
        localStorage.setItem("saludmovil_interval", String(secs));
      } catch (_) {}
      $("telemetry-interval-caption").textContent = `Telemetría en tiempo real (${secs}s)`;
      if (state.telemetryWs && state.telemetryWs.readyState === WebSocket.OPEN) {
        state.telemetryWs.send(JSON.stringify({ type: "set_interval", seconds: secs }));
      }
      const toast = $("save-toast");
      toast.hidden = false;
      setTimeout(() => {
        toast.hidden = true;
      }, 3000);
    });
    $("btn-settings-open-history").addEventListener("click", () => switchView("history"));
    const expBtn = $("expert-mode-toggle");
    if (expBtn) expBtn.addEventListener("click", toggleExpertMode);
    if ($("btn-os-refresh-compat")) $("btn-os-refresh-compat").addEventListener("click", loadOsCompatibility);
    if ($("btn-os-verify-sha256")) $("btn-os-verify-sha256").addEventListener("click", verifyOsFileSha256);
    if ($("btn-os-reboot-bootloader")) $("btn-os-reboot-bootloader").addEventListener("click", () => runOsReboot("bootloader"));
    if ($("btn-os-reboot-recovery")) $("btn-os-reboot-recovery").addEventListener("click", () => runOsReboot("recovery"));
    if ($("btn-os-flash-recovery")) $("btn-os-flash-recovery").addEventListener("click", () => runOsFlashWs("flash_recovery"));
    if ($("btn-os-boot-image")) $("btn-os-boot-image").addEventListener("click", () => runOsFlashWs("boot_image"));
    if ($("btn-os-adb-sideload")) $("btn-os-adb-sideload").addEventListener("click", () => runOsFlashWs("adb_sideload"));
    if ($("btn-os-unlock-data")) $("btn-os-unlock-data").addEventListener("click", () => runOsFlashWs("oem_get_unlock_data"));
    if ($("btn-os-flashing-unlock")) $("btn-os-flashing-unlock").addEventListener("click", () => runOsFlashWs("flashing_unlock", { acknowledgeWipe: true }));
    $("clear-cache-btn").addEventListener("click", () => {
      try {
        localStorage.removeItem("saludmovil_theme");
        localStorage.removeItem("saludmovil_interval");
      } catch (_) {}
      applyTheme("light");
      intervalSel.value = "4";
      showToast("Preferencias locales reiniciadas.");
    });

    // Sugerencias de Optimizador + Optimizar todo
    document.querySelectorAll("[data-sug-filter]").forEach((tab) => {
      tab.addEventListener("click", () => {
        state.sugFilter = tab.dataset.sugFilter || "todas";
        document.querySelectorAll("[data-sug-filter]").forEach((t) => {
          const active = t === tab;
          t.setAttribute("aria-selected", String(active));
          t.className = active
            ? "px-3 py-1 rounded-full bg-light-primary text-light-on-primary font-label text-label-sm transition-colors duration-state-change"
            : "px-3 py-1 rounded-full bg-light-surface-container-low text-light-on-surface border border-light-outline-variant/50 hover:bg-light-surface-container font-label text-label-sm transition-colors duration-state-change";
        });
        renderOptimizerSuggestions();
      });
    });
    $("btn-free-ram-now").addEventListener("click", () => {
      const ramSugs = (state.suggestions || []).filter(
        (s) => s.section === "ram" || s.category === "heavy_ram"
      );
      openBatchOptimizeModal(ramSugs, "Liberar RAM en segundo plano");
    });
    $("btn-trim-caches").addEventListener("click", () => previewAndRunAction("trim_caches", "system"));
    $("btn-anim-scale").addEventListener("click", () => previewAndRunAction("animation_scale", "system"));
    $("btn-optimize-all").addEventListener("click", () => {
      const adsSugs = (state.suggestions || []).filter(
        (s) => s.section !== "ram" && s.category !== "heavy_ram"
      );
      openBatchOptimizeModal(adsSugs, "Optimizar Publicidad y Bloatware");
    });

    // Página Análisis
    $("btn-run-analysis").addEventListener("click", runFullAnalysis);
    $("btn-export-analysis-md").addEventListener("click", exportSelectedAnalysisMarkdown);
    $("btn-export-analysis-json").addEventListener("click", exportSelectedAnalysisJson);
    $("btn-delete-analysis").addEventListener("click", deleteSelectedAnalysis);

    // Página Consumo en vivo
    $("btn-lm-pause-toggle").addEventListener("click", () => {
      state.lmPaused = !state.lmPaused;
      $("btn-lm-pause-toggle").setAttribute("aria-pressed", String(state.lmPaused));
      $("lm-pause-label").textContent = state.lmPaused ? "Reanudar" : "Pausar";
      $("lm-status-pill").textContent = state.lmPaused ? "Pausado" : "En vivo";
      $("lm-status-dot").className = state.lmPaused
        ? "w-2 h-2 rounded-full bg-warning"
        : "w-2 h-2 rounded-full bg-success";
      if (state.lmPaused) {
        stopLiveMonitorLoop();
      } else if (state.activeView === "live-monitor") {
        startLiveMonitorLoop();
      }
    });
    $("lm-interval-select").addEventListener("change", (ev) => {
      state.lmIntervalSec = Number(ev.target.value || "3");
      if (state.activeView === "live-monitor" && !state.lmPaused) {
        startLiveMonitorLoop();
      }
    });
    $("lm-limit-select").addEventListener("change", (ev) => {
      state.lmLimit = Number(ev.target.value || "50");
      if (state.activeView === "live-monitor" && !state.lmPaused) {
        fetchLiveMonitorOnce();
      }
    });
    document.querySelectorAll("[data-lm-filter]").forEach((tab) => {
      tab.addEventListener("click", () => {
        state.lmFilter = tab.dataset.lmFilter || "all";
        document.querySelectorAll("[data-lm-filter]").forEach((t) => {
          const active = t === tab;
          t.setAttribute("aria-selected", String(active));
          t.className = active
            ? "px-3.5 py-1.5 rounded-full bg-light-primary text-light-on-primary font-label text-label-sm transition-colors duration-state-change"
            : "px-3.5 py-1.5 rounded-full bg-light-surface-container-lowest text-light-on-surface border border-light-outline-variant/50 hover:bg-light-surface-container-low font-label text-label-sm transition-colors duration-state-change";
        });
        renderLiveMonitor();
      });
    });
    $("lm-sort-select").addEventListener("change", (ev) => {
      state.lmSort = ev.target.value || "ram";
      renderLiveMonitor();
    });
    $("lm-search").addEventListener("input", (ev) => {
      state.lmQuery = ev.target.value || "";
      renderLiveMonitor();
    });
  }

  function stopLiveMonitorLoop() {
    if (state.lmTimer) {
      clearInterval(state.lmTimer);
      state.lmTimer = null;
    }
  }

  function startLiveMonitorLoop() {
    stopLiveMonitorLoop();
    if (state.activeView !== "live-monitor" || state.lmPaused) return;
    fetchLiveMonitorOnce();
    const ms = Math.max(2000, (state.lmIntervalSec || 3) * 1000);
    state.lmTimer = setInterval(() => {
      if (state.activeView === "live-monitor" && !state.lmPaused) {
        fetchLiveMonitorOnce();
      }
    }, ms);
  }

  async function fetchLiveMonitorOnce() {
    if (state.lmInFlight) return;
    state.lmInFlight = true;
    try {
      const qs = new URLSearchParams({ limit: String(state.lmLimit || 50) });
      if (state.deviceId) qs.set("device_id", state.deviceId);
      const data = await apiFetch(`/api/live-monitor?${qs.toString()}`);
      state.liveMonitor = data;
      renderLiveMonitor();
    } catch (err) {
      $("lm-status-pill").textContent = "Aviso ADB";
      showToast(err.message);
    } finally {
      state.lmInFlight = false;
    }
  }

  function renderLiveMonitor() {
    const data = state.liveMonitor;
    if (!data) return;

    const t = data.telemetry || {};
    const rb = data.ram_breakdown || {};
    $("lm-ram-val").textContent =
      t.ram_used_mb != null && t.ram_total_mb != null
        ? `${t.ram_used_mb} / ${t.ram_total_mb} MB`
        : "-- / -- MB";

    const totalMb = Number(rb.total_mb || t.ram_total_mb || 0);
    const appsPct = totalMb > 0 ? Math.min(100, (Number(rb.apps_mb || 0) / totalMb) * 100) : 0;
    const sysPct = totalMb > 0 ? Math.min(100 - appsPct, (Number(rb.system_kernel_mb || 0) / totalMb) * 100) : 0;
    $("lm-ram-bar-apps").style.width = `${appsPct.toFixed(1)}%`;
    $("lm-ram-bar-sys").style.width = `${sysPct.toFixed(1)}%`;
    $("lm-ram-legend").textContent = `Apps ${rb.apps_mb ?? "--"} MB • Sistema ${rb.system_kernel_mb ?? "--"} MB • Libre ${rb.free_mb ?? "--"} MB`;

    $("lm-zram-val").textContent =
      t.zram_used_mb != null && t.zram_total_mb != null
        ? `${t.zram_used_mb} / ${t.zram_total_mb} MB`
        : "-- / -- MB";
    const zPct = Number(t.zram_used_percent || 0);
    $("lm-zram-bar").style.width = `${Math.max(0, Math.min(100, zPct)).toFixed(1)}%`;

    $("lm-cpu-val").textContent = t.cpu_usage_percent != null ? `${t.cpu_usage_percent}%` : "--%";
    $("lm-proc-count").textContent = `${data.total_processes ?? 0} procesos activos`;

    $("lm-bat-val").textContent = t.battery_level != null ? `${t.battery_level}%` : "--%";
    $("lm-temp-sub").textContent = `${t.battery_temp_c ?? "--"} °C • ${t.battery_status || "--"}`;

    const q = state.lmQuery.trim().toLowerCase();
    const filtered = (data.processes || []).filter((p) => {
      if (q && !String(p.name || "").toLowerCase().includes(q) && !String(p.package || "").toLowerCase().includes(q)) {
        return false;
      }
      if (state.lmFilter === "user") return Boolean(p.is_user);
      if (state.lmFilter === "system") return Boolean(p.is_system);
      return true;
    });

    filtered.sort((a, b) => {
      if (state.lmSort === "cpu") return (b.cpu_pct || 0) - (a.cpu_pct || 0) || (b.ram_mb || 0) - (a.ram_mb || 0);
      if (state.lmSort === "name") return String(a.name || "").localeCompare(String(b.name || ""));
      return (b.ram_mb || 0) - (a.ram_mb || 0) || (b.cpu_pct || 0) - (a.cpu_pct || 0);
    });

    $("lm-visible-count").textContent = `${filtered.length} mostrados`;
    const tbody = $("lm-rows");

    if (filtered.length === 0) {
      const tr = document.createElement("tr");
      const td = document.createElement("td");
      td.colSpan = 5;
      td.className = "py-8 px-gutter-lg text-center font-body text-body-sm text-light-on-surface-variant";
      td.textContent = "No hay procesos que coincidan con el filtro.";
      tr.appendChild(td);
      tbody.replaceChildren(tr);
      return;
    }

    const maxRam = Math.max(1, ...filtered.map((p) => Number(p.ram_mb || 0)));
    const rows = filtered.map((proc) => {
      const tr = document.createElement("tr");
      tr.className = "hover:bg-light-surface-container-low/40 transition-colors duration-state-change";

      // Col 1: App / Proceso
      const tdName = document.createElement("td");
      tdName.className = "py-3 px-gutter-lg";
      const nameTop = document.createElement("div");
      nameTop.className = "flex flex-wrap items-center gap-1.5";
      const pTitle = document.createElement("span");
      pTitle.className = "font-mono text-mono-sm text-light-on-surface font-medium";
      pTitle.textContent = proc.name;
      const typeBadge = document.createElement("span");
      typeBadge.className = proc.is_user
        ? "px-2 py-0.5 rounded-full bg-light-secondary-container text-light-on-secondary-container font-label text-label-sm"
        : "px-2 py-0.5 rounded-full bg-light-surface-container text-light-on-surface-variant font-label text-label-sm";
      typeBadge.textContent = proc.is_user ? "Usuario" : "Sistema";
      nameTop.append(pTitle, typeBadge);
      tdName.appendChild(nameTop);

      // Col 2: RAM (PSS) + barra proporcional
      const tdRam = document.createElement("td");
      tdRam.className = "py-3 px-gutter-md min-w-[160px]";
      const ramTxt = document.createElement("div");
      ramTxt.className = "font-body text-body-sm text-light-on-surface tabular-nums";
      ramTxt.textContent = `${proc.ram_mb ?? 0} MB`;
      const barBg = document.createElement("div");
      barBg.className = "w-full h-1.5 rounded-full bg-light-surface-container mt-1 overflow-hidden";
      const barFill = document.createElement("div");
      barFill.className = "h-full rounded-full bg-accent-emerald";
      barFill.style.width = `${Math.min(100, ((Number(proc.ram_mb || 0)) / maxRam) * 100).toFixed(1)}%`;
      barBg.appendChild(barFill);
      tdRam.append(ramTxt, barBg);

      // Col 3: CPU
      const tdCpu = document.createElement("td");
      tdCpu.className = "py-3 px-gutter-md font-body text-body-sm text-light-on-surface tabular-nums";
      tdCpu.textContent = `${proc.cpu_pct ?? 0}%`;

      // Col 4: PID / Usuario
      const tdPid = document.createElement("td");
      tdPid.className = "py-3 px-gutter-md font-mono text-mono-sm text-light-on-surface-variant tabular-nums";
      tdPid.textContent = `${proc.pid ?? "—"} • ${proc.user || "—"}`;

      // Col 5: Acción rápida
      const tdAct = document.createElement("td");
      tdAct.className = "py-3 px-gutter-lg text-right";
      if (proc.can_disable && proc.package) {
        const btn = document.createElement("button");
        btn.type = "button";
        btn.className = "px-2.5 py-1.5 rounded-md bg-light-primary text-light-on-primary hover:bg-light-primary-container font-label text-label-sm transition-colors duration-state-change";
        btn.textContent = "Deshabilitar";
        btn.addEventListener("click", () => previewAndRunAction("disable", proc.package));
        tdAct.appendChild(btn);
      } else {
        const lockSpan = document.createElement("span");
        lockSpan.className = "inline-flex items-center gap-1 px-2.5 py-1 rounded-full bg-success-container text-on-success-container font-label text-label-sm";
        lockSpan.appendChild(makeIcon("lock", "text-[14px]"));
        const lbl = document.createElement("span");
        lbl.textContent = proc.package ? "Protegida" : "Nativo";
        lockSpan.appendChild(lbl);
        tdAct.appendChild(lockSpan);
      }

      tr.append(tdName, tdRam, tdCpu, tdPid, tdAct);
      return tr;
    });
    tbody.replaceChildren(...rows);
  }

  function _categoryLabel(cat) {
    if (cat === "ads") return "Publicidad";
    if (cat === "bloatware") return "Bloatware";
    if (cat === "heavy_ram") return "Alto consumo";
    if (cat === "overlay") return "Superposición";
    return cat || "General";
  }

  function _buildSuggestionCard(s, { isRamSection = false } = {}) {
    const card = document.createElement("article");
    card.className = "rounded-md bg-light-surface-container-low/70 p-gutter-md border border-light-outline-variant/40 flex flex-col justify-between gap-gutter-sm";

    const head = document.createElement("div");
    head.className = "flex items-start justify-between gap-gutter-sm";
    const left = document.createElement("div");
    const title = document.createElement("p");
    title.className = "font-title text-title-md text-light-on-surface";
    title.textContent = s.app_name || s.package;
    const pkg = document.createElement("code");
    pkg.className = "font-mono text-mono-sm text-light-on-surface-variant";
    pkg.textContent = s.package;
    left.append(title, pkg);

    const badges = document.createElement("div");
    badges.className = "flex flex-wrap items-center gap-1 shrink-0";
    if (isRamSection && Number(s.ram_mb || 0) > 0) {
      const ramBadge = document.createElement("span");
      ramBadge.className = "px-2 py-0.5 rounded-full bg-light-secondary-container text-light-on-secondary-container font-label text-label-sm tabular-nums";
      ramBadge.textContent = `${s.ram_mb} MB RAM`;
      badges.appendChild(ramBadge);
    } else {
      const catBadge = document.createElement("span");
      catBadge.className = "px-2 py-0.5 rounded-full bg-light-secondary-container text-light-on-secondary-container font-label text-label-sm";
      catBadge.textContent = _categoryLabel(s.category);
      badges.appendChild(catBadge);
    }
    const confBadge = document.createElement("span");
    confBadge.className = s.confidence === "Alta"
      ? "px-2 py-0.5 rounded-full bg-light-error-container text-light-on-error-container font-label text-label-sm"
      : s.confidence === "Media"
      ? "px-2 py-0.5 rounded-full bg-warning-container text-on-warning-container font-label text-label-sm"
      : "px-2 py-0.5 rounded-full bg-light-surface-container text-light-on-surface-variant font-label text-label-sm";
    confBadge.textContent = `Confianza: ${s.confidence}`;
    badges.appendChild(confBadge);
    head.append(left, badges);

    const reason = document.createElement("p");
    reason.className = "font-body text-body-sm text-light-on-surface";
    reason.textContent = s.reason;

    const footer = document.createElement("div");
    footer.className = "flex flex-wrap items-center justify-between gap-gutter-sm pt-1";

    if (isRamSection) {
      const note = document.createElement("span");
      note.className = "font-body text-body-sm text-light-on-surface-variant";
      note.textContent = "Sin borrar datos ni deshabilitar";

      const btns = document.createElement("div");
      btns.className = "flex flex-wrap items-center gap-1.5";
      const stopBtn = document.createElement("button");
      stopBtn.type = "button";
      stopBtn.className = "px-3 py-1.5 rounded-md bg-accent-emerald text-on-accent-emerald hover:opacity-90 font-label text-label-sm font-medium transition-opacity duration-state-change";
      stopBtn.textContent = "Cerrar ahora";
      stopBtn.addEventListener("click", () => previewAndRunAction("force_stop", s.package));

      const bgBtn = document.createElement("button");
      bgBtn.type = "button";
      bgBtn.className = "px-3 py-1.5 rounded-md bg-light-surface-container-lowest border border-light-outline-variant/60 text-light-on-surface hover:bg-light-surface-container font-label text-label-sm transition-colors duration-state-change";
      bgBtn.textContent = "Restringir 2º plano";
      bgBtn.addEventListener("click", () => previewAndRunAction(s.secondary_action || "restrict_background", s.package));

      btns.append(stopBtn, bgBtn);
      footer.append(note, btns);
    } else {
      const rb = document.createElement("code");
      rb.className = "font-mono text-mono-sm text-light-on-surface-variant truncate max-w-[240px]";
      rb.title = s.rollback_command || "";
      rb.textContent = s.rollback_command ? `Reversible: ${s.rollback_command}` : "No reversible automáticamente";

      const actBtn = document.createElement("button");
      actBtn.type = "button";
      actBtn.className = s.action === "disable" || s.action === "revoke_overlay"
        ? "px-3 py-1.5 rounded-md bg-light-primary text-light-on-primary hover:bg-light-primary-container font-label text-label-sm transition-colors duration-state-change"
        : "px-3 py-1.5 rounded-md bg-light-error-container text-light-on-error-container hover:opacity-90 font-label text-label-sm transition-opacity duration-state-change";
      actBtn.textContent = s.action_label || s.action;
      actBtn.addEventListener("click", () => previewAndRunAction(s.action, s.package));
      footer.append(rb, actBtn);
    }

    card.append(head, reason, footer);
    return card;
  }

  function renderOptimizerSuggestions() {
    const ramListEl = $("optimizer-ram-suggestions-list");
    const ramSummaryEl = $("optimizer-ram-suggestions-summary");
    const adsListEl = $("optimizer-ads-suggestions-list");
    const adsSummaryEl = $("optimizer-suggestions-summary");
    const btnFreeRam = $("btn-free-ram-now");
    const btnAll = $("btn-optimize-all");

    const allSugs = state.suggestions || [];
    const ramSugs = allSugs.filter((s) => s.section === "ram" || s.category === "heavy_ram");
    const adsSugs = allSugs.filter((s) => s.section !== "ram" && s.category !== "heavy_ram");

    btnFreeRam.disabled = ramSugs.length === 0;
    btnAll.disabled = adsSugs.length === 0;

    if (ramSugs.length === 0) {
      ramSummaryEl.textContent = "Sin apps pesadas no esenciales en segundo plano en este momento.";
      const emptyRam = document.createElement("div");
      emptyRam.className = "col-span-1 sm:col-span-2 rounded-md bg-light-surface-container-low p-gutter-md text-body-sm text-light-on-surface-variant";
      emptyRam.textContent = "Tus apps pesadas activas son esenciales o están dentro de límites normales.";
      ramListEl.replaceChildren(emptyRam);
    } else {
      const totalRam = ramSugs.reduce((acc, s) => acc + Number(s.ram_mb || 0), 0).toFixed(0);
      ramSummaryEl.textContent = `${ramSugs.length} apps no esenciales consumiendo ~${totalRam} MB (se excluyen WhatsApp, Gmail, Chrome y mensajería).`;
      ramListEl.replaceChildren(...ramSugs.map((s) => _buildSuggestionCard(s, { isRamSection: true })));
    }

    const filteredAds = adsSugs.filter((s) =>
      state.sugFilter === "todas" ? true : s.category === state.sugFilter
    );
    if (adsSugs.length === 0) {
      adsSummaryEl.textContent = "Sin paquetes confirmados de publicidad o bloatware pendientes.";
    } else {
      const defCount = adsSugs.filter((s) => s.selected_by_default).length;
      adsSummaryEl.textContent = `${adsSugs.length} paquetes detectados (${defCount} marcados por defecto para optimizar)`;
    }

    if (filteredAds.length === 0) {
      const empty = document.createElement("div");
      empty.className = "col-span-1 sm:col-span-2 rounded-md bg-light-surface-container-low p-gutter-md text-body-sm text-light-on-surface-variant";
      empty.textContent = adsSugs.length === 0
        ? "No se detectaron paquetes de publicidad o bloatware activos."
        : "No hay sugerencias en esta categoría.";
      adsListEl.replaceChildren(empty);
    } else {
      adsListEl.replaceChildren(...filteredAds.map((s) => _buildSuggestionCard(s, { isRamSection: false })));
    }
  }

  async function openBatchOptimizeModal(subset = null, modalTitle = "Confirmar Optimización en Lote") {
    const suggestions = Array.isArray(subset) ? subset : (state.suggestions || []);
    if (suggestions.length === 0) return;

    const dialog = $("batch-confirm-dialog");
    dialog.returnValue = "";
    const titleEl = $("batch-modal-title");
    if (titleEl) titleEl.textContent = modalTitle;
    const checklist = $("batch-checklist");
    const countBadge = $("batch-selected-count");
    const warnBox = $("batch-warning");
    const reinfWrap = $("batch-reinforced-wrap");
    const reinfInput = $("batch-reinforced-input");
    const confirmBtn = $("batch-confirm");
    reinfInput.value = "";

    const checkboxes = [];
    const nodes = suggestions.map((s) => {
      const row = document.createElement("label");
      row.className = "flex items-start gap-gutter-sm p-gutter-sm rounded-md bg-light-surface-container-lowest border border-light-outline-variant/40 cursor-pointer";

      const cb = document.createElement("input");
      cb.type = "checkbox";
      cb.checked = Boolean(s.selected_by_default);
      cb.className = "mt-1 rounded border-light-outline-variant text-light-primary focus:ring-light-primary";
      checkboxes.push({ cb, suggestion: s });

      const body = document.createElement("div");
      body.className = "flex-1 min-w-0 flex flex-col gap-0.5";
      const top = document.createElement("div");
      top.className = "flex flex-wrap items-center justify-between gap-1";
      const title = document.createElement("span");
      title.className = "font-title text-title-md text-light-on-surface";
      title.textContent = `${s.action_label}: ${s.app_name || s.package} (${s.package})`;
      const badgesWrap = document.createElement("div");
      badgesWrap.className = "flex items-center gap-1.5";
      const revBadge = document.createElement("span");
      const isIrrev = Boolean(s.irreversible || s.action === "uninstall_user");
      const isNoRollbackSafe = s.action === "force_stop" || s.action === "trim_caches";
      revBadge.className = isIrrev
        ? "px-2 py-0.5 rounded-full bg-light-error-container text-light-on-error-container font-label text-label-sm"
        : "px-2 py-0.5 rounded-full bg-success-container text-on-success-container font-label text-label-sm";
      revBadge.textContent = isIrrev ? "Irreversible" : isNoRollbackSafe ? "Sin pérdida de datos" : "Reversible";
      const conf = document.createElement("span");
      conf.className = "font-label text-label-sm text-light-on-surface-variant";
      conf.textContent = `${_categoryLabel(s.category)} • ${s.confidence}`;
      badgesWrap.append(revBadge, conf);
      top.append(title, badgesWrap);

      const reason = document.createElement("p");
      reason.className = "font-body text-body-sm text-light-on-surface-variant";
      reason.textContent = s.reason;

      const uninstallWarnText = _uninstallWarningText(s.action, s.app_name || s.package, s.package);
      let warnBanner = null;
      if (uninstallWarnText) {
        warnBanner = document.createElement("p");
        warnBanner.className = "rounded-sm bg-light-error-container text-light-on-error-container px-2.5 py-1.5 font-body text-body-sm font-medium";
        warnBanner.textContent = uninstallWarnText;
      }

      const cmdCode = document.createElement("code");
      cmdCode.className = "font-mono text-mono-sm text-light-on-surface-variant break-all";
      cmdCode.textContent = s.command ? `Comando: ${s.command}` : "";

      const rb = document.createElement("code");
      rb.className = isIrrev
        ? "font-mono text-mono-sm text-light-error break-all"
        : "font-mono text-mono-sm text-light-primary break-all";
      rb.textContent = s.rollback_command
        ? `Rollback: ${s.rollback_command}`
        : isNoRollbackSafe
        ? "No requiere reversión (no deshabilita ni borra datos)"
        : "⚠️ Irreversible desde Historial (requiere reinstalar APK)";

      if (warnBanner) {
        body.append(top, warnBanner, reason, cmdCode, rb);
      } else {
        body.append(top, reason, cmdCode, rb);
      }
      row.append(cb, body);
      return row;
    });
    checklist.replaceChildren(...nodes);

    const syncState = () => {
      const selected = checkboxes.filter((x) => x.cb.checked).map((x) => x.suggestion);
      countBadge.textContent = `${selected.length} seleccionadas`;
      const hasSystem = selected.some((s) => s.is_system);
      const hasReinforced = selected.some((s) => s.reinforced_warning);

      if (hasSystem && selected.length > 0) {
        warnBox.hidden = false;
        warnBox.textContent = "Incluye paquetes de sistema no críticos. Cada cambio se registrará individualmente en logs/operations.jsonl para revertir desde Historial.";
      } else {
        warnBox.hidden = true;
      }

      if (hasReinforced) {
        reinfWrap.hidden = false;
        confirmBtn.disabled = selected.length === 0 || reinfInput.value.trim().toUpperCase() !== "DESINSTALAR";
      } else {
        reinfWrap.hidden = true;
        confirmBtn.disabled = selected.length === 0;
      }
    };

    checkboxes.forEach(({ cb }) => cb.addEventListener("change", syncState));
    reinfInput.oninput = syncState;
    syncState();

    const approved = await new Promise((resolve) => {
      const cleanup = () => {
        $("batch-cancel").removeEventListener("click", onCancel);
        confirmBtn.removeEventListener("click", onAccept);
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
      $("batch-cancel").addEventListener("click", onCancel);
      confirmBtn.addEventListener("click", onAccept);
      dialog.addEventListener("close", onClose);
      dialog.showModal();
    });

    if (!approved) return;

    const chosen = checkboxes
      .filter((x) => x.cb.checked)
      .map((x) => ({
        action: x.suggestion.action,
        package: x.suggestion.package,
        reason: x.suggestion.reason,
      }));
    if (chosen.length === 0) return;

    try {
      const res = await apiFetch("/api/actions/batch", {
        method: "POST",
        body: JSON.stringify({
          device_id: state.deviceId,
          confirmed: true,
          actions: chosen,
        }),
      });
      const sm = res.summary || {};
      renderBatchResults(res);
      const freedText =
        typeof res.ram_freed_mb === "number"
          ? ` • +${res.ram_freed_mb} MB RAM liberados`
          : "";
      showToast(
        `Lote completado: ${sm.executed ?? 0} aplicadas, ${sm.skipped ?? 0} omitidas, ${sm.blocked ?? 0} bloqueadas, ${sm.failed ?? 0} con error${freedText}.`
      );
      await runInspect();
      await loadHistory();
    } catch (err) {
      showToast(err.message);
    }
  }

  function renderBatchResults(res) {
    const box = $("optimizer-batch-results");
    if (!box) return;
    const sm = res.summary || {};
    const items = Array.isArray(res.results) ? res.results : [];
    const pill = $("opt-ram-freed-pill");
    let ramDeltaStr = "";
    if (typeof res.ram_freed_mb === "number") {
      ramDeltaStr = ` • RAM libre: ${res.ram_before_free_mb ?? "?"} → ${res.ram_after_free_mb ?? "?"} MB (+${res.ram_freed_mb} MB liberados)`;
      if (pill) {
        pill.textContent = `+${res.ram_freed_mb} MB liberados`;
        pill.hidden = false;
      }
    }
    const header = document.createElement("p");
    header.className = "font-label text-label-sm text-light-on-surface";
    header.textContent = `Resultado del lote: ${sm.executed ?? 0} aplicadas • ${sm.skipped ?? 0} omitidas • ${sm.blocked ?? 0} bloqueadas • ${sm.failed ?? 0} con error${ramDeltaStr}`;

    const list = document.createElement("div");
    list.className = "flex flex-col gap-1 max-h-[180px] overflow-y-auto";
    for (const r of items) {
      const line = document.createElement("p");
      line.className =
        r.status === "executed"
          ? "font-mono text-mono-sm text-success"
          : r.status === "skipped"
          ? "font-mono text-mono-sm text-light-on-surface-variant"
          : "font-mono text-mono-sm text-light-error";
      line.textContent = `[${r.status}] ${r.package || "?"}: ${r.message || ""}`;
      list.appendChild(line);
    }
    box.replaceChildren(header, list);
    box.hidden = false;
  }

  async function loadAnalyses() {
    try {
      const data = await apiFetch("/api/analyses");
      state.analyses = data.analyses || [];
      renderAnalysesHistory();
      if (state.analyses.length > 0) {
        const targetId =
          state.selectedAnalysisId && state.analyses.some((a) => a.id === state.selectedAnalysisId)
            ? state.selectedAnalysisId
            : state.analyses[0].id;
        await selectAnalysis(targetId);
      } else {
        state.selectedAnalysisId = null;
        state.selectedAnalysisDetail = null;
        renderAnalysisDetail(null);
      }
    } catch (err) {
      showToast(err.message);
    }
  }

  function renderAnalysesHistory() {
    const host = $("analyses-history-list");
    const items = state.analyses || [];
    $("analyses-count-badge").textContent = String(items.length);

    if (items.length === 0) {
      const empty = document.createElement("div");
      empty.className = "rounded-md bg-light-surface-container-low p-gutter-md text-body-sm text-light-on-surface-variant";
      empty.textContent = "No hay análisis guardados aún. Pulsa \"Analizar dispositivo\" para crear el primero.";
      host.replaceChildren(empty);
      return;
    }

    const cards = items.map((item) => {
      const active = item.id === state.selectedAnalysisId;
      const sm = item.summary || {};
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = active
        ? "w-full text-left rounded-md bg-light-surface-container-low p-gutter-md border-2 border-light-primary flex flex-col gap-1 transition-colors duration-state-change"
        : "w-full text-left rounded-md bg-light-surface-container-low/50 p-gutter-md border border-light-outline-variant/40 hover:bg-light-surface-container-low flex flex-col gap-1 transition-colors duration-state-change";
      btn.addEventListener("click", () => selectAnalysis(item.id));

      const top = document.createElement("div");
      top.className = "flex items-center justify-between gap-2";
      const model = document.createElement("span");
      model.className = "font-title text-title-md text-light-on-surface";
      model.textContent = `${sm.device_model || "Android"} (${sm.serial || "***"})`;
      const bat = document.createElement("span");
      bat.className = "font-label text-label-sm text-light-primary tabular-nums";
      bat.textContent = sm.battery_level != null ? `${sm.battery_level}% bat` : "";
      top.append(model, bat);

      const dt = document.createElement("span");
      dt.className = "font-mono text-mono-sm text-light-on-surface-variant";
      dt.textContent = String(item.created_at || "").replace("T", " ").slice(0, 19);

      const metrics = document.createElement("p");
      metrics.className = "font-body text-body-sm text-light-on-surface-variant tabular-nums";
      metrics.textContent = `RAM ${sm.ram_used_percent ?? "--"}% • ${sm.apps_total ?? 0} apps • ${sm.ads_findings_count ?? 0} anuncios • ${sm.suggestions_count ?? 0} sugerencias`;

      btn.append(top, dt, metrics);
      return btn;
    });
    host.replaceChildren(...cards);
  }

  async function selectAnalysis(analysisId) {
    state.selectedAnalysisId = analysisId;
    renderAnalysesHistory();
    try {
      const data = await apiFetch(`/api/analyses/${encodeURIComponent(analysisId)}`);
      state.selectedAnalysisDetail = data.analysis || null;
      renderAnalysisDetail(state.selectedAnalysisDetail);
    } catch (err) {
      showToast(err.message);
    }
  }

  function renderAnalysisDetail(record) {
    const titleEl = $("analysis-detail-title");
    const metaEl = $("analysis-detail-meta");
    const bodyEl = $("analysis-detail-body");
    const btnMd = $("btn-export-analysis-md");
    const btnJson = $("btn-export-analysis-json");
    const btnDel = $("btn-delete-analysis");

    if (!record) {
      titleEl.textContent = "Selecciona un análisis";
      metaEl.textContent = "Los reportes se guardan sanitizados en reports/";
      btnMd.disabled = true;
      btnJson.disabled = true;
      btnDel.disabled = true;
      const empty = document.createElement("div");
      empty.className = "rounded-md bg-light-surface-container-low p-gutter-md text-body-sm text-light-on-surface-variant";
      empty.textContent = "Elige un análisis de la lista o pulsa \"Analizar dispositivo\" para ver el informe completo.";
      bodyEl.replaceChildren(empty);
      return;
    }

    const sm = record.summary || {};
    titleEl.textContent = `${sm.device_model || "Android"} • ${sm.serial || "***"}`;
    metaEl.textContent = `${String(record.created_at || "").replace("T", " ").slice(0, 19)} • ${record.json_file || ""}`;
    btnMd.disabled = false;
    btnJson.disabled = false;
    btnDel.disabled = false;

    const metricsGrid = document.createElement("div");
    metricsGrid.className = "grid grid-cols-2 sm:grid-cols-4 gap-gutter-sm";
    const kpis = [
      ["RAM usada", sm.ram_used_percent != null ? `${sm.ram_used_percent}% (${sm.ram_used_mb}/${sm.ram_total_mb} MB)` : "--"],
      ["ZRAM", sm.zram_total_mb != null ? `${sm.zram_used_mb}/${sm.zram_total_mb} MB` : "--"],
      ["Batería", sm.battery_level != null ? `${sm.battery_level}% (${sm.battery_temp_c ?? "--"}°C)` : "--"],
      ["Alertas / Sug.", `${sm.ads_findings_count ?? 0} anuncios • ${sm.suggestions_count ?? 0} sug.`],
    ];
    kpis.forEach(([label, val]) => {
      const box = document.createElement("div");
      box.className = "rounded-md bg-light-surface-container-low p-gutter-sm";
      const k = document.createElement("p");
      k.className = "font-label text-label-sm text-light-on-surface-variant";
      k.textContent = label;
      const v = document.createElement("p");
      v.className = "font-title text-title-md text-light-on-surface tabular-nums";
      v.textContent = val;
      box.append(k, v);
      metricsGrid.appendChild(box);
    });

    const sections = [metricsGrid];

    const partitions = record.inspection?.storage?.partitions || [];
    if (partitions.length > 0) {
      const stBox = document.createElement("div");
      stBox.className = "rounded-md bg-light-surface-container-low/70 p-gutter-md flex flex-col gap-1";
      const h = document.createElement("h4");
      h.className = "font-title text-title-md text-light-on-surface";
      h.textContent = "Almacenamiento";
      stBox.appendChild(h);
      partitions.slice(0, 4).forEach((p) => {
        const line = document.createElement("p");
        line.className = "font-mono text-mono-sm text-light-on-surface-variant";
        line.textContent = `${p.mount || p.filesystem}: ${p.used || "?"} / ${p.size || "?"} (${p.use_percent || "?"})`;
        stBox.appendChild(line);
      });
      sections.push(stBox);
    }

    const topProcs = record.inspection?.processes?.top_memory || [];
    if (topProcs.length > 0) {
      const prBox = document.createElement("div");
      prBox.className = "rounded-md bg-light-surface-container-low/70 p-gutter-md flex flex-col gap-1";
      const h = document.createElement("h4");
      h.className = "font-title text-title-md text-light-on-surface";
      h.textContent = "Top procesos por memoria (PSS)";
      prBox.appendChild(h);
      topProcs.slice(0, 5).forEach((p) => {
        const line = document.createElement("p");
        line.className = "font-mono text-mono-sm text-light-on-surface-variant";
        line.textContent = `${p.process || "?"}: ${p.pss_mb ?? 0} MB`;
        prBox.appendChild(line);
      });
      sections.push(prBox);
    }

    const findings = record.inspection?.ads?.findings || [];
    const adBox = document.createElement("div");
    adBox.className = "rounded-md bg-light-surface-container-low/70 p-gutter-md flex flex-col gap-1";
    const adH = document.createElement("h4");
    adH.className = "font-title text-title-md text-light-on-surface";
    adH.textContent = `Anuncios detectados (${findings.length})`;
    adBox.appendChild(adH);
    if (findings.length === 0) {
      const p = document.createElement("p");
      p.className = "font-body text-body-sm text-light-on-surface-variant";
      p.textContent = "No se detectaron fuentes publicitarias activas en este snapshot.";
      adBox.appendChild(p);
    } else {
      findings.slice(0, 6).forEach((f) => {
        const p = document.createElement("p");
        p.className = "font-body text-body-sm text-light-on-surface";
        p.textContent = `• ${f.package || "?"} (${f.confidence || "?"}): ${f.evidence || ""}`;
        adBox.appendChild(p);
      });
    }
    sections.push(adBox);

    const sugs = record.suggestions || [];
    const sugBox = document.createElement("div");
    sugBox.className = "rounded-md bg-light-surface-container-low/70 p-gutter-md flex flex-col gap-1";
    const sugH = document.createElement("h4");
    sugH.className = "font-title text-title-md text-light-on-surface";
    sugH.textContent = `Sugerencias de optimización (${sugs.length})`;
    sugBox.appendChild(sugH);
    if (sugs.length === 0) {
      const p = document.createElement("p");
      p.className = "font-body text-body-sm text-light-on-surface-variant";
      p.textContent = "Sin sugerencias pendientes en este snapshot.";
      sugBox.appendChild(p);
    } else {
      sugs.slice(0, 8).forEach((s) => {
        const p = document.createElement("p");
        p.className = "font-body text-body-sm text-light-on-surface";
        p.textContent = `• ${s.action_label}: ${s.package} (${s.confidence}) — ${s.reason}`;
        sugBox.appendChild(p);
      });
    }
    sections.push(sugBox);

    bodyEl.replaceChildren(...sections);
  }

  async function runFullAnalysis() {
    const btn = $("btn-run-analysis");
    const pill = $("analysis-status-pill");
    btn.disabled = true;
    pill.textContent = "Analizando dispositivo…";
    try {
      const data = await apiFetch("/api/analyses/run", {
        method: "POST",
        body: JSON.stringify({ device_id: state.deviceId }),
      });
      const rec = data.analysis;
      if (rec) {
        state.selectedAnalysisId = rec.id;
        state.selectedAnalysisDetail = rec;
        if (rec.inspection) state.inspection = rec.inspection;
        if (rec.optimizer?.items) state.optimizer = rec.optimizer.items;
        if (rec.suggestions) state.suggestions = rec.suggestions;
        if (rec.telemetry) renderTelemetry(rec.telemetry);
        renderDashboardCardsAndStorage();
        renderOptimizerSuggestions();
        renderOptimizerTable();
        renderAdsView();
      }
      await loadAnalyses();
      pill.textContent = "Guardado en reports/";
      showToast("Análisis completo guardado en reports/.");
    } catch (err) {
      pill.textContent = "Error";
      showToast(err.message);
    } finally {
      btn.disabled = false;
    }
  }

  function _downloadBlob(filename, content, mimeType) {
    const blob = new Blob([content], { type: mimeType });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = filename;
    a.click();
    URL.revokeObjectURL(url);
  }

  function exportSelectedAnalysisMarkdown() {
    const rec = state.selectedAnalysisDetail;
    if (!rec) return;
    _downloadBlob(
      rec.markdown_file || `analysis_${rec.id}.md`,
      rec.markdown || "",
      "text/markdown;charset=utf-8"
    );
  }

  function exportSelectedAnalysisJson() {
    const rec = state.selectedAnalysisDetail;
    if (!rec) return;
    _downloadBlob(
      rec.json_file || `analysis_${rec.id}.json`,
      JSON.stringify(rec, null, 2),
      "application/json"
    );
  }

  async function deleteSelectedAnalysis() {
    const rec = state.selectedAnalysisDetail;
    if (!rec) return;
    const ok = await openConfirmDialog({
      title: "Eliminar análisis guardado",
      what: `Se eliminarán los archivos locales ${rec.json_file} y ${rec.markdown_file} de reports/.`,
      risk: "Esta acción borra únicamente el snapshot del historial local (no modifica el teléfono).",
      command: `DELETE /api/analyses/${rec.id}`,
      rollback: "Puedes generar un nuevo análisis en cualquier momento.",
      requireTyped: false,
    });
    if (!ok) return;
    try {
      await apiFetch(`/api/analyses/${encodeURIComponent(rec.id)}`, { method: "DELETE" });
      state.selectedAnalysisId = null;
      state.selectedAnalysisDetail = null;
      showToast("Análisis eliminado del historial.");
      await loadAnalyses();
    } catch (err) {
      showToast(err.message);
    }
  }

  function _applyExpertModeUi(enabled) {
    state.expertMode = Boolean(enabled);
    const nav = $("nav-os-flasher");
    if (nav) nav.hidden = !state.expertMode;
    const btn = $("expert-mode-toggle");
    if (btn) {
      btn.setAttribute("aria-checked", String(state.expertMode));
      btn.textContent = state.expertMode ? "Activado" : "Desactivado";
      btn.className = state.expertMode
        ? "px-3 py-1.5 rounded-full bg-light-error-container text-light-on-error-container font-label text-label-sm border border-light-error/40 transition-colors duration-state-change"
        : "px-3 py-1.5 rounded-full bg-light-surface-container text-light-on-surface font-label text-label-sm border border-light-outline-variant/60 transition-colors duration-state-change";
    }
    if (!state.expertMode && state.activeView === "os-flasher") {
      switchView("dashboard");
    }
  }

  async function syncExpertModeStatus() {
    try {
      const data = await apiFetch("/api/expert/status");
      _applyExpertModeUi(Boolean(data.expert_mode));
    } catch (_) {}
  }

  async function toggleExpertMode() {
    const next = !state.expertMode;
    if (next) {
      const ok = await openConfirmDialog({
        title: "Activar Modo Experto (Bootloader y ROMs)",
        what: "Habilita el asistente de Cambio de OS (Fastboot / Recovery / Sideload).",
        risk: "ADVERTENCIA: Desbloquear el bootloader borra todos los datos del teléfono y flashear imágenes incorrectas puede provocar un brick.",
        command: "expert_mode = on",
        rollback: "Desactivar interruptor en Ajustes",
        requireTyped: false,
      });
      if (!ok) return;
    }
    try {
      const res = await apiFetch("/api/expert/toggle", {
        method: "POST",
        body: JSON.stringify({ enabled: next, confirmed: true }),
      });
      _applyExpertModeUi(Boolean(res.expert_mode));
      showToast(res.expert_mode ? "Modo Experto activado." : "Modo Experto desactivado.");
    } catch (err) {
      showToast(err.message);
    }
  }

  async function loadOsCompatibility() {
    if (!state.expertMode) return;
    try {
      const qs = state.deviceId ? `?device_id=${encodeURIComponent(state.deviceId)}` : "";
      const data = await apiFetch(`/api/os/compatibility${qs}`);
      state.osCompat = data;
      $("os-compat-codename").textContent = data.codename || "Desconocido";
      $("os-compat-abi").textContent = [data.abi, data.soc].filter(Boolean).join(" / ") || "--";
      $("os-compat-ab").textContent =
        data.ab_partitions === true ? `Sí (${data.slot_suffix || "A/B"})` : data.ab_partitions === false ? "No (A-only)" : "N/D";
      $("os-compat-bootloader").textContent = data.bootloader_state || "unknown";
      $("os-compat-fastboot").textContent = data.fastboot_available ? "Instalado" : "No instalado";

      const warnHost = $("os-compat-warnings");
      warnHost.replaceChildren(
        ...(data.warnings || []).map((w) => {
          const p = document.createElement("p");
          p.className = "rounded-sm bg-warning-container text-on-warning-container px-2.5 py-1.5 font-body text-body-sm";
          p.textContent = w;
          return p;
        })
      );

      const linksHost = $("os-official-links");
      linksHost.replaceChildren(
        ...(data.official_links || []).map((lk) => {
          const a = document.createElement("a");
          a.href = lk.url;
          a.target = "_blank";
          a.rel = "noopener noreferrer";
          a.className = "inline-flex items-center gap-1 px-3 py-1.5 rounded-md bg-light-surface-container-low text-light-primary border border-light-outline-variant/50 hover:bg-light-surface-container font-label text-label-sm";
          a.textContent = lk.label;
          return a;
        })
      );
    } catch (err) {
      showToast(err.message);
    }
  }

  async function verifyOsFileSha256() {
    const filePath = ($("os-file-path").value || "").trim();
    const expected = ($("os-sha256-input").value || "").trim();
    const statusEl = $("os-sha256-status");
    try {
      const res = await apiFetch("/api/os/verify-sha256", {
        method: "POST",
        body: JSON.stringify({ file_path: filePath, expected_sha256: expected }),
      });
      if (res.verified) {
        state.osVerifiedFile = {
          file_path: res.resolved_path,
          expected_sha256: res.expected_sha256,
          file_type: res.file_type,
        };
        statusEl.className = "font-body text-body-sm text-success font-medium";
        statusEl.textContent = `${res.message} (${res.file_type.toUpperCase()})`;
        $("btn-os-flash-recovery").disabled = res.file_type !== "img";
        $("btn-os-boot-image").disabled = res.file_type !== "img";
        $("btn-os-adb-sideload").disabled = res.file_type !== "zip";
      } else {
        state.osVerifiedFile = null;
        statusEl.className = "font-body text-body-sm text-light-error font-medium";
        statusEl.textContent = res.message;
        $("btn-os-flash-recovery").disabled = true;
        $("btn-os-boot-image").disabled = true;
        $("btn-os-adb-sideload").disabled = true;
      }
    } catch (err) {
      state.osVerifiedFile = null;
      statusEl.className = "font-body text-body-sm text-light-error";
      statusEl.textContent = err.message;
      showToast(err.message);
    }
  }

  function openCodenameDialog(title, desc, expectedCodename) {
    const dialog = $("os-codename-dialog");
    dialog.returnValue = "";
    $("os-codename-modal-title").textContent = title;
    $("os-codename-modal-desc").textContent = desc;
    $("os-codename-expected").textContent = expectedCodename || "desconocido";
    const input = $("os-codename-input");
    const confirmBtn = $("os-codename-confirm");
    input.value = "";
    confirmBtn.disabled = true;
    input.oninput = () => {
      confirmBtn.disabled =
        !expectedCodename || input.value.trim().toLowerCase() !== expectedCodename.toLowerCase();
    };

    return new Promise((resolve) => {
      const cleanup = () => {
        $("os-codename-cancel").removeEventListener("click", onCancel);
        confirmBtn.removeEventListener("click", onAccept);
        dialog.removeEventListener("close", onClose);
      };
      const onCancel = () => {
        cleanup();
        dialog.close("cancel");
        resolve(null);
      };
      const onAccept = () => {
        const typed = input.value.trim();
        cleanup();
        dialog.close("confirm");
        resolve(typed);
      };
      const onClose = () => {
        cleanup();
        resolve(dialog.returnValue === "confirm" ? input.value.trim() : null);
      };
      $("os-codename-cancel").addEventListener("click", onCancel);
      confirmBtn.addEventListener("click", onAccept);
      dialog.addEventListener("close", onClose);
      dialog.showModal();
    });
  }

  async function runOsReboot(targetMode) {
    const codename = state.osCompat?.codename || "";
    const typed = await openCodenameDialog(
      `Reiniciar a ${targetMode}`,
      `Reiniciará el dispositivo (${codename || "?"}) a modo ${targetMode}.`,
      codename
    );
    if (!typed) return;
    try {
      const res = await apiFetch("/api/os/reboot", {
        method: "POST",
        body: JSON.stringify({
          device_id: state.deviceId,
          target_mode: targetMode,
          codename: typed,
          confirmed: true,
        }),
      });
      showToast(res.message || "Reinicio enviado.");
      $("os-flash-console").textContent += `\n$ ${res.command || ""}\n${res.message || ""}\n`;
    } catch (err) {
      showToast(err.message);
    }
  }

  async function runOsFlashWs(action, { acknowledgeWipe = false } = {}) {
    const codename = state.osCompat?.codename || "";
    const typed = await openCodenameDialog(
      `Confirmar operación: ${action}`,
      acknowledgeWipe
        ? "ADVERTENCIA: Desbloquear el bootloader BORRARÁ TODOS LOS DATOS del teléfono."
        : `Se ejecutará '${action}' sobre el dispositivo ${codename || "?"}.`,
      codename
    );
    if (!typed) return;

    const consoleEl = $("os-flash-console");
    consoleEl.textContent = `Iniciando ${action}...\n`;
    const proto = window.location.protocol === "https:" ? "wss:" : "ws:";
    const ws = new WebSocket(`${proto}//${window.location.host}/ws/os-flash`);
    ws.addEventListener("open", () => {
      ws.send(JSON.stringify({ type: "auth", token: TOKEN }));
    });
    ws.addEventListener("message", (ev) => {
      let msg;
      try {
        msg = JSON.parse(ev.data);
      } catch {
        return;
      }
      if (msg.type === "auth_ok") {
        ws.send(
          JSON.stringify({
            type: "flash",
            device_id: state.deviceId,
            action,
            file_path: state.osVerifiedFile?.file_path || null,
            expected_sha256: state.osVerifiedFile?.expected_sha256 || null,
            codename: typed,
            confirmed: true,
            acknowledge_wipe: acknowledgeWipe,
          })
        );
      } else if (msg.type === "output") {
        consoleEl.textContent += `${msg.line}\n`;
        consoleEl.scrollTop = consoleEl.scrollHeight;
      } else if (msg.type === "done") {
        consoleEl.textContent += `\n[${msg.result?.status || "done"}] ${msg.result?.message || ""}\n`;
        showToast(msg.result?.message || "Operación finalizada.");
        loadHistory();
        ws.close();
      } else if (msg.type === "error") {
        consoleEl.textContent += `\nERROR: ${msg.message}\n`;
        showToast(msg.message);
        ws.close();
      }
    });
  }

  function init() {
    applyTheme(localStorage.getItem("saludmovil_theme") || "light");
    if (window.SaludMovilTerminal) {
      state.terminalManager = new window.SaludMovilTerminal({
        token: TOKEN,
        tabsEl: $("session-tabs"),
        presetsEl: $("terminal-presets-bar"),
        viewportEl: $("terminal-viewport"),
        serialPillEl: $("terminal-serial-pill"),
        getDeviceId: () => state.deviceId,
      });
      state.terminalManager.loadPresets();
    }
    wireEvents();
    syncExpertModeStatus();
    refreshDevicesAndMaybeInspect();
    connectTelemetryWs();
  }

  document.addEventListener("DOMContentLoaded", init);
})();
