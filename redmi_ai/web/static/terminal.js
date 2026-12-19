/* SaludMovil Integrated PTY Terminal Manager (xterm.js + /ws/terminal) */
(() => {
  "use strict";

  class SaludMovilTerminalManager {
    constructor({ token, tabsEl, presetBars, viewportEl, serialBadges, getDeviceId }) {
      this.token = token;
      this.tabsEl = tabsEl;
      this.presetBars = presetBars || [];
      this.viewportEl = viewportEl;
      this.serialBadges = serialBadges || [];
      this.getDeviceId = getDeviceId;
      this.sessions = new Map();
      this.activeId = null;
      this.counter = 0;

      this.resizeObserver = new ResizeObserver(() => this.fitActive());
      this.resizeObserver.observe(this.viewportEl);
    }

    async loadPresets() {
      try {
        const resp = await fetch("/api/terminal/presets", {
          headers: { "X-SaludMovil-Token": this.token },
        });
        if (!resp.ok) return;
        const data = await resp.json();
        const presets = data.presets || [];
        for (const bar of this.presetBars) {
          if (!bar) continue;
          const nodes = [];
          for (const preset of presets) {
            const btn = document.createElement("button");
            btn.type = "button";
            btn.className = "btn btn-secondary btn-sm terminal-preset-btn";
            btn.dataset.preset = preset.id;
            btn.textContent = preset.available ? `+ ${preset.label}` : `${preset.label} (no instalado)`;
            btn.disabled = !preset.available;
            btn.addEventListener("click", () => this.openTab(preset.id, preset.label));
            nodes.push(btn);
          }
          bar.replaceChildren(...nodes);
        }
      } catch (_) {
        // Keep static fallback preset buttons if server is not ready yet.
      }
    }

    setSerialDisplay(deviceLabel) {
      const text = `ANDROID_SERIAL: ${deviceLabel || "—"}`;
      for (const badge of this.serialBadges) {
        if (badge) badge.textContent = text;
      }
    }

    openDefaultIfEmpty() {
      if (this.sessions.size === 0) {
        this.openTab("bash", "Bash");
      } else {
        this.fitActive();
      }
    }

    clearActive() {
      const session = this.sessions.get(this.activeId);
      if (session && session.term) {
        session.term.clear();
      }
    }

    openTab(preset, label) {
      const id = `term_${++this.counter}`;
      const container = document.createElement("div");
      container.style.width = "100%";
      container.style.height = "100%";
      container.hidden = true;
      this.viewportEl.appendChild(container);

      const TermCtor = window.Terminal;
      const FitCtor = window.FitAddon && window.FitAddon.FitAddon;
      const term = TermCtor
        ? new TermCtor({
            cursorBlink: true,
            fontSize: 13,
            fontFamily: '"JetBrains Mono", "Fira Code", ui-monospace, monospace',
            theme: { background: "#081320", foreground: "#d3e4fe", cursor: "#00b894" },
          })
        : null;
      const fitAddon = term && FitCtor ? new FitCtor() : null;
      if (term && fitAddon) {
        term.loadAddon(fitAddon);
      }
      if (term) {
        term.open(container);
      } else {
        const fallback = document.createElement("pre");
        fallback.textContent = `Sesión PTY (${label}) conectando...`;
        fallback.style.color = "#d3e4fe";
        container.appendChild(fallback);
      }

      const proto = window.location.protocol === "https:" ? "wss:" : "ws:";
      const ws = new WebSocket(`${proto}//${window.location.host}/ws/terminal`);
      const session = { id, label, preset, container, term, fitAddon, ws, closed: false };
      this.sessions.set(id, session);
      this.activateTab(id);

      ws.addEventListener("open", () => {
        ws.send(JSON.stringify({ type: "auth", token: this.token }));
      });

      ws.addEventListener("message", (event) => {
        let msg;
        try {
          msg = JSON.parse(event.data);
        } catch {
          return;
        }
        if (msg.type === "auth_ok") {
          const cols = term ? term.cols : 100;
          const rows = term ? term.rows : 26;
          ws.send(
            JSON.stringify({
              type: "start",
              preset,
              device_id: this.getDeviceId(),
              cols,
              rows,
            })
          );
          if (fitAddon) {
            requestAnimationFrame(() => this.fitSession(session));
          }
        } else if (msg.type === "ready") {
          this.setSerialDisplay(msg.serial_redacted || "ninguno");
        } else if (msg.type === "output") {
          if (term) {
            term.write(msg.data || "");
          } else {
            container.textContent += msg.data || "";
          }
        } else if (msg.type === "exit") {
          session.closed = true;
          if (term) {
            term.writeln(`\r\n[Proceso finalizado: código ${msg.code}]`);
          }
        } else if (msg.type === "error") {
          if (term) {
            term.writeln(`\r\n[Error: ${msg.message}]`);
          }
        }
      });

      ws.addEventListener("close", () => {
        session.closed = true;
      });

      if (term) {
        term.onData((data) => {
          if (ws.readyState === WebSocket.OPEN && !session.closed) {
            ws.send(JSON.stringify({ type: "input", data }));
          }
        });
      }
      this.renderTabs();
      return id;
    }

    activateTab(id) {
      this.activeId = id;
      for (const [sid, s] of this.sessions.entries()) {
        s.container.hidden = sid !== id;
      }
      this.renderTabs();
      this.fitActive();
    }

    closeTab(id) {
      const s = this.sessions.get(id);
      if (!s) return;
      try {
        s.ws.close();
      } catch (_) {}
      if (s.term) s.term.dispose();
      s.container.remove();
      this.sessions.delete(id);
      if (this.activeId === id) {
        const next = this.sessions.keys().next().value || null;
        this.activeId = next;
        if (next) {
          this.activateTab(next);
        }
      }
      this.renderTabs();
    }

    fitSession(session) {
      if (!session || !session.fitAddon || !session.term || session.container.hidden) return;
      try {
        session.fitAddon.fit();
        if (session.ws.readyState === WebSocket.OPEN && !session.closed) {
          session.ws.send(
            JSON.stringify({ type: "resize", cols: session.term.cols, rows: session.term.rows })
          );
        }
      } catch (_) {}
    }

    fitActive() {
      const active = this.sessions.get(this.activeId);
      if (active) {
        this.fitSession(active);
      }
    }

    renderTabs() {
      if (!this.tabsEl) return;
      const nodes = [];
      for (const [id, s] of this.sessions.entries()) {
        const btn = document.createElement("button");
        btn.type = "button";
        btn.className = `terminal-tab${id === this.activeId ? " is-active" : ""}`;
        btn.textContent = s.label;
        btn.addEventListener("click", () => this.activateTab(id));

        const close = document.createElement("span");
        close.textContent = "×";
        close.setAttribute("role", "button");
        close.setAttribute("aria-label", `Cerrar ${s.label}`);
        close.addEventListener("click", (ev) => {
          ev.stopPropagation();
          this.closeTab(id);
        });
        btn.appendChild(close);
        nodes.push(btn);
      }
      this.tabsEl.replaceChildren(...nodes);
    }
  }

  window.SaludMovilTerminal = SaludMovilTerminalManager;
})();
