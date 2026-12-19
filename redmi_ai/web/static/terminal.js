/* SaludMovil Integrated PTY Terminal Manager (Stitch Cockpit + xterm.js + /ws/terminal) */
(() => {
  "use strict";

  class SaludMovilTerminalManager {
    constructor({ token, tabsEl, presetsEl, viewportEl, serialPillEl, getDeviceId }) {
      this.token = token;
      this.tabsEl = tabsEl;
      this.presetsEl = presetsEl;
      this.viewportEl = viewportEl;
      this.serialPillEl = serialPillEl;
      this.getDeviceId = getDeviceId;
      this.sessions = new Map();
      this.activeId = null;
      this.counter = 0;

      if (this.presetsEl) {
        this.presetsEl.querySelectorAll(".launch-btn[data-launch]").forEach((btn) => {
          btn.addEventListener("click", () => {
            const preset = btn.dataset.launch || "bash";
            const label = btn.textContent.replace(/^\+\s*/, "").trim() || preset;
            this.openTab(preset, label);
          });
        });
      }

      this.resizeObserver = new ResizeObserver(() => this.fitActive());
      if (this.viewportEl) {
        this.resizeObserver.observe(this.viewportEl);
      }
    }

    async loadPresets() {
      try {
        const resp = await fetch("/api/terminal/presets", {
          headers: { "X-SaludMovil-Token": this.token },
        });
        if (!resp.ok || !this.presetsEl) return;
        const data = await resp.json();
        const nodes = [];
        for (const preset of data.presets || []) {
          const btn = document.createElement("button");
          btn.type = "button";
          btn.dataset.launch = preset.id;
          btn.className = preset.available
            ? "launch-btn px-2.5 py-1.5 rounded-md bg-light-on-primary/10 text-light-on-primary/90 hover:bg-light-on-primary/20 font-label text-label-sm transition-colors duration-state-change"
            : "launch-btn px-2.5 py-1.5 rounded-md bg-light-on-primary/5 text-light-on-primary/60 font-label text-label-sm opacity-60 cursor-not-allowed";
          btn.textContent = preset.available ? `+ ${preset.label}` : `${preset.label} (no instalado)`;
          btn.disabled = !preset.available;
          btn.addEventListener("click", () => this.openTab(preset.id, preset.label));
          nodes.push(btn);
        }
        this.presetsEl.replaceChildren(...nodes);
      } catch (_) {
        // Keep static fallback preset buttons if server is unavailable.
      }
    }

    setSerialDisplay(serialText) {
      if (this.serialPillEl) {
        this.serialPillEl.textContent = `ANDROID_SERIAL=${serialText || "—"}`;
      }
    }

    openDefaultIfEmpty() {
      if (this.sessions.size === 0) {
        this.openTab("bash", "Bash");
      } else {
        this.fitActive();
      }
    }

    openTab(preset, label) {
      const id = `term_${++this.counter}`;
      const container = document.createElement("div");
      container.className = "w-full h-full";
      container.hidden = true;
      this.viewportEl.appendChild(container);

      const TermCtor = window.Terminal;
      const FitCtor = window.FitAddon && window.FitAddon.FitAddon;
      const term = TermCtor
        ? new TermCtor({
            cursorBlink: true,
            fontSize: 13,
            fontFamily: '"Spline Sans Mono", ui-monospace, monospace',
            theme: {
              background: "#0E2439",
              foreground: "#FFFFFF",
              cursor: "#00B894",
            },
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
        fallback.className = "text-accent-emerald font-mono text-mono-sm";
        fallback.textContent = `Sesión PTY (${label}) conectando...`;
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
              type: "spawn",
              preset,
              device_id: this.getDeviceId(),
              cols,
              rows,
            })
          );
          if (fitAddon) {
            requestAnimationFrame(() => this.fitSession(session));
          }
        } else if (msg.type === "spawned") {
          this.setSerialDisplay(msg.serial || "ninguno");
          requestAnimationFrame(() => {
            this.fitSession(session);
            if (term) term.focus();
          });
          setTimeout(() => {
            this.fitSession(session);
            if (term && this.activeId === id) term.focus();
          }, 60);
        } else if (msg.type === "output") {
          if (term) {
            term.write(msg.data || "");
          } else {
            container.textContent += msg.data || "";
          }
        } else if (msg.type === "closed") {
          session.closed = true;
          if (term) {
            term.writeln("\r\n[Sesión PTY finalizada]");
          }
        } else if (msg.type === "error") {
          if (term) {
            term.writeln(`\r\n[Error: ${msg.message}]`);
          }
        }
      });

      ws.addEventListener("error", () => {
        session.closed = true;
        if (term) {
          term.writeln("\r\n[Error de conexión WebSocket con la terminal]");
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
      const active = this.sessions.get(id);
      if (active && active.term) {
        active.term.focus();
      }
    }

    closeTab(id) {
      const s = this.sessions.get(id);
      if (!s) return;
      try {
        if (s.ws.readyState === WebSocket.OPEN) {
          s.ws.send(JSON.stringify({ type: "close" }));
        }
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
        const active = id === this.activeId;
        const wrap = document.createElement("div");
        wrap.className = active
          ? "inline-flex items-center rounded-md overflow-hidden border border-accent-emerald/50"
          : "inline-flex items-center rounded-md overflow-hidden border border-light-on-primary/15";

        const btn = document.createElement("button");
        btn.type = "button";
        btn.className = active
          ? "session-tab px-3 py-1.5 bg-accent-emerald text-on-accent-emerald font-label text-label-sm transition-colors duration-state-change"
          : "session-tab px-3 py-1.5 bg-light-on-primary/10 text-light-on-primary/80 hover:text-light-on-primary font-label text-label-sm transition-colors duration-state-change";
        btn.textContent = s.label;
        btn.addEventListener("click", () => this.activateTab(id));

        const close = document.createElement("button");
        close.type = "button";
        close.className = active
          ? "px-2 py-1.5 bg-light-on-primary/10 text-light-on-primary/80 hover:text-light-on-primary font-label text-label-sm"
          : "px-2 py-1.5 bg-light-on-primary/5 text-light-on-primary/60 hover:text-light-on-primary font-label text-label-sm";
        close.setAttribute("aria-label", `Cerrar pestaña ${s.label}`);
        close.textContent = "×";
        close.addEventListener("click", () => this.closeTab(id));

        wrap.append(btn, close);
        nodes.push(wrap);
      }
      this.tabsEl.replaceChildren(...nodes);
    }
  }

  window.SaludMovilTerminal = SaludMovilTerminalManager;
})();
