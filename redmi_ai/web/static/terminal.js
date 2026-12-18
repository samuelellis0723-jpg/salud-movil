/* SaludMovil Integrated PTY Terminal Manager (xterm.js + /ws/terminal) */
(() => {
  "use strict";

  class SaludMovilTerminalManager {
    constructor({ token, tabsEl, presetsEl, viewportEl, serialBadgeEl, getDeviceId }) {
      this.token = token;
      this.tabsEl = tabsEl;
      this.presetsEl = presetsEl;
      this.viewportEl = viewportEl;
      this.serialBadgeEl = serialBadgeEl;
      this.getDeviceId = getDeviceId;
      this.sessions = new Map();
      this.activeId = null;
      this.counter = 0;

      this.resizeObserver = new ResizeObserver(() => this.fitActive());
      this.resizeObserver.observe(this.viewportEl);
    }

    async loadPresets() {
      const resp = await fetch("/api/terminal/presets", {
        headers: { "X-SaludMovil-Token": this.token },
      });
      if (!resp.ok) return;
      const data = await resp.json();
      const nodes = [];
      for (const preset of data.presets || []) {
        const btn = document.createElement("button");
        btn.type = "button";
        btn.className = "btn btn-sm";
        btn.textContent = preset.available ? `+ ${preset.label}` : `${preset.label} (no instalado)`;
        btn.disabled = !preset.available;
        btn.addEventListener("click", () => this.openTab(preset.id, preset.label));
        nodes.push(btn);
      }
      this.presetsEl.replaceChildren(...nodes);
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
            theme: { background: "#0d1117", foreground: "#e6edf3" },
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
        fallback.textContent = "xterm.js no disponible.";
        container.appendChild(fallback);
      }

      const proto = location.protocol === "https:" ? "wss:" : "ws:";
      const ws = new WebSocket(`${proto}//${location.host}/ws/terminal`);
      const sess = { id, preset, label, container, term, fitAddon, ws, serial: null };
      this.sessions.set(id, sess);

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
          const rows = term ? term.rows : 28;
          ws.send(
            JSON.stringify({
              type: "spawn",
              preset,
              device_id: this.getDeviceId(),
              cols,
              rows,
            })
          );
        } else if (msg.type === "spawned") {
          sess.serial = msg.serial || null;
          if (this.activeId === id) {
            this.updateSerialBadge(sess);
          }
          this.fitSession(sess);
        } else if (msg.type === "output" && term) {
          term.write(msg.data || "");
        } else if (msg.type === "closed" && term) {
          term.write("\r\n[Sesión PTY finalizada]\r\n");
        } else if (msg.type === "error" && term) {
          term.write(`\r\n[Error PTY] ${msg.message || "Error desconocido"}\r\n`);
        }
      });

      if (term) {
        term.onData((data) => {
          if (ws.readyState === WebSocket.OPEN) {
            ws.send(JSON.stringify({ type: "input", data }));
          }
        });
      }

      this.selectTab(id);
    }

    selectTab(id) {
      this.activeId = id;
      for (const [sid, sess] of this.sessions.entries()) {
        sess.container.hidden = sid !== id;
        if (sid === id) {
          this.updateSerialBadge(sess);
        }
      }
      this.renderTabs();
      this.fitActive();
    }

    closeTab(id) {
      const sess = this.sessions.get(id);
      if (!sess) return;
      if (sess.ws.readyState === WebSocket.OPEN) {
        sess.ws.send(JSON.stringify({ type: "close" }));
        sess.ws.close();
      } else if (sess.ws.readyState === WebSocket.CONNECTING) {
        sess.ws.close();
      }
      if (sess.term) sess.term.dispose();
      sess.container.remove();
      this.sessions.delete(id);
      if (this.activeId === id) {
        const next = this.sessions.keys().next();
        this.activeId = next.done ? null : next.value;
        if (this.activeId) {
          this.selectTab(this.activeId);
        } else {
          this.serialBadgeEl.textContent = "Sin sesión PTY";
          this.renderTabs();
        }
      } else {
        this.renderTabs();
      }
    }

    updateSerialBadge(sess) {
      this.serialBadgeEl.textContent = sess.serial
        ? `ANDROID_SERIAL=${sess.serial}`
        : "Sin ANDROID_SERIAL";
    }

    fitSession(sess) {
      if (!sess || !sess.fitAddon || !sess.term || sess.container.hidden) return;
      try {
        sess.fitAddon.fit();
        if (sess.ws.readyState === WebSocket.OPEN) {
          sess.ws.send(
            JSON.stringify({
              type: "resize",
              cols: sess.term.cols,
              rows: sess.term.rows,
            })
          );
        }
      } catch {
        // Ignore transient zero-size layout passes
      }
    }

    fitActive() {
      if (!this.activeId) return;
      this.fitSession(this.sessions.get(this.activeId));
    }

    renderTabs() {
      const nodes = [];
      for (const [sid, sess] of this.sessions.entries()) {
        const wrap = document.createElement("div");
        wrap.className = "btn-row";
        wrap.style.marginTop = "0";

        const tabBtn = document.createElement("button");
        tabBtn.type = "button";
        tabBtn.className = sid === this.activeId ? "btn btn-sm btn-primary" : "btn btn-sm";
        tabBtn.textContent = sess.label;
        tabBtn.addEventListener("click", () => this.selectTab(sid));

        const closeBtn = document.createElement("button");
        closeBtn.type = "button";
        closeBtn.className = "btn btn-sm";
        closeBtn.setAttribute("aria-label", `Cerrar ${sess.label}`);
        closeBtn.textContent = "×";
        closeBtn.addEventListener("click", () => this.closeTab(sid));

        wrap.append(tabBtn, closeBtn);
        nodes.push(wrap);
      }
      this.tabsEl.replaceChildren(...nodes);
    }
  }

  window.SaludMovilTerminalManager = SaludMovilTerminalManager;
})();
