# SaludMovil v1 (Local Web Cockpit) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build **SaludMovil v1**, a secure local web cockpit (`127.0.0.1` + session token) on Linux Mint reusing 100% of the existing Python 3.12 `redmi_ai/` core, adding live RAM/ZRAM/CPU/battery telemetry, WebSocket streams, reversible one-click optimizer actions, rollback history, APK/GitHub installer, Wi-Fi ADB, `scrcpy` launcher, and an integrated `xterm.js` POSIX PTY terminal.

**Architecture:** Pure Python 3.12 stdlib HTTP/1.1 + RFC 6455 WebSocket + `pty` backend under `redmi_ai/web/` wired to `redmi_ai/android/telemetry.py` and `redmi_ai/commands/extras.py`, serving a dark-first static web UI (`redmi_ai/web/static/`) with vendored `xterm.js` and native `<dialog>` confirmation modals. Backward-compatible `redmi-ai` CLI gains `ui`, plus a `saludmovil` alias entrypoint.

**Tech Stack:** Python 3.12 standard library (`asyncio`, `pty`, `termios`, `fcntl`, `hashlib`, `secrets`, `urllib.request`, `unittest`), vanilla HTML/CSS/JS, vendored `@xterm/xterm` + `@xterm/addon-fit`.

**Spec:** [docs/superpowers/specs/2026-12-18-saludmovil-web-cockpit-design.md](file:///home/panterita/movil/docs/superpowers/specs/2026-12-18-saludmovil-web-cockpit-design.md)

## Global Constraints

- Zero third-party Python runtime dependencies: Python 3.12 stdlib only.
- Bind exclusively to `127.0.0.1` with cryptographic per-session token (`X-SaludMovil-Token` / cookie + WS first-message auth) and strict `Origin` validation.
- Reuse `redmi_ai/android/`, `redmi_ai/security/`, and `redmi_ai/commands/` without duplicating ADB logic.
- Privacy by default: opaque `device_id` + redacted `***XXXX` serials over HTTP/WS unless `--include-sensitive` is explicitly passed; zero unsafe `innerHTML` DOM sinks.
- Strict human confirmation: every mutating action requires preview + `confirmed=True` from modal, preserves `PROTECTED_PACKAGES` blocks, and logs to `logs/operations.jsonl` with exact rollback command.
- Graceful `unavailable` degradation when HyperOS/Android restricts a probe or times out; zero root/kernel operations.

## Review Focus

1. **Non-loopback binding & unauthenticated access:** Server must reject `host != "127.0.0.1"`, return `401` on missing/bad token, `403` on cross-origin POST/WS, and `4401` on unauthenticated WS.
2. **Protected packages & unconfirmed mutations:** `PROTECTED_PACKAGES` must remain blocked for `disable`, `revoke_permission`, `uninstall_user`, and `uninstall_system_user0`; `confirmed=False` must execute zero ADB commands.
3. **Arbitrary rollback injection:** `execute_rollback` must only accept strict whitelisted command shapes, never arbitrary shell strings.
4. **PII / raw serial leakage:** HTTP/WS responses in default mode must never expose raw ADB serials, notification text, emails, IMEIs, or personal filenames.
5. **PTY resource cleanup:** Closing a terminal WebSocket or stopping the server must terminate child PTY processes and close master FDs without leaks.

---

### Task 1: Live Telemetry (RAM/ZRAM/Battery/CPU) & HyperOS Shortcut
- **Files:** `redmi_ai/android/telemetry.py`, `redmi_ai/android/__init__.py`, `tests/test_telemetry.py`
- **Tests:** `python3 -m unittest tests/test_telemetry.py -v`

### Task 2: Policies, Web Actions, Rollback, Optimizer, APK Installer, Wi-Fi ADB & `scrcpy`
- **Files:** `redmi_ai/security/policies.py`, `redmi_ai/commands/extras.py`, `redmi_ai/commands/__init__.py`, `tests/test_saludmovil_extras.py`
- **Tests:** `python3 -m unittest tests/test_saludmovil_extras.py -v`

### Task 3: Stdlib RFC 6455 WebSocket Engine & Real POSIX PTY Manager
- **Files:** `redmi_ai/web/__init__.py`, `redmi_ai/web/ws.py`, `redmi_ai/web/pty_manager.py`, `tests/test_web_ws_and_pty.py`
- **Tests:** `python3 -m unittest tests/test_web_ws_and_pty.py -v`

### Task 4: Secure Local HTTP + WebSocket Server (`127.0.0.1` + Token)
- **Files:** `redmi_ai/web/server.py`, `tests/test_web_server.py`
- **Tests:** `python3 -m unittest tests/test_web_server.py -v`

### Task 5: SaludMovil Cockpit Web UI + Vendored `xterm.js`
- **Files:** `redmi_ai/web/static/vendor/*`, `index.html`, `styles.css`, `app.js`, `terminal.js`, `tests/test_web_ui_assets.py`
- **Tests:** `python3 -m unittest tests/test_web_ui_assets.py -v`

### Task 6: CLI `ui` Subcommand, `saludmovil` Alias, Packaging & Docs
- **Files:** `redmi_ai/cli.py`, `saludmovil/__init__.py`, `saludmovil/__main__.py`, `pyproject.toml`, `AGENTS.md`, `README.md`, `tests/test_cli_ui_and_alias.py`
- **Tests:** `python3 -m unittest tests/test_cli_ui_and_alias.py -v`

### Task 7: Full Verification, Live Loopback Smoke Test & Final Review
- **Verification:** `python3 -m unittest discover -s tests -v`, live loopback `SaludMovilServer` smoke test, whole-branch review over `develop..HEAD`.
