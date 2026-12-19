#!/usr/bin/env bash
set -euo pipefail

REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CACHE_DIR="${XDG_CACHE_HOME:-$HOME/.cache}/saludmovil"
SESSION_FILE="$CACHE_DIR/session.json"
LOG_FILE="$CACHE_DIR/launcher.log"
FORCE_RESTART=0

for arg in "$@"; do
  case "$arg" in
    --restart)
      FORCE_RESTART=1
      ;;
  esac
done

mkdir -p "$CACHE_DIR"

read_live_url() {
  python3 - "$SESSION_FILE" <<'PY'
import json, os, sys, urllib.error, urllib.request
path = sys.argv[1]
if not os.path.exists(path):
    sys.exit(1)
try:
    data = json.loads(open(path, "r", encoding="utf-8").read())
    pid = int(data["pid"])
    url = str(data["url"])
    port = int(data["port"])
    os.kill(pid, 0)
    try:
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/api/health", timeout=1.5) as resp:
            if resp.status in (200, 401):
                print(url)
                sys.exit(0)
    except urllib.error.HTTPError as exc:
        if exc.code == 401:
            print(url)
            sys.exit(0)
        sys.exit(1)
except Exception:
    sys.exit(1)
sys.exit(1)
PY
}

is_session_stale() {
  python3 - "$SESSION_FILE" "$REPO_DIR" <<'PY'
import os, sys
from pathlib import Path

session_file = Path(sys.argv[1])
repo_dir = Path(sys.argv[2])
if not session_file.exists():
    sys.exit(1)
session_mtime = session_file.stat().st_mtime
newest_code = 0.0
for sub in ("redmi_ai/web", "redmi_ai/commands"):
    root = repo_dir / sub
    if not root.is_dir():
        continue
    for py_file in root.rglob("*.py"):
        try:
            newest_code = max(newest_code, py_file.stat().st_mtime)
        except OSError:
            pass
sys.exit(0 if newest_code > session_mtime else 1)
PY
}

stop_recorded_server() {
  python3 - "$SESSION_FILE" <<'PY'
import json, os, signal, sys, time
from pathlib import Path

session_file = Path(sys.argv[1])
if not session_file.exists():
    sys.exit(0)
try:
    data = json.loads(session_file.read_text(encoding="utf-8"))
    pid = int(data["pid"])
    cmdline_path = Path(f"/proc/{pid}/cmdline")
    cmdline = cmdline_path.read_bytes().decode("utf-8", errors="replace") if cmdline_path.is_file() else ""
    if "saludmovil" in cmdline or "redmi_ai" in cmdline:
        os.kill(pid, signal.SIGTERM)
        for _ in range(30):
            try:
                os.kill(pid, 0)
                time.sleep(0.1)
            except OSError:
                break
except Exception:
    pass
try:
    session_file.unlink()
except OSError:
    pass
PY
}

if LIVE_URL="$(read_live_url)"; then
  if [[ "$FORCE_RESTART" -eq 0 ]] && ! is_session_stale; then
    exec xdg-open "$LIVE_URL" >/dev/null 2>&1
  fi
  stop_recorded_server
elif [[ "$FORCE_RESTART" -eq 1 ]]; then
  stop_recorded_server
fi

cd "$REPO_DIR"
nohup python3 -m saludmovil ui --no-browser </dev/null >"$LOG_FILE" 2>&1 &

for _ in $(seq 1 40); do
  if LIVE_URL="$(read_live_url)"; then
    exec xdg-open "$LIVE_URL" >/dev/null 2>&1
  fi
  sleep 0.25
done

echo "No se pudo iniciar SaludMovil. Revisa $LOG_FILE" >&2
exit 1
