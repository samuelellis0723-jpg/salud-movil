#!/usr/bin/env bash
set -euo pipefail

REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CACHE_DIR="${XDG_CACHE_HOME:-$HOME/.cache}/saludmovil"
SESSION_FILE="$CACHE_DIR/session.json"
LOG_FILE="$CACHE_DIR/launcher.log"

mkdir -p "$CACHE_DIR"

read_live_url() {
  python3 - "$SESSION_FILE" <<'PY'
import json, os, sys, urllib.request
path = sys.argv[1]
if not os.path.exists(path):
    sys.exit(1)
try:
    data = json.loads(open(path, "r", encoding="utf-8").read())
    pid = int(data["pid"])
    url = str(data["url"])
    port = int(data["port"])
    os.kill(pid, 0)
    with urllib.request.urlopen(f"http://127.0.0.1:{port}/api/devices", timeout=1.5) as resp:
        if resp.status in (200, 401):
            print(url)
            sys.exit(0)
except Exception:
    sys.exit(1)
sys.exit(1)
PY
}

if LIVE_URL="$(read_live_url)"; then
  exec xdg-open "$LIVE_URL" >/dev/null 2>&1
fi

cd "$REPO_DIR"
nohup python3 -m saludmovil ui --no-browser >"$LOG_FILE" 2>&1 &

for _ in $(seq 1 40); do
  if LIVE_URL="$(read_live_url)"; then
    exec xdg-open "$LIVE_URL" >/dev/null 2>&1
  fi
  sleep 0.25
done

echo "No se pudo iniciar SaludMovil. Revisa $LOG_FILE" >&2
exit 1
