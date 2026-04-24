#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BACKEND_DIR="$ROOT_DIR/backend"
FRONTEND_DIR="$ROOT_DIR/frontend"

BACKEND_HOST="${BACKEND_HOST:-0.0.0.0}"
BACKEND_PORT="${BACKEND_PORT:-8080}"
FRONTEND_HOST="${FRONTEND_HOST:-0.0.0.0}"
FRONTEND_PORT="${FRONTEND_PORT:-5173}"

BACKEND_PY="$BACKEND_DIR/venv/bin/python"
BACKEND_PY_REAL="$(readlink -f "$BACKEND_PY" 2>/dev/null || echo "$BACKEND_PY")"

if [[ ! -x "$BACKEND_PY" ]]; then
  echo "Backend venv not found at $BACKEND_PY"
  echo "Create it first, e.g.:"
  echo "  cd \"$BACKEND_DIR\" && python3 -m venv venv && ./venv/bin/pip install -r requirements.txt"
  exit 1
fi

if ! command -v npm >/dev/null 2>&1; then
  echo "npm is required to run the frontend but was not found in PATH."
  echo "Install Node.js/npm, then run ./start.sh again."
  exit 1
fi

# ── Auto-grant CAP_NET_RAW for live packet capture ─────────────────────────
# Tries a passwordless setcap (works once the sudoers drop-in is installed).
# If it fails, the system still starts – you can grant permission from the
# dashboard's "Live Capture" page later.
SETCAP_BIN="$(command -v setcap 2>/dev/null || echo /usr/sbin/setcap)"
if [[ -x "$SETCAP_BIN" ]]; then
  if sudo -n "$SETCAP_BIN" cap_net_raw,cap_net_admin=eip "$BACKEND_PY_REAL" 2>/dev/null; then
    echo "[capture] CAP_NET_RAW granted to $BACKEND_PY_REAL"
  else
    echo "[capture] Skipped auto-setcap (sudoers not configured yet)."
    echo "          Open the dashboard → Live Capture → click Grant Permission."
  fi
fi
# ───────────────────────────────────────────────────────────────────────────

cleanup() {
  echo
  echo "Stopping MMU NIDS services..."
  [[ -n "${BACKEND_PID:-}" ]] && kill "$BACKEND_PID" 2>/dev/null || true
  [[ -n "${FRONTEND_PID:-}" ]] && kill "$FRONTEND_PID" 2>/dev/null || true
  wait 2>/dev/null || true
}

trap cleanup INT TERM EXIT

echo "Starting backend on http://$BACKEND_HOST:$BACKEND_PORT ..."
"$BACKEND_PY" -m uvicorn app.main:app --host "$BACKEND_HOST" --port "$BACKEND_PORT" --app-dir "$BACKEND_DIR" &
BACKEND_PID=$!

if [[ ! -d "$FRONTEND_DIR/node_modules" ]]; then
  echo "Installing frontend dependencies..."
  (cd "$FRONTEND_DIR" && npm install)
fi

echo "Starting frontend on http://$FRONTEND_HOST:$FRONTEND_PORT ..."
# Unset any stale VITE_API_BASE exported in the parent shell.
# The frontend dynamically resolves the backend host from window.location.hostname at runtime.
(cd "$FRONTEND_DIR" && unset VITE_API_BASE && npm run dev -- --host "$FRONTEND_HOST" --port "$FRONTEND_PORT") &
FRONTEND_PID=$!

echo
echo "MMU NIDS is starting..."
echo "Frontend: http://localhost:$FRONTEND_PORT"
echo "Backend:  http://localhost:$BACKEND_PORT"
echo "API docs: http://localhost:$BACKEND_PORT/docs"
echo
echo "Press Ctrl+C to stop both services."

wait
