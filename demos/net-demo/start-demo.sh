#!/usr/bin/env bash
# Start the optional local demo API and Flask web GUI together.
# No external network, no database, no persistent storage.

set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
VENV="${NET_DEMO_VENV:-$ROOT/web/.venv}"
PYTHON="$VENV/bin/python"
BACKEND_HOST="${NET_DEMO_API_HOST:-127.0.0.1}"
BACKEND_PORT="${NET_DEMO_API_PORT:-8787}"
BACKEND_URL="http://${BACKEND_HOST}:${BACKEND_PORT}"
WEB_HOST="${NET_DEMO_WEB_HOST:-127.0.0.1}"
WEB_PORT="${NET_DEMO_WEB_PORT:-8080}"

if ! command -v cargo >/dev/null 2>&1 && [[ -f "$HOME/.cargo/env" ]]; then
  # shellcheck disable=SC1091
  . "$HOME/.cargo/env"
fi
for tool in cargo curl; do
  if ! command -v "$tool" >/dev/null 2>&1; then
    printf 'Missing required tool: %s\n' "$tool" >&2
    exit 1
  fi
done
if [[ ! -x "$PYTHON" ]]; then
  printf 'Missing Python venv: %s\n' "$VENV" >&2
  printf 'Create it with: python3 -m venv demos/web/.venv && demos/web/.venv/bin/pip install flask\n' >&2
  exit 1
fi
if ! "$PYTHON" -c 'import flask' >/dev/null 2>&1; then
  printf 'Flask is not installed in %s\n' "$VENV" >&2
  printf 'Install it with: %s -m pip install flask\n' "$PYTHON" >&2
  exit 1
fi

printf 'Building demo API (this may take a moment)...\n'
(cd "$ROOT/backend" && cargo build --quiet)

printf 'Starting demo API on %s...\n' "$BACKEND_URL"
(
  cd "$ROOT/backend"
  NET_DEMO_API_HOST="$BACKEND_HOST" \
  NET_DEMO_API_PORT="$BACKEND_PORT" \
    ./target/debug/net-demo-api
) &
BACKEND_PID=$!

cleanup() {
  kill "$BACKEND_PID" 2>/dev/null || true
  wait "$BACKEND_PID" 2>/dev/null || true
}
trap cleanup EXIT INT TERM

ready=0
for _ in $(seq 1 100); do
  if curl -fsS "$BACKEND_URL/api/state" >/dev/null 2>&1; then
    ready=1
    break
  fi
  sleep 0.2
done
if [[ "$ready" -ne 1 ]]; then
  printf 'Demo API did not become ready at %s\n' "$BACKEND_URL" >&2
  exit 1
fi

printf 'Starting web GUI on http://%s:%s (backend=%s)\n' "$WEB_HOST" "$WEB_PORT" "$BACKEND_URL"
cd "$ROOT/web"
NET_DEMO_BACKEND="$BACKEND_URL" \
NET_DEMO_WEB_HOST="$WEB_HOST" \
NET_DEMO_WEB_PORT="$WEB_PORT" \
  "$PYTHON" app.py
