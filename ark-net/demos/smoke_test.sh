#!/usr/bin/env bash
# Automated smoke test for the optional demos.
# Requires ./demos/start-demo.sh to be running; uses only curl and jq.

set -euo pipefail

API="${NET_DEMO_API:-http://127.0.0.1:8787}"
WEB="${NET_DEMO_WEB:-http://127.0.0.1:8080}"

for tool in curl jq; do
  if ! command -v "$tool" >/dev/null 2>&1; then
    printf 'Missing required tool: %s\n' "$tool" >&2
    exit 1
  fi
done

printf 'Checking Rust demo API at %s...\n' "$API"
curl -fsS "$API/api/state" | jq -e '.demo_only == true and (.priority | length) == 2' >/dev/null

printf 'Checking Flask proxy and page at %s...\n' "$WEB"
curl -fsS "$WEB/api/state" | jq -e '.demo_only == true' >/dev/null
curl -fsS "$WEB/" | grep -q 'net transport mechanism demo'

printf 'Resetting demo...\n'
curl -fsS -X POST -H 'Content-Type: application/json' -d '{}' "$API/api/reset" \
  | jq -e '.reset == true' >/dev/null

printf 'Two primary failures (no failover yet)...\n'
for _ in 1 2; do
  curl -fsS -X POST -H 'Content-Type: application/json' -d '{}' "$API/api/step" \
    | jq -e '.step.ok == false' >/dev/null
done

printf 'Third failure: failover to WebTunnel...\n'
curl -fsS -X POST -H 'Content-Type: application/json' -d '{}' "$API/api/step" \
  | jq -e '.step.ok == true and .step.selected == "web_tunnel"' >/dev/null

printf 'Cooldown active: primary skipped...\n'
curl -fsS -X POST -H 'Content-Type: application/json' -d '{}' "$API/api/step" \
  | jq -e '.selected == "web_tunnel"' >/dev/null

printf 'Advancing fake clock and recovering primary...\n'
curl -fsS -X POST -H 'Content-Type: application/json' -d '{"ms":2100}' "$API/api/advance" \
  | jq -e '.advanced_ms == 2100' >/dev/null
curl -fsS -X POST -H 'Content-Type: application/json' -d '{}' "$API/api/step" \
  | jq -e '.selected == "direct_quic"' >/dev/null

printf 'Checking VPN and signed-config endpoints...\n'
curl -fsS "$API/api/vpn?name=lo" \
  | jq -e '.name == "lo" and (.exists_and_up | type) == "boolean" and (.binding_supported | type) == "boolean"' >/dev/null
curl -fsS "$API/api/config" \
  | jq -e '.demo_only == true and .priority[0] == "direct_quic"' >/dev/null

printf 'Demo smoke tests passed.\n'
