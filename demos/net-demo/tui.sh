#!/usr/bin/env bash
# Optional Bash TUI for the net transport mechanism demo.
# Uses dialog/whiptail when available; falls back to a pure-Bash menu for
# non-interactive testing. Talks only to the local demo API.

set -euo pipefail

API="${NET_DEMO_API:-http://127.0.0.1:8787}"
WEB_URL="${NET_DEMO_WEB:-http://127.0.0.1:8080}"
REQUESTED_MODE="${NET_DEMO_TUI:-auto}"
BACKTITLE="net transport mechanism demo — DEMO ONLY, no real network"

for tool in curl jq; do
  if ! command -v "$tool" >/dev/null 2>&1; then
    printf 'Missing required tool: %s\n' "$tool" >&2
    printf 'Install with: sudo apt-get install -y curl jq dialog whiptail\n' >&2
    exit 1
  fi
done

choose_mode() {
  case "$REQUESTED_MODE" in
    plain)
      printf 'plain\n'
      ;;
    dialog)
      command -v dialog >/dev/null 2>&1 || {
        printf 'NET_DEMO_TUI=dialog but dialog is not installed\n' >&2
        exit 1
      }
      printf 'dialog\n'
      ;;
    whiptail)
      command -v whiptail >/dev/null 2>&1 || {
        printf 'NET_DEMO_TUI=whiptail but whiptail is not installed\n' >&2
        exit 1
      }
      printf 'whiptail\n'
      ;;
    auto)
      if [[ -t 0 && -t 1 ]] && command -v dialog >/dev/null 2>&1; then
        printf 'dialog\n'
      elif [[ -t 0 && -t 1 ]] && command -v whiptail >/dev/null 2>&1; then
        printf 'whiptail\n'
      else
        printf 'plain\n'
      fi
      ;;
    *)
      printf 'Unknown NET_DEMO_TUI=%s (use auto|dialog|whiptail|plain)\n' "$REQUESTED_MODE" >&2
      exit 1
      ;;
  esac
}

MODE="$(choose_mode)"
if [[ "$MODE" == dialog ]]; then
  UI=(dialog --stdout --backtitle "$BACKTITLE")
elif [[ "$MODE" == whiptail ]]; then
  UI=(whiptail --backtitle "$BACKTITLE")
else
  UI=()
fi

ui() {
  if [[ "$MODE" == dialog ]]; then
    "${UI[@]}" "$@"
  else
    "${UI[@]}" "$@" 3>&1 1>&2 2>&3
  fi
}

show_text() {
  local title="$1"
  local text="$2"
  if [[ "$MODE" == plain ]]; then
    printf '\n=== %s ===\n%s\n' "$title" "$text"
    return 0
  fi
  ui --title "$title" --msgbox "$text" 22 78 || return 1
}

menu() {
  if [[ "$MODE" == plain ]]; then
    cat >&2 <<'EOF'

net transport mechanism demo (DEMO ONLY)
  1) Show current state
  2) Step Connect
  3) Advance Cooldown +2.1s
  4) Reset demo
  5) Check VPN interface
  6) Signed config check
  7) Web GUI info
  8) Quit
EOF
    printf 'Choice: ' >&2
    local choice=""
    read -r choice || return 1
    printf '%s' "$choice"
    return 0
  fi
  ui --title "net transport mechanism" --menu \
    "Step Connect 3 times to trigger failover; advance the fake clock to recover." \
    20 78 9 \
    1 "Show current state" \
    2 "Step Connect" \
    3 "Advance Cooldown +2.1s" \
    4 "Reset demo" \
    5 "Check VPN interface" \
    6 "Signed config check" \
    7 "Web GUI info" \
    8 "Quit"
}

get_input() {
  local prompt="$1"
  local default="$2"
  if [[ "$MODE" == plain ]]; then
    printf '%s [%s]: ' "$prompt" "$default" >&2
    local value=""
    read -r value || return 1
    printf '%s' "${value:-$default}"
    return 0
  fi
  ui --title "VPN interface" --inputbox "$prompt" 8 60 "$default"
}

api_get() {
  curl -fsS --max-time 5 "${API}$1"
}

api_post() {
  curl -fsS --max-time 5 -X POST -H 'Content-Type: application/json' \
    -d "${2:-{}}" "${API}$1"
}

api_or_error() {
  local response
  if ! response="$(api_get "$1")"; then
    show_text "API error" "Cannot reach $API$1.

Start the demo first:
  ./demos/start-demo.sh

Or set NET_DEMO_API to the Flask proxy:
  NET_DEMO_API=$WEB_URL ./demos/tui.sh" || true
    return 1
  fi
  printf '%s' "$response"
}

post_or_error() {
  local response
  if ! response="$(api_post "$1" "${2:-{}}")"; then
    show_text "API error" "Cannot POST $API$1. Is ./demos/start-demo.sh running?" || true
    return 1
  fi
  printf '%s' "$response"
}

format_state() {
  jq -r '
    "clock_ms: \(.clock_ms)\n" +
    "selected: \(.selected // "none")\n" +
    "priority: \(.priority | join(" -> "))\n" +
    "primary_attempts: \(.primary_attempts)\n" +
    "secondary_attempts: \(.secondary_attempts)\n" +
    "failure_threshold: \(.config.failure_threshold), cool_down_seconds: \(.config.cool_down_seconds)\n\n" +
    "health:\n" +
    (.health | map("  \(.transport) manager_healthy=\(.manager_healthy) backend_healthy=\(.backend_healthy) cooldown_remaining_ms=\(.cooldown_remaining_ms) failures=\(.consecutive_failures)") | join("\n")) +
    "\n\nrecent events:\n" +
    (.events | reverse | .[0:10] | reverse | map("  - " + .) | join("\n"))
  '
}

show_state() {
  local response
  response="$(api_or_error /api/state)" || return 1
  show_text "Current state" "$(printf '%s' "$response" | format_state)" || true
}

do_step() {
  local response summary
  response="$(post_or_error /api/step '{}')" || return 1
  summary="$(printf '%s' "$response" | jq -r '
    "step: " + (if .step.ok then "OK -> " + .step.selected else "ERROR -> " + (.step.error // "unknown") end) + "\n" +
    "selected: \(.selected // "none")\n" +
    "clock_ms: \(.clock_ms)\n" +
    "cooldown: " + ((.health | map(select(.transport == "direct_quic") | .cooldown_remaining_ms) | .[0]) | tostring) + " ms"
  ')"
  show_text "Connect step" "$summary" || true
}

do_advance() {
  local response summary
  response="$(post_or_error /api/advance '{"ms":2100}')" || return 1
  summary="$(printf '%s' "$response" | jq -r '
    "advanced_ms: \(.advanced_ms)\n" +
    "clock_ms: \(.clock_ms)\n" +
    "note: \(.note)"
  ')"
  show_text "Cooldown advanced" "$summary" || true
}

do_reset() {
  local response
  response="$(post_or_error /api/reset '{}')" || return 1
  show_text "Reset" "$(printf '%s' "$response" | jq -r '"reset: \(.reset)\nclock_ms: \(.clock_ms)\nselected: \(.selected // "none")"')" || true
}

do_vpn() {
  local iface encoded response summary
  iface="$(get_input "Interface name (lo should exist; wg-nonexistent should not)" "lo")" || return 1
  encoded="$(printf '%s' "$iface" | jq -sRr @uri)"
  response="$(api_or_error "/api/vpn?name=$encoded")" || return 1
  summary="$(printf '%s' "$response" | jq -r '
    "interface: \(.name)\n" +
    "exists_and_up: \(.exists_and_up)\n" +
    "binding_supported: \(.binding_supported)\n" +
    "required_result: \(.required_result)\n" +
    "binding_result: \(.binding_result)"
  ')"
  show_text "VPN interface check" "$summary" || true
}

do_config() {
  local response summary
  response="$(api_or_error /api/config)" || return 1
  summary="$(printf '%s' "$response" | jq -r '
    "verifier: \(.verifier)\n" +
    "priority: \(.priority | join(" -> "))\n" +
    "failure_threshold: \(.health.failure_threshold)\n" +
    "cool_down_seconds: \(.health.cool_down_seconds)\n" +
    "tls_verify: \(.web_tunnel.tls_verify), servers: \(.web_tunnel.servers)\n" +
    "outbound_interface: \(.vpn.outbound_interface // "none")\n" +
    "require_vpn_interface: \(.vpn.require_vpn_interface // "none")"
  ')"
  show_text "Signed config check" "$summary" || true
}

do_web_info() {
  show_text "Web GUI" "Open $WEB_URL in a browser.

Start both processes with:
  ./demos/start-demo.sh

The Flask page uses relative /api/* URLs and proxies them to $API.
No external network or persistent storage is used." || true
}

printf 'TUI mode: %s | API: %s\n' "$MODE" "$API"
while true; do
  choice="$(menu)" || break
  case "$choice" in
    1) show_state ;;
    2) do_step ;;
    3) do_advance ;;
    4) do_reset ;;
    5) do_vpn ;;
    6) do_config ;;
    7) do_web_info ;;
    8) break ;;
    *) show_text "Invalid choice" "Please choose 1-8." || true ;;
  esac
done
