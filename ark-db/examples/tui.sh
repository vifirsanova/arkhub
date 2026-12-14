#!/usr/bin/env bash
# tui.sh — menu-driven terminal demo for the `storage` crate («Арк»).
#
#   ./examples/tui.sh [--db DIR]
#
# A thin, dependency-free bash front-end over the `cli` example binary. It
# shows the whole mechanism step by step: HKDF key derivation, the
# nonce ‖ ciphertext ‖ tag record, nonce uniqueness, AEAD tamper detection,
# the wrong-key case, and the fact that key names are plaintext while values
# are not. DEMO ONLY — the master key lives in this shell's memory.
#
# Requirements: bash 4+, od, cargo (to build the CLI); openssl 3 is optional
# (used to re-derive the AEAD key independently of the crate).

set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CRATE_DIR="$(cd "$HERE/.." && pwd)"
CLI="$CRATE_DIR/target/release/examples/cli"
DB="${DB:-/tmp/ark-tui-demo}"
CARGO="${CARGO:-cargo}"
command -v "$CARGO" >/dev/null 2>&1 || CARGO="$HOME/.cargo/bin/cargo"

# ---------------------------------------------------------------- session state
KEY_HEX=""          # master key (64 hex chars) — demo only
LAST_KEY=""         # last key used by put (for tamper/restore)
LAST_VALUE=""       # last plaintext stored (for restore)

# ------------------------------------------------------------------- colours
if [ -t 1 ] && command -v tput >/dev/null 2>&1; then
  C0="$(tput sgr0)"; CB="$(tput bold)"; CDIM="$(tput setaf 8)"
  C_NONCE="$(tput setaf 12)"; C_CT="$(tput setaf 3)"; C_TAG="$(tput setaf 13)"
  C_OK="$(tput setaf 2)"; C_BAD="$(tput setaf 1)"; C_WARN="$(tput setaf 202)"
else
  C0=""; CB=""; CDIM=""; C_NONCE=""; C_CT=""; C_TAG=""; C_OK=""; C_BAD=""; C_WARN=""
fi

hr()   { printf '%s\n' "${CDIM}$(printf '%.0s─' $(seq 1 78))${C0}"; }
ok()   { printf '%s\n' "${C_OK}$*${C0}"; }
bad()  { printf '%s\n' "${C_BAD}$*${C0}"; }
warn() { printf '%s\n' "${C_WARN}$*${C0}"; }
dim()  { printf '%s\n' "${CDIM}$*${C0}"; }

ensure_cli() {
  if [ ! -x "$CLI" ]; then
    dim "building the cli example (release)…"
    "$CARGO" build --release --example cli --manifest-path "$CRATE_DIR/Cargo.toml" >/dev/null
  fi
}

# cli <args…>: runs the binary, echoes stdout; returns its exit code (0/1/2).
cli() { "$CLI" "$@" 2>/tmp/ark-tui-stderr; }

need_key() {
  if [ -z "$KEY_HEX" ]; then
    warn "no master key set — use menu 1 or 2 first"
    return 1
  fi
}

# Print the record as three coloured segments with a byte ruler.
show_layout() {
  local hex=$1 len=${#hex}
  local nonce=${hex:0:48} tag=${hex:len-32:32} ct=${hex:48:$((len - 32 - 48))}
  local n=$((len / 2))
  printf '\n  what LMDB stores for this value (%d bytes):\n' "$n"
  printf '  %-26s┬%-26s┬%-26s\n' "nonce 0–23" "ciphertext 24–$((n - 17))" "tag $((n - 16))–$((n - 1))"
  printf '  %s%s%s  %s%s%s  %s%s%s\n' "$C_NONCE" "$nonce" "$C0" "$C_CT" "$ct" "$C0" "$C_TAG" "$tag" "$C0"
  dim "  nonce = fresh random bytes per put (OS CSPRNG); ciphertext = same length as the plaintext;"
  dim "  tag = Poly1305 authenticator over nonce + ciphertext. Nothing here resembles the plaintext."
}

# --------------------------------------------------------------- menu actions
action_set_key() {
  read -r -p "master key (64 hex chars): " h
  h="$(printf '%s' "$h" | tr -d '[:space:]' | tr 'A-F' 'a-f')"
  if [[ ! "$h" =~ ^[0-9a-f]{64}$ ]]; then bad "need exactly 64 hex characters"; return; fi
  KEY_HEX="$h"; ok "master key set (${KEY_HEX:0:8}…${KEY_HEX: -8})"
}

action_gen_key() {
  KEY_HEX="$(od -An -tx1 -N32 /dev/urandom | tr -d ' \n')"
  ok "generated random 32-byte demo key: $KEY_HEX"
  dim "(from /dev/urandom — the OS CSPRNG; the crate itself uses getrandom via rand_core)"
}

action_derive() {
  need_key || return 1
  local salt info derived
  salt="$(printf 'm1sa:storage' | od -An -tx1 | tr -d ' \n')"
  info="$(printf 'm1sa:storage:aead' | od -An -tx1 | tr -d ' \n')"
  printf '\n%s\n' "${CB}HKDF-SHA256${C0}"
  printf '  ikm  = master key      %s\n' "$KEY_HEX"
  printf '  salt = "m1sa:storage"   %s\n' "$salt"
  printf '  info = "m1sa:storage:aead" %s\n' "$info"
  if command -v openssl >/dev/null 2>&1 && openssl kdf -keylen 32 -kdfopt digest:SHA256 \
        -kdfopt "hexkey:$KEY_HEX" -kdfopt "hexsalt:$salt" -kdfopt "hexinfo:$info" HKDF >/tmp/ark-tui-hkdf 2>/dev/null; then
    derived="$(tr -d ':' < /tmp/ark-tui-hkdf | tr 'A-F' 'a-f')"
    ok "  AEAD key (32 bytes, computed independently by openssl kdf): $derived"
    dim '  this is exactly the key `storage::derive_key` produces inside the crate (same test vectors)'
  else
    dim "  (openssl 3 not available — the crate derives the same key internally on every open)"
  fi
  rm -f /tmp/ark-tui-hkdf
}

action_put() {
  need_key || return 1
  local k v out rc
  read -r -p "key name (stored in plaintext!): " k; [ -n "$k" ] || { bad "key must not be empty"; return; }
  read -r -p "plaintext value: " v
  rc=0; out="$(cli put --db "$DB" --key-hex "$KEY_HEX" --key "$k" --value "$v")" || rc=$?
  if [ "$rc" -ne 0 ]; then bad "$out $(cat /tmp/ark-tui-stderr)"; return; fi
  ok "$out"
  LAST_KEY="$k"; LAST_VALUE="$v"
  local hex; hex="$(cli dump-raw --db "$DB" --key "$k" | tail -n 1)" || true
  [ -n "$hex" ] && show_layout "$hex"
}

action_get() {
  need_key || return 1
  local k out rc
  read -r -p "key name: " k; [ -n "$k" ] || { bad "key must not be empty"; return; }
  rc=0; out="$(cli get --db "$DB" --key-hex "$KEY_HEX" --key "$k")" || rc=$?
  case $rc in
    0) ok "decrypted: $out"; dim "the AEAD tag verified before any plaintext was returned" ;;
    1) warn "not found (Ok(None))" ;;
    *) bad "$out $(cat /tmp/ark-tui-stderr)" ;;
  esac
}

action_delete() {
  need_key || return 1
  local k out rc
  read -r -p "key name: " k; [ -n "$k" ] || { bad "key must not be empty"; return; }
  rc=0; out="$(cli delete --db "$DB" --key-hex "$KEY_HEX" --key "$k")" || rc=$?
  if [ "$rc" -eq 0 ]; then ok "$out"; else warn "not found (nothing deleted)"; fi
}

action_list() {
  [ -d "$DB" ] || { warn "no database yet at $DB"; return; }
  cli list --db "$DB"
  dim "key names are LMDB index entries — plaintext by design; only values are encrypted"
}

action_dump_raw() {
  local k hex
  read -r -p "key name: " k; [ -n "$k" ] || { bad "key must not be empty"; return; }
  rc=0; hex="$(cli dump-raw --db "$DB" --key "$k" | tail -n 1)" || rc=$?
  if [ "$rc" -ne 0 ] || [ -z "$hex" ]; then warn "not found"; return; fi
  show_layout "$hex"
  dim "  (no master key was needed for this — anyone with data.mdb sees these bytes)"
}

action_tamper() {
  local k idx out rc
  read -r -p "key name [$LAST_KEY]: " k; k="${k:-$LAST_KEY}"; [ -n "$k" ] || { bad "key must not be empty"; return; }
  read -r -p "byte index to flip (0–23 nonce, 24… ciphertext, last 16 tag) [24]: " idx; idx="${idx:-24}"
  rc=0; out="$(cli tamper-raw --db "$DB" --key "$k" --byte "$idx")" || rc=$?
  if [ "$rc" -ne 0 ]; then bad "$out $(cat /tmp/ark-tui-stderr)"; return; fi
  warn "$out"
  if [ -n "$KEY_HEX" ]; then
    rc=0; out="$(cli get --db "$DB" --key-hex "$KEY_HEX" --key "$k")" || rc=$?
    printf '  get → '; if [ "$rc" -eq 0 ]; then bad "decrypted: $out (unexpected!)"; else bad "decryption failed — AEAD tag mismatch, no plaintext returned"; fi
    if [ "$k" = "$LAST_KEY" ] && [ -n "$LAST_VALUE" ]; then
      read -r -p "restore by re-putting the last value? [Y/n] " y
      if [ "${y:-y}" != "n" ]; then cli put --db "$DB" --key-hex "$KEY_HEX" --key "$k" --value "$LAST_VALUE" >/dev/null 2>&1 && ok "restored with a fresh nonce"; fi
    fi
  fi
}

action_wrong_key() {
  need_key || return 1
  local k wrong out rc first
  read -r -p "key name [$LAST_KEY]: " k; k="${k:-$LAST_KEY}"; [ -n "$k" ] || { bad "key must not be empty"; return; }
  first="${KEY_HEX:0:1}"; case $first in 0) first=1 ;; *) first=0 ;; esac
  wrong="$first${KEY_HEX:1}"
  dim "opening the same DB with a different master key ($wrong)…"
  rc=0; out="$(cli get --db "$DB" --key-hex "$wrong" --key "$k")" || rc=$?
  printf '  get → '; if [ "$rc" -eq 0 ]; then bad "decrypted (unexpected!)"; else bad "decryption failed — same error as tampering; the layer cannot tell them apart"; fi
}

action_scan() {
  local k v
  [ -f "$DB/data.mdb" ] || { warn "no data.mdb yet at $DB"; return; }
  read -r -p "key name to search for [$LAST_KEY]: " k; k="${k:-$LAST_KEY}"
  read -r -p "plaintext to search for [$LAST_VALUE]: " v; v="${v:-$LAST_VALUE}"
  local f="$DB/data.mdb" hits_v=0 hits_k=0
  if [ -n "$v" ]; then hits_v="$(grep -a -o -F -- "$v" "$f" | wc -l | tr -d ' ')" || true; fi
  if [ -n "$k" ]; then hits_k="$(grep -a -o -F -- "$k" "$f" | wc -l | tr -d ' ')" || true; fi
  printf '  data.mdb (%s bytes): plaintext %q → %s occurrence(s); key name %q → %s occurrence(s)\n' \
    "$(stat -c %s "$f" 2>/dev/null || echo '?')" "$v" "$hits_v" "$k" "$hits_k"
  if [ "$hits_v" -eq 0 ]; then ok "  the plaintext never reaches the database file"; else bad "  plaintext found in the file (would be a bug)"; fi
  dim "  key names are stored in plaintext — hash sensitive names in the layer above"
}

# ---------------------------------------------------------------------- main
ensure_cli
while [ "${1:-}" != "" ]; do
  case "$1" in
    --db) DB="$2"; shift 2 ;;
    -h|--help) sed -n '2,15p' "$0"; exit 0 ;;
    *) echo "unknown argument: $1" >&2; exit 2 ;;
  esac
done

printf '%s\n' "${CB}«Арк» storage demo — TUI${C0}  ${CDIM}(bash over the cli example)${C0}"
warn "DEMO ONLY: the master key lives in this shell's memory and is passed on the command line."
printf 'database: %s\n\n' "$DB"

while true; do
  hr
  printf '%s  %s\n' "session:" "$([ -n "$KEY_HEX" ] && echo "master key ${KEY_HEX:0:8}…${KEY_HEX: -8}" || echo "${CDIM}no master key${C0}")"
  cat <<EOF
  1) set master key (hex)         6) list key names (plaintext!)
  2) generate random demo key     7) dump raw record (nonce | ciphertext | tag)
  3) put                          8) tamper: flip one byte → get fails
  4) get                          9) derive AEAD key (HKDF, via openssl)
  5) delete                      10) read with a wrong master key
                                 11) scan data.mdb for the plaintext
  0) exit
EOF
  read -r -p "choose: " choice || break
  case "$choice" in
    1) action_set_key ;;
    2) action_gen_key ;;
    3) action_put ;;
    4) action_get ;;
    5) action_delete ;;
    6) action_list ;;
    7) action_dump_raw ;;
    8) action_tamper ;;
    9) action_derive ;;
    10) action_wrong_key ;;
    11) action_scan ;;
    0) break ;;
    *) dim "unknown choice" ;;
  esac
done
rm -f /tmp/ark-tui-stderr
dim "bye"
