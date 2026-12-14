#!/usr/bin/env bash
# Interactive Bash demonstration of the real dlp Rust example CLI.
# The dlp library itself remains UI-free and network-free.

set -u -o pipefail
umask 077

SCRIPT_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
ROOT_DIR=$(cd -- "$SCRIPT_DIR/.." && pwd)
WORK_DIR=${DLP_DEMO_DIR:-$ROOT_DIR/demo/work}
AUDIT_FILE=$WORK_DIR/audit.log
TOKEN_FILE=$WORK_DIR/token.txt
INTENT_FILE=$WORK_DIR/intent.json
POLICY_FILE=$ROOT_DIR/examples/policy.json
DLP_BIN=${DLP_BIN:-$ROOT_DIR/target/debug/examples/dlp}
CARGO=${CARGO:-cargo}
DEMO_SECRET_HEX=${DLP_DEMO_SECRET_HEX:-4242424242424242424242424242424242424242424242424242424242424242}
DEMO_HASH=1111111111111111111111111111111111111111111111111111111111111111
WRONG_HASH=2222222222222222222222222222222222222222222222222222222222222222

if [[ -t 1 && ${TERM:-dumb} != dumb ]]; then
    BOLD=$'\033[1m'
    GREEN=$'\033[32m'
    YELLOW=$'\033[33m'
    RED=$'\033[31m'
    RESET=$'\033[0m'
else
    BOLD=
    GREEN=
    YELLOW=
    RED=
    RESET=
fi

mkdir -p -- "$WORK_DIR" || exit 1
chmod 700 "$WORK_DIR" 2>/dev/null || true

ensure_binary() {
    if [[ -x $DLP_BIN ]]; then
        return 0
    fi
    printf 'Building the Rust demo CLI…\n'
    "$CARGO" build --example dlp --manifest-path "$ROOT_DIR/Cargo.toml"
}

header() {
    if [[ -t 1 && ${DLP_DEMO_NO_CLEAR:-0} != 1 ]]; then
        clear
    fi
    printf '%sАрк · DLP mechanism lab (Bash)%s\n' "$BOLD" "$RESET"
    printf 'Rust-backed demo · metadata only · no sending or file upload\n'
    printf 'Work directory: %s\n' "$WORK_DIR"
    printf '%sKnown test secret: demonstration only, never production.%s\n\n' "$YELLOW" "$RESET"
}

pause() {
    printf '\n'
    read -r -p 'Press Enter to return to the menu…' _ || return 0
}

show_architecture() {
    printf '%sComponent flow%s\n\n' "$BOLD" "$RESET"
    printf '  Caller metadata → Interceptor → Allow / Block / AllowWithTtlLink\n'
    printf '  File hash + TTL + secret → TtlToken → authenticated bearer token\n'
    printf '  AuditEvent + previous hash → AuditLog → JSON line + fsync\n\n'
    printf '%sToken binary layout (81 bytes)%s\n' "$BOLD" "$RESET"
    printf '  version(1) || issued_at(8) || expires_at(8) || file_hash(32) || mac(32)\n'
    printf '  key = HKDF-SHA256(secret, info = m1sa:dlp:token)\n'
    printf '  mac = HMAC-SHA256(key, first 49 bytes)\n\n'
    printf '%sAudit chain%s\n' "$BOLD" "$RESET"
    printf '  record_hash = SHA-256(prev_hash || canonical_json_without_record_hash)\n\n'
    printf '%sImportant limits%s\n' "$YELLOW" "$RESET"
    printf '  • No content classification, file sending, or file-content reading.\n'
    printf '  • Tokens can be replayed unless the application tracks their use.\n'
    printf '  • Unkeyed audit hashes do not stop deletion, truncation, or full rewrites.\n'
    printf '  • This CLI exposes its test secret in process arguments; demo only.\n'
}

show_policy() {
    printf '%sCurrent policy: %s%s\n\n' "$BOLD" "$POLICY_FILE" "$RESET"
    while IFS= read -r line || [[ -n $line ]]; do
        printf '%s\n' "$line"
    done < "$POLICY_FILE"
}

policy_check() {
    local choice tags_json channel mime
    printf '%sChoose an intent scenario%s\n' "$BOLD" "$RESET"
    printf '  1) NDA + Telegram       (rule block)\n'
    printf '  2) NDA + Internal       (TTL link, 86400 seconds)\n'
    printf '  3) text/plain + Max     (rule allow)\n'
    printf '  4) Unknown + Email      (default block)\n'
    read -r -p 'Scenario [1-4]: ' choice || return 0
    case $choice in
        1) tags_json='"NDA"'; channel=Telegram; mime=application/pdf ;;
        2) tags_json='"NDA"'; channel=Internal; mime=application/pdf ;;
        3) tags_json=''; channel=Max; mime=text/plain ;;
        4) tags_json=''; channel=Email; mime=application/octet-stream ;;
        *) printf '%sUnknown scenario.%s\n' "$RED" "$RESET"; return 1 ;;
    esac

    printf '{\n  "file_hash": "%s",\n  "file_name": "contract.txt",\n  "mime_type": "%s",\n  "size_bytes": 128,\n  "tags": [%s],\n  "channel": "%s"\n}\n' \
        "$DEMO_HASH" "$mime" "$tags_json" "$channel" > "$INTENT_FILE" || return 1
    printf '\n%sIntent%s\n' "$BOLD" "$RESET"
    while IFS= read -r line || [[ -n $line ]]; do
        printf '  %s\n' "$line"
    done < "$INTENT_FILE"
    printf '\n%sRust decision%s\n' "$BOLD" "$RESET"
    "$DLP_BIN" check --policy "$POLICY_FILE" --intent "$INTENT_FILE"
}

issue_token() {
    local ttl token
    read -r -p 'TTL seconds [3600; use 0 to demonstrate expiration]: ' ttl || return 0
    ttl=${ttl:-3600}
    if [[ ! $ttl =~ ^[0-9]+$ ]]; then
        printf '%sTTL must be an unsigned integer.%s\n' "$RED" "$RESET"
        return 1
    fi
    if token=$("$DLP_BIN" token-issue --secret-hex "$DEMO_SECRET_HEX" --hash-hex "$DEMO_HASH" --ttl "$ttl"); then
        printf '%s\n' "$token" > "$TOKEN_FILE" || return 1
        printf '%sIssued %s-character token and saved it to:%s\n  %s\n\n' "$GREEN" "${#token}" "$RESET" "$TOKEN_FILE"
        printf '%s\n' "$token"
        printf '\nThe token is a bearer capability; protect it and expect replay unless use is tracked.\n'
    else
        printf '%sToken issuance failed.%s\n' "$RED" "$RESET"
        return 1
    fi
}

validate_token() {
    local answer token hash
    if [[ ! -f $TOKEN_FILE ]]; then
        printf '%sIssue a token first (menu option 4).%s\n' "$YELLOW" "$RESET"
        return 1
    fi
    token=$(<"$TOKEN_FILE")
    read -r -p 'Validate against a deliberately wrong file hash? [y/N]: ' answer || return 0
    hash=$DEMO_HASH
    if [[ $answer == y || $answer == Y ]]; then
        hash=$WRONG_HASH
        printf 'Using the wrong hash to demonstrate TokenHashMismatch.\n'
    fi
    printf '%sRust validation result%s\n' "$BOLD" "$RESET"
    "$DLP_BIN" token-validate --secret-hex "$DEMO_SECRET_HEX" --token "$token" --hash-hex "$hash"
}

append_audit() {
    local decision_choice channel_choice decision channel reason timestamp
    local -a arguments
    printf 'Decision: 1) allow  2) block  3) ttl_link\n'
    read -r -p 'Decision [1-3, default 2]: ' decision_choice || return 0
    case ${decision_choice:-2} in
        1) decision=allow ;;
        2) decision=block ;;
        3) decision=ttl_link ;;
        *) printf '%sUnknown decision.%s\n' "$RED" "$RESET"; return 1 ;;
    esac
    printf 'Channel: 1) Telegram  2) Max  3) Email  4) Internal\n'
    read -r -p 'Channel [1-4, default 1]: ' channel_choice || return 0
    case ${channel_choice:-1} in
        1) channel=Telegram ;;
        2) channel=Max ;;
        3) channel=Email ;;
        4) channel=Internal ;;
        *) printf '%sUnknown channel.%s\n' "$RED" "$RESET"; return 1 ;;
    esac
    read -r -p 'Reason [demo policy decision]: ' reason || return 0
    reason=${reason:-demo policy decision}
    timestamp=$(date +%s) || return 1
    arguments=(audit-append --path "$AUDIT_FILE" --timestamp "$timestamp" --intent-hash "$DEMO_HASH" --decision "$decision" --channel "$channel" --reason "$reason")
    "$DLP_BIN" "${arguments[@]}"
}

verify_audit() {
    if [[ ! -f $AUDIT_FILE ]]; then
        printf '%sNo audit log exists. Append an event first.%s\n' "$YELLOW" "$RESET"
        return 1
    fi
    "$DLP_BIN" audit-verify --path "$AUDIT_FILE"
}

show_audit() {
    local line number=1
    if [[ ! -f $AUDIT_FILE ]]; then
        printf '%sNo audit log exists.%s\n' "$YELLOW" "$RESET"
        return 1
    fi
    printf '%sAudit JSON records%s\n' "$BOLD" "$RESET"
    while IFS= read -r line || [[ -n $line ]]; do
        printf '%sLine %d%s\n%s\n\n' "$GREEN" "$number" "$RESET" "$line"
        number=$((number + 1))
    done < "$AUDIT_FILE"
}

tamper_audit() {
    local answer line pattern replacement
    local -a lines=()
    if [[ ! -f $AUDIT_FILE ]]; then
        printf '%sAppend an audit event first.%s\n' "$YELLOW" "$RESET"
        return 1
    fi
    printf '%sThis deliberately changes only the first record_hash in the demo file.%s\n' "$YELLOW" "$RESET"
    read -r -p 'Continue? [y/N]: ' answer || return 0
    if [[ $answer != y && $answer != Y ]]; then
        return 0
    fi
    while IFS= read -r line || [[ -n $line ]]; do
        lines+=("$line")
    done < "$AUDIT_FILE"
    if (( ${#lines[@]} == 0 )); then
        printf '%sAudit log is empty.%s\n' "$YELLOW" "$RESET"
        return 1
    fi
    pattern='^(.*"record_hash":")([0-9a-f])([0-9a-f]{63}"\})$'
    if [[ ${lines[0]} =~ $pattern ]]; then
        replacement=0
        if [[ ${BASH_REMATCH[2]} == 0 ]]; then
            replacement=1
        fi
        lines[0]="${BASH_REMATCH[1]}${replacement}${BASH_REMATCH[3]}"
        printf '%s\n' "${lines[@]}" > "$AUDIT_FILE" || return 1
        printf '%sFirst record_hash changed. Run verification (option 7).%s\n' "$GREEN" "$RESET"
    else
        printf '%sCould not locate the first record_hash; no change made.%s\n' "$RED" "$RESET"
        return 1
    fi
}

reset_demo() {
    local answer
    printf '%sDelete only the demo audit log and saved token?%s\n' "$YELLOW" "$RESET"
    read -r -p 'Continue? [y/N]: ' answer || return 0
    if [[ $answer == y || $answer == Y ]]; then
        rm -f -- "$AUDIT_FILE" "$TOKEN_FILE"
        printf 'Demo audit log and token removed.\n'
    fi
}

main() {
    local choice
    ensure_binary || {
        printf '%sCould not build or find the Rust CLI. See demo/README.md.%s\n' "$RED" "$RESET" >&2
        return 1
    }
    while true; do
        header
        printf '  1) Architecture and security boundaries\n'
        printf '  2) View policy JSON\n'
        printf '  3) Run policy decision scenarios\n'
        printf '  4) Issue TTL token\n'
        printf '  5) Validate token (correct or wrong hash)\n'
        printf '  6) Append audit event\n'
        printf '  7) Verify audit chain\n'
        printf '  8) Show audit JSON records\n'
        printf '  9) Tamper with first audit record\n'
        printf ' 10) Reset demo audit and token\n'
        printf '  0) Exit\n\n'
        read -r -p 'Choose an option: ' choice || return 0
        printf '\n'
        case $choice in
            1) show_architecture ;;
            2) show_policy ;;
            3) policy_check ;;
            4) issue_token ;;
            5) validate_token ;;
            6) append_audit ;;
            7) verify_audit ;;
            8) show_audit ;;
            9) tamper_audit ;;
            10) reset_demo ;;
            0) printf 'Leaving the DLP demo.\n'; return 0 ;;
            *) printf '%sUnknown option.%s\n' "$RED" "$RESET" ;;
        esac
        pause
    done
}

main "$@"
