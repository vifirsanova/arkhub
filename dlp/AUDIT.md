# Security audit notes

This crate makes policy decisions and records audit events. It does not send or store transferred files, read file contents, classify content with ML, provide UI/network/async APIs, or implement FROST/SSS or LMDB.

## Module: `policy`

| Scenario | Condition | Consequence | Current protection |
|---|---|---|---|
| Policy misconfiguration | Default allow | Leaks allowed | Documented; an omitted `default` and the schema default are `block`; use explicit review before configuring `allow` |
| Rule-order mistake | A broad rule precedes a specific rule | The broad rule wins | Rules are evaluated in order and first match wins; policy review is required |
| Matcher ambiguity | Multiple fields are present in `match` | Unexpected match scope | All present fields must match; tags use any overlap, size bounds are inclusive, and MIME/tag matching is case-sensitive |
| Invalid TTL rule | `ttl_link` has no `ttl_seconds` | Policy cannot be applied safely | `Policy::from_json` returns `PolicyParseFailed` |
| Invalid size range | Minimum exceeds maximum | Rule can never behave as intended | `Policy::from_json` returns `PolicyParseFailed` |
| Unknown policy field | Typo in JSON | Intended restriction may be ignored | Serde `deny_unknown_fields` rejects unknown fields |

## Module: `token`

| Scenario | Condition | Consequence | Current protection |
|---|---|---|---|
| Token secret leak | Caller passes weak/logged secret | Tokens forgeable | Caller responsibility; secret is copied into `Zeroizing`; the derived key is also zeroized; the crate never logs either value |
| Token replay | Valid token presented twice | File accessed multiple times | Not prevented by this crate; caller must track used tokens or use a short TTL |
| Clock skew | `now` wrong | Token prematurely expired or extended | Caller provides `now`; the library has no internal clock |
| HMAC key derivation | Secret < 32 bytes | Weak MAC | `InvalidTokenSecret`; this implementation requires exactly 32 bytes, although length alone does not guarantee entropy |
| Token tampering | Payload or MAC changed | Forged metadata could be accepted | HMAC-SHA256 over version, timestamps, and file hash; HKDF-SHA256 uses domain `m1sa:dlp:token`; MAC verification is constant-time through `hmac` |
| Wrong file | Token presented for another hash | Cross-file replay | `TokenHashMismatch` when the embedded hash differs |
| Expiration boundary | `now == expires_at` | Token used beyond intended lifetime | Validation requires strict `now < expires_at` |
| Token disclosure | Token logged or observed | Bearer capability can be replayed until expiry | Not preventable by this crate; tokens contain metadata, not encrypted file contents; caller controls token handling |
| CLI secret exposure | Secret supplied on a command line | Shell history or process listings may expose it | Manual CLI follows the requested interface; production callers should supply secrets through protected application storage, not this example |

The token is deterministic because the specified format contains no nonce. Replay protection is therefore necessarily an application responsibility.

## Module: `audit`

| Scenario | Condition | Consequence | Current protection |
|---|---|---|---|
| Audit log rollback | Attacker truncates file | Events disappear | Not prevented; hash chain detects truncation only if the last hash is anchored externally |
| Audit log deletion | File removed | No audit | Application responsibility; `open` creates a new empty log and does not claim deleted history |
| Single-record tampering | Event or linkage byte changed | Audit evidence altered | Canonical JSON is rehashed and `verify_chain` reports the failing line |
| Whole-log rewrite | Attacker recomputes every unkeyed hash | Forged chain appears valid | Not prevented; SHA-256 linkage is not authentication, so externally anchor or sign the last hash |
| Lock contention | Another cooperating process holds the lock | Concurrent append/verify could race | `fs2` nonblocking whole-file locks; operation returns `AuditLockFailed` rather than waiting |
| Noncooperating writer | Writer ignores file locks | Log can be corrupted | Not preventable by this crate; filesystem permissions and a single audit writer are application responsibilities |
| Partial write or crash | Write/fsync fails after a partial line | Last record may be malformed | Error is returned and in-memory `last_hash` is not advanced; application must preserve the file for recovery and investigate before further appends |
| Reopen or multiple instances | Another instance appended since open | Stale in-memory hash could fork the chain | Every append rechecks the complete current chain while holding the exclusive lock |
| Unanchored truncation | A valid prefix remains | `verify_chain` can accept the prefix | Expected by the unkeyed chain design; compare the final hash and record count with an external anchor |
| Sensitive metadata | Reasons/channels contain sensitive text | Audit file exposes it to readers | Caller controls event text and filesystem permissions; this crate does not encrypt audit records |

### Audit format and locking choice

Each line serializes fields in this order: `timestamp`, `intent_hash`, `decision`, `reason`, `channel`, `prev_hash`, `record_hash`. The three hashes are lowercase hexadecimal strings. The canonical bytes for hashing are the same record fields **except `record_hash`**, serialized as a JSON object in the listed order:

```text
record_hash = SHA-256(prev_hash || canonical_json_without_record_hash)
```

The first `prev_hash` is 32 zero bytes. Appends use `fs2::FileExt::try_lock_exclusive`; verification uses `try_lock_shared`. The lock is released when the file handle is dropped. `fs2` avoids unsafe direct `libc::flock` calls. Locking is cooperative and does not provide rollback protection, external anchoring, encryption, or secure deletion.

## Separate educational demos

The Bash TUI and localhost web GUI are wrappers around the example CLI, not part of the library API. They add no Rust dependencies and do not change the core crate's no-UI/no-network boundary.

| Scenario | Condition | Consequence | Current protection |
|---|---|---|---|
| Demo secret misuse | Default known secret is reused in production | Tokens forgeable | Repeated documentation warnings; use only test secrets; production secret management remains caller responsibility |
| CLI process exposure | Demo invokes `token-issue`/`token-validate` | Test secret appears in process arguments | Demo-only interface; no real secrets; production callers should use protected application storage instead |
| Web exposure | Demo server is proxied or exposed to untrusted users | Untrusted users can operate the demo and modify its audit file | Server binds to `127.0.0.1`; documentation prohibits public exposure; no production authentication is claimed |
| Cross-origin/dns-rebinding request | Browser request uses a non-local Host or cross-origin POST | Demo metadata or operations could be exposed | Local Host allowlist on every request, same-origin POST check, custom header, JSON-only bodies, no CORS, CSP, and frame denial |
| Browser injection | Audit reason or metadata contains markup | Script could execute in the demo origin | Dynamic values are inserted with `textContent`; no external scripts/assets; restrictive CSP |
| Demo file tampering/reset | User selects destructive demo actions | Demo audit changes or disappears | Explicit browser/terminal confirmation; server uses only its fixed demo audit path; this does not protect production logs |
| Python secret lifetime | Server holds the test secret in Python strings | Memory cannot be reliably zeroized | Documented demo limitation; Rust library still stores its own copy in `Zeroizing` |

See `demo/README.md` for setup, testing, and the complete demonstration boundary.
