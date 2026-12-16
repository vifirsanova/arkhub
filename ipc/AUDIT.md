# AUDIT.md — trust-boundary review of the `ipc` crate

**Component:** `ipc` — local WebSocket channel between the «Арк» UI and the
agent. **Reviewed:** 2026-12-14.

The crate is a *boundary*, not business logic. It binds `127.0.0.1:<port>` or a
Unix socket, authenticates the first frame with a per-process 32-byte token,
validates handshake `Origin`/`Host`, dispatches only allowlisted JSON-RPC 2.0
methods to a caller-supplied `Handler`, enforces size/idle limits, and records
one metadata-only line per call. It contains no UI, TLS, signing, secret
sharing, storage, or routing. There is no persistent session state.

Each module section below is followed by the same threat table, with the
**Current protection** column naming the concrete mechanism in that module.
Every row therefore names a mechanism, not a vague assurance.

---

## Module: `server.rs`

Owns `IpcServer::bind`, the `Listener`/`Connection` enums (TCP + Unix), the
`HeaderCheck` handshake callback, `serve_connection`, `wait_message`, the auth
phase, limits, and `ShutdownHandle`. Only `Ipv4Addr::LOCALHOST` is ever passed to
`TcpListener::bind`; `0.0.0.0` is not representable in `BindAddress`.
`tungstenite`'s frame cap is `max_message_bytes + 64 KiB` so the exact
application limit can be enforced with a deterministic 1009 close frame.

| Scenario | Condition | Consequence | Current protection |
|---|---|---|---|
| Local process connects | Any local app tries to connect | Unauthorized access | `serve_connection` demands `verify_auth_frame` on the first text frame; no token, wrong token, or a non-auth first frame → WebSocket close 1008 `unauthorized`. No handler call is possible before auth. |
| Browser localhost attack | Web page opens `ws://127.0.0.1:<port>` | CSRF/rebinding | `HeaderCheck::on_request` returns HTTP 403 unless `Origin` matches an `allowed_origins` prefix (with a boundary check) and `Host` is `127.0.0.1:<port>` or `localhost:<port>`. The token is in a `0600` file that a browser cannot read. |
| Token file leak | Attacker reads token file | Full IPC access | `AuthToken::write_to_file` opens with `O_NOFOLLOW`, mode `0600`, `fchmod(0600)` and `fsync`; the caller must place it in a `0700` directory. |
| Token in memory | Process dump | Token exposed | `AuthToken` stores `Zeroizing<[u8; 32]>`; `token_hex()` returns `Zeroizing<String>`; `Debug` is redacted. No swap/core-dump protection is claimed. |
| Method escalation | UI calls method not in allowlist | Privileged operation | `Dispatcher::is_allowed` is evaluated before `Handler::handle` in `serve_connection`'s RPC loop; denial produces `-32001` and no handler call. |
| Oversized message | UI sends huge JSON | DoS | `message.len() > max_message_bytes` → close 1009 `message too large`; `build_ws_config` also sets `max_message_size`/`max_frame_size` as a hard memory bound. Oversized responses are closed the same way. |
| Idle connection | UI hangs | Resource leak | `wait_message` wraps `ws.next()` in `tokio::time::timeout(idle_timeout, …)` for both the auth and RPC phases; expiry → close 1001 `idle timeout`. |
| Unix socket permissions | Socket file world-readable | Other users connect | `set_socket_permissions` chmods the socket to `0600`, `SocketCleanup` unlinks it on drop; the caller must set the containing directory to `0700` — default umask applies at creation. |
| Origin spoofing | Non-browser client sets arbitrary Origin | Bypass Origin check | `AuthToken::verify` (constant-time) is the primary gate; `HeaderCheck` is browser defense-in-depth only. For Unix sockets Origin/Host checks are skipped entirely and documented. |
| Audit log tamper | Attacker modifies audit output | Hidden calls | `Audit::record` forwards `AuditEvent` to `AuditSink`/`TracingAudit`; this is logging, not a tamper-evident ledger. Protecting the sink is the application's responsibility. |

Additional server mechanisms: `JoinSet` + `watch::Sender<bool>` in `run()`
close every live connection on shutdown; `Drop` of `SocketCleanup` removes the
socket path; malformed WebSocket errors are mapped to `Incoming::Error` and
logged through `sanitize_for_log` (no client text in logs).

---

## Module: `auth.rs`

Owns `random_bytes::<N>()` (`OsRng`), `encode_hex`, `decode_hex_32`,
`constant_time_eq`, `AuthToken` (`Zeroizing`), `verify`, and
`write_to_file`. It never prints, logs, or returns the token in an error
message.

| Scenario | Condition | Consequence | Current protection |
|---|---|---|---|
| Local process connects | Any local app tries to connect | Unauthorized access | `AuthToken::verify` requires exactly 64 hex characters decoded by `decode_hex_32`; `verify_auth_frame` accepts only a single-key `{"auth": …}` object; mismatch → 1008 close. |
| Browser localhost attack | Web page opens `ws://127.0.0.1:<port>` | CSRF/rebinding | `constant_time_eq` + `AuthToken::verify` reject any browser that cannot read the token; `write_secret_file` uses `0600`, and `HeaderCheck` adds the Origin/Host 403 gate. |
| Token file leak | Attacker reads token file | Full IPC access | `write_secret_file` uses `libc::open` with `O_NOFOLLOW \| O_CREAT \| O_TRUNC \| O_CLOEXEC`, mode `0600`, then `libc::fchmod(fd, 0600)`, `write_all` and `sync_all`; caller must protect the directory. |
| Token in memory | Process dump | Token exposed | `Zeroizing<[u8; 32]>` for the token, `Zeroizing<String>` for the hex string and the file line; `AuthToken: Debug` prints `[REDACTED]`. No swap protection. |
| Method escalation | UI calls method not in allowlist | Privileged operation | No dispatch occurs before `AuthToken::verify`; the allowlist gate lives in `Dispatcher::is_allowed` (`rpc.rs`). |
| Oversized message | UI sends huge JSON | DoS | The auth frame is size-checked in `serve_connection` before `verify_auth_frame` parses it; `decode_hex_32` rejects any non-64-char input without allocating. |
| Idle connection | UI hangs | Resource leak | The first frame is bounded by the same `tokio::time::timeout(idle_timeout, …)`; `Incoming::Timeout` in the auth phase → `unauthorized` close. |
| Unix socket permissions | Socket file world-readable | Other users connect | `AuthToken::verify` is still mandatory on Unix sockets; the `0600` token file and the caller's `0700` directory remain the gate (default umask applies). |
| Origin spoofing | Non-browser client sets arbitrary Origin | Bypass Origin check | `constant_time_eq` makes the token comparison timing-independent; the token, not Origin, decides access. |
| Audit log tamper | Attacker modifies audit output | Hidden calls | `auth.rs` emits no token-bearing log data; auth failures are `tracing::debug!` with a session id only. Audit integrity is the app's responsibility (`audit.rs`). |

---

## Module: `rpc.rs`

Owns `parse_request`, `Dispatcher`, `DispatchOutcome`, `jsonrpc_code` and
`jsonrpc_message`. Parsing is `serde_json::from_str::<Value>` plus explicit
shape checks — no `unwrap` on parse, no panics on malformed input.

| Scenario | Condition | Consequence | Current protection |
|---|---|---|---|
| Local process connects | Any local app tries to connect | Unauthorized access | `Dispatcher::dispatch` is reachable only after the first-frame token check in `serve_connection`; an unauthenticated client never reaches `parse_request`. |
| Browser localhost attack | Web page opens `ws://127.0.0.1:<port>` | CSRF/rebinding | `parse_request` never reads `Origin`/`Host`; those are 403-gated in `HeaderCheck`, and the token file is `0600`. |
| Token file leak | Attacker reads token file | Full IPC access | `RpcRequest` contains only `id`, `method`, `params`; the token is never part of a request or response object. File protection is `AuthToken::write_to_file`. |
| Token in memory | Process dump | Token exposed | `rpc.rs` holds no token material: `Dispatcher` stores only `Arc<HashSet<String>>` and `Arc<dyn Handler>`. |
| Method escalation | UI calls method not in allowlist | Privileged operation | `Dispatcher::is_allowed(&method)` is checked **before** `Handler::handle`; disallowed methods return `-32001 "method not allowed"` and an `AuditStatus::Error` event. |
| Oversized message | UI sends huge JSON | DoS | `parse_request` operates on an already size-bounded frame; `json!`-built responses are length-checked in `serve_connection` before `try_send`. |
| Idle connection | UI hangs | Resource leak | `serve_connection` applies `idle_timeout` to `ws.next()`; an idle peer is closed before any further `Dispatcher::dispatch`. |
| Unix socket permissions | Socket file world-readable | Other users connect | `Dispatcher::new` receives the same `allowed_methods` for both transports; the socket itself is chmod `0600` and the caller must use a `0700` directory (default umask applies). |
| Origin spoofing | Non-browser client sets arbitrary Origin | Bypass Origin check | `jsonrpc_message` returns only fixed static strings, so a spoofed Origin cannot be reflected into a response; the token is the gate. |
| Audit log tamper | Attacker modifies audit output | Hidden calls | `DispatchOutcome` always carries one `AuditEvent` (`ok`/`error` + numeric `error_code`), produced by `AuditEvent::rpc` before the response is sent. Audit is logging, not tamper-evident; app responsibility. |

`jsonrpc_message` maps `IpcError::HandlerError(String)` to the fixed string
`"handler error"`, so caller-supplied error text (which may contain secrets)
never reaches the client or the audit sink.

---

## Module: `audit.rs`

Owns `AuditEvent` (timestamp, session_id, method, status, error_code),
`AuditStatus`, the `AuditSink` trait, `TracingAudit`, `Audit`, and
`sanitize_for_log`. `AuditEvent` derives `Serialize`/`Deserialize` for
structured JSON-lines sinks, but has **no field for params, results, token,
Origin, or Host**.

| Scenario | Condition | Consequence | Current protection |
|---|---|---|---|
| Local process connects | Any local app tries to connect | Unauthorized access | `Audit` only records dispatched RPC calls; auth failures are logged separately by `server.rs` with a session id and a static reason, never the token. |
| Browser localhost attack | Web page opens `ws://127.0.0.1:<port>` | CSRF/rebinding | `AuditEvent` has no Origin/Host field and no token field; `TracingAudit` emits only `timestamp`, `session_id`, `method`, `status`, `error_code`. |
| Token file leak | Attacker reads token file | Full IPC access | `sanitize_for_log` and the fixed `AuditEvent` schema make it impossible to emit the token through `AuditSink::record`; `0600` token file remains the protection. |
| Token in memory | Process dump | Token exposed | `audit.rs` never clones or stores the token; the token lives in `Zeroizing<[u8; 32]>` in `auth.rs`. No swap protection. |
| Method escalation | UI calls method not in allowlist | Privileged operation | `AuditEvent::rpc` records `status = error` and `error_code = -32001` for allowlist denials, without logging the attempted params. |
| Oversized message | UI sends huge JSON | DoS | `AuditEvent` has no payload field; `sanitize_for_log` caps method names at 128 characters and replaces control/whitespace characters, so no unbounded or forged log lines. |
| Idle connection | UI hangs | Resource leak | `TracingAudit::record` is synchronous and non-blocking; `wait_message`'s `idle_timeout` closes the peer, so an idle connection cannot accumulate audit records. |
| Unix socket permissions | Socket file world-readable | Other users connect | `AuditEvent.session_id` is 16 random bytes (`OsRng`) per connection, independent of transport; socket is `0600`, caller must use a `0700` directory (default umask applies). |
| Origin spoofing | Non-browser client sets arbitrary Origin | Bypass Origin check | `AuditEvent` contains no Origin; `sanitize_for_log` also neutralizes any client-controlled method text. The token remains the primary gate. |
| Audit log tamper | Attacker modifies audit output | Hidden calls | `AuditSink` is a logging interface (`TracingAudit` default), **not tamper-evident**; `AuditEvent` is metadata-only by construction. Shipping logs to append-only/remote storage is the application's responsibility. |

---

## Verification performed

| Check | Command | Result |
|---|---|---|
| Release build | `cargo build --release` | clean, no warnings |
| Tests | `cargo test -p ipc` | 35 tests pass (14 unit + 21 integration), incl. T1–T15 |
| Lints | `cargo clippy -p ipc --all-targets -- -D warnings` | clean |
| Formatting | `cargo fmt --all -- --check` | clean |
| Dependencies | `cd ipc && cargo audit` | **0 vulnerabilities**, 0 warnings (1645 RustSec advisories / 59 locked crates) |
| Declared MSRV | `cargo +1.88.0 check -p ipc --lib`, `cargo +1.88.0 test -p ipc --lib` | clean; 14/14 unit tests pass on rustc 1.88.0 |
| Example | `cargo run -p ipc --example ipc-cli -- serve/client …` | auth + JSON-RPC round trip; `-32001` on disallowed method; HTTP 403 on forbidden Origin |

## Residual risks / caller responsibilities

1. **Token file directory** must be `0700` and owned by the UI/agent user. The
   crate protects the file, not a world-writable parent directory.
2. **Unix socket directory** must be `0700`; the socket file itself is `0600`.
3. **Audit output** is not tamper-evident. Use an append-only or remote sink if
   integrity is required.
4. **Process memory** (core dumps, swap, debuggers) is outside the crate's
   control; `Zeroizing` reduces but does not eliminate exposure.
5. **`Handler` is synchronous** and may block the connection task; long work
   must be offloaded by the application. Handler error strings are never echoed.
6. **No TLS** by design. Never expose this listener beyond loopback/Unix socket.
7. **Origin prefix matching** is defense-in-depth for browsers only; a
   non-browser client can set any Origin. Token authentication is the gate.
