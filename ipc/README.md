# `ipc`

Local, trusted WebSocket channel between the «Арк» UI and the agent. This crate
is the **trust boundary only**: it binds a loopback TCP port or a Unix socket,
authenticates the UI with a per-process token, validates handshake headers,
enforces a JSON-RPC method allowlist, applies size/idle limits, and emits one
audit line per call.

It implements **no** business logic. Allowed methods are forwarded to a
caller-supplied `Handler`.

## Minimal usage

```rust,ignore
use std::sync::Arc;
use ipc::{BindAddress, Handler, IpcConfig, IpcError, IpcServer};
use serde_json::{Value, json};

struct App;
impl Handler for App {
    fn handle(&self, method: &str, params: Value) -> Result<Value, IpcError> {
        match method {
            "ping" => Ok(json!("pong")),
            _ => Err(IpcError::MethodNotAllowed(method.to_owned())),
        }
    }
}

# async fn demo() -> Result<(), IpcError> {
let config = IpcConfig {
    bind: BindAddress::TcpLoopback(0), // 127.0.0.1 + ephemeral port
    token_file: Some("/run/user/1000/ark/token".into()),
    allowed_origins: vec!["file://".into(), "http://localhost:1420".into()],
    max_message_bytes: 64 * 1024,
    idle_timeout_secs: 300,
    allowed_methods: vec!["ping".into()],
    ..IpcConfig::default()
};
let server = IpcServer::bind(config, Arc::new(App)).await?;
println!("port: {:?}", server.local_addr()?);
let shutdown = server.shutdown_handle();
// ... later: shutdown.shutdown();
server.run().await
# }
```

Wire protocol:

1. First text frame must be exactly `{"auth":"<64 hex chars>"}`. No reply is
   sent; a mismatch, a different first frame, or a timeout closes with code
   1008 / reason `unauthorized`.
2. Subsequent frames are JSON-RPC 2.0 requests, e.g.
   `{"jsonrpc":"2.0","id":1,"method":"ping","params":{}}`.
3. Responses are `{"jsonrpc":"2.0","id":1,"result":...}` or
   `{"jsonrpc":"2.0","id":1,"error":{"code":-32000,"message":"handler error"}}`.
   Error messages are fixed strings; handler error text is never echoed.

## Security properties / responsibilities

* Only `127.0.0.1:<port>` or a Unix socket path is bindable. No `0.0.0.0`, no TLS.
* Token: 32 bytes from `OsRng`, `Zeroizing`, constant-time comparison, written
  with `O_NOFOLLOW` + `0600` + `fsync` (Unix). Put the token file in a `0700`
  directory owned by the UI/agent user.
* `Origin` is prefix-matched (with a boundary check) and `Host` must be
  `127.0.0.1:<port>` or `localhost:<port>` for TCP. Both checks are skipped for
  Unix sockets. Origin is browser defense-in-depth; **the token is the gate**.
* The Unix socket file is chmod'ed `0600`; the containing directory must still
  be protected by the caller.
* `max_message_bytes` and `idle_timeout_secs` bound each connection; a
  `ShutdownHandle` closes existing sessions.
* Audit records contain only `timestamp`, `session_id`, `method`, `status`,
  `error_code` — never params, results, or the token. Supply `audit_sink` to
  forward them to your own logger; default is `tracing::info!`.
* Audit is logging, **not** a tamper-evident ledger. Protecting the log output
  is the application's responsibility.

See `AUDIT.md` for the per-module threat tables and `VERSIONS.md` for the
dependency version report.

## Manual example

```
cargo run -p ipc --example ipc-cli -- serve --bind 127.0.0.1:0 \
    --token-file /tmp/ark.token --methods ping,echo
# prints: bound address: 127.0.0.1:<port> / token file: /tmp/ark.token

cargo run -p ipc --example ipc-cli -- client --addr 127.0.0.1:<port> \
    --token-file /tmp/ark.token --method echo --params '{"x":1}'
```

## Verification

```
cargo build --release
cargo test -p ipc
cargo clippy -p ipc --all-targets -- -D warnings
cd ipc && cargo audit
```
