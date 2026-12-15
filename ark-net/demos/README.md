# Optional `net` mechanism demos

These are **separate optional visualization tools**. They live outside `net/`, so the core crate keeps its original hard constraints: no UI, no storage, no Noise, no DHT/discovery, no DLP, no FROST/DKG/SSS, and no real network in automated tests.

The demos drive the public `net` API with in-memory mock transports and an injectable fake clock. They show:

- priority order (`DirectQuic` → `WebTunnel`),
- three consecutive primary failures,
- cooldown / hysteresis,
- failover to WebTunnel,
- recovery after the fake clock advances,
- signed-config summary fields (with a **DEMO ONLY** verifier),
- Linux VPN-interface existence/up and `SO_BINDTODEVICE` support.

No persistent storage is used. The Rust demo API holds one in-memory `TransportManager`; the Flask app only proxies local `/api/*` calls; the Bash TUI only calls those local endpoints.

## Files

| Path | Purpose |
|---|---|
| `backend/` | Standalone Rust HTTP API on `127.0.0.1:8787`; uses `net = { path = "../../net" }`. |
| `web/app.py` | Flask proxy + static Web GUI on `127.0.0.1:8080`. |
| `web/templates/index.html` | Zero-CDN HTML page. |
| `web/static/app.js`, `app.css` | Browser UI; relative `/api/*` URLs, no polling. |
| `tui.sh` | Bash TUI using `dialog`/`whiptail`, with a pure-Bash fallback. |
| `start-demo.sh` | Builds and starts the Rust API and Flask GUI together. |
| `smoke_test.sh` | Automated curl/jq smoke test. |

The backend repeats the three `[patch.crates-io]` entries from `net/Cargo.toml` because Cargo only applies patches from the root package of a build. This keeps `curve25519-dalek`, `ed25519-dalek`, mDNS, KAD, Noise, etc. out of the demo dependency graph too.

## Library / package downloading

On Debian/Ubuntu, install common system packages:

```bash
sudo apt-get update
sudo apt-get install -y \
  dialog whiptail curl jq \
  python3 python3-venv python3-pip python3-full \
  build-essential pkg-config cmake
```

Install a current Rust toolchain if `cargo` is missing:

```bash
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs \
  | sh -s -- -y --default-toolchain stable
. "$HOME/.cargo/env"
```

Create a local Python venv and install the only Python library, Flask:

```bash
cd /path/to/workspace
python3 -m venv demos/web/.venv
demos/web/.venv/bin/python -m pip install --upgrade pip
demos/web/.venv/bin/python -m pip install flask
```

No npm, database, message broker, or external service is required. The Rust demo backend uses the already pinned dependencies from `net/Cargo.toml` plus `serde_json` and `tokio`.

## Build and run

```bash
cd /path/to/workspace

# Build just the optional Rust demo API.
cd demos/backend
cargo build --release
cd ../..

# Start API + Web GUI together.
./demos/start-demo.sh
```

Expected output:

```text
net-demo-api listening on http://127.0.0.1:8787 ...
net-demo-web listening on http://127.0.0.1:8080; backend=http://127.0.0.1:8787
```

Open the Web GUI at:

```text
http://127.0.0.1:8080
```

For an external/container preview, bind only the Flask process broadly:

```bash
NET_DEMO_WEB_HOST=0.0.0.0 ./demos/start-demo.sh
```

The Rust API stays on loopback by default. Ports can be changed with `NET_DEMO_API_PORT` and `NET_DEMO_WEB_PORT`.

## Web GUI walkthrough

Click in this order:

1. **Step Connect** → primary failure `1/3`.
2. **Step Connect** → primary failure `2/3`; still primary.
3. **Step Connect** → primary marked down, cooldown starts, `web_tunnel` selected.
4. **Step Connect** → primary skipped because cooldown is active.
5. **Advance Cooldown +2.1s** → fake clock moves forward.
6. **Step Connect** → manager refreshes expired cooldown; `direct_quic` is selected again.

Use **Check Interface** for `lo` and `wg-nonexistent`, and **Signed Config Check** to see priority, health settings, TLS verify flag, and VPN fields. The config verifier is explicitly labeled **DEMO ONLY** and accepts every signature; production callers must supply a real verifier.

## Bash TUI

With `dialog` or `whiptail` installed and a real terminal:

```bash
./demos/tui.sh
```

Menu items mirror the Web GUI: state, connect step, cooldown advance, reset, VPN check, config check, Web GUI info, quit. By default the TUI calls the Rust API directly at `http://127.0.0.1:8787`. To go through Flask instead:

```bash
NET_DEMO_API=http://127.0.0.1:8080 ./demos/tui.sh
```

For CI or a non-interactive shell, force the pure-Bash fallback:

```bash
printf '4\n1\n2\n2\n2\n3\n2\n8\n' | NET_DEMO_TUI=plain ./demos/tui.sh
```

If `dialog`/`whiptail` are unavailable, set `NET_DEMO_TUI=plain`; no temporary state files are written.

To exercise `dialog` specifically from a scripted terminal, `script` from util-linux can allocate a pseudo-TTY:

```bash
script -qec 'NET_DEMO_TUI=dialog ./demos/tui.sh' /dev/null
```

## Testing

With `./demos/start-demo.sh` running, run:

```bash
./demos/smoke_test.sh
```

It checks:

- Rust API and Flask proxy both return state,
- the Web GUI HTML is served,
- reset works,
- two failures do not fail over,
- the third failure selects `web_tunnel`,
- cooldown still skips primary,
- clock advance + next step recovers `direct_quic`,
- VPN and signed-config endpoints return typed fields.

Core crate tests remain unchanged:

```bash
cd net
cargo test
cargo build --release
cargo audit
```

`cargo test` still reports 14 passed and 1 ignored (T10, manual WSS). If `cargo audit` is not installed:

```bash
cargo install cargo-audit --locked
```

## Troubleshooting

| Symptom | Fix |
|---|---|
| `Flask is not installed` | `demos/web/.venv/bin/python -m pip install flask` |
| `Missing Python venv` | `python3 -m venv demos/web/.venv` |
| `dialog is not installed` | `sudo apt-get install -y dialog whiptail`, or `NET_DEMO_TUI=plain` |
| `Demo API did not become ready` | Check port 8787, then rebuild with `cd demos/backend && cargo build` |
| Port already in use | `NET_DEMO_API_PORT=8788 NET_DEMO_WEB_PORT=8081 ./demos/start-demo.sh` |
| No root for apt | Use an existing `curl`/`jq`, the Python venv, and `NET_DEMO_TUI=plain`; or extract `dialog` locally. |
