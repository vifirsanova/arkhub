# DLP demos: Bash TUI and local web GUI

These interfaces demonstrate the **real Rust `dlp` implementation** without adding UI or networking to the library. The Bash menu and localhost Python server invoke `examples/cli.rs`; the browser never reimplements policy, HMAC, or audit verification.

## What you can explore

| Mechanism | Demonstration | Expected result |
|---|---|---|
| Ordered policy | NDA + Telegram | `Block` with the configured reason |
| TTL-link rule | NDA + Internal | `AllowWithTtlLink`, TTL 86400 |
| MIME rule | `text/plain` + Max without NDA | `Allow` |
| Default policy | Unknown MIME + Email | `Block` by default |
| Token validation | Issue, then validate with the same hash | `ok` |
| File binding | Validate with a different hash | `invalid: token file hash mismatch` |
| Expiration | Issue with TTL 0, then validate | `expired` |
| Audit linkage | Append two events and verify | `chain valid`; record 2 links to record 1 |
| Tamper detection | Change the first `record_hash`, then verify | Failure at line 1, `record hash mismatch` |

No file contents are uploaded, read, stored, or sent. Inputs are caller-supplied metadata only.

## 1. Install runtimes and tools

### Required

- **Rust 1.88 or newer**, including Cargo. The crate was tested with Rust 1.100.1.
- **Bash 3.2 or newer** for the terminal interface.
- **Python 3.10 or newer** for the web server and its integration tests.
- A browser for the web GUI.

On Debian/Ubuntu, the non-Rust prerequisites can be installed with:

```sh
sudo apt-get update
sudo apt-get install -y bash python3 curl build-essential
```

Install Rust with the official `rustup` installer:

```sh
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs -o rustup-init.sh
sh rustup-init.sh -y
. "$HOME/.cargo/env"
rustup toolchain install stable
rustup default stable
```

On Windows, use the official `rustup-init.exe` and Python installer. The web demo can run there, but `demo/tui.sh` requires a Bash environment such as WSL.

Check the installations:

```sh
rustc --version
cargo --version
bash --version
python3 --version
```

### Libraries used by the demos

There are **no additional demo libraries** to download:

- Web server: Python standard library (`http.server`, `subprocess`, `json`, and related modules).
- Web frontend: local HTML, CSS, and vanilla JavaScript; no CDN, npm, or frontend framework.
- Bash TUI: Bash plus standard Unix utilities already present on a typical system.
- Rust operations: the existing locked `dlp` dependencies.

Do **not** run `pip install` or `npm install`; neither is needed.

## 2. Download Rust libraries and build

From the `dlp/` crate directory:

```sh
cargo fetch --locked
cargo build --example dlp
```

`cargo fetch --locked` downloads exactly the crates recorded in `Cargo.lock`. The demo interfaces do not modify the library dependency set.

Optional security-audit tool:

```sh
cargo install cargo-audit --locked
```

## 3. Run the Bash TUI

```sh
bash demo/tui.sh
```

Or make it executable once:

```sh
chmod +x demo/tui.sh
./demo/tui.sh
```

Suggested first run:

1. Select **Architecture and security boundaries**.
2. Run each **policy decision scenario** and compare the result with the table above.
3. **Issue a TTL token** with TTL 3600, then validate it normally and with a wrong hash.
4. Issue another token with TTL 0 and validate it to see expiration.
5. **Append two audit events**, inspect their JSON, and verify the chain.
6. Select **Tamper with first audit record**, confirm, and verify again. Line 1 must fail.
7. **Reset** the demo before appending new records; appending to a deliberately broken chain is rejected.

The TUI stores only demo metadata in `demo/work/`:

- `intent.json`: the last generated policy scenario;
- `token.txt`: the last issued demo token;
- `audit.log`: demo audit records.

## 4. Run the web GUI

```sh
python3 demo/web_server.py
```

The command builds the Rust example CLI if needed and prints:

```text
DLP demo: http://127.0.0.1:8765
```

Open **http://127.0.0.1:8765** in a browser. Keep the terminal running and press **Ctrl+C** to stop.

Optional flags:

```sh
python3 demo/web_server.py --open          # also open the default browser
python3 demo/web_server.py --port 9000     # use another localhost port
python3 demo/web_server.py --no-build      # skip rebuilding the Rust CLI
python3 demo/web_server.py --help
```

The GUI has five views:

- **Overview**: component boundaries and suggested flow.
- **Policy**: editable intent and policy JSON with four preset scenarios.
- **TTL token**: issue, inspect decoded timestamps/file binding, and validate correct/wrong/expired cases.
- **Audit chain**: append, inspect, verify, deliberately tamper, and reset.
- **Internals & limits**: exact token/audit formulas and production responsibilities.

The server binds only to `127.0.0.1`. Do not expose it through a public proxy or use it as a production service.

## 5. Run all tests and checks

From `dlp/`:

```sh
# Rust formatting, lints, release build, and library tests
cargo fmt -- --check
cargo clippy --all-targets -- -D warnings
cargo build --release
cargo test -p dlp

# Bash syntax
bash -n demo/tui.sh

# Python syntax and web/Rust integration tests
python3 -m py_compile demo/web_server.py demo/test_web_demo.py
python3 -m unittest discover -s demo -p 'test_*.py' -v

# Known-vulnerability scan (after installing cargo-audit)
cargo audit
```

The Python integration suite starts an ephemeral localhost server and exercises static assets, all policy outcomes, valid/wrong/expired tokens, audit linkage, tamper detection, reset, and request-header protections. It builds the real Rust CLI before running.

## 6. Optional demo configuration

| Environment variable | Purpose | Default |
|---|---|---|
| `DLP_DEMO_DIR` | Demo metadata/audit directory | `demo/work` |
| `DLP_DEMO_SECRET_HEX` | Exactly 32 bytes as 64 hex characters | Known test value (`42` repeated 32 times) |
| `DLP_BIN` | Existing Rust example CLI path | `target/debug/examples/dlp` |
| `CARGO` | Cargo executable used for builds | `cargo` |

Example with a separate disposable directory:

```sh
DLP_DEMO_DIR=/tmp/my-dlp-demo bash demo/tui.sh
DLP_DEMO_DIR=/tmp/my-dlp-demo python3 demo/web_server.py
```

Changing `DLP_DEMO_SECRET_HEX` invalidates tokens issued with the previous secret. Use only test secrets in these demos.

## 7. Security boundaries to understand

- The `dlp` library remains synchronous and contains no UI, HTTP server, async runtime, or network dependency.
- The demos are **educational wrappers**, not production interfaces.
- The default token secret is public and fixed. Python also cannot provide the Rust `Zeroizing` guarantee for its own string buffers.
- The requested CLI interface passes secrets as process arguments; shell history and process listings can expose them. Do not substitute real secrets.
- The web server uses localhost Host checks, same-origin checks for POSTs, a custom request header, JSON-only request bodies, response security headers, and no CORS permission. These are defense-in-depth for a local demo, not production authentication.
- The token is a bearer capability and has no replay tracking.
- The audit hash chain is unkeyed. It detects ordinary edits but not deletion, valid-prefix truncation, or a complete rewrite with recomputed hashes. External anchoring/signing remains an application responsibility.
- Reset and tamper actions require confirmation and operate only on the fixed demo audit path.

## Troubleshooting

- **`cargo: command not found`**: run `. "$HOME/.cargo/env"` or restart the shell after installing Rust.
- **Rust version too old**: run `rustup update stable`; Edition 2024 and this crate require Rust 1.88+.
- **Port already in use**: choose another, for example `--port 8766`.
- **Browser cannot connect**: keep the server running and use the exact printed `127.0.0.1` URL, including its port.
- **Audit verification fails after tampering**: this is intentional. Reset the demo audit before continuing.
- **Token becomes invalid after restarting with a different secret**: expected; issue a new token with the active demo secret.
