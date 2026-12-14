# Dependency and toolchain report

Checked on **2026-12-14** against the crates.io API and the official Rust release announcement.

- Current stable Rust: **1.100.1**, released 2026-11-27 ([official announcement](https://blog.rust-lang.org/2026/11/27/Rust-1.100.1/)).
- Crate minimum supported Rust: **1.88.0**, Edition **2024**.
- Build toolchain used in this sandbox: **1.100.1**. The preinstalled Rust 1.63.0 could not build Edition 2024 and was not used.
- Direct dependencies use exact `=` pins in `Cargo.toml`; `Cargo.lock` pins transitive dependencies.

| Component | Current stable at check | Use in `dlp` |
|---|---:|---|
| `serde` | 1.0.230 | Policy and audit JSON data types; `derive` enabled |
| `serde_json` | 1.0.157 | Policy parsing and canonical audit-record serialization |
| `sha2` | 0.11.3 | SHA-256 audit chain and hash support for HKDF/HMAC |
| `thiserror` | 2.0.21 | `DlpError` definitions |
| `zeroize` | 1.9.2 | Zeroization of the stored token secret and derived MAC key |
| `rand_core` | 0.10.1 | **Checked, intentionally not included**: the fixed token format has no nonce and no AEAD/RNG is used |
| `base64` | 0.23.1 | URL-safe, unpadded token encoding |
| `hmac` | 0.13.0 | HMAC-SHA256 token integrity |
| `hkdf` | 0.13.0 | Domain-separated MAC key derivation with info `m1sa:dlp:token` |
| `fs2` | 0.4.3 | Nonblocking whole-file audit locks |

HMAC is used because the token contract requires integrity and authentication, not encryption. HKDF provides domain separation. No nonce is present in the specified token layout, so adding `rand_core` would add unused supply-chain surface without changing the format.

`fs2` was selected instead of direct `libc::flock` to keep the crate `unsafe_code`-free and retain cross-platform locking behavior. Locks are nonblocking: contention returns `AuditLockFailed`.

No `frost-ed25519`, `curve25519-dalek`, `shamir_share`, `heed`, `libp2p`, or `tokio` dependency is present. The crate has no network or async runtime code.

## Demo-only runtimes

The separate Bash TUI and web GUI add **no Cargo, pip, npm, or CDN dependencies**. The terminal interface requires Bash 3.2+; the localhost web server and integration tests require Python 3.10+ and use only the standard library. The browser assets are local HTML, CSS, and vanilla JavaScript. Node.js is not required at runtime; `node --check` was used only as an optional syntax check during development. See `demo/README.md` for installation and download instructions.

## Verification results

Commands are run from `dlp/`:

```text
cargo build --release
cargo test -p dlp
cargo audit
```

| Check | Result |
|---|---|
| `cargo fmt -- --check` | Passed |
| `cargo clippy --all-targets -- -D warnings` | Passed with no warnings |
| `cargo build --release` | Passed with no warnings |
| `cargo test -p dlp` | **16 passed, 0 failed** (T1–T14 plus size/first-match and secret/overflow tests) |
| `cargo audit` | **0 vulnerabilities, 0 warnings**; 34 crate dependencies scanned against 1,645 RustSec advisories |
| Manual CLI smoke test | `check`, `token-issue`, `token-validate`, `audit-append`, and `audit-verify` passed; issued token length was 108 characters |
| `bash -n demo/tui.sh` | Passed |
| Complete Bash TUI workflow | Passed: policy block, token issue, wrong-hash rejection, audit append/verify, expected line-1 tamper failure, and reset |
| `python3 -m py_compile ...` | Passed |
| `python3 -m unittest discover -s demo -p 'test_*.py' -v` | **5 passed, 0 failed**; real Rust CLI and ephemeral localhost server |
| `node --check demo/web/app.js` | Passed (optional development-only check) |
| Web server startup smoke test | Passed; startup command served the GUI on an ephemeral `127.0.0.1` port |
