# SSS: developer playground and maintenance guide

This project contains two separate Rust packages:

- `sss/`: the original internal secret-sharing library, with no web or terminal UI dependencies.
- `sss-demo/`: a **separate educational application**, depending on `sss` by a relative path. `tui` and `web` use the real library, not a JavaScript reimplementation.

## Safety first

**Use disposable examples only.** The demos deliberately display secrets and shares, retain ordinary strings and copies in process/browser memory, send them over local HTTP, and do not provide production-grade erasure or authentication. Browser extensions, local processes, screenshots, crash dumps, terminal scrollback, and developer tools may expose the data. Closing or clearing the UI is not guaranteed to erase it. The web server binds to `127.0.0.1:8765`, not a public interface; keep it that way. Its Host/Origin checks are basic demo safeguards, not a security boundary or authorization system. Don't publish or deploy it, use it on a shared/untrusted machine, or enter real secrets.

For the production library's separate threat model and limits, read `sss/AUDIT.md`.

## 1. Install Rust and download dependencies

### Arch Linux

In a terminal on your Arch machine, install the compiler prerequisites and Rust toolchain manager:

```sh
sudo pacman -Syu --needed base-devel rustup
rustup default stable
rustc --version
cargo --version
```

The first command performs a full system upgrade and installs `base-devel` (including a C compiler and linker) and `rustup`. Review pacman's proposed changes before confirming. The second command downloads and selects stable Rust for your user. Internet access is required. Rust 1.88 or newer is required for `sss`; the demo was tested with Rust 1.100.1.

If Rust is already installed, check `rustc --version` and `cargo --version` first. Arch's `rust` and `rustup` packages conflict; don't install both. If you already use Arch's `rust` package and its version is recent enough, keep it and skip the installation commands above. Manage that toolchain through pacman rather than `rustup`.

Tools installed with `cargo install` are placed in `$HOME/.cargo/bin`. If a command such as `cargo-audit` is not found, add it for the current shell:

```sh
export PATH="$HOME/.cargo/bin:$PATH"
```

To make that permanent, add the same `export` line to your shell's startup file (for example, `~/.bashrc` or `~/.zshrc`), then open a new terminal. For other operating systems, see the [official Rust installation instructions](https://www.rust-lang.org/tools/install). A terminal and a modern browser with JavaScript enabled are required for the demos.

### Download the project dependencies

Open a terminal **in the project’s top-level directory**, containing both `sss` and `sss-demo` side by side:

```sh
rustc --version
cargo --version
cargo fetch --manifest-path sss/Cargo.toml --locked
cargo fetch --manifest-path sss-demo/Cargo.toml --locked
```

Cargo downloads dependencies from crates.io into its local cache. No manual library downloads are needed. `--locked` uses the included lockfiles and fails if they need updating. Fetching requires internet; after a successful fetch, offline builds can use `cargo --offline` (if all platform-specific packages are cached). Do not download binaries or dependencies from untrusted sources.

The `sss` direct dependencies are `shamir_share` 0.3.0 (with `zeroize` enabled), `rand_core` 0.10.1, `zeroize` 1.9.2, and `thiserror` 2.0.21; `rand` 0.10.5 is used for tests/examples. The demo adds `ratatui` 0.30.2 and `crossterm` 0.29 for terminal rendering; `axum` 0.8.9 and `tokio` 1.54.2 for the local web server; `serde`, `serde_json`, `rand`, and `hex` for the educational adapter. Test-only dependencies include `tower` and `http-body-util`. Exact resolved versions are in each `Cargo.lock`. No JavaScript package manager is necessary.

## 2. Run tests and build

From the top-level directory:

```sh
cargo test --manifest-path sss/Cargo.toml --locked
cargo build --manifest-path sss/Cargo.toml --release --locked
cargo test --manifest-path sss-demo/Cargo.toml --locked
cargo build --manifest-path sss-demo/Cargo.toml --bins --locked
```

The SSS test suite covers all 10 combinations of 3-of-5, invalid input, duplicates, insufficient shares, 255-of-255, a 1024-byte secret, explicit zeroization of a live payload slice, masked debugging, and a compile-fail test for `Share: !Clone`. The demo tests include adapter behavior, TUI keyboard operations and a router-level web round-trip. Tests don't constitute a cryptographic audit. The defensive upstream `Backend` error branch is not fault-injected; see `sss/AUDIT.md`.

Verification performed for this delivery: core tests on Rust 1.88.0 and 1.100.1, core release build on 1.100.1; demo's five tests and local web/TUI smoke tests on 1.100.1. The demo has not been verified on every OS, browser, or terminal.

## 3. Run the web interface

```sh
cargo run --manifest-path sss-demo/Cargo.toml --locked --bin web
```

Open **<http://127.0.0.1:8765>** on the same machine. Keep the terminal running; press Ctrl-C there to stop. Use that exact URL: the demo intentionally rejects other Host headers. If port 8765 is occupied, stop the other service or change the address **and** the corresponding Host/Origin checks in `sss-demo/src/lib.rs`; do not bind to a public address.

1. Enter a disposable sample, choose k and n, then click **Generate shares**.
2. Select any k checkboxes and click **Reconstruct secret**. Try a different k from the same split.
3. Select fewer or more than k; the backend returns an error rather than a meaningful secret.
4. Click **Clear demo** when finished. This clears visible state, not every copy in memory.

The UI demonstrates text inputs, which are encoded as UTF-8. The underlying library accepts any bytes, 1–1024; input size is measured in **bytes**, not characters. Share data is shown as hex (two characters per byte), with a separate nonzero index.

## 4. Run the terminal interface

Use a real terminal, not an output-only log viewer:

```sh
cargo run --manifest-path sss-demo/Cargo.toml --locked --bin tui
```

- `Tab` / `Shift+Tab`: focus the secret, k, n, or the share list. The highlighted border shows focus.
- Type and use `Backspace` in an input. `F5` splits; initial k shares are selected.
- In the share list, `Up` / `Down` move; `Space` toggles the current share. `F6` reconstructs.
- `Esc` exits. If a terminal is left in a bad state after an external crash, run `reset` on Unix-like systems.

Use a sufficiently large terminal window. Some terminals intercept function keys; configure them to pass F5/F6 through.

## 5. What to focus on

1. **Threshold and set identity.** `k` is stored in each `Share` because it cannot be inferred from ordinary raw shares. `reconstruct` requires exactly k, not at least k. The caller must authenticate k, the index, payload, and a unique set ID. Otherwise metadata or shares can be changed or mixed. This crate has no authenticated storage or transport.
2. **No integrity/authenticity.** Raw shares have no checksum or MAC. A corrupted share or shares from a different split may reconstruct a wrong secret without an error. Add application-level authenticated encryption or a MAC with appropriate independent key management; do not treat a checksum as authentication. The demo doesn't provide these protections.
3. **RNG and entropy.** `CryptoRng` is a trait promise, not proof of good seeding. Production must supply a properly seeded OS-backed CSPRNG. Never reuse deterministic test seeds in production. Each split needs fresh randomness.
4. **Zeroization is bounded.** `Zeroizing` wipes owned buffers on normal drop, not caller-owned inputs, browser memory, copies, swap, terminal output, crash dumps, leaked allocations, or aborts. A test reads a still-live explicitly zeroized slice; reading freed memory would be invalid. Manage secrets and logging across the whole application.
5. **GF(256) limits.** There are at most 255 nonzero share indices. The original library accepts k ≥ 2, k ≤ n ≤ 255, and secrets of 1–1024 bytes. The index is not a share count or an authenticity proof. Randomly generated shares are not necessarily bytewise different even though indices are unique.
6. **Update review.** Periodically read RustSec and upstream `shamir_share`, `zeroize`, `rand_core`, `thiserror` changelogs. Review RNG trait/version changes, MSRV, the `zeroize` feature and temporary buffers, backend share format and interpolation behavior, timing behavior, input validation, error mapping, and application metadata/authentication compatibility. Never silently adopt a new share format. Perform an independent security review before production use.
7. **Testing beyond happy paths.** After changing dependencies or Rust, rerun both suites and release build; test boundary sizes and all subsets; add property/fuzz tests, invalid import and mixed-set tests for the application, side-channel/zeroization review, and compatibility vectors if shares are persisted by the application. The example interfaces do not test authenticated storage, concurrency, or production threat models.

### Advisory and update workflow

```sh
# Install once, following https://github.com/rustsec/rustsec/tree/main/cargo-audit
cargo install cargo-audit --locked
cargo audit --file sss/Cargo.lock
cargo audit --file sss-demo/Cargo.lock
cargo outdated --version  # optional: requires separately installing cargo-outdated
```

At delivery both audit commands completed successfully on 2026-12-14 with no vulnerabilities or warnings in the then-current RustSec database. Advisories change, so this is not a permanent assurance. After a deliberate update, run `cargo update --manifest-path <package>/Cargo.toml`, inspect the resulting lockfile diff and changelogs, then rerun the tests and audit above. The core has exact version pins in `Cargo.toml`; update those deliberately too. The two lockfiles resolve independently, so review and test both. Avoid running automatic updates directly in production.
