# INSTRUCTIONS — installing, downloading the libraries, testing, running the demos

Everything below is run from the crate directory:

```sh
cd storage
```

Tested on Debian 12 (x86_64) with Rust 1.100.1 stable; the minimum supported
version 1.88.0 was verified with `cargo +1.88.0 test --locked`.

---

## 1. Install the toolchain (system side)

| Need | Why | How |
|---|---|---|
| **Rust ≥ 1.88** (Edition 2024) | crate + `sha2 0.11` require it | `rustup` (below) |
| **C compiler** (`cc`/`gcc`/`clang`) | `lmdb-master-sys` compiles LMDB's `mdb.c` from source at build time | Debian/Ubuntu: `sudo apt install build-essential` · macOS: Xcode command-line tools · Windows: MSVC build tools |
| `openssl` 3 (optional) | the bash TUI re-derives the AEAD key independently via `openssl kdf` to prove the HKDF step | usually preinstalled (`openssl version`) |
| `bash` 4+, `od`, `grep` (optional) | the bash TUI | preinstalled on Linux |

```sh
# Rust via rustup (installs the current stable toolchain, minimal profile)
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal --default-toolchain stable
source "$HOME/.cargo/env"            # or open a new shell
rustc --version                      # must print 1.88.0 or newer
rustup component add rustfmt clippy  # used by the optional checks below
```

If you need to prove the minimum version explicitly:

```sh
rustup toolchain install 1.88.0 --profile minimal
cargo +1.88.0 test --locked          # runs the full suite on the MSRV
```

No system LMDB package is required — LMDB is vendored inside `lmdb-master-sys`
and compiled by `cargo build`. `bindgen`/libclang are **not** needed.

## 2. Download the Rust libraries (crates.io)

```sh
cargo fetch
```

This resolves `Cargo.lock` and downloads every dependency into
`~/.cargo/registry` (97 crates, all from crates.io, no git sources). Direct
dependencies — see `DEPENDENCIES.md` for the full report:

| crate | version (locked) | role |
|---|---|---|
| `heed` | 0.23.1 | LMDB wrapper, standard `mdb.master` build (not `heed3`) |
| `chacha20poly1305` | 0.11.0 | XChaCha20-Poly1305 AEAD (`aead` 0.6) |
| `hkdf` + `sha2` | 0.13.0 / 0.11.3 | HKDF-SHA256 key derivation |
| `zeroize` | 1.9.2 | wiping of key material and plaintext buffers |
| `thiserror` | 2.0.21 | `StorageError` |
| `rand_core` + `getrandom` | 0.10.1 / 0.4.4 | OS CSPRNG for per-value nonces (`getrandom::SysRng`) |
| `tempfile` (dev-only) | 3.27.0 | isolated LMDB directories in tests |

For an air-gapped machine run `cargo fetch` once on a connected machine, copy
the crate directory (including `Cargo.lock`) and build with
`cargo build --offline`.

Optional tooling:

```sh
cargo install cargo-audit --locked      # or download a prebuilt binary from github.com/rustsec/rustsec/releases
```

## 3. Build and test

```sh
cargo build --release --all-targets    # library + cli + web examples, no warnings
cargo test                             # 45 tests: 23 unit + 21 integration + 1 doc test
cargo fmt --check                      # formatting
cargo clippy --all-targets -- -W clippy::undocumented_unsafe_blocks -W clippy::pedantic   # 0 warnings
cargo audit                            # 0 vulnerabilities (advisory DB of 2026-12-14)
```

Expected result of `cargo test`:

```
test result: ok. 23 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out   (unit tests: crypto + storage)
test result: ok. 21 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out   (tests/storage_tests.rs: T1–T15)
test result: ok.  1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out   (doc test)
```

What the tests prove, in one line each: the record format
(`nonce ‖ ciphertext ‖ tag`, length n + 40), no plaintext at rest (T6, also
read back through LMDB directly), wrong key and any single flipped bit are
rejected (T7, T8, T14), truncated records are `InvalidCiphertext` (T10), nonces
never repeat (T11), RNG failure writes nothing (no fallback RNG), HKDF and the
AEAD match independent implementations (RFC 5869, libsodium), persistence
across reopen (T13), 1 MiB values (T15), map-size exhaustion is an error, not a
panic.

## 4. Run the demos

### 4.1 Terminal TUI (bash)

```sh
./examples/tui.sh --db /tmp/ark-demo
```

Builds the `cli` example on first run, then shows a menu. A guided tour:

| Step | Menu | What you see |
|---|---|---|
| 1 | `2` generate random demo key | a 32-byte key from `/dev/urandom` (the crate itself uses the OS CSPRNG through `getrandom`) |
| 2 | `3` put · key `k1` · value `hello` | `5 plaintext bytes -> 45 encrypted bytes`, and the record split into **nonce 0–23 │ ciphertext 24–28 │ tag 29–44** |
| 3 | `3` again with the same value | a *different* nonce and ciphertext for the same plaintext (nonce uniqueness) |
| 4 | `4` get | `decrypted: hello` — only after the tag verified |
| 5 | `6` list key names | `k1` is readable in plaintext: key names are not encrypted |
| 6 | `7` dump raw | the exact bytes in `data.mdb`, with no master key |
| 7 | `8` tamper → byte 24 → `y` to restore | one bit flipped in LMDB → `get` fails with `decryption failed`; re-put restores it |
| 8 | `10` wrong key | same `decryption failed` — the layer cannot tell a wrong key from tampering |
| 9 | `9` derive AEAD key | `openssl kdf` reproduces the HKDF-SHA256 derivation the crate performs |
| 10 | `11` scan `data.mdb` | plaintext `hello`: 0 occurrences; key name `k1`: present |

### 4.2 Web GUI

```sh
cargo run --release --example web -- --db /tmp/ark-web-demo --port 8080
# then open http://localhost:8080   (in the Arena preview the link is shown next to the process)
```

The page has the same tour on the left (session → operations → integrity lab)
and a "mechanism view" on the right: the HKDF flow, the record layout drawn as
three coloured segments with live hex, a nonce comparison after the second put,
the list of plaintext key names, and the `data.mdb` scan result. The server
holds only the master key in memory, opens the database per request through the
public `Storage` API, and never answers CORS preflights (API calls must carry
`X-Requested-With`).

### 4.3 Command line

```sh
K=000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f   # demo only
cargo run --release --example storage-cli -- put        --db /tmp/ark-cli --key-hex $K --key k1 --value "hello"
cargo run --release --example storage-cli -- get        --db /tmp/ark-cli --key-hex $K --key k1
cargo run --release --example storage-cli -- list       --db /tmp/ark-cli                 # key names, plaintext
cargo run --release --example storage-cli -- dump-raw   --db /tmp/ark-cli --key k1        # nonce | ciphertext | tag
cargo run --release --example storage-cli -- tamper-raw --db /tmp/ark-cli --key k1        # flip byte 24 → get now fails
cargo run --release --example storage-cli -- delete     --db /tmp/ark-cli --key-hex $K --key k1
```

Exit codes: `0` success · `1` not found · `2` error.

## 5. The mechanism in seven facts

1. **Key derivation** — `AEAD key = HKDF-SHA256(master_key, salt="m1sa:storage", info="m1sa:storage:aead", 32)`. The master key (≥ 32 bytes, derived by the caller e.g. with Argon2id) is never stored.
2. **Record** — every value is stored as `nonce (24) ‖ ciphertext (= plaintext length) ‖ tag (16)`; overhead is exactly 40 bytes.
3. **Nonce** — 24 fresh bytes from the OS CSPRNG per `put`; if the OS source fails, `put` returns `EncryptionFailed` and writes nothing (no fallback RNG).
4. **Read** — the Poly1305 tag over nonce + ciphertext is verified before any plaintext is returned; the result is wrapped in `Zeroizing`.
5. **Errors** — wrong master key and modified record both yield `DecryptionFailed`; records shorter than 40 bytes yield `InvalidCiphertext`; nothing panics.
6. **Key names are plaintext** — LMDB keys are an index and are not encrypted; hash sensitive names in the layer above. Only values are encrypted.
7. **Storage engine** — one LMDB environment (`heed 0.23.1`, `mdb.master`), default map size 100 MiB (`Storage::open_with_map_size` to change), `Storage` is `Send + Sync`, one open environment per path per process.

## 6. Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| `error: failed to run custom build command for lmdb-master-sys` | no C compiler | install `build-essential` (Debian/Ubuntu) or the platform equivalent |
| `error: edition 2024 requires ... rustc 1.85` or newer / `sha2` needs 1.88 | toolchain too old | `rustup update stable` (or install 1.88.0) |
| `LMDB error: environment already open in this program` | two opens of the same directory in one process (heed rule) | use one `Storage` per path; stop the web server before pointing the CLI at its database (or use a different `--db`) |
| `LMDB error: ... map` / `MapFull` | environment reached its map size | open with `Storage::open_with_map_size(path, key, bytes)` |
| hangs or `Resource temporarily unavailable` on a network share | LMDB must not run on NFS/SMB/FUSE | keep `--db` on a local disk (`/tmp`, `$HOME`) |
| `cannot listen on port 8080` | port busy | `--port 8081` |
| TUI prints `building the cli example…` | first run compiles the binary | wait once (~30 s); afterwards it starts instantly |
