# Dependency report — `storage` crate

Checked on **2026-12-14** against the crates.io index. Versions are pinned in
`Cargo.toml` (caret requirements) and locked in `Cargo.lock` (format v4,
97 crates, no `git` sources).

## Versions

| Component | Minimum required | Resolved (Cargo.lock) | MSRV (declared) | Notes |
|---|---|---|---|---|
| Rust | 1.88.0 (Edition 2024) | **1.100.1** stable used to build; **1.88.0** verified (`cargo +1.88.0 test --locked` → 45/45) | — | `edition = "2024"`, `rust-version = "1.88"` |
| `heed` | current stable, `mdb.master` | **0.23.1** (2026-10-26) | not declared | Tracks standard LMDB `mdb.master`. **Not** `heed3` (also 0.23.1, `mdb.master3`). `default-features = false` → no serde codecs. Pulls `heed-types 0.21.0`, `heed-traits 0.20.0`, `lmdb-master-sys 0.2.6` |
| `chacha20poly1305` | current stable | **0.11.0** | 1.85 | `XChaCha20Poly1305`, re-exports `aead 0.6.1`, `chacha20 0.10.2`, `poly1305 0.9.1`, `cipher 0.5.2` |
| `hkdf` | current stable | **0.13.0** | 1.85 | `hmac 0.13.0`, `digest 0.11.3` |
| `sha2` | current stable | **0.11.3** | 1.88 | digest 0.11 family, matches `hkdf 0.13` |
| `zeroize` | 1.x | **1.9.2** | 1.85 | `Zeroizing`, `Zeroize`, `ZeroizeOnDrop` |
| `thiserror` | 2.x | **2.0.21** | 1.77 | `thiserror-impl 2.0.21` |
| `rand_core` | compatible with `chacha20poly1305` | **0.10.1** | 1.85 | Traits only (`TryRng`, `TryCryptoRng`). See "API differences" |
| `getrandom` | — (added) | **0.4.4** | — | feature `sys_rng`: `getrandom::SysRng`, the OS CSPRNG adapter for `rand_core 0.10` (successor of the old `rand_core::OsRng`) |
| `tempfile` (dev) | — | **3.27.0** | — | test-only |

Not added (as required): `frost-ed25519`, `curve25519-dalek`, `shamir_share`,
`libp2p`, `tokio`, `heed3`. Confirmed absent from `Cargo.lock`. The crate is
synchronous and local-only; no async runtime, no network stack.

Build prerequisites: a C compiler. `lmdb-master-sys` compiles LMDB's `mdb.c`
with the `cc` crate (`cc 1.14.0`); `bindgen`/libclang is **not** needed (it is
behind an optional `runtime` feature that is not enabled).

## API differences found vs. the expectations in the task

### `heed` — there is no 3.x

The task expected "`heed` 3.x (current stable)". crates.io has **no `heed` 3.x**:
the current stable line is `0.23.x` (0.23.0 on 2026-10-22, 0.23.1 on
2026-10-26). The "3" belongs to `heed3`, the build against LMDB's
`mdb.master3` branch, which the task explicitly excludes. Pinned: `heed = "0.23.1"`
(default features off).

API surface actually used (all public, all safe except `open`):

| Expected (0.20-era) | Actual in `heed 0.23.1` | Used |
|---|---|---|
| `EnvOpenOptions::new().map_size(n).open(p)` | same, but **`unsafe fn open`** (mmap contract) | yes — one call site, `SAFETY` comment in `storage::open_env` |
| `env.create_database::<K, V>(&mut wtxn)` | removed; replaced by `Env::create_databases_and_commit(wtxn, \|opener, wtxn\| …)` returning `Database<'static, K, V>` via `DatabaseOpener::create_database` | yes — `Database<'static, Bytes, Bytes>` is what makes the handle storable next to `Env` |
| `env.open_database::<K, V>(&rtxn)` | `Env::open_databases_and_commit(rtxn, …)` | only in tests (`with_lmdb_raw`) |
| `Database<K, V>` | `Database<'t, K, V, C = DefaultComparator, CDUP = DefaultComparator>` (lifetime is a marker; handle is `Copy`) | `Database<'static, Bytes, Bytes>` |
| `Database::put / get / delete` | `put(&self, &mut RwTxn, key: &[u8], data: &[u8])`, `get(&self, &RoTxn, key) -> Option<&[u8]>`, `delete(&self, &mut RwTxn, key) -> bool` for `Bytes` (`EItem = [u8]`) | yes |
| `RwTxn::commit`, `Env::write_txn`, `Env::read_txn` | unchanged | yes |
| — | `Env::max_key_size()`, `Env::info().map_size`, `Env::path()` | used for key validation / `Debug` |
| — | `EncryptedEnv` (built-in at-rest encryption) | **not used** — exists only in the `master3` build (`heed3`), and the task mandates application-layer XChaCha20-Poly1305 with an explicit record format |

### `chacha20poly1305 0.11.0` / `aead 0.6.1`

* `XChaCha20Poly1305` is a type alias for `ChaChaPoly1305<XChaCha20, U24>`;
  `Key`/`XNonce`/`Tag` are `hybrid-array` types (`Array<u8, U32/U24/U16>`).
* `aead 0.6` has **no `rand_core` dependency any more**: `generate_key` /
  `generate_nonce` are gone. Nonce generation is the caller's job.
* `AeadInPlace::{encrypt,decrypt}_in_place_detached(&mut [u8])` are deprecated;
  the supported in-place API is `AeadInOut::{encrypt,decrypt}_inout_detached`
  with an `inout::InOutBuf`. Used so the plaintext buffer is a single
  `Zeroizing<Vec<u8>>` and no intermediate copies exist.
* Tag position is `Postfix`, i.e. the library produces `ciphertext ‖ tag`;
  prepending the nonce yields exactly the required `nonce ‖ ciphertext ‖ tag`.
* The cipher zeroizes its key copy on `Drop` (`impl Drop for ChaChaPoly1305`).

### `rand_core 0.10.1`

`rand_core 0.10` is a pure traits crate: it ships **no `OsRng`** and has no
features. `TryRng` (renamed from `TryRngCore`) requires `try_next_u32`,
`try_next_u64`, `try_fill_bytes`, all fallible. The OS entropy source for this
ecosystem is `getrandom::SysRng` (feature `sys_rng`), a `TryRng + TryCryptoRng`
adapter over the OS CSPRNG — this is what `rand_core::OsRng` was in ≤ 0.9.
Because there is no infallible `RngCore` implementation for the OS source,
every nonce draw is fallible by construction, which is exactly the "no fallback
RNG" behaviour the specification asks for. `chacha20poly1305 0.11` itself does
not depend on `rand_core`, so there is no version to be compatible with beyond
using the single `rand_core 0.10.1` in the tree.

### `hkdf 0.13.0`, `sha2 0.11.3`

Unchanged API: `Hkdf::<Sha256>::new(Some(salt), ikm).expand(info, &mut okm)`.
Wiring verified against RFC 5869 test case A.1 and against an independent
Python HKDF implementation (see `crypto.rs` tests).

## Security audit

```
$ cargo audit            # inside storage/, advisory DB 65a1036c9 (2026-12-14), 1645 advisories
Scanning Cargo.lock for vulnerabilities (97 crate dependencies)
→ 0 vulnerabilities
$ cargo audit --deny unmaintained --deny unsound --deny yanked
→ 0 warnings, exit 0
```
