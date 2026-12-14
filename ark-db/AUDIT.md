# AUDIT — `storage` crate (encrypted local KV for «Арк»)

Scope: the `storage` crate as delivered — `src/crypto.rs`, `src/storage.rs`,
`examples/cli.rs`, `examples/tui.sh`, `examples/web.rs` (+ `examples/web/index.html`). Every row names the concrete mechanism that provides the
protection, and where that mechanism lives. Anything marked *caller* is outside
this crate's code and must be handled by the «Арк» layer that embeds it.

Toolchain the audit was run against: Rust 1.100.1 stable (MSRV 1.88.0 verified),
`heed 0.23.1`, `chacha20poly1305 0.11.0`, advisory DB of 2026-12-14 — see
`DEPENDENCIES.md`. `cargo audit`: **0 vulnerabilities**.

## 0. Statements that define the trust boundary

| # | Statement | Where it is enforced |
|---|---|---|
| S1 | **Key names (LMDB keys) are stored in plaintext.** Only values are encrypted. If a key name is sensitive, the caller must hash or encrypt it before calling `Storage`. | `Storage::put/get/delete` pass `key` straight to LMDB (`storage.rs`) |
| S2 | No keys are stored in the database. The master key never enters LMDB; the derived AEAD key lives only in the `Storage` value. | `Storage::open` derives, keeps `Zeroizing<[u8; 32]>`; `crypto::derive_key` |
| S3 | No plaintext values are written to LMDB. LMDB only ever receives `nonce ‖ ciphertext ‖ tag`. | `Storage::put_with` → `crypto::encrypt` before any txn; proven by T6 (bytes on disk ≠ plaintext) |
| S4 | There is no fallback RNG. If the OS CSPRNG fails, `put` returns `EncryptionFailed` and writes nothing. | `crypto::encrypt` (`TryRng::try_fill_bytes` → `?`), `storage::tests::rng_failure_writes_nothing` |
| S5 | No input causes a panic. Every failure is a `StorageError`. | length checks before slicing (`crypto::open`), key checks (`Storage::check_key`), `checked_add` for record size, no `unwrap`/`expect` on runtime paths, `#![deny(unsafe_code)]` |
| S6 | A wrong master key and a tampered record are indistinguishable at this layer: both are `DecryptionFailed`. | `crypto::open` |
| S7 | The library contains exactly one `unsafe` block — the call to `heed::EnvOpenOptions::open`, which heed declares `unsafe`. The demo examples (`cli`, `web`) each contain one more call of the same function for their raw-inspection helpers, with the same `SAFETY` argument. | `storage::open_env`, `with_raw_db` in both examples; `clippy::undocumented_unsafe_blocks` clean, library is `#![deny(unsafe_code)]` elsewhere |

## 1. Module `crypto` (`src/crypto.rs`)

Responsibilities: HKDF-SHA256 key derivation; XChaCha20-Poly1305
encrypt/decrypt; the record format `nonce (24) ‖ ciphertext (n) ‖ tag (16)`.

| Scenario | Condition | Consequence | Current protection |
|---|---|---|---|
| Master key leak — weak or logged key | Caller passes a low-entropy or logged master key | All values decryptable by anyone holding the key | *Caller responsibility* — this crate only requires ≥ 32 bytes and never logs or stores the key. The derived key is held in `Zeroizing<[u8; 32]>` and wiped on drop; `Debug for Storage` prints the path and map size only (`storage::tests::debug_output_hides_key_material`) |
| Master key leak — swap / core dump | Process memory is dumped or swapped | AEAD key (and plaintext buffers) exposed | `Zeroizing` on the derived key and on every plaintext/record buffer; the cipher's own key copy is zeroized by `ChaChaPoly1305`'s `Drop`. **No** `mlock`/`MADV_DONTDUMP` — *caller responsibility* |
| HKDF domain separation | Same master key is reused by other «Арк» components | Keys would be reusable across purposes | Fixed `salt = b"m1sa:storage"`, `info = b"m1sa:storage:aead"` (`HKDF_SALT`, `HKDF_INFO`); verified against an independent implementation (`derive_key_matches_independent_implementation`) and RFC 5869 A.1 (`hkdf_matches_rfc5869_test_case_1`) |
| Key derivation failure | HKDF cannot produce 32 bytes | No key | Unreachable with the fixed parameters, but mapped to `KeyDerivationFailed` instead of `unwrap` |
| Invalid master key length | `master_key.len() < 32` | Weak key material | `InvalidMasterKey` before any I/O (T9); the environment directory is **not** created in that case (`t09_invalid_master_key_is_rejected`) |
| **Nonce reuse** | `OsRng` failure or bad RNG | AEAD break (XChaCha20 keystream reuse, Poly1305 key reuse) | Fresh 24-byte nonce per `put` from the OS CSPRNG (`getrandom::SysRng`); the RNG is generic over `TryRng + TryCryptoRng` so a non-cryptographic source cannot be passed; on RNG error the nonce is discarded and `EncryptionFailed` is returned — no zero nonce, no retry, no fallback (`rng_failure_is_an_error_not_a_weak_nonce`, `t11_nonce_is_unique_per_record`) |
| Ciphertext tampering | Bit flip in the DB file (nonce, ciphertext or tag) | Decryption fails | Poly1305 tag verification over `nonce ‖ ciphertext`; every byte position is tested (`any_bit_flip_in_body_fails_to_decrypt`, `nonce_tamper_fails_to_decrypt`, storage-level T8) |
| Truncated / malformed record | Stored value shorter than 40 bytes | Cannot be a record of this crate | `InvalidCiphertext` after an explicit length check, before any slicing (`t10_truncated_record_is_rejected`, storage-level T10) |
| Trailing garbage | Bytes appended to a record | Tag mismatch | `DecryptionFailed` (`trailing_garbage_fails_to_decrypt`) |
| Wrong key | Record decrypted under a different AEAD key | No plaintext | `DecryptionFailed`; the plaintext buffer is a `Zeroizing<Vec<u8>>` that is wiped even when verification fails |
| Wrong AEAD parameters | Accidental AAD, prefix tag, wrong nonce size | Silent incompatibility | No AAD (`b""`), tag position `Postfix` (asserted by the libsodium cross-implementation vectors `seal_and_open_match_libsodium_vectors`), nonce size fixed at 24 by the `XNonce` type |
| Plaintext residue in memory | Intermediate buffers during encrypt/decrypt | Plaintext recoverable from freed memory | One `Zeroizing` allocation per record; `encrypt_inout_detached` / `decrypt_inout_detached` operate in place (no extra copies). The caller's input slice is *not* zeroized — *caller responsibility* |
| Record size overflow | `plaintext.len()` close to `usize::MAX` | Arithmetic overflow panic | `checked_add` chain → `EncryptionFailed` |

## 2. Module `storage` (`src/storage.rs`)

Responsibilities: LMDB environment lifecycle, the four operations, raw
inspection helpers.

| Scenario | Condition | Consequence | Current protection |
|---|---|---|---|
| **LMDB file theft** | Attacker copies `data.mdb` / `lock.mdb` | Ciphertext only | Values are encrypted (S3); no key material is in the DB (S2). File permissions are LMDB's defaults (`0600`). The attacker still sees **key names** and value lengths |
| **Metadata leak** | Key names in LMDB are plaintext | Attacker sees key names, not values | Documented (S1); caller should use opaque keys if names are sensitive. Value *lengths* are also visible (record length = 40 + plaintext length) |
| **Key in memory** | Dump/swap of the process | AEAD key exposed | `Zeroizing` on derived key; no swap protection (*caller*) |
| Wrong key on reopen | Environment opened with a different master key | All reads fail | `DecryptionFailed` per value, no plaintext leak (T7, T14). Writes with the new key succeed and replace the old record — key rotation is a *caller* concern |
| **Map size exhaustion** | DB grows beyond `map_size` (default 100 MiB) | Write fails | `Lmdb("MapFull")` from LMDB; the write txn is aborted so nothing partial is stored; the environment stays usable (`map_size_exhaustion_is_an_error_not_a_panic`). Caller configures `open_with_map_size` |
| Invalid key | Empty key or key > 511 bytes | LMDB `BadValSize` | Pre-checked in `Storage::check_key` → `Lmdb(...)` with a clear message; same rule for `put`/`get`/`delete` (`invalid_keys_are_rejected`) |
| Partial write on error | RNG/AEAD error, LMDB error mid-put | Torn or plaintext record | Encryption happens **before** the write txn is opened; `put` → `commit()` is atomic in LMDB; a dropped `RwTxn` is aborted by heed |
| Long-lived read txn | `RoTxn` kept open while writing | DB growth | Every `RoTxn` is scoped to one `get`/`get_raw` call; the type never escapes the crate |
| Out-of-process modification | Another process/tool edits `data.mdb` while open | Undefined behaviour (mmap contract) | *Caller responsibility* — heed marks `open` `unsafe` for exactly this reason. This crate uses only default flags (no `NO_SYNC`/`NO_META_SYNC`/`NO_LOCK`), so LMDB's own file locking is in force for cooperative processes |
| Remote / network filesystem | DB directory on NFS, SMB, FUSE | UB or corruption (LMDB limitation) | *Caller responsibility*: the directory must be on a local filesystem. Tests use `std::env::temp_dir()` |
| Double open of one path | Two `Storage` values (or `read_raw`) on the same path in one process | heed `EnvAlreadyOpened` | Mapped to `Lmdb(...)`; callers must drop the first `Storage` (`read_raw_without_master_key_matches_get_raw`) |
| Plaintext in error messages | Errors logged by the caller | Leak of key material or plaintext | `StorageError` carries only static text or LMDB's error text; key bytes and plaintext are never formatted (`debug_output_hides_key_material`) |
| Concurrent use | Several threads share one `Storage` | Data race | `Storage: Send + Sync` (`storage_is_send_and_sync`); LMDB serialises writers, allows concurrent readers (`concurrent_readers_and_writers`) |
| Debug helpers bypass encryption | `get_raw` / `read_raw` | Ciphertext exposure only | Both are **read-only**; there is no public raw *write*. The raw write used by the tamper tests is `#[cfg(test)]` (`put_raw`) |
| `unsafe` | `heed::EnvOpenOptions::open` | UB if the mmap contract is violated | Single call site with a `SAFETY` argument; the crate is `#![deny(unsafe_code)]` elsewhere and `clippy::undocumented_unsafe_blocks` is clean |

## 3. Module `cli` (`examples/cli.rs`)

Responsibilities: manual demonstration of `put` / `get` / `dump-raw`.

| Scenario | Condition | Consequence | Current protection |
|---|---|---|---|
| Master key leak — command line | `--key-hex` passed via argv | Key visible in process list and shell history | Clearly labelled **DEMO ONLY** in help, in the crate docs and in a warning printed on every `put`. Real callers pass the key in-process, never via the CLI |
| Master key leak — wrong hex | `--key-hex` not exactly 64 hex chars | Accidental weak key | Rejected before touching the DB (`master_key()`); invalid hex characters are rejected |
| Plaintext on stdout | `get` prints the value | Plaintext in terminal scrollback | Inherent to a demo; documented. Values are printed as UTF-8 (lossy) |
| `dump-raw` without key | Anyone can run `dump-raw` | Ciphertext and key names visible | Same exposure as copying `data.mdb`; no key required, nothing decrypted. Prints a note that the bytes are ciphertext |
| `list` without key | Anyone can run `list` | All key names visible in plaintext | Intentional demonstration of S1; names are LMDB index keys. Values are shown only as record lengths |
| `tamper-raw` without key | Anyone with filesystem access can corrupt a record | Next `get` returns `DecryptionFailed` | Demo-only command, labelled as such; the AEAD tag makes the corruption detectable, it cannot be prevented at this layer. Writes through LMDB itself, never outside it |
| `delete` | Wrong key supplied | Nothing deleted | `delete` needs the master key only to open the environment; LMDB removes by key name. Overwrites of records under a wrong key are the caller's concern (see "wrong key on reopen") |
| Invalid input | Missing flags, unknown command, missing directory, wrong key | Panic or silent failure | Usage errors → exit 2 with usage text; runtime errors → exit 2 with the error only; "not found" → exit 1. No `unwrap` on user input |
| Interactive UI | — | — | None; the CLI is batch-only as required |

## 4. Module `tui` (`examples/tui.sh`)

Responsibilities: menu-driven bash front-end over the `cli` binary.

| Scenario | Condition | Consequence | Current protection |
|---|---|---|---|
| Master key leak — shell memory / argv | Demo key generated or typed in the TUI | Key visible in process list while a CLI command runs, never written to disk | Labelled **DEMO ONLY** in the banner; key stored in a shell variable only; `cli` prints the same warning on every `put` |
| Misleading derivation display | `openssl kdf` output differs from the crate | Wrong mental model | The TUI uses the public constants `m1sa:storage` / `m1sa:storage:aead`; the crate's own tests pin `derive_key` to RFC 5869 and independent vectors, and `openssl` reproduces the same bytes |
| Tamper + restore | Flipping a byte leaves the DB corrupted | Value unreadable | The TUI offers to re-put the last plaintext (fresh nonce) right after the demonstration |
| `set -e` on CLI exit codes | CLI returns 1 ("not found") / 2 (error) | Script abort | Every CLI call captures `$?` explicitly; no `set -e` abort on expected codes |
| Input handling | Empty key name | LMDB `BadValSize` | Rejected in the TUI before calling the CLI; the CLI rejects it again |

## 5. Module `web` (`examples/web.rs`, `examples/web/index.html`)

Responsibilities: browser GUI; synchronous `std::net` HTTP server, no framework.

| Scenario | Condition | Consequence | Current protection |
|---|---|---|---|
| Master key leak — transport | Key typed in the page | Travels to the local server in a POST body | Demo only; body (not URL), never logged, server binds locally for the preview. Use HTTPS or an in-process key when this is not a demo |
| Master key leak — server memory | Session open | Key in server RAM until closed | `Zeroizing<Vec<u8>>` in the session; dropped on "Close session" or process exit; nothing written to disk |
| Derived key exposure | "Reveal derived AEAD key" button | 32-byte AEAD key shown on screen | Hidden behind an explicit click; fingerprint (SHA-256 prefix) shown by default |
| Cross-site request forgery | Malicious page issues requests to the local server | DB modified / read | Every `/api/*` request must carry `X-Requested-With: ark-storage-demo`; browsers cannot add custom headers cross-origin without a CORS preflight, which the server never answers (no `Access-Control-Allow-*`); no cookies/auth are involved |
| XSS via own input | Key name / plaintext containing HTML inserted into the page | Script execution in the demo page | All dynamic strings are HTML-escaped (`esc`/`q`) or inserted with `textContent`; hex segments are generated from validated hex |
| Concurrent DB access | Two requests at once | heed "environment already open" / LMDB writer contention | A global `db_lock` serialises every DB access; the environment is opened per request and dropped before the lock is released |
| Unauthenticated listeners | Server reachable from the machine's network | Anyone can put/delete/tamper demo records | Demo only; bind to `0.0.0.0` is required for the Arena preview. For local use prefer `--port` on `127.0.0.1` by editing the bind address |
| Malformed HTTP | Oversized headers/body, bad percent-encoding | Panic or hang | Header cap 64 KiB, body cap 1 MiB, per-connection thread, `Connection: close`; decode errors fall back to literal bytes |
| `scan` endpoint | Reads `data.mdb` while LMDB has it open | None (read-only) | File is only read; the result shows what an attacker with the file would already see |
| `tamper` endpoint | No key needed to corrupt a record | Next `get` fails | Same as CLI `tamper-raw`: demo of AEAD integrity; index validated against the record length |

## 6. Residual risks and recommendations for the embedding layer

1. Derive `K_master` with a memory-hard KDF (Argon2id) outside this crate and
   wipe it after `Storage::open` returns; this crate only needs ≥ 32 bytes.
2. If key names carry meaning (IDs, topics, user names), store
   `H(key)` or an encrypted key instead of the raw name (S1).
3. Consider `mlock` + `MADV_DONTDUMP` for the process while a `Storage` is
   alive, and keep swap encrypted or disabled on end-user machines.
4. Keep the environment directory on a local filesystem; do not open it with
   third-party LMDB tools while the application is running.
5. Plan map size up front (`open_with_map_size`); LMDB's map is a hard limit.
6. Backup / migration / key rotation are out of scope; if needed, build them
   on `get` + `put` (re-encrypt under a new key) rather than on raw files.

## 7. Test coverage map (specification → tests)

| # | Test | Location |
|---|---|---|
| T1 | put/get roundtrip | `tests/storage_tests.rs::t01_put_get_roundtrip` |
| T2 | get missing key | `t02_get_missing_key_is_none` |
| T3 | delete existing | `t03_delete_existing_key` |
| T4 | delete missing | `t04_delete_missing_key_is_false` |
| T5 | overwrite | `t05_overwrite_returns_latest_value` |
| T6 | ciphertext ≠ plaintext, length 24+5+16 | `crypto::tests::t06_record_layout_and_no_plaintext`, `t06_stored_bytes_are_ciphertext` (also reads LMDB directly through heed) |
| T7 | wrong key | `t07_wrong_key_fails_to_decrypt` |
| T8 | tampered ciphertext | `storage::tests::t08_tampered_record_fails_to_decrypt` (every byte, raw write), `t08_tampered_ciphertext_fails_to_decrypt` (through heed) |
| T9 | invalid master key | `crypto::tests::t09_short_master_key_is_rejected`, `t09_invalid_master_key_is_rejected` |
| T10 | truncated ciphertext | `crypto::tests::t10_truncated_record_is_rejected`, `storage::tests::t10_truncated_record_is_invalid_ciphertext`, `t10_truncated_ciphertext_is_invalid` |
| T11 | nonce uniqueness | `crypto::tests::t11_nonce_is_unique_per_record`, `t11_nonce_is_unique_per_put` |
| T12 | empty plaintext | `crypto::tests::empty_plaintext_roundtrip`, `t12_empty_plaintext_roundtrips` |
| T13 | persistence across reopen | `t13_persistence_across_reopen` |
| T14 | reopen with wrong key | `t14_reopen_with_wrong_key_fails` |
| T15 | 1 MiB value | `crypto::tests::roundtrip_large_plaintext`, `t15_large_value_roundtrips` |
| — | Cross-implementation vectors (HKDF RFC 5869 A.1; HKDF + XChaCha20-Poly1305 vs. Python/libsodium) | `crypto::tests::hkdf_matches_rfc5869_test_case_1`, `derive_key_matches_independent_implementation`, `seal_and_open_match_libsodium_vectors` |
