# `storage` — encrypted local key-value layer for «Арк»

Minimal synchronous KV store: LMDB (`heed`, standard `mdb.master` build) for
persistence, XChaCha20-Poly1305 for values, HKDF-SHA256 for key derivation.
Internal primitive only — schemas, TTL, DLP, networking, UI and key management
live in higher layers.

```
record = nonce (24, fresh per put, OS CSPRNG) || ciphertext (= len) || tag (16)
AEAD key = HKDF-SHA256(ikm = master_key, salt = "m1sa:storage", info = "m1sa:storage:aead", 32)
```

**Values are encrypted; key names are not.** Hash sensitive key names before
passing them in. Full threat model: [`AUDIT.md`](AUDIT.md). Versions and API
notes: [`DEPENDENCIES.md`](DEPENDENCIES.md). Install / download / test / run the
demos: [`INSTRUCTIONS.md`](INSTRUCTIONS.md).

## Layout

```
storage/
├── Cargo.toml
├── src/
│   ├── lib.rs        StorageError, crate docs, re-exports
│   ├── crypto.rs     HKDF, AEAD seal/open, record format (+ unit tests)
│   └── storage.rs    Storage: open / put / get / delete, read_raw (+ unit tests)
├── tests/storage_tests.rs   T1–T15 through the public API
├── examples/cli.rs          put / get / delete / list / dump-raw / tamper-raw
├── examples/tui.sh          menu-driven bash TUI over the CLI
├── examples/web.rs          web GUI: std::net server, opens the DB per request
├── examples/web/index.html  the page (no CDN, relative URLs only)
├── AUDIT.md
├── DEPENDENCIES.md
└── INSTRUCTIONS.md
```

## Build, test, audit

```sh
cd storage
cargo build --release            # needs a C compiler (LMDB is built from source)
cargo test                       # 45 tests: 23 unit + 21 integration + 1 doc
cargo audit                      # 0 vulnerabilities (advisory DB 2026-12-14)
```

## Use

```rust
use storage::Storage;

let db = Storage::open(std::path::Path::new("./ark-db"), &master_key_32_bytes)?;
db.put(b"k1", b"hello")?;
let v = db.get(b"k1")?;                 // Option<Zeroizing<Vec<u8>>>
assert_eq!(v.as_deref().map(|z| &z[..]), Some(&b"hello"[..]));
assert!(db.delete(b"k1")?);
```

Default LMDB map size is 100 MiB (`Storage::open`); use
`Storage::open_with_map_size(path, key, bytes)` to change it.

## Demos — see the mechanism in action

```sh
./examples/tui.sh --db /tmp/ark-demo                                    # bash TUI (menu)
cargo run --release --example web -- --db /tmp/ark-web-demo --port 8080 # web GUI → http://localhost:8080
```

Both walk through the same story: derive the AEAD key (HKDF), put a value and
look at the stored `nonce ‖ ciphertext ‖ tag`, put it again to see the nonce
change, flip a byte and watch `get` fail, try a wrong key, list the plaintext
key names, and scan `data.mdb` to confirm the plaintext never lands in the file.
Guided tours and the CLI reference: [`INSTRUCTIONS.md`](INSTRUCTIONS.md).

```sh
K=000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f   # demo only!
cargo run --example storage-cli -- put        --db ./demo-db --key-hex $K --key k1 --value "hello"
cargo run --example storage-cli -- get        --db ./demo-db --key-hex $K --key k1
cargo run --example storage-cli -- list       --db ./demo-db                   # key names, plaintext
cargo run --example storage-cli -- dump-raw   --db ./demo-db --key k1          # ciphertext, no key needed
cargo run --example storage-cli -- tamper-raw --db ./demo-db --key k1          # flip one byte → get fails
```
