# `dlp`

Synchronous, local policy, TTL-token, and audit-log primitives for Арк. Internal API only.

## Build and test

Requires Rust 1.88 or newer; dependencies were checked and pinned on 2026-12-14. See `DEPENDENCIES.md` and `AUDIT.md`.

```sh
cargo build --release
cargo test -p dlp
cargo audit
```

## Policy

Rules use first-match-wins ordering. `match` supports:

- `tags_any`: at least one listed tag must be present;
- `mime_type`: exact MIME string;
- `mime_type_prefix`: MIME string prefix;
- `min_size_bytes` and `max_size_bytes`: inclusive bounds.

All specified match fields must pass. The rule's `channel` must also match. An empty `match` matches every intent on that channel. An omitted policy `default` means `block`.

## Intent JSON for the CLI

`file_hash` accepts a 64-character hexadecimal string or a 32-element byte array. Serialization uses lowercase hex.

```json
{
  "file_hash": "1111111111111111111111111111111111111111111111111111111111111111",
  "file_name": "contract.txt",
  "mime_type": "text/plain",
  "size_bytes": 128,
  "tags": ["NDA"],
  "channel": "Internal"
}
```

## Manual CLI

The example target is named `dlp`:

```sh
cargo run --example dlp -- check --policy examples/policy.json --intent examples/intent.json
cargo run --example dlp -- token-issue --secret-hex <64-hex> --hash-hex <64-hex> --ttl 3600
cargo run --example dlp -- token-validate --secret-hex <64-hex> --token <tok> --hash-hex <64-hex>
cargo run --example dlp -- audit-append --path audit.log --timestamp 1700000000 --intent-hash <64-hex> --decision block --channel Telegram --reason "demo"
cargo run --example dlp -- audit-verify --path audit.log
```

The CLI supplies `SystemTime::now()` to token operations. The library itself never reads a clock. `audit-verify` requires an existing file rather than silently creating an empty log. Command-line secrets can leak through shell history and process listings; this example is for manual use only.

## Bash TUI and web GUI demos

Separate educational wrappers demonstrate the real Rust CLI without adding UI or networking to the library:

```sh
bash demo/tui.sh
python3 demo/web_server.py  # open http://127.0.0.1:8765
```

They cover policy scenarios, token issue/validation/expiration, audit append/verification, and deliberate tamper detection. The web demo uses only Python's standard library and local vanilla JavaScript; no pip or npm packages are needed. See `demo/README.md` for installation, dependency download, guided use, and all test commands. These demos use a known test secret and are not production services.

## Audit guarantees

Audit records are JSON lines with lowercase-hex hashes and `fs2` whole-file locking. Appends revalidate the current chain, write one line, and fsync before updating memory. Verification reports the failing line. Hash chaining detects ordinary edits but does not authenticate a wholesale rewrite or prevent deletion/truncation; the application must externally anchor the last hash when rollback detection is required.
