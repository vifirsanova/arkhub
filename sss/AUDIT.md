
## Verification results

- `cargo test --locked`: 13 unit/integration tests plus one compile-fail doctest passed on Rust 1.100.1 and 1.88.0.
- `cargo build --release --locked`: passed without warnings on Rust 1.100.1.
- Example split/reconstruct round-trip: passed with disposable text.
- `cargo audit` 0.23.0: exit 0; scanned 30 locked dependencies against 1,645 RustSec advisories, no vulnerabilities reported (2026-12-14). Advisory databases change; rerun before release.
