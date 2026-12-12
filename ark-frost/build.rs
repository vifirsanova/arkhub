use std::env;
fn main() {
    println!("cargo:rerun-if-env-changed=CARGO_ENCODED_RUSTFLAGS");
    // Project .cargo/config is ignored when used as a dependency. Fail closed
    // unless the consuming workspace also forces the serial backend globally.
    let flags = env::var("CARGO_ENCODED_RUSTFLAGS").unwrap_or_default();
    let entries: Vec<&str> = flags
        .split('\x1f')
        .filter(|s| s.contains("curve25519_dalek_backend"))
        .collect();
    let enforced = entries.len() == 1
        && (entries[0] == "curve25519_dalek_backend=\"serial\""
            || entries[0] == "--cfg=curve25519_dalek_backend=\"serial\"");
    assert!(
        enforced,
        "RUSTSEC-2026-0620: consuming workspace must set rustflags = [\"--cfg\", \"curve25519_dalek_backend=\\\"serial\\\"\"] and not override them"
    );
}
