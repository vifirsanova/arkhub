//! Integration tests through the public API — scenarios T1–T15 of the
//! specification, plus the raw-inspection helpers used by the CLI.
//!
//! Every test gets its own temporary directory; LMDB environments are closed
//! (`drop`) before a path is reused, as heed forbids opening the same path
//! twice in one process.

use std::path::{Path, PathBuf};

use storage::{MIN_RECORD_LEN, NONCE_LEN, Storage, StorageError, TAG_LEN};

const KEY_A: &[u8] = b"ark-master-key-A-0123456789abcdef";
const KEY_B: &[u8] = b"ark-master-key-B-0123456789abcdef";

/// View of an optional decrypted value for comparisons in assertions.
fn as_slice(v: Option<&zeroize::Zeroizing<Vec<u8>>>) -> Option<&[u8]> {
    v.map(|z| &z[..])
}

fn temp_path(tag: &str) -> (tempfile::TempDir, PathBuf) {
    let dir = tempfile::tempdir_in(std::env::temp_dir()).expect("tempdir");
    let path = dir.path().join(tag);
    (dir, path)
}

/// Open the environment **directly through heed**, bypassing `Storage`, for a
/// raw read or raw write of what LMDB holds. This is the independent proof that
/// the on-disk value is ciphertext, and the way tampered / truncated records
/// are planted for the negative tests.
enum RawOp {
    Read,
    Write(Vec<u8>),
}

fn with_lmdb_raw<T>(path: &Path, key: &[u8], op: RawOp, f: impl FnOnce(Option<Vec<u8>>) -> T) -> T {
    use heed::types::Bytes;
    use heed::{CommitOrAbort, EnvOpenOptions};

    // SAFETY: test-only temporary directory; `Storage` has been dropped, so
    // nothing else touches the environment while it is open here.
    let env = unsafe { EnvOpenOptions::new().open(path) }.unwrap();
    let rtxn = env.read_txn().unwrap();
    let db = env
        .open_databases_and_commit(rtxn, |dbo, rtxn| {
            dbo.open_database::<Bytes, Bytes>(rtxn, None)
                .map(CommitOrAbort::<_, ()>::Commit)
        })
        .unwrap()
        .unwrap_commit()
        .expect("the default database exists");

    let out = match op {
        RawOp::Read => {
            let rtxn = env.read_txn().unwrap();
            let out = db.get(&rtxn, key).unwrap().map(<[u8]>::to_vec);
            drop(rtxn);
            out
        }
        RawOp::Write(bytes) => {
            let mut wtxn = env.write_txn().unwrap();
            db.put(&mut wtxn, key, &bytes).unwrap();
            wtxn.commit().unwrap();
            None
        }
    };
    drop(env);
    f(out)
}

// ---------------------------------------------------------------------------
// T1 – T5, T12: basic operations
// ---------------------------------------------------------------------------

/// T1 — put/get roundtrip.
#[test]
fn t01_put_get_roundtrip() {
    let (_dir, path) = temp_path("t01");
    let s = Storage::open(&path, KEY_A).unwrap();
    s.put(b"k1", b"hello").unwrap();
    let got = s.get(b"k1").unwrap();
    assert_eq!(as_slice(got.as_ref()), Some(&b"hello"[..]));
}

/// T2 — get a missing key.
#[test]
fn t02_get_missing_key_is_none() {
    let (_dir, path) = temp_path("t02");
    let s = Storage::open(&path, KEY_A).unwrap();
    assert_eq!(s.get(b"missing").unwrap(), None);
}

/// T3 — delete an existing key.
#[test]
fn t03_delete_existing_key() {
    let (_dir, path) = temp_path("t03");
    let s = Storage::open(&path, KEY_A).unwrap();
    s.put(b"k1", b"hello").unwrap();
    assert!(s.delete(b"k1").unwrap());
    assert_eq!(s.get(b"k1").unwrap(), None);
    assert_eq!(s.get_raw(b"k1").unwrap(), None);
}

/// T4 — delete a missing key.
#[test]
fn t04_delete_missing_key_is_false() {
    let (_dir, path) = temp_path("t04");
    let s = Storage::open(&path, KEY_A).unwrap();
    assert!(!s.delete(b"missing").unwrap());
}

/// T5 — overwrite.
#[test]
fn t05_overwrite_returns_latest_value() {
    let (_dir, path) = temp_path("t05");
    let s = Storage::open(&path, KEY_A).unwrap();
    s.put(b"k1", b"v1").unwrap();
    s.put(b"k1", b"v2").unwrap();
    assert_eq!(as_slice(s.get(b"k1").unwrap().as_ref()), Some(&b"v2"[..]));
}

/// T12 — empty plaintext.
#[test]
fn t12_empty_plaintext_roundtrips() {
    let (_dir, path) = temp_path("t12");
    let s = Storage::open(&path, KEY_A).unwrap();
    s.put(b"empty", b"").unwrap();
    let got = s.get(b"empty").unwrap();
    assert_eq!(as_slice(got.as_ref()), Some(&b""[..]));
    // Still a full record: nonce + (no ciphertext) + tag.
    assert_eq!(s.get_raw(b"empty").unwrap().unwrap().len(), MIN_RECORD_LEN);
}

// ---------------------------------------------------------------------------
// T6, T11: encryption at rest
// ---------------------------------------------------------------------------

/// T6 — the stored bytes are ciphertext, not plaintext, with the documented
/// length `24 + len + 16`, verified both through `get_raw` and by opening
/// LMDB directly.
#[test]
fn t06_stored_bytes_are_ciphertext() {
    let (dir, path) = temp_path("t06");
    let raw;
    {
        let s = Storage::open(&path, KEY_A).unwrap();
        s.put(b"k1", b"hello").unwrap();
        raw = s.get_raw(b"k1").unwrap().expect("raw value");
        assert_eq!(raw.len(), NONCE_LEN + 5 + TAG_LEN);
        assert_ne!(&raw[..], &b"hello"[..]);
        assert!(
            !raw.windows(5).any(|w| w == b"hello"),
            "plaintext leaked: {raw:02x?}"
        );
    }
    // Independent read: heed only, no `Storage` code involved.
    let on_disk = with_lmdb_raw(&path, b"k1", RawOp::Read, |v| v).unwrap();
    assert_eq!(on_disk, raw);
    drop(dir);
}

/// T11 — two puts of the same plaintext use different nonces (and therefore
/// produce different ciphertexts).
#[test]
fn t11_nonce_is_unique_per_put() {
    let (_dir, path) = temp_path("t11");
    let s = Storage::open(&path, KEY_A).unwrap();
    s.put(b"k1", b"same plaintext").unwrap();
    let first = s.get_raw(b"k1").unwrap().unwrap();
    s.put(b"k1", b"same plaintext").unwrap();
    let second = s.get_raw(b"k1").unwrap().unwrap();

    assert_eq!(first.len(), second.len());
    assert_ne!(&first[..NONCE_LEN], &second[..NONCE_LEN], "nonce reused");
    assert_ne!(&first[NONCE_LEN..], &second[NONCE_LEN..]);
    assert_eq!(
        as_slice(s.get(b"k1").unwrap().as_ref()),
        Some(&b"same plaintext"[..])
    );
}

// ---------------------------------------------------------------------------
// T7, T8, T10, T14: wrong key / tampering / truncation
// ---------------------------------------------------------------------------

/// T7 — a value written under key A cannot be read under key B.
#[test]
fn t07_wrong_key_fails_to_decrypt() {
    let (_dir, path) = temp_path("t07");
    {
        let a = Storage::open(&path, KEY_A).unwrap();
        a.put(b"k1", b"hello").unwrap();
    }
    let b = Storage::open(&path, KEY_B).unwrap();
    assert_eq!(b.get(b"k1").unwrap_err(), StorageError::DecryptionFailed);
    // Writing with B and reading with B works; the old value is replaced.
    b.put(b"k1", b"from b").unwrap();
    assert_eq!(
        as_slice(b.get(b"k1").unwrap().as_ref()),
        Some(&b"from b"[..])
    );
}

/// T8 — flipping any single byte of the stored record breaks decryption.
#[test]
fn t08_tampered_ciphertext_fails_to_decrypt() {
    let (_dir, path) = temp_path("t08");
    {
        let s = Storage::open(&path, KEY_A).unwrap();
        s.put(b"k1", b"hello").unwrap();
    }
    let original = storage::read_raw(&path, b"k1").unwrap().unwrap();
    for i in 0..original.len() {
        let mut tampered = original.clone();
        tampered[i] ^= 0x01;
        with_lmdb_raw(&path, b"k1", RawOp::Write(tampered), |_| ());
        let s = Storage::open(&path, KEY_A).unwrap();
        assert_eq!(
            s.get(b"k1").unwrap_err(),
            StorageError::DecryptionFailed,
            "byte {i}"
        );
        drop(s);
    }
}

/// T10 — a stored value shorter than 40 bytes is reported as
/// `InvalidCiphertext`, not as a panic or a decryption failure.
#[test]
fn t10_truncated_ciphertext_is_invalid() {
    let (_dir, path) = temp_path("t10");
    {
        let s = Storage::open(&path, KEY_A).unwrap();
        s.put(b"k1", b"hello").unwrap();
    }
    let original = storage::read_raw(&path, b"k1").unwrap().unwrap();
    for len in [0usize, 1, 23, 24, 39] {
        let truncated = original[..len].to_vec();
        with_lmdb_raw(&path, b"k1", RawOp::Write(truncated), |_| ());
        let s = Storage::open(&path, KEY_A).unwrap();
        assert_eq!(
            s.get(b"k1").unwrap_err(),
            StorageError::InvalidCiphertext,
            "len {len}"
        );
        drop(s);
    }
}

// ---------------------------------------------------------------------------
// T9, T13, T15: key validation, persistence, large values
// ---------------------------------------------------------------------------

/// T9 — master key shorter than 32 bytes is rejected before anything is
/// created on disk.
#[test]
fn t09_invalid_master_key_is_rejected() {
    let (_dir, path) = temp_path("t09");
    assert_eq!(
        Storage::open(&path, b"too-short").unwrap_err(),
        StorageError::InvalidMasterKey
    );
    assert!(
        !path.exists(),
        "invalid key must not create the environment"
    );
    let s = Storage::open(&path, &[0u8; 32]).unwrap();
    assert_eq!(s.get(b"x").unwrap(), None);
}

/// T13 — data survives closing and reopening with the same key.
#[test]
fn t13_persistence_across_reopen() {
    let (_dir, path) = temp_path("t13");
    {
        let s = Storage::open(&path, KEY_A).unwrap();
        s.put(b"k1", b"persisted").unwrap();
        s.put(b"k2", b"also persisted").unwrap();
    }
    let s = Storage::open(&path, KEY_A).unwrap();
    assert_eq!(
        as_slice(s.get(b"k1").unwrap().as_ref()),
        Some(&b"persisted"[..])
    );
    assert_eq!(
        as_slice(s.get(b"k2").unwrap().as_ref()),
        Some(&b"also persisted"[..])
    );
}

/// T14 — reopening with a different master key makes every read fail.
#[test]
fn t14_reopen_with_wrong_key_fails() {
    let (_dir, path) = temp_path("t14");
    {
        let s = Storage::open(&path, KEY_A).unwrap();
        s.put(b"k1", b"secret").unwrap();
    }
    let s = Storage::open(&path, KEY_B).unwrap();
    assert_eq!(s.get(b"k1").unwrap_err(), StorageError::DecryptionFailed);
}

/// T15 — a 1 MiB value roundtrips.
#[test]
fn t15_large_value_roundtrips() {
    let (_dir, path) = temp_path("t15");
    let s = Storage::open(&path, KEY_A).unwrap();
    let big: Vec<u8> = (0..1usize << 20)
        .map(|i| u8::try_from((i.wrapping_mul(2_654_435_761) >> 13) % 256).unwrap())
        .collect();
    s.put(b"big", &big).unwrap();
    assert_eq!(
        s.get_raw(b"big").unwrap().unwrap().len(),
        NONCE_LEN + big.len() + TAG_LEN
    );
    assert_eq!(as_slice(s.get(b"big").unwrap().as_ref()), Some(&big[..]));
    assert!(s.delete(b"big").unwrap());
}

// ---------------------------------------------------------------------------
// Raw helpers, map size, misc
// ---------------------------------------------------------------------------

#[test]
fn read_raw_without_master_key_matches_get_raw() {
    let (_dir, path) = temp_path("raw");
    let via_storage = {
        let s = Storage::open(&path, KEY_A).unwrap();
        s.put(b"k1", b"hello").unwrap();
        s.get_raw(b"k1").unwrap().unwrap()
    };
    // `Storage` must be closed first: heed allows one open environment per path.
    let via_helper = storage::read_raw(&path, b"k1").unwrap().unwrap();
    assert_eq!(via_storage, via_helper);
    assert_eq!(storage::read_raw(&path, b"nope").unwrap(), None);
}

#[test]
fn read_raw_on_missing_directory_is_an_error_and_creates_nothing() {
    let (dir, path) = temp_path("absent");
    assert!(matches!(
        storage::read_raw(&path, b"k1"),
        Err(StorageError::Lmdb(_))
    ));
    assert!(!path.exists());
    drop(dir);
}

#[test]
fn custom_map_size_is_honoured() {
    let (_dir, path) = temp_path("mapsize");
    let s = Storage::open_with_map_size(&path, KEY_A, 4 * 1024 * 1024).unwrap();
    assert_eq!(format!("{s:?}").matches("4194304").count(), 1);
    let v = vec![1u8; 2 * 1024 * 1024];
    s.put(b"v", &v).unwrap();
    assert_eq!(as_slice(s.get(b"v").unwrap().as_ref()), Some(&v[..]));
}

#[test]
fn error_type_is_send_sync_static() {
    fn assert_send_sync_static<T: Send + Sync + 'static>() {}
    assert_send_sync_static::<StorageError>();
}

#[test]
fn default_map_size_is_100_mib() {
    assert_eq!(storage::DEFAULT_MAP_SIZE, 100 * 1024 * 1024);
}

#[test]
fn error_display_messages_are_the_specified_ones() {
    assert_eq!(StorageError::Lmdb("x".into()).to_string(), "LMDB error: x");
    assert_eq!(
        StorageError::EncryptionFailed.to_string(),
        "encryption failed"
    );
    assert_eq!(
        StorageError::DecryptionFailed.to_string(),
        "decryption failed"
    );
    assert_eq!(
        StorageError::InvalidMasterKey.to_string(),
        "invalid master key length"
    );
    assert_eq!(
        StorageError::InvalidCiphertext.to_string(),
        "invalid ciphertext format"
    );
    assert_eq!(
        StorageError::KeyDerivationFailed.to_string(),
        "key derivation failed"
    );
}
