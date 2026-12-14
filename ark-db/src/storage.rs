//! LMDB layer: environment lifecycle and the put/get/delete operations.
//!
//! One environment, one unnamed (default) `Database<Bytes, Bytes>`. Keys are
//! stored **as given** (plaintext); values are always the encrypted record
//! produced by [`crate::crypto`]. Every operation runs in its own transaction:
//! `RwTxn` + `commit()` for writers, `RoTxn` for readers.

use std::{fs, path::Path};

use getrandom::SysRng;
use heed::types::Bytes;
use heed::{CommitOrAbort, Database, Env, EnvOpenOptions};
use rand_core::{TryCryptoRng, TryRng};
use zeroize::Zeroizing;

use crate::StorageError;
use crate::crypto;

/// Default LMDB memory-map size: 100 MiB. The map is a hard upper bound on the
/// total size of the environment (keys + encrypted values + LMDB overhead);
/// when it is exhausted writes fail with [`StorageError::Lmdb`] and nothing is
/// lost. Use [`Storage::open_with_map_size`] to raise it.
pub const DEFAULT_MAP_SIZE: usize = 100 * 1024 * 1024;

type DefaultDb = Database<'static, Bytes, Bytes>;

/// Encrypted key-value store over an LMDB environment.
///
/// Deliberately not `Clone` (the derived key lives in the value): share one
/// `Storage` by reference. It is `Send + Sync`; LMDB serialises writers
/// internally and allows any number of concurrent readers.
pub struct Storage {
    env: Env,
    db: DefaultDb,
    key: Zeroizing<[u8; crypto::KEY_LEN]>,
}

impl std::fmt::Debug for Storage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Never print key material.
        f.debug_struct("Storage")
            .field("path", &self.env.path())
            .field("map_size", &self.env.info().map_size)
            .finish_non_exhaustive()
    }
}

impl Storage {
    /// Open (or create) the environment at `path` with [`DEFAULT_MAP_SIZE`].
    ///
    /// `master_key` must be at least [`crypto::KEY_LEN`] (32) bytes; the AEAD
    /// key is derived from it with HKDF-SHA256 and the master key itself is
    /// neither stored nor kept. The key is validated **before** anything is
    /// created on disk.
    ///
    /// heed allows one open environment per path per process: open a path once
    /// and share the returned `Storage` (`Send + Sync`) rather than opening it
    /// again — a second open fails with `Lmdb("environment already open…")`.
    ///
    /// # Errors
    ///
    /// [`StorageError::InvalidMasterKey`] if `master_key` is shorter than 32
    /// bytes; [`StorageError::Lmdb`] if the directory cannot be created or the
    /// environment cannot be opened.
    pub fn open(path: &Path, master_key: &[u8]) -> Result<Self, StorageError> {
        Self::open_with_map_size(path, master_key, DEFAULT_MAP_SIZE)
    }

    /// Like [`Storage::open`] with an explicit LMDB map size in bytes.
    ///
    /// # Errors
    ///
    /// As [`Storage::open`], plus [`StorageError::Lmdb`] for a zero `map_size`.
    pub fn open_with_map_size(
        path: &Path,
        master_key: &[u8],
        map_size: usize,
    ) -> Result<Self, StorageError> {
        let key = crypto::derive_key(master_key)?;
        let (env, db) = open_env(path, map_size)?;
        Ok(Self { env, db, key })
    }

    /// Store `plaintext` under `key`, replacing any previous value.
    ///
    /// A fresh 24-byte nonce is drawn from the OS CSPRNG for every call. If the
    /// random source fails, [`StorageError::EncryptionFailed`] is returned and
    /// nothing is written (no fallback RNG).
    ///
    /// # Errors
    ///
    /// [`StorageError::EncryptionFailed`] on RNG/AEAD failure;
    /// [`StorageError::Lmdb`] for an empty or oversized key, an oversized
    /// value, an exhausted map, or an I/O error. The write is atomic: either
    /// the whole record is committed or nothing changes.
    pub fn put(&self, key: &[u8], plaintext: &[u8]) -> Result<(), StorageError> {
        self.put_with(key, plaintext, &mut SysRng)
    }

    /// Read and decrypt the value under `key`.
    ///
    /// `Ok(None)` if the key does not exist. A wrong master key and a tampered
    /// record are both reported as [`StorageError::DecryptionFailed`].
    ///
    /// # Errors
    ///
    /// [`StorageError::DecryptionFailed`], [`StorageError::InvalidCiphertext`]
    /// for a stored value shorter than 40 bytes, [`StorageError::Lmdb`] for an
    /// invalid key or an I/O error.
    pub fn get(&self, key: &[u8]) -> Result<Option<Zeroizing<Vec<u8>>>, StorageError> {
        self.check_key(key)?;
        let rtxn = self.env.read_txn()?;
        match self.db.get(&rtxn, key)? {
            None => Ok(None),
            Some(raw) => crypto::open(&self.key, raw).map(Some),
        }
    }

    /// Delete `key`. Returns `true` if a value was removed, `false` if the key
    /// did not exist.
    ///
    /// # Errors
    ///
    /// [`StorageError::Lmdb`] for an invalid key or an I/O error.
    pub fn delete(&self, key: &[u8]) -> Result<bool, StorageError> {
        self.check_key(key)?;
        let mut wtxn = self.env.write_txn()?;
        let deleted = self.db.delete(&mut wtxn, key)?;
        wtxn.commit()?;
        Ok(deleted)
    }

    /// Read the record exactly as stored — `nonce || ciphertext || tag` —
    /// **without** decrypting. Diagnostic aid for integrity checks and tests;
    /// the bytes are useless without the master key.
    ///
    /// # Errors
    ///
    /// [`StorageError::Lmdb`] for an invalid key or an I/O error.
    pub fn get_raw(&self, key: &[u8]) -> Result<Option<Vec<u8>>, StorageError> {
        self.check_key(key)?;
        let rtxn = self.env.read_txn()?;
        Ok(self.db.get(&rtxn, key)?.map(<[u8]>::to_vec))
    }

    /// `put` with an injected nonce source, so the RNG-failure path is testable.
    fn put_with<R>(&self, key: &[u8], plaintext: &[u8], rng: &mut R) -> Result<(), StorageError>
    where
        R: TryRng + TryCryptoRng + ?Sized,
    {
        self.check_key(key)?;
        // Encrypt first: an RNG or AEAD failure must not open a write txn.
        let record = crypto::encrypt(&self.key, plaintext, rng)?;
        let mut wtxn = self.env.write_txn()?;
        // If `put` fails the txn is dropped here and aborted by heed.
        self.db.put(&mut wtxn, key, &record)?;
        wtxn.commit()?;
        Ok(())
    }

    /// LMDB constraints on keys: non-empty and at most `max_key_size` bytes
    /// (511 by default). Checked up front so callers get a clear error instead
    /// of LMDB's opaque `BadValSize`.
    fn check_key(&self, key: &[u8]) -> Result<(), StorageError> {
        if key.is_empty() {
            return Err(StorageError::Lmdb("key must not be empty".into()));
        }
        let max = self.env.max_key_size();
        if key.len() > max {
            return Err(StorageError::Lmdb(format!(
                "key length {} exceeds LMDB maximum of {max} bytes",
                key.len()
            )));
        }
        Ok(())
    }

    /// Write an arbitrary raw record, bypassing encryption. Test-only: used to
    /// plant tampered / truncated records for the negative tests.
    #[cfg(test)]
    pub(crate) fn put_raw(&self, key: &[u8], raw: &[u8]) -> Result<(), StorageError> {
        let mut wtxn = self.env.write_txn()?;
        self.db.put(&mut wtxn, key, raw)?;
        wtxn.commit()?;
        Ok(())
    }
}

/// Read a raw (still encrypted) record from an environment **without** a
/// master key. Used by `storage dump-raw` so the demo CLI never needs the key
/// for that subcommand. Returns `Ok(None)` if the key does not exist.
///
/// # Errors
///
/// [`StorageError::Lmdb`] if `path` is not an existing directory, the key is
/// invalid, or the environment cannot be opened. The path must not be open in
/// a live [`Storage`] at the same time (heed allows one environment per path).
pub fn read_raw(path: &Path, key: &[u8]) -> Result<Option<Vec<u8>>, StorageError> {
    if !path.is_dir() {
        return Err(StorageError::Lmdb(format!(
            "environment directory '{}' does not exist",
            path.display()
        )));
    }
    let (env, db) = open_env(path, DEFAULT_MAP_SIZE)?;
    if key.is_empty() || key.len() > env.max_key_size() {
        return Err(StorageError::Lmdb(format!(
            "key length {} is outside LMDB's limits (1..={})",
            key.len(),
            env.max_key_size()
        )));
    }
    let rtxn = env.read_txn()?;
    Ok(db.get(&rtxn, key)?.map(<[u8]>::to_vec))
}

/// Create `path` if needed, open the environment and make sure the default
/// database exists. Returns a handle whose lifetime is detached from `env`
/// (`Database<'static, _>`), which is what lets both live in [`Storage`].
#[allow(unsafe_code)]
fn open_env(path: &Path, map_size: usize) -> Result<(Env, DefaultDb), StorageError> {
    if map_size == 0 {
        return Err(StorageError::Lmdb(
            "map size must be greater than zero".into(),
        ));
    }
    fs::create_dir_all(path).map_err(|e| {
        StorageError::Lmdb(format!("cannot create directory '{}': {e}", path.display()))
    })?;
    // SAFETY: `EnvOpenOptions::open` is `unsafe` because LMDB is memory-mapped:
    // modifying the data file from outside the process (or through a broken
    // lock file, or on a remote filesystem) is undefined behaviour. This crate
    //  - uses only the default, safe environment flags (no NO_SYNC/NO_META_SYNC/NO_LOCK),
    //  - never keeps a transaction alive beyond a single `put`/`get`/`delete` call,
    //  - never writes to the data file except through LMDB itself.
    // The remaining responsibility — "the directory must be on a local
    // filesystem and must not be touched by other tools while open" — is the
    // caller's and is documented in AUDIT.md.
    let env = unsafe { EnvOpenOptions::new().map_size(map_size).open(path)? };

    let wtxn = env.write_txn()?;
    let db = env
        .create_databases_and_commit(wtxn, |opener, wtxn| {
            let db = opener.create_database::<Bytes, Bytes>(wtxn, None)?;
            Ok::<_, StorageError>(CommitOrAbort::<_, ()>::Commit(db))
        })?
        .commit()
        .ok_or_else(|| StorageError::Lmdb("database creation aborted".into()))?;
    Ok((env, db))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_env(tag: &str) -> (tempfile::TempDir, Storage) {
        let dir = tempfile::tempdir_in(std::env::temp_dir()).unwrap();
        let path = dir.path().join(tag);
        let storage = Storage::open(&path, &[0x42; 32]).unwrap();
        (dir, storage)
    }

    #[test]
    fn storage_is_send_and_sync() {
        fn assert_send_sync<T: Send + Sync>() {}
        assert_send_sync::<Storage>();
    }

    /// T8 — a flipped bit anywhere in the stored record makes `get` fail.
    #[test]
    fn t08_tampered_record_fails_to_decrypt() {
        let (_dir, s) = temp_env("t08");
        s.put(b"k1", b"hello").unwrap();
        let raw = s.get_raw(b"k1").unwrap().unwrap();
        for i in crypto::NONCE_LEN..raw.len() {
            let mut tampered = raw.clone();
            tampered[i] ^= 0x01;
            s.put_raw(b"k1", &tampered).unwrap();
            assert_eq!(
                s.get(b"k1").unwrap_err(),
                StorageError::DecryptionFailed,
                "byte {i}"
            );
        }
    }

    /// T10 — a stored value shorter than 40 bytes is not a valid record.
    #[test]
    fn t10_truncated_record_is_invalid_ciphertext() {
        let (_dir, s) = temp_env("t10");
        for len in [0, 1, 23, 24, 39] {
            s.put_raw(b"k1", &vec![0xab; len]).unwrap();
            assert_eq!(
                s.get(b"k1").unwrap_err(),
                StorageError::InvalidCiphertext,
                "len {len}"
            );
        }
        // A 40-byte record is well-formed (empty plaintext) and decrypts.
        s.put(b"k1", b"").unwrap();
        assert_eq!(
            s.get_raw(b"k1").unwrap().unwrap().len(),
            crypto::MIN_RECORD_LEN
        );
        assert_eq!(&s.get(b"k1").unwrap().unwrap()[..], b"");
    }

    /// RNG failure → `EncryptionFailed` and nothing written.
    #[test]
    fn rng_failure_writes_nothing() {
        let (_dir, s) = temp_env("rng");
        let err = s
            .put_with(b"k1", b"hello", &mut crate::crypto::tests::FailingRng)
            .unwrap_err();
        assert_eq!(err, StorageError::EncryptionFailed);
        assert_eq!(s.get(b"k1").unwrap(), None);
    }

    /// Keys that violate LMDB's constraints are rejected without a panic.
    #[test]
    fn invalid_keys_are_rejected() {
        let (_dir, s) = temp_env("keys");
        let too_long = vec![0u8; s.env.max_key_size() + 1];
        for bad in [&b""[..], &too_long[..]] {
            assert!(matches!(s.put(bad, b"v"), Err(StorageError::Lmdb(_))));
            assert!(matches!(s.get(bad), Err(StorageError::Lmdb(_))));
            assert!(matches!(s.delete(bad), Err(StorageError::Lmdb(_))));
        }
        let max = vec![0u8; s.env.max_key_size()];
        s.put(&max, b"edge").unwrap();
        assert!(s.delete(&max).unwrap());
    }

    #[test]
    fn map_size_exhaustion_is_an_error_not_a_panic() {
        let dir = tempfile::tempdir_in(std::env::temp_dir()).unwrap();
        let s = Storage::open_with_map_size(dir.path(), &[7; 32], 1024 * 1024).unwrap();
        let big = vec![0x5a; 2 * 1024 * 1024];
        assert!(matches!(s.put(b"big", &big), Err(StorageError::Lmdb(_))));
        assert_eq!(s.get(b"big").unwrap(), None);
        // The environment is still usable afterwards.
        s.put(b"small", b"ok").unwrap();
        assert_eq!(&s.get(b"small").unwrap().unwrap()[..], b"ok");
    }

    #[test]
    fn concurrent_readers_and_writers() {
        let (dir, s) = temp_env("threads");
        let s = std::sync::Arc::new(s);
        let handles: Vec<_> = (0..4)
            .map(|t| {
                let s = s.clone();
                std::thread::spawn(move || {
                    for i in 0..25u32 {
                        let k = format!("t{t}-{i}");
                        s.put(k.as_bytes(), k.as_bytes()).unwrap();
                        assert_eq!(&s.get(k.as_bytes()).unwrap().unwrap()[..], k.as_bytes());
                    }
                })
            })
            .collect();
        for h in handles {
            h.join().unwrap();
        }
        for t in 0..4 {
            for i in 0..25u32 {
                let k = format!("t{t}-{i}");
                assert_eq!(&s.get(k.as_bytes()).unwrap().unwrap()[..], k.as_bytes());
            }
        }
        drop(s);
        drop(dir);
    }

    #[test]
    fn debug_output_hides_key_material() {
        let (_dir, s) = temp_env("debug");
        let dbg = format!("{s:?}");
        assert!(dbg.contains("Storage"), "{dbg}");
        assert!(!dbg.contains("42424242"), "{dbg}");
    }
}
