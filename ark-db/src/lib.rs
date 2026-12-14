//! # `storage` — encrypted local key-value layer for «Арк»
//!
//! A minimal, synchronous, local-only storage primitive: a single LMDB
//! database (via [`heed`], standard `mdb.master` build) whose **values** are
//! encrypted at the application layer with XChaCha20-Poly1305 (AEAD).
//!
//! ```no_run
//! use storage::{Storage, StorageError};
//!
//! # fn main() -> Result<(), StorageError> {
//! // The caller derives K_master (e.g. Argon2id) and passes it in; this crate
//! // never stores it. Keys (LMDB key names) are plaintext — only values are
//! // encrypted.
//! let db = Storage::open(std::path::Path::new("./ark-db"), &[0x42u8; 32])?;
//! db.put(b"k1", b"hello")?;
//! assert_eq!(&db.get(b"k1")?.unwrap()[..], b"hello");
//! assert!(db.delete(b"k1")?);
//! assert!(db.get(b"k1")?.is_none());
//! # Ok(())
//! # }
//! ```
//!
//! ## What this crate does
//!
//! * Derives a 32-byte AEAD key from a caller-supplied master key with
//!   HKDF-SHA256 (salt `m1sa:storage`, info `m1sa:storage:aead`) — see
//!   [`derive_key`], also public so callers can compute a key fingerprint.
//! * Stores every value as `nonce (24) || ciphertext (len) || tag (16)` with a
//!   fresh random nonce per [`Storage::put`] taken from the OS CSPRNG.
//! * Returns plaintext only inside [`zeroize::Zeroizing`] buffers.
//!
//! ## What this crate deliberately does **not** do
//!
//! Schemas, message formats, TTL, DLP, audit logs, key storage, password
//! prompts, Argon2id (the caller derives `K_master` and passes it in),
//! namespaces, async, networking, UI, backup/restore, migrations, compaction.
//!
//! ## Security boundary — read before use
//!
//! * **Key names (LMDB keys) are stored in plaintext.** Only values are
//!   encrypted. If a key name is sensitive, hash or encrypt it *before*
//!   passing it to [`Storage`].
//! * The master key and the derived key live in process memory for the
//!   lifetime of the [`Storage`] value. The derived key is zeroized on drop;
//!   there is no protection against swap/core dumps — that is the caller's
//!   responsibility (`mlock`, `MADV_DONTDUMP`, …).
//! * A wrong master key or a tampered record both surface as
//!   [`StorageError::DecryptionFailed`]; this layer does not tell them apart.
//!
//! See `AUDIT.md` in the crate root for the threat model tables.

// `heed::EnvOpenOptions::open` is `unsafe` (memory-mapped file). The single
// call site in `storage::open_env` carries a `SAFETY` argument; anything else
// that needs `unsafe` fails the build.
#![deny(unsafe_code)]

mod crypto;
mod storage;

pub use crypto::{HKDF_INFO, HKDF_SALT, KEY_LEN, MIN_RECORD_LEN, NONCE_LEN, TAG_LEN, derive_key};
pub use storage::{DEFAULT_MAP_SIZE, Storage, read_raw};

/// Errors returned by [`Storage`].
///
/// Variants are intentionally coarse: callers decide how to log them. In
/// particular, [`StorageError::DecryptionFailed`] covers both "wrong master
/// key" and "record tampered with" — this layer cannot and must not
/// distinguish the two.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum StorageError {
    /// LMDB rejected the operation (I/O, map full, bad key size, …) or the
    /// environment could not be opened. Also used for inputs that violate
    /// LMDB's constraints (empty key, key longer than 511 bytes).
    #[error("LMDB error: {0}")]
    Lmdb(String),
    /// Encryption could not be performed, including a failure of the OS
    /// random source (there is deliberately no fallback RNG).
    #[error("encryption failed")]
    EncryptionFailed,
    /// The AEAD tag did not verify: wrong master key or modified ciphertext.
    #[error("decryption failed")]
    DecryptionFailed,
    /// The master key passed to [`Storage::open`] is shorter than [`KEY_LEN`] bytes.
    #[error("invalid master key length")]
    InvalidMasterKey,
    /// A stored value is shorter than `nonce + tag` ([`MIN_RECORD_LEN`] bytes)
    /// and therefore cannot be a record produced by this crate.
    #[error("invalid ciphertext format")]
    InvalidCiphertext,
    /// HKDF could not produce a key (unreachable with the fixed parameters;
    /// kept so every failure path is an explicit error, never a panic).
    #[error("key derivation failed")]
    KeyDerivationFailed,
}

impl From<heed::Error> for StorageError {
    fn from(err: heed::Error) -> Self {
        StorageError::Lmdb(err.to_string())
    }
}
