//! Cryptographic layer: key derivation and the on-disk record format.
//!
//! Pure functions over byte slices — no I/O, no LMDB, no global state.
//!
//! # Record format
//!
//! ```text
//! | nonce (24) | ciphertext (= plaintext length) | tag (16) |
//! ```
//!
//! The nonce is generated fresh for every record from the OS CSPRNG; the
//! ciphertext and the 16-byte Poly1305 tag are produced by XChaCha20-Poly1305
//! with no associated data. Minimum record length is [`MIN_RECORD_LEN`] (40).

use chacha20poly1305::aead::{AeadInOut, inout::InOutBuf};
use chacha20poly1305::{Key, KeyInit, Tag, XChaCha20Poly1305, XNonce};
use hkdf::Hkdf;
use rand_core::{TryCryptoRng, TryRng};
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::StorageError;

/// AEAD key length (bytes).
pub const KEY_LEN: usize = 32;
/// `XChaCha20` nonce length (bytes).
pub const NONCE_LEN: usize = 24;
/// `Poly1305` tag length (bytes).
pub const TAG_LEN: usize = 16;
/// `NONCE_LEN + TAG_LEN`: the size of a record with an empty plaintext.
pub const MIN_RECORD_LEN: usize = NONCE_LEN + TAG_LEN;

/// HKDF salt — domain separation for the storage layer.
pub const HKDF_SALT: &[u8] = b"m1sa:storage";
/// HKDF info — identifies the purpose of the derived key.
pub const HKDF_INFO: &[u8] = b"m1sa:storage:aead";

/// Derive the AEAD key from the caller-supplied master key.
///
/// `HKDF-SHA256(ikm = master_key, salt = HKDF_SALT, info = HKDF_INFO, len = 32)`
///
/// Returns [`StorageError::InvalidMasterKey`] if `master_key` is shorter than
/// [`KEY_LEN`] bytes. Longer keys are accepted; HKDF accepts any IKM length.
/// The master key itself is never stored.
///
/// # Errors
///
/// [`StorageError::InvalidMasterKey`] for a short master key;
/// [`StorageError::KeyDerivationFailed`] if HKDF cannot produce 32 bytes
/// (unreachable with the fixed parameters).
pub fn derive_key(master_key: &[u8]) -> Result<Zeroizing<[u8; KEY_LEN]>, StorageError> {
    if master_key.len() < KEY_LEN {
        return Err(StorageError::InvalidMasterKey);
    }
    let mut key = Zeroizing::new([0u8; KEY_LEN]);
    hkdf_sha256(master_key, HKDF_SALT, HKDF_INFO, &mut key[..])
        .map_err(|_| StorageError::KeyDerivationFailed)?;
    Ok(key)
}

/// HKDF-SHA256 (extract-then-expand) into `out`.
fn hkdf_sha256(
    ikm: &[u8],
    salt: &[u8],
    info: &[u8],
    out: &mut [u8],
) -> Result<(), hkdf::InvalidLength> {
    Hkdf::<Sha256>::new(Some(salt), ikm).expand(info, out)
}

/// Encrypt `plaintext` under `key` with a fresh random nonce from `rng`.
///
/// The RNG must be a cryptographically secure source ([`TryCryptoRng`]). If it
/// fails, [`StorageError::EncryptionFailed`] is returned and **nothing is
/// encrypted** — there is no fallback RNG and the all-zero nonce is never used.
pub fn encrypt<R>(
    key: &[u8; KEY_LEN],
    plaintext: &[u8],
    rng: &mut R,
) -> Result<Zeroizing<Vec<u8>>, StorageError>
where
    R: TryRng + TryCryptoRng + ?Sized,
{
    let mut nonce = [0u8; NONCE_LEN];
    rng.try_fill_bytes(&mut nonce)
        .map_err(|_| StorageError::EncryptionFailed)?;
    seal(key, &nonce, plaintext)
}

/// Encrypt `plaintext` under `key` with an explicit `nonce` and lay the record
/// out as `nonce || ciphertext || tag`.
///
/// Split from [`encrypt`] so the format can be tested against fixed vectors.
/// Callers must never reuse a nonce with the same key — [`encrypt`] exists so
/// they don't have to think about it.
fn seal(
    key: &[u8; KEY_LEN],
    nonce: &[u8; NONCE_LEN],
    plaintext: &[u8],
) -> Result<Zeroizing<Vec<u8>>, StorageError> {
    let total = NONCE_LEN
        .checked_add(plaintext.len())
        .and_then(|n| n.checked_add(TAG_LEN))
        .ok_or(StorageError::EncryptionFailed)?;

    // One allocation, zeroized on drop: nonce | plaintext (becomes ciphertext) | tag.
    let mut record = Zeroizing::new(vec![0u8; total]);
    record[..NONCE_LEN].copy_from_slice(nonce);
    record[NONCE_LEN..NONCE_LEN + plaintext.len()].copy_from_slice(plaintext);

    let cipher = XChaCha20Poly1305::new(&Key::from(*key));
    let body = &mut record[NONCE_LEN..NONCE_LEN + plaintext.len()];
    let tag = cipher
        .encrypt_inout_detached(&XNonce::from(*nonce), b"", InOutBuf::from(body))
        .map_err(|_| StorageError::EncryptionFailed)?;
    record[NONCE_LEN + plaintext.len()..].copy_from_slice(tag.as_slice());
    Ok(record)
}

/// Decrypt a record produced by [`seal`].
///
/// * record shorter than [`MIN_RECORD_LEN`] → [`StorageError::InvalidCiphertext`];
/// * tag mismatch → [`StorageError::DecryptionFailed`] (wrong key or tampering);
/// * plaintext is returned zeroized on drop, and the working buffer is zeroized
///   even when verification fails.
pub fn open(key: &[u8; KEY_LEN], record: &[u8]) -> Result<Zeroizing<Vec<u8>>, StorageError> {
    if record.len() < MIN_RECORD_LEN {
        return Err(StorageError::InvalidCiphertext);
    }
    let (nonce, body) = record.split_at(NONCE_LEN);
    let (ciphertext, tag) = body.split_at(body.len() - TAG_LEN);

    // Copy ciphertext into a zeroizing buffer; on success it becomes the
    // plaintext in place, on failure it is wiped on drop either way.
    let mut plaintext = Zeroizing::new(vec![0u8; ciphertext.len()]);
    plaintext.copy_from_slice(ciphertext);

    // Lengths are already verified by the `split_at` calls above; the
    // conversions are still handled as errors rather than `expect` so that no
    // input can ever reach a panic path.
    let nonce = XNonce::try_from(nonce).map_err(|_| StorageError::InvalidCiphertext)?;
    let tag = Tag::try_from(tag).map_err(|_| StorageError::InvalidCiphertext)?;

    let cipher = XChaCha20Poly1305::new(&Key::from(*key));
    cipher
        .decrypt_inout_detached(&nonce, b"", InOutBuf::from(&mut plaintext[..]), &tag)
        .map_err(|_| StorageError::DecryptionFailed)?;
    Ok(plaintext)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// Test RNG that always fails, standing in for a broken OS entropy source.
    pub(crate) struct FailingRng;
    impl TryRng for FailingRng {
        type Error = core::fmt::Error;
        fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
            Err(core::fmt::Error)
        }
        fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
            Err(core::fmt::Error)
        }
        fn try_fill_bytes(&mut self, _dest: &mut [u8]) -> Result<(), Self::Error> {
            Err(core::fmt::Error)
        }
    }
    impl TryCryptoRng for FailingRng {}

    /// Deterministic "RNG" for tests that need a predictable nonce. NOT a CSPRNG;
    /// never compiled outside `cfg(test)`.
    struct FixedRng(u8);
    impl TryRng for FixedRng {
        type Error = core::convert::Infallible;
        fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
            Ok(u32::from_ne_bytes([self.0; 4]))
        }
        fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
            Ok(u64::from_ne_bytes([self.0; 8]))
        }
        fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), Self::Error> {
            dest.fill(self.0);
            Ok(())
        }
    }
    impl TryCryptoRng for FixedRng {}

    fn unhex(s: &str) -> Vec<u8> {
        let s: String = s.chars().filter(|c| !c.is_whitespace()).collect();
        assert!(s.len().is_multiple_of(2), "odd hex length");
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("valid hex"))
            .collect()
    }

    fn key(v: u8) -> [u8; KEY_LEN] {
        [v; KEY_LEN]
    }

    // --- Key derivation -----------------------------------------------------

    #[test]
    fn hkdf_matches_rfc5869_test_case_1() {
        // RFC 5869 A.1 (SHA-256): 13-byte salt, 10-byte info, L = 42.
        let mut okm = [0u8; 42];
        hkdf_sha256(
            &[0x0b; 22],
            &(0x00u8..=0x0c).collect::<Vec<u8>>(),
            &(0xf0u8..=0xf9).collect::<Vec<u8>>(),
            &mut okm,
        )
        .unwrap();
        assert_eq!(
            okm.to_vec(),
            unhex(
                "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"
            )
        );
    }

    #[test]
    fn derive_key_matches_independent_implementation() {
        // Computed with Python `cryptography` HKDF(SHA256) and cross-checked
        // with a hand-rolled HMAC-based HKDF: salt=b"m1sa:storage", info=b"m1sa:storage:aead", L=32.
        assert_eq!(
            derive_key(&(0..32).collect::<Vec<u8>>()).unwrap().to_vec(),
            unhex("bb62a5a867d78e31cc907b3d111cd5f7c8c859a8052e1558b8b3c08f4e09625e")
        );
        assert_eq!(
            derive_key(&(0..64).collect::<Vec<u8>>()).unwrap().to_vec(),
            unhex("d98fde9f4894e768f65118464392c0b4ed8166549f91f15b58953f24e88ef963")
        );
    }

    #[test]
    fn derive_key_is_deterministic_and_key_dependent() {
        let a1 = derive_key(&key(1)).unwrap();
        let a2 = derive_key(&key(1)).unwrap();
        let b = derive_key(&key(2)).unwrap();
        assert_eq!(*a1, *a2);
        assert_ne!(*a1, *b);
        assert_ne!(&a1[..], &key(1)[..]); // not a pass-through of the master key
    }

    /// T9 — invalid master key (shorter than 32 bytes) → `InvalidMasterKey`.
    #[test]
    fn t09_short_master_key_is_rejected() {
        for len in 0..KEY_LEN {
            assert_eq!(
                derive_key(&vec![7u8; len]).unwrap_err(),
                StorageError::InvalidMasterKey
            );
        }
        assert!(derive_key(&[7u8; KEY_LEN]).is_ok());
        assert!(derive_key(&[7u8; 64]).is_ok());
    }

    // --- Record format ------------------------------------------------------

    /// T6 — ciphertext differs from plaintext and has the documented layout.
    #[test]
    fn t06_record_layout_and_no_plaintext() {
        let pt = b"hello";
        let rec = seal(&key(9), &[3u8; NONCE_LEN], pt).unwrap();
        assert_eq!(rec.len(), NONCE_LEN + pt.len() + TAG_LEN);
        assert_eq!(&rec[..NONCE_LEN], &[3u8; NONCE_LEN]);
        assert_ne!(&rec[NONCE_LEN..NONCE_LEN + pt.len()], &pt[..]);
        // The plaintext must not appear anywhere in the record.
        assert!(!rec.windows(pt.len()).any(|w| w == &pt[..]));
    }

    /// T10 — truncated records (< 40 bytes) → `InvalidCiphertext`, never a panic.
    #[test]
    fn t10_truncated_record_is_rejected() {
        for len in 0..MIN_RECORD_LEN {
            assert_eq!(
                open(&key(1), &vec![0u8; len]).unwrap_err(),
                StorageError::InvalidCiphertext
            );
        }
        // Exactly 40 bytes is a well-formed empty record (verified below).
        assert!(open(&key(1), &[0u8; MIN_RECORD_LEN]).is_err());
    }

    #[test]
    fn empty_plaintext_roundtrip() {
        let rec = seal(&key(4), &[5u8; NONCE_LEN], b"").unwrap();
        assert_eq!(rec.len(), MIN_RECORD_LEN);
        assert_eq!(&open(&key(4), &rec).unwrap()[..], b"");
    }

    #[test]
    fn roundtrip_large_plaintext() {
        let pt: Vec<u8> = (0..1usize << 20)
            .map(|i| u8::try_from(i % 251).unwrap())
            .collect();
        let rec = seal(&key(3), &[1u8; NONCE_LEN], &pt).unwrap();
        assert_eq!(rec.len(), NONCE_LEN + pt.len() + TAG_LEN);
        assert_eq!(&open(&key(3), &rec).unwrap()[..], &pt[..]);
    }

    /// T11 — same plaintext, two encryptions → different nonces and ciphertexts.
    #[test]
    fn t11_nonce_is_unique_per_record() {
        let k = key(6);
        let a = encrypt(&k, b"same", &mut FixedRng(1)).unwrap();
        let b = encrypt(&k, b"same", &mut FixedRng(2)).unwrap();
        assert_ne!(&a[..NONCE_LEN], &b[..NONCE_LEN]);
        assert_ne!(&a[NONCE_LEN..], &b[NONCE_LEN..]);
        // Both still decrypt to the same plaintext.
        assert_eq!(&open(&k, &a).unwrap()[..], b"same");
        assert_eq!(&open(&k, &b).unwrap()[..], b"same");
    }

    #[test]
    fn wrong_key_fails_to_decrypt() {
        let rec = seal(&key(1), &[2u8; NONCE_LEN], b"secret").unwrap();
        assert_eq!(
            open(&key(2), &rec).unwrap_err(),
            StorageError::DecryptionFailed
        );
    }

    #[test]
    fn any_bit_flip_in_body_fails_to_decrypt() {
        let rec = seal(&key(1), &[2u8; NONCE_LEN], b"secret").unwrap();
        for i in NONCE_LEN..rec.len() {
            let mut tampered = rec.to_vec();
            tampered[i] ^= 0x01;
            assert_eq!(
                open(&key(1), &tampered).unwrap_err(),
                StorageError::DecryptionFailed,
                "byte {i}"
            );
        }
    }

    #[test]
    fn nonce_tamper_fails_to_decrypt() {
        let rec = seal(&key(1), &[2u8; NONCE_LEN], b"secret").unwrap();
        let mut tampered = rec.to_vec();
        tampered[0] ^= 0x80;
        assert_eq!(
            open(&key(1), &tampered).unwrap_err(),
            StorageError::DecryptionFailed
        );
    }

    #[test]
    fn trailing_garbage_fails_to_decrypt() {
        let rec = seal(&key(1), &[2u8; NONCE_LEN], b"secret").unwrap();
        let mut extended = rec.to_vec();
        extended.push(0);
        assert_eq!(
            open(&key(1), &extended).unwrap_err(),
            StorageError::DecryptionFailed
        );
    }

    /// RNG failure must surface as `EncryptionFailed` — no fallback RNG.
    #[test]
    fn rng_failure_is_an_error_not_a_weak_nonce() {
        assert_eq!(
            encrypt(&key(1), b"secret", &mut FailingRng).unwrap_err(),
            StorageError::EncryptionFailed
        );
    }

    /// Cross-implementation vector: HKDF + XChaCha20-Poly1305 produced by
    /// Python `cryptography` (HKDF) and `libsodium` 1.0.x via `PyNaCl` 1.6.2
    /// (`crypto_aead_xchacha20poly1305_ietf_encrypt`), no AAD.
    #[test]
    fn seal_and_open_match_libsodium_vectors() {
        // Vector A: master key 00..1f, nonce from libsodium tests/aead.c,
        // plaintext from draft-irtf-cfrg-xchacha A.4.
        let k = derive_key(&(0..32).collect::<Vec<u8>>()).unwrap();
        let nonce_a: [u8; NONCE_LEN] = unhex("69696e9555b62b73cd62bda875fc73d68219e0036b7a0b37")
            .try_into()
            .unwrap();
        let pt_a = unhex("be075fc53c81f2d5cf141316ebeb0c7b5228c52a4c62cbd44b6684b4b0b7be6b");
        let raw_a = unhex(
            "69696e9555b62b73cd62bda875fc73d68219e0036b7a0b37\
             1e7a7139457149ef829b40bcf34300bd9e4497242f05f69d22c8d5f62ac4346e\
             06ace6785e724252e73a96fb20398330",
        );
        assert_eq!(&seal(&k, &nonce_a, &pt_a).unwrap()[..], &raw_a[..]);
        assert_eq!(&open(&k, &raw_a).unwrap()[..], &pt_a[..]);

        // Vector B: 64-byte master key, all-zero nonce, UTF-8 plaintext.
        let k2 = derive_key(&(0..64).collect::<Vec<u8>>()).unwrap();
        let pt_b = "Привет, «Арк»!".as_bytes();
        let raw_b = unhex(
            "000000000000000000000000000000000000000000000000\
             b60b195c70a6750ced6ecc5ff854b38f33c91034a15f60269e345a5422c819f3\
             10c599539ea688b3f4",
        );
        assert_eq!(&seal(&k2, &[0u8; NONCE_LEN], pt_b).unwrap()[..], &raw_b[..]);
        assert_eq!(&open(&k2, &raw_b).unwrap()[..], pt_b);
    }
}
