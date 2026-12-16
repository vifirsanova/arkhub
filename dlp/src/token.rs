use std::time::{SystemTime, UNIX_EPOCH};

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use hkdf::Hkdf;
use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::DlpError;

const VERSION: u8 = 1;
const DOMAIN: &[u8] = b"m1sa:dlp:token";
const PAYLOAD_LEN: usize = 1 + 8 + 8 + 32;
const TOKEN_LEN: usize = PAYLOAD_LEN + 32;

/// An issuer and validator for authenticated, file-bound TTL tokens.
///
/// The token authenticates metadata; it does not encrypt a file or a link.
/// HMAC-SHA256 supplies integrity, while HKDF-SHA256 with the `m1sa:dlp:token`
/// info string separates this key from other uses of the caller's secret.
pub struct TtlToken {
    secret: Zeroizing<[u8; 32]>,
}

impl TtlToken {
    /// Copies a 32-byte secret into zeroizing storage.
    ///
    /// The caller retains responsibility for entropy, storage, logging, and
    /// zeroization of the original input buffer.
    pub fn new(secret: &[u8]) -> Result<Self, DlpError> {
        let secret: [u8; 32] = secret
            .try_into()
            .map_err(|_| DlpError::InvalidTokenSecret)?;
        Ok(Self {
            secret: Zeroizing::new(secret),
        })
    }

    /// Issues a URL-safe, unpadded base64 token bound to `file_hash`.
    pub fn issue(
        &self,
        file_hash: &[u8; 32],
        ttl_seconds: u64,
        now: SystemTime,
    ) -> Result<String, DlpError> {
        let issued_at = unix_seconds(now)?;
        let expires_at = issued_at
            .checked_add(ttl_seconds)
            .ok_or(DlpError::TokenTimestampOverflow)?;

        let mut bytes = Vec::with_capacity(TOKEN_LEN);
        bytes.push(VERSION);
        bytes.extend_from_slice(&issued_at.to_be_bytes());
        bytes.extend_from_slice(&expires_at.to_be_bytes());
        bytes.extend_from_slice(file_hash);

        let key = self.derive_key()?;
        let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(&key[..])
            .map_err(|_| DlpError::TokenKeyDerivationFailed)?;
        mac.update(&bytes);
        bytes.extend_from_slice(&mac.finalize().into_bytes());

        Ok(URL_SAFE_NO_PAD.encode(bytes))
    }

    /// Validates decoding, version, expiration, file binding, and MAC, in that
    /// order. Expiration is strict: `now` must be before `expires_at`.
    pub fn validate(
        &self,
        token: &str,
        file_hash: &[u8; 32],
        now: SystemTime,
    ) -> Result<(), DlpError> {
        let bytes = URL_SAFE_NO_PAD
            .decode(token)
            .map_err(|_| DlpError::TokenMalformed)?;
        if bytes.len() != TOKEN_LEN || bytes.first() != Some(&VERSION) {
            return Err(DlpError::TokenMalformed);
        }

        let expires_at_bytes: [u8; 8] = bytes[9..17]
            .try_into()
            .map_err(|_| DlpError::TokenMalformed)?;
        let expires_at = u64::from_be_bytes(expires_at_bytes);
        if unix_seconds(now)? >= expires_at {
            return Err(DlpError::TokenExpired);
        }

        if bytes.get(17..49) != Some(file_hash.as_slice()) {
            return Err(DlpError::TokenHashMismatch);
        }

        let key = self.derive_key()?;
        let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(&key[..])
            .map_err(|_| DlpError::TokenKeyDerivationFailed)?;
        mac.update(&bytes[..PAYLOAD_LEN]);
        mac.verify_slice(&bytes[PAYLOAD_LEN..])
            .map_err(|_| DlpError::TokenMacInvalid)
    }

    fn derive_key(&self) -> Result<Zeroizing<[u8; 32]>, DlpError> {
        let hkdf = Hkdf::<Sha256>::new(None, &self.secret[..]);
        let mut key = Zeroizing::new([0u8; 32]);
        hkdf.expand(DOMAIN, &mut key[..])
            .map_err(|_| DlpError::TokenKeyDerivationFailed)?;
        Ok(key)
    }
}

fn unix_seconds(now: SystemTime) -> Result<u64, DlpError> {
    now.duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .map_err(|_| DlpError::InvalidTimestamp)
}
