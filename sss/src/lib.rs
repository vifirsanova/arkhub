//! Internal Shamir secret sharing over GF(256).
//!
//! Shares are unauthenticated: applications must authenticate the data, threshold,
//! and set identity externally. Do not use debug builds as a side-channel defense.
#![forbid(unsafe_code)]

use rand_core::{CryptoRng, Rng};
use shamir_share::{Config, ShamirShare};
use thiserror::Error;
use zeroize::Zeroizing;

/// Errors from splitting, validation, or reconstruction.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum SssError {
    #[error("secret length must be between 1 and 1024 bytes")]
    InvalidSecretLength,
    #[error("invalid threshold or share count")]
    InvalidParameters,
    #[error("insufficient shares")]
    InsufficientShares,
    #[error("expected exactly the threshold number of shares")]
    TooManyShares,
    #[error("duplicate share index")]
    DuplicateIndex,
    #[error("share index must be nonzero")]
    InvalidIndex,
    #[error("inconsistent share length")]
    InconsistentShareLength,
    #[error("inconsistent share threshold")]
    InconsistentThreshold,
    #[error("cryptographic backend failed")]
    Backend,
}

/// A secret share. No `Clone`; payload is zeroized on drop.
///
/// ```compile_fail
/// fn duplicate(s: &sss::Share) -> sss::Share { s.clone() }
/// ```
pub struct Share {
    index: u8,
    data: Zeroizing<Vec<u8>>,
    threshold: u8,
}

impl Share {
    /// Import a raw share and its trusted threshold. Takes ownership of the buffer.
    /// Metadata must be authenticated by the caller; this does not detect tampering.
    pub fn from_parts(index: u8, data: Vec<u8>, threshold: u8) -> Result<Self, SssError> {
        let data = Zeroizing::new(data);
        if index == 0 { return Err(SssError::InvalidIndex); }
        if threshold < 2 { return Err(SssError::InvalidParameters); }
        if !(1..=1024).contains(&data.len()) { return Err(SssError::InvalidSecretLength); }
        Ok(Self { index, data, threshold })
    }
    pub fn index(&self) -> u8 { self.index }
    pub fn data(&self) -> &[u8] { &self.data }
    pub fn threshold(&self) -> u8 { self.threshold }
}
impl std::fmt::Debug for Share {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Share {{ index: {}, data: [REDACTED; {} bytes], threshold: {} }}", self.index, self.data.len(), self.threshold)
    }
}

fn scheme(n: u8, k: u8) -> Result<ShamirShare, SssError> {
    ShamirShare::builder(n, k).with_config(Config::new().with_integrity_check(false)).build().map_err(|_| SssError::Backend)
}

/// Split using a caller-supplied cryptographic RNG. The caller must seed it securely.
pub fn split(secret: &[u8], k: u8, n: u8, rng: &mut (impl Rng + CryptoRng)) -> Result<Vec<Share>, SssError> {
    if !(1..=1024).contains(&secret.len()) { return Err(SssError::InvalidSecretLength); }
    if k < 2 || n < 2 || k > n { return Err(SssError::InvalidParameters); }
    let raw = scheme(n, k)?.split_with_rng(secret, rng).map_err(|_| SssError::Backend)?;
    raw.iter().map(|s| Share::from_parts(s.index(), s.data().to_vec(), k)).collect()
}

/// Check individual shares, matching threshold, lengths, and distinct indices.
/// Does not check share authenticity or whether the set has enough shares.
pub fn validate(shares: &[Share], expected_len: Option<usize>) -> Result<(), SssError> {
    if shares.is_empty() { return Err(SssError::InsufficientShares); }
    let first = &shares[0];
    let mut seen = [false; 256];
    for s in shares {
        if s.index == 0 { return Err(SssError::InvalidIndex); }
        if seen[s.index as usize] { return Err(SssError::DuplicateIndex); }
        seen[s.index as usize] = true;
        if s.threshold < 2 { return Err(SssError::InvalidParameters); }
        if s.threshold != first.threshold { return Err(SssError::InconsistentThreshold); }
        if s.data.len() != first.data.len() || expected_len.is_some_and(|len| s.data.len() != len) { return Err(SssError::InconsistentShareLength); }
        if !(1..=1024).contains(&s.data.len()) { return Err(SssError::InvalidSecretLength); }
    }
    Ok(())
}

/// Reconstruct from exactly k shares. Returned bytes are zeroized on drop.
pub fn reconstruct(shares: &[Share]) -> Result<Zeroizing<Vec<u8>>, SssError> {
    validate(shares, None)?;
    let k = shares[0].threshold;
    if shares.len() < k as usize { return Err(SssError::InsufficientShares); }
    if shares.len() > k as usize { return Err(SssError::TooManyShares); }
    // n=255 is safe because the original n is immaterial to interpolation.
    // Upstream Share zeroizes its owned copy on drop (feature explicitly enabled).
    let raw: Result<Vec<_>, _> = shares.iter().map(|s| shamir_share::Share::new(s.index, s.data.to_vec(), k, 255, false, false).map_err(|_| SssError::Backend)).collect();
    scheme(255, k)?.reconstruct_with_scheme(&raw?).map_err(|_| SssError::Backend)
}

#[cfg(test)]
mod tests {
    use super::*;
    use zeroize::Zeroize;
    fn raw(index:u8, data:&[u8], threshold:u8) -> Share { Share {index, data:Zeroizing::new(data.to_vec()), threshold} }
    #[test] fn malformed() {
        assert_eq!(validate(&[raw(0,b"x",2)],None),Err(SssError::InvalidIndex));
        assert_eq!(validate(&[raw(1,b"x",1)],None),Err(SssError::InvalidParameters));
        assert_eq!(validate(&[raw(1,b"",2)],None),Err(SssError::InvalidSecretLength));
    }
    #[test] fn zeroize_payload() {
        let mut shares = split(b"hidden", 2, 2, &mut rand::rng()).unwrap();
        assert_eq!(&**reconstruct(&shares).unwrap(), b"hidden");
        shares[0].data.as_mut_slice().zeroize();
        assert_eq!(shares[0].data(), &[0; 6]);
    }
}
