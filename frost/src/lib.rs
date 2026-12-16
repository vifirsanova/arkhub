//! Internal FROST Ed25519 integration. NOT security-audited or production-ready.
//! DKG and refresh require consistent authenticated broadcast in round 1 and
//! confidential authenticated per-recipient channels in round 2.
//! Keep participant secrets, channel keys, nonce registry, and epoch durable.
use frost_ed25519;
use rand_core::{CryptoRng, RngCore};
use std::{collections::BTreeMap, path::Path};
use thiserror::Error;

pub mod dkg;
pub mod nonce;
pub mod refresh;
mod rng;
pub mod storage;
pub use nonce::{commit_persistent, initialize_nonce_registry};
pub use rng::FallibleOsRng;
pub use storage::{
    decode_key_package, encode_key_package, load_key_package, load_key_package_epoch,
    save_key_package, save_key_package_epoch,
};

pub type KeyPackage = frost_ed25519::keys::KeyPackage;
pub type PublicKeyPackage = frost_ed25519::keys::PublicKeyPackage;
pub type SigningCommitments = frost_ed25519::round1::SigningCommitments;
pub type VerifyingKey = frost_ed25519::VerifyingKey;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum FrostError {
    #[error("invalid threshold parameters")]
    InvalidParameters,
    #[error("invalid identifier")]
    InvalidIdentifier,
    #[error("signer's commitment missing")]
    MissingCommitment,
    #[error("not enough signature shares")]
    InsufficientShares,
    #[error("invalid share from {identifier:?}")]
    InvalidSignatureShare { identifier: Identifier },
    #[error("signature verification failed")]
    VerificationFailed,
    #[error("nonce commitment already reserved")]
    NonceReuseDetected,
    #[error("unexpected signer set or share count")]
    InvalidSignerSet,
    #[error("nonce registry unavailable or corrupt")]
    RegistryUnavailable,
    #[error("entropy source failed")]
    EntropyFailure,
    #[error("I/O failure: {0}")]
    Io(String),
    #[error("invalid key-file format or checksum")]
    InvalidKeyFile,
    #[error("identifier does not match key package")]
    IdentifierMismatch,
    #[error("FROST error: {0}")]
    Protocol(String),
}
fn protocol(e: frost_ed25519::Error) -> FrostError {
    FrostError::Protocol(e.to_string())
}
fn io_err(e: std::io::Error) -> FrostError {
    FrostError::Io(e.to_string())
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Identifier(pub(crate) frost_ed25519::Identifier);
impl TryFrom<u16> for Identifier {
    type Error = FrostError;
    fn try_from(value: u16) -> Result<Self, Self::Error> {
        frost_ed25519::Identifier::try_from(value)
            .map(Self)
            .map_err(|_| FrostError::InvalidIdentifier)
    }
}
impl Identifier {
    pub fn serialize(&self) -> Vec<u8> {
        self.0.serialize()
    }
    pub fn deserialize(value: &[u8]) -> Result<Self, FrostError> {
        frost_ed25519::Identifier::deserialize(value)
            .map(Self)
            .map_err(|_| FrostError::InvalidIdentifier)
    }
}

/// One-use secret; deliberately not Clone or serializable. Upstream zeroizes on drop.
///
/// ```compile_fail
/// use frost::{sign, KeyPackage, SigningNonces, SigningPackage};
/// fn reuse(pkg: &SigningPackage, nonce: SigningNonces, key: &KeyPackage) {
///     let _ = sign(pkg, nonce, key);
///     let _ = sign(pkg, nonce, key); // moved by the previous call
/// }
/// ```
#[must_use]
pub struct SigningNonces(pub(crate) frost_ed25519::round1::SigningNonces);
impl SigningNonces {
    pub fn commitments(&self) -> SigningCommitments {
        (&self.0).into()
    }
}

#[must_use]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SignatureShare(pub(crate) frost_ed25519::round2::SignatureShare);
impl SignatureShare {
    pub fn serialize(&self) -> Vec<u8> {
        self.0.serialize()
    }
    pub fn deserialize(bytes: &[u8]) -> Result<Self, FrostError> {
        frost_ed25519::round2::SignatureShare::deserialize(bytes)
            .map(Self)
            .map_err(protocol)
    }
}
#[must_use]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Signature(pub [u8; 64]);
impl AsRef<[u8]> for Signature {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

pub struct SigningPackage(pub(crate) frost_ed25519::SigningPackage);
impl SigningPackage {
    pub fn new(commitments: BTreeMap<Identifier, SigningCommitments>, message: &[u8]) -> Self {
        Self(frost_ed25519::SigningPackage::new(
            commitments.into_iter().map(|(id, c)| (id.0, c)).collect(),
            message,
        ))
    }
}

/// Sign once. Consumes the nonce on both success and failure.
pub fn sign(
    package: &SigningPackage,
    nonces: SigningNonces,
    key: &KeyPackage,
) -> Result<SignatureShare, FrostError> {
    if package.0.signing_commitment(key.identifier()).is_none() {
        return Err(FrostError::MissingCommitment);
    }
    frost_ed25519::round2::sign(&package.0, &nonces.0, key)
        .map(SignatureShare)
        .map_err(protocol)
}

pub fn aggregate(
    package: &SigningPackage,
    shares: BTreeMap<Identifier, SignatureShare>,
    public: &PublicKeyPackage,
) -> Result<Signature, FrostError> {
    let k = public.min_signers().ok_or(FrostError::InvalidParameters)? as usize;
    if k < 2 || k > public.verifying_shares().len() || public.verifying_shares().len() > 255 {
        return Err(FrostError::InvalidParameters);
    }
    if shares.len() < k {
        return Err(FrostError::InsufficientShares);
    }
    if shares.len() != k || package.0.signing_commitments().len() != k {
        return Err(FrostError::InvalidSignerSet);
    }
    let mut raw = BTreeMap::new();
    for (id, share) in shares {
        let verifying_share = public
            .verifying_shares()
            .get(&id.0)
            .ok_or(FrostError::InvalidSignerSet)?;
        if package.0.signing_commitment(&id.0).is_none() {
            return Err(FrostError::InvalidSignerSet);
        }
        frost_core::verify_signature_share(
            id.0,
            verifying_share,
            &share.0,
            &package.0,
            public.verifying_key(),
        )
        .map_err(|_| FrostError::InvalidSignatureShare { identifier: id })?;
        raw.insert(id.0, share.0);
    }
    let sig = frost_ed25519::aggregate(&package.0, &raw, public).map_err(protocol)?;
    let bytes: [u8; 64] = sig
        .serialize()
        .map_err(protocol)?
        .try_into()
        .map_err(|_| FrostError::VerificationFailed)?;
    Ok(Signature(bytes))
}
pub fn verify(
    message: &[u8],
    signature: &Signature,
    public_key: &VerifyingKey,
) -> Result<(), FrostError> {
    let pk: [u8; 32] = public_key
        .serialize()
        .map_err(protocol)?
        .try_into()
        .map_err(|_| FrostError::VerificationFailed)?;
    let key =
        ed25519_dalek::VerifyingKey::from_bytes(&pk).map_err(|_| FrostError::VerificationFailed)?;
    key.verify_strict(message, &ed25519_dalek::Signature::from_bytes(&signature.0))
        .map_err(|_| FrostError::VerificationFailed)
}
impl zeroize::ZeroizeOnDrop for SigningNonces {}
