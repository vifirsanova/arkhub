use crate::{frost, net, sss, storage};

/// Errors returned by the protocol core. Inputs received from the network,
/// storage, or callers are handled with `Result`; core paths do not panic on
/// malformed input.
#[derive(Debug, thiserror::Error)]
pub enum CoreError {
    #[error("transport error: {0}")]
    Transport(#[from] net::TransportError),

    #[error("FROST error: {0}")]
    Frost(#[from] frost::FrostError),

    #[error("storage error: {0}")]
    Storage(#[from] storage::StorageError),

    #[error("SSS error: {0}")]
    Sss(#[from] sss::SssError),

    #[error("Noise error: {0}")]
    Noise(String),

    #[error("serialization error: {0}")]
    Serialization(String),

    #[error("operating-system entropy source failed: {0}")]
    Entropy(String),

    #[error("peer identity did not match the pinned identity key")]
    PeerIdentityMismatch,

    #[error("invalid peer roster: {0}")]
    InvalidRoster(&'static str),

    #[error("invalid protocol message: {0}")]
    InvalidMessage(&'static str),

    #[error("message encoding is not RFC 8785 canonical JSON")]
    NonCanonicalMessage,

    #[error("message signature is invalid")]
    InvalidMessageSignature,

    #[error("signed transport configuration has an invalid FROST signature")]
    InvalidConfigSignature,

    #[error("message identifier already exists (replay or collision)")]
    DuplicateMessageId,

    #[error("message epoch mismatch: expected {expected}, got {actual}")]
    EpochMismatch { expected: u64, actual: u64 },

    #[error("Noise session is closed")]
    SessionClosed,

    #[error("frame is too large: {actual} bytes (maximum {maximum})")]
    FrameTooLarge { actual: usize, maximum: usize },

    #[error("DKG/refresh participant views are inconsistent")]
    DkgInconsistent,

    #[error("invalid DKG/refresh frame: {0}")]
    DkgProtocol(&'static str),

    #[error("invalid FROST public-key package")]
    InvalidPublicKeyPackage,

    #[error("trusted threshold does not match share metadata (expected {expected}, got {actual})")]
    ThresholdMismatch { expected: u8, actual: u8 },

    #[error("share slot already exists")]
    DuplicateShare,

    #[error("share payload has an invalid record format")]
    InvalidShareRecord,

    #[error("internal async lock was poisoned")]
    LockPoisoned,
}
