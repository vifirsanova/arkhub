use thiserror::Error;

/// Errors returned by policy, token, and audit operations.
#[derive(Debug, Error)]
pub enum DlpError {
    /// The policy JSON was malformed or failed semantic validation.
    #[error("policy parse failed: {0}")]
    PolicyParseFailed(String),

    /// The token secret was not exactly 32 bytes long.
    #[error("invalid token secret: expected exactly 32 bytes")]
    InvalidTokenSecret,

    /// The token could not be decoded or had an invalid layout or version.
    #[error("token malformed")]
    TokenMalformed,

    /// The token reached its expiration time.
    #[error("token expired")]
    TokenExpired,

    /// The token was issued for a different file hash.
    #[error("token file hash mismatch")]
    TokenHashMismatch,

    /// The token's HMAC-SHA256 authentication code did not verify.
    #[error("token MAC invalid")]
    TokenMacInvalid,

    /// A supplied `SystemTime` predated the Unix epoch.
    #[error("system time is before the Unix epoch")]
    InvalidTimestamp,

    /// Adding the TTL to the issue time overflowed Unix seconds.
    #[error("token expiration timestamp overflow")]
    TokenTimestampOverflow,

    /// HKDF could not produce the token MAC key.
    #[error("token key derivation failed")]
    TokenKeyDerivationFailed,

    /// An audit filesystem operation failed.
    #[error("audit I/O failed: {0}")]
    AuditIo(#[from] std::io::Error),

    /// A nonblocking audit file lock could not be acquired.
    #[error("audit lock failed")]
    AuditLockFailed,

    /// An audit line was malformed or failed hash-chain verification.
    #[error("audit chain invalid at line {line}: {reason}")]
    AuditChainInvalid { line: usize, reason: String },

    /// An in-memory audit record could not be serialized.
    #[error("audit serialization failed: {0}")]
    AuditSerializationFailed(String),

    /// An audit event used a decision outside the public contract.
    #[error("invalid audit decision: {0}")]
    InvalidAuditDecision(String),
}
