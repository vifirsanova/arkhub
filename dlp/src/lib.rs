//! Local, synchronous DLP primitives for the Арк office contour.
//!
//! The crate evaluates caller-supplied file metadata, issues and validates
//! TTL-link tokens, and maintains an append-only hash-chained audit file. It
//! does not send files, read file contents, provide network or async APIs, or
//! implement FROST/SSS, LMDB, ML classification, or UI.

#![forbid(unsafe_code)]

mod audit;
mod error;
mod hex;
mod policy;
mod token;

pub use audit::{AuditEvent, AuditLog};
pub use error::DlpError;
pub use policy::{Channel, Decision, Intent, Interceptor, Policy};
pub use token::TtlToken;
