//! Internal protocol core for «Арк».
//!
//! This crate binds an already authenticated [`net::Stream`] to Noise XX,
//! runs FROST DKG/refresh over those channels, signs canonical protocol
//! messages with the FROST group key, and stores encrypted message values
//! under opaque SHA-256 keys. It deliberately contains no UI, DLP policy,
//! message feed, adapter, discovery, or application network stack.

#![forbid(unsafe_code)]

extern crate self as ark_core;

#[cfg(test)]
mod test_support;

mod canonical;
mod error;

pub mod config_verify;
pub mod dkg;
pub mod message;
pub mod noise;
pub mod sss_bridge;
pub mod store;

pub use error::CoreError;

/// Re-export the internal primitive crates exposed through this workspace's
/// core façade so callers do not need to depend on their transitive names.
pub use dlp;
pub use frost;
pub use net;
pub use sss;
pub use storage;
