//! FROST-backed verification for `net::TransportConfig` and the current group
//! public-key/epoch state.

use crate::{CoreError, frost, message::ProtocolMessage};
use net::TransportConfig;
use std::fmt;

/// Current FROST group public package bound to the caller-managed epoch.
/// Recreate this value only after DKG or a coordinated refresh completes.
pub struct GroupPublicState {
    epoch_id: u64,
    public_key_package: frost::PublicKeyPackage,
}

impl GroupPublicState {
    pub fn new(
        epoch_id: u64,
        public_key_package: frost::PublicKeyPackage,
    ) -> Result<Self, CoreError> {
        let min_signers = public_key_package
            .min_signers()
            .ok_or(CoreError::InvalidPublicKeyPackage)? as usize;
        let participants = public_key_package.verifying_shares().len();
        if min_signers < 2 || min_signers > participants || participants > 255 {
            return Err(CoreError::InvalidPublicKeyPackage);
        }
        Ok(Self {
            epoch_id,
            public_key_package,
        })
    }

    pub fn epoch_id(&self) -> u64 {
        self.epoch_id
    }

    pub fn public_key_package(&self) -> &frost::PublicKeyPackage {
        &self.public_key_package
    }

    pub fn verifying_key(&self) -> &frost::VerifyingKey {
        self.public_key_package.verifying_key()
    }

    pub fn min_signers(&self) -> u16 {
        self.public_key_package.min_signers().unwrap_or_default()
    }

    pub fn verify_message(&self, message: &ProtocolMessage) -> Result<(), CoreError> {
        message.verify_signature(self)
    }

    /// Parse the signed JSON envelope using the exact signature and payload
    /// bytes required by `net::TransportConfig::from_signed_json`. The callback
    /// is real FROST Ed25519 verification against this state's group key.
    pub fn verify_transport_config(&self, json: &[u8]) -> Result<TransportConfig, CoreError> {
        let result = TransportConfig::from_signed_json(json, |signature, payload| {
            let Ok(signature_bytes) = <[u8; 64]>::try_from(signature) else {
                return false;
            };
            let signature = frost::Signature(signature_bytes);
            frost::verify(payload, &signature, self.verifying_key()).is_ok()
        });
        match result {
            Ok(config) => Ok(config),
            Err(net::TransportError::InvalidConfigSignature) => {
                Err(CoreError::InvalidConfigSignature)
            }
            Err(error) => Err(CoreError::Transport(error)),
        }
    }
}

impl fmt::Debug for GroupPublicState {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("GroupPublicState")
            .field("epoch_id", &self.epoch_id)
            .field("min_signers", &self.min_signers())
            .field(
                "participant_count",
                &self.public_key_package.verifying_shares().len(),
            )
            .finish()
    }
}
