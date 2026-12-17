//! Encrypted message storage with opaque LMDB keys and persistent replay
//! rejection. Values are canonical JSON plaintext only inside zeroizing buffers;
//! `storage::Storage` performs the XChaCha20-Poly1305 encryption at rest.

use crate::{
    CoreError,
    canonical::{parse_canonical, to_zeroizing_vec},
    config_verify::GroupPublicState,
    message::{MAX_PROTOCOL_MESSAGE_BYTES, MessageId, ProtocolMessage},
    noise::NoiseSession,
};
use net::PeerId;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::sync::Mutex;
use storage::Storage;

const MESSAGE_KEY_DOMAIN: &[u8] = b"m1sa:core:message:v1\0";

// The updated storage crate exposes get/put but no atomic no-overwrite API.
// Serialize core's conditional inserts within this process; cross-process
// writers must be externally coordinated to avoid a check-then-put race.
static CONDITIONAL_INSERT_LOCK: Mutex<()> = Mutex::new(());

pub(crate) fn insert_if_absent(
    storage: &Storage,
    key: &[u8],
    plaintext: &[u8],
) -> Result<bool, CoreError> {
    let _guard = CONDITIONAL_INSERT_LOCK
        .lock()
        .map_err(|_| CoreError::LockPoisoned)?;
    if storage.get(key)?.is_some() {
        return Ok(false);
    }
    storage.put(key, plaintext)?;
    Ok(true)
}
const STORED_VALUE_VERSION: u8 = 1;
const MAX_STORED_VALUE_BYTES: usize = MAX_PROTOCOL_MESSAGE_BYTES + 512;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MessageDirection {
    Incoming,
    Outgoing,
}

#[derive(Clone, Debug)]
pub struct StoredMessage {
    pub direction: MessageDirection,
    pub message: ProtocolMessage,
}

#[derive(Serialize)]
struct StoredEnvelopeRef<'a> {
    version: u8,
    direction: MessageDirection,
    message: &'a ProtocolMessage,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct StoredEnvelope {
    version: u8,
    direction: MessageDirection,
    message: ProtocolMessage,
}

/// A thin typed wrapper over the existing encrypted Storage. Writes use the
/// core-level `insert_if_absent` helper and `H(message_id)`; the raw message ID
/// is never passed as an LMDB key name.
pub struct MessageStore<'a> {
    storage: &'a Storage,
}

impl<'a> MessageStore<'a> {
    pub fn new(storage: &'a Storage) -> Self {
        Self { storage }
    }

    pub fn store_outgoing(
        &self,
        message: &ProtocolMessage,
        local_peer_id: &PeerId,
        group: &GroupPublicState,
    ) -> Result<(), CoreError> {
        if message.sender_id != local_peer_id.as_str() {
            return Err(CoreError::PeerIdentityMismatch);
        }
        message.verify_signature(group)?;
        self.store_verified(message, MessageDirection::Outgoing)
    }

    pub fn store_incoming(
        &self,
        message: &ProtocolMessage,
        session: &NoiseSession,
        group: &GroupPublicState,
    ) -> Result<(), CoreError> {
        if message.sender_id != session.remote_peer_id().as_str() {
            return Err(CoreError::PeerIdentityMismatch);
        }
        message.verify_signature(group)?;
        self.store_verified(message, MessageDirection::Incoming)
    }

    pub fn get(
        &self,
        message_id: MessageId,
        group: &GroupPublicState,
    ) -> Result<Option<StoredMessage>, CoreError> {
        let key = opaque_message_key(&message_id);
        let Some(plaintext) = self.storage.get(&key)? else {
            return Ok(None);
        };
        if plaintext.len() > MAX_STORED_VALUE_BYTES {
            return Err(CoreError::FrameTooLarge {
                actual: plaintext.len(),
                maximum: MAX_STORED_VALUE_BYTES,
            });
        }
        let envelope: StoredEnvelope = parse_canonical(&plaintext, MAX_STORED_VALUE_BYTES)?;
        if envelope.version != STORED_VALUE_VERSION {
            return Err(CoreError::InvalidMessage("unknown stored-message version"));
        }
        if envelope.message.message_id != message_id {
            return Err(CoreError::InvalidMessage(
                "opaque message key does not match stored message_id",
            ));
        }
        envelope.message.verify_signature(group)?;
        Ok(Some(StoredMessage {
            direction: envelope.direction,
            message: envelope.message,
        }))
    }

    pub fn delete(&self, message_id: MessageId) -> Result<bool, CoreError> {
        let key = opaque_message_key(&message_id);
        Ok(self.storage.delete(&key)?)
    }

    fn store_verified(
        &self,
        message: &ProtocolMessage,
        direction: MessageDirection,
    ) -> Result<(), CoreError> {
        let plaintext = to_zeroizing_vec(&StoredEnvelopeRef {
            version: STORED_VALUE_VERSION,
            direction,
            message,
        })?;
        if plaintext.len() > MAX_STORED_VALUE_BYTES {
            return Err(CoreError::FrameTooLarge {
                actual: plaintext.len(),
                maximum: MAX_STORED_VALUE_BYTES,
            });
        }
        let key = opaque_message_key(&message.message_id);
        if !insert_if_absent(self.storage, &key, &plaintext)? {
            return Err(CoreError::DuplicateMessageId);
        }
        Ok(())
    }
}

/// Deterministic, domain-separated opaque LMDB key: SHA-256 of the message ID.
/// Only this 32-byte digest is supplied as a database key.
pub fn opaque_message_key(message_id: &MessageId) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(MESSAGE_KEY_DOMAIN);
    hasher.update(message_id.as_bytes());
    hasher.finalize().into()
}
