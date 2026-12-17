//! Canonical protocol messages and FROST group signatures.
//!
//! The payload is a JSON value canonicalized under RFC 8785 (JCS). Signing
//! bytes are the domain prefix `m1sa:ark:protocol-message:v1\0` followed by
//! the JCS encoding of every message field except `signature`. The canonical
//! wire representation is JCS over all fields, including the signature as a
//! lowercase 128-character hex string.

use crate::{
    CoreError,
    canonical::{parse_canonical, to_zeroizing_vec},
    config_verify::GroupPublicState,
};
use frost::{Identifier, Signature, SigningCommitments, SigningPackage};
use serde::{Deserialize, Deserializer, Serialize, Serializer, de};
use serde_json::Value;
use std::{collections::BTreeMap, fmt};
use zeroize::{Zeroize, Zeroizing};

pub const PROTOCOL_VERSION: u16 = 1;
pub const MAX_PROTOCOL_MESSAGE_BYTES: usize = 64 * 1024;
const SIGNING_DOMAIN: &[u8] = b"m1sa:ark:protocol-message:v1\0";
const MAX_PAYLOAD_DEPTH: usize = 64;
const MAX_PAYLOAD_NODES: usize = 16_384;
const MAX_SAFE_INTEGER: u64 = 9_007_199_254_740_991;

/// Random 128-bit message identifier, serialized as lower-case hex.
#[derive(Clone, Copy, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct MessageId([u8; 16]);

impl MessageId {
    pub fn random() -> Result<Self, CoreError> {
        let mut bytes = [0_u8; 16];
        getrandom::fill(&mut bytes).map_err(|error| CoreError::Entropy(error.to_string()))?;
        Ok(Self(bytes))
    }

    pub fn from_bytes(bytes: [u8; 16]) -> Self {
        Self(bytes)
    }

    pub fn as_bytes(&self) -> &[u8; 16] {
        &self.0
    }

    pub fn to_hex(self) -> String {
        encode_hex(&self.0)
    }
}

impl fmt::Debug for MessageId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_tuple("MessageId")
            .field(&self.to_hex())
            .finish()
    }
}

impl Serialize for MessageId {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&encode_hex(&self.0))
    }
}

impl<'de> Deserialize<'de> for MessageId {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        let bytes = decode_hex(&text).map_err(de::Error::custom)?;
        let id: [u8; 16] = bytes
            .try_into()
            .map_err(|_| de::Error::custom("message_id must encode exactly 16 bytes"))?;
        Ok(Self(id))
    }
}

/// Random 96-bit message nonce, serialized as lower-case hex. Noise's own
/// transport nonce remains the cryptographic AEAD nonce; this field is signed
/// application metadata and is not used to bypass Noise replay protection.
#[derive(Clone, Copy, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct MessageNonce([u8; 12]);

impl MessageNonce {
    pub fn random() -> Result<Self, CoreError> {
        let mut bytes = [0_u8; 12];
        getrandom::fill(&mut bytes).map_err(|error| CoreError::Entropy(error.to_string()))?;
        Ok(Self(bytes))
    }

    pub fn from_bytes(bytes: [u8; 12]) -> Self {
        Self(bytes)
    }

    pub fn as_bytes(&self) -> &[u8; 12] {
        &self.0
    }

    pub fn to_hex(self) -> String {
        encode_hex(&self.0)
    }
}

impl fmt::Debug for MessageNonce {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_tuple("MessageNonce")
            .field(&self.to_hex())
            .finish()
    }
}

impl Serialize for MessageNonce {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&encode_hex(&self.0))
    }
}

impl<'de> Deserialize<'de> for MessageNonce {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        let bytes = decode_hex(&text).map_err(de::Error::custom)?;
        let nonce: [u8; 12] = bytes
            .try_into()
            .map_err(|_| de::Error::custom("nonce must encode exactly 12 bytes"))?;
        Ok(Self(nonce))
    }
}

/// Absolute Unix milliseconds. The tagged representation makes it explicit
/// whether the value is a creation timestamp or an expiry deadline.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "unix_millis", rename_all = "snake_case")]
pub enum TimestampOrExpiry {
    Timestamp(u64),
    Expiry(u64),
}

impl TimestampOrExpiry {
    pub fn is_expired(self, now_unix_millis: u64) -> bool {
        matches!(self, Self::Expiry(deadline) if now_unix_millis >= deadline)
    }
}

/// Signed message exchanged by the internal Ark protocol.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProtocolMessage {
    pub protocol_version: u16,
    pub message_type: String,
    pub sender_id: String,
    pub epoch_id: u64,
    pub message_id: MessageId,
    pub nonce: MessageNonce,
    pub timestamp_or_expiry: TimestampOrExpiry,
    pub payload: Value,
    /// Lowercase hex encoding of the 64-byte FROST/Ed25519 group signature.
    /// Empty only while building the unsigned message to collect FROST shares.
    pub signature: String,
}

impl fmt::Debug for ProtocolMessage {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ProtocolMessage")
            .field("protocol_version", &self.protocol_version)
            .field("message_type", &self.message_type)
            .field("sender_id", &self.sender_id)
            .field("epoch_id", &self.epoch_id)
            .field("message_id", &self.message_id)
            .field("nonce", &self.nonce)
            .field("timestamp_or_expiry", &self.timestamp_or_expiry)
            .field("payload", &"[REDACTED]")
            .field("signature", &"[REDACTED]")
            .finish()
    }
}

impl Drop for ProtocolMessage {
    fn drop(&mut self) {
        self.message_type.zeroize();
        self.sender_id.zeroize();
        self.signature.zeroize();
        zeroize_json_value(&mut self.payload);
    }
}

#[derive(Serialize)]
struct UnsignedMessageRef<'a> {
    protocol_version: u16,
    message_type: &'a str,
    sender_id: &'a str,
    epoch_id: u64,
    message_id: MessageId,
    nonce: MessageNonce,
    timestamp_or_expiry: TimestampOrExpiry,
    payload: &'a Value,
}

impl ProtocolMessage {
    /// Build an unsigned message with random message ID and nonce. Callers
    /// obtain FROST signature shares over [`Self::signing_bytes`] and install
    /// the aggregate with [`Self::attach_signature`].
    pub fn new(
        message_type: impl Into<String>,
        sender_id: impl Into<String>,
        epoch_id: u64,
        timestamp_or_expiry: TimestampOrExpiry,
        payload: Value,
    ) -> Result<Self, CoreError> {
        let message = Self {
            protocol_version: PROTOCOL_VERSION,
            message_type: message_type.into(),
            sender_id: sender_id.into(),
            epoch_id,
            message_id: MessageId::random()?,
            nonce: MessageNonce::random()?,
            timestamp_or_expiry,
            payload,
            signature: String::new(),
        };
        message.validate_content()?;
        let payload_bytes = message.canonical_payload()?;
        if payload_bytes.len() > MAX_PROTOCOL_MESSAGE_BYTES {
            return Err(CoreError::FrameTooLarge {
                actual: payload_bytes.len(),
                maximum: MAX_PROTOCOL_MESSAGE_BYTES,
            });
        }
        Ok(message)
    }

    /// Exact canonical bytes covered by the FROST signature: a fixed domain
    /// separator followed by RFC 8785 JCS of all fields except `signature`.
    pub fn signing_bytes(&self) -> Result<Zeroizing<Vec<u8>>, CoreError> {
        self.validate_content()?;
        let unsigned = UnsignedMessageRef {
            protocol_version: self.protocol_version,
            message_type: &self.message_type,
            sender_id: &self.sender_id,
            epoch_id: self.epoch_id,
            message_id: self.message_id,
            nonce: self.nonce,
            timestamp_or_expiry: self.timestamp_or_expiry,
            payload: &self.payload,
        };
        let canonical = to_zeroizing_vec(&unsigned)?;
        let total = SIGNING_DOMAIN
            .len()
            .checked_add(canonical.len())
            .ok_or(CoreError::InvalidMessage("message length overflow"))?;
        if total > MAX_PROTOCOL_MESSAGE_BYTES {
            return Err(CoreError::FrameTooLarge {
                actual: total,
                maximum: MAX_PROTOCOL_MESSAGE_BYTES,
            });
        }
        let mut result = Zeroizing::new(Vec::with_capacity(total));
        result.extend_from_slice(SIGNING_DOMAIN);
        result.extend_from_slice(&canonical);
        Ok(result)
    }

    /// Canonical RFC 8785 encoding of the payload value alone.
    pub fn canonical_payload(&self) -> Result<Zeroizing<Vec<u8>>, CoreError> {
        validate_payload(&self.payload)?;
        to_zeroizing_vec(&self.payload)
    }

    /// Build the FROST signing package from this message's exact signing bytes.
    pub fn signing_package(
        &self,
        commitments: BTreeMap<Identifier, SigningCommitments>,
    ) -> Result<SigningPackage, CoreError> {
        let bytes = self.signing_bytes()?;
        Ok(SigningPackage::new(commitments, &bytes))
    }

    /// Verify an aggregate signature before attaching it to the message.
    pub fn attach_signature(
        &mut self,
        signature: &Signature,
        group: &GroupPublicState,
    ) -> Result<(), CoreError> {
        if !self.signature.is_empty() {
            return Err(CoreError::InvalidMessage("message already has a signature"));
        }
        if self.epoch_id != group.epoch_id() {
            return Err(CoreError::EpochMismatch {
                expected: group.epoch_id(),
                actual: self.epoch_id,
            });
        }
        let signing_bytes = self.signing_bytes()?;
        frost::verify(&signing_bytes, signature, group.verifying_key())
            .map_err(|_| CoreError::InvalidMessageSignature)?;
        self.signature = encode_hex(signature.as_ref());
        Ok(())
    }

    pub fn verify_signature(&self, group: &GroupPublicState) -> Result<(), CoreError> {
        self.validate_content()?;
        self.validate_signature_encoding()?;
        if self.epoch_id != group.epoch_id() {
            return Err(CoreError::EpochMismatch {
                expected: group.epoch_id(),
                actual: self.epoch_id,
            });
        }
        let bytes = decode_hex(&self.signature)
            .map_err(|_| CoreError::InvalidMessage("signature must be 64-byte lowercase hex"))?;
        let signature_bytes: [u8; 64] = bytes
            .try_into()
            .map_err(|_| CoreError::InvalidMessage("signature must encode exactly 64 bytes"))?;
        let signature = Signature(signature_bytes);
        let signing_bytes = self.signing_bytes()?;
        frost::verify(&signing_bytes, &signature, group.verifying_key())
            .map_err(|_| CoreError::InvalidMessageSignature)
    }

    /// Canonical wire encoding. Unsigned messages cannot be sent or stored.
    pub fn canonical_bytes(&self) -> Result<Zeroizing<Vec<u8>>, CoreError> {
        self.validate_content()?;
        self.validate_signature_encoding()?;
        let bytes = to_zeroizing_vec(self)?;
        if bytes.len() > MAX_PROTOCOL_MESSAGE_BYTES {
            return Err(CoreError::FrameTooLarge {
                actual: bytes.len(),
                maximum: MAX_PROTOCOL_MESSAGE_BYTES,
            });
        }
        Ok(bytes)
    }

    /// Parse only a canonical wire representation. Signature and epoch checks
    /// are performed separately with [`Self::verify_signature`].
    pub fn from_canonical_bytes(bytes: &[u8]) -> Result<Self, CoreError> {
        let message: Self = parse_canonical(bytes, MAX_PROTOCOL_MESSAGE_BYTES)?;
        message.validate_content()?;
        message.validate_signature_encoding()?;
        Ok(message)
    }

    fn validate_content(&self) -> Result<(), CoreError> {
        if self.protocol_version != PROTOCOL_VERSION {
            return Err(CoreError::InvalidMessage("unsupported protocol_version"));
        }
        if self.message_type.is_empty()
            || self.message_type.len() > 64
            || !self
                .message_type
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
        {
            return Err(CoreError::InvalidMessage("invalid message_type"));
        }
        if self.sender_id.is_empty() || self.sender_id.len() > 256 {
            return Err(CoreError::InvalidMessage("invalid sender_id"));
        }
        validate_payload(&self.payload)
    }

    fn validate_signature_encoding(&self) -> Result<(), CoreError> {
        let signature = decode_hex(&self.signature)
            .map_err(|_| CoreError::InvalidMessage("invalid signature encoding"))?;
        if signature.len() != 64 {
            return Err(CoreError::InvalidMessage("signature must be 64 bytes"));
        }
        Ok(())
    }
}

fn validate_payload(value: &Value) -> Result<(), CoreError> {
    fn walk(value: &Value, depth: usize, nodes: &mut usize) -> Result<(), CoreError> {
        if depth > MAX_PAYLOAD_DEPTH {
            return Err(CoreError::InvalidMessage("payload nesting exceeds limit"));
        }
        *nodes = nodes
            .checked_add(1)
            .ok_or(CoreError::InvalidMessage("payload node count overflow"))?;
        if *nodes > MAX_PAYLOAD_NODES {
            return Err(CoreError::InvalidMessage(
                "payload contains too many values",
            ));
        }
        match value {
            Value::Number(number) if !number.is_f64() => {
                if number
                    .as_u64()
                    .is_some_and(|integer| integer > MAX_SAFE_INTEGER)
                    || number
                        .as_i64()
                        .is_some_and(|integer| integer.unsigned_abs() > MAX_SAFE_INTEGER)
                {
                    return Err(CoreError::InvalidMessage(
                        "integer payload values outside the exact JCS range must be strings",
                    ));
                }
            }
            Value::Array(items) => {
                for item in items {
                    walk(item, depth + 1, nodes)?;
                }
            }
            Value::Object(fields) => {
                for item in fields.values() {
                    walk(item, depth + 1, nodes)?;
                }
            }
            _ => {}
        }
        Ok(())
    }

    let mut nodes = 0;
    walk(value, 0, &mut nodes)
}

/// Clear owned JSON data before releasing its allocations. Object keys are
/// drained before being wiped so mutating them cannot violate map ordering.
fn zeroize_json_value(value: &mut Value) {
    match value {
        Value::String(text) => text.zeroize(),
        Value::Array(items) => {
            for item in items {
                zeroize_json_value(item);
            }
        }
        Value::Object(fields) => {
            for (mut key, mut child) in std::mem::take(fields) {
                key.zeroize();
                zeroize_json_value(&mut child);
            }
        }
        Value::Null | Value::Bool(_) | Value::Number(_) => {}
    }
    *value = Value::Null;
}

fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut encoded = String::with_capacity(bytes.len().saturating_mul(2));
    for byte in bytes {
        encoded.push(HEX[(byte >> 4) as usize] as char);
        encoded.push(HEX[(byte & 0x0f) as usize] as char);
    }
    encoded
}

fn decode_hex(text: &str) -> Result<Vec<u8>, &'static str> {
    let bytes = text.as_bytes();
    if bytes.len() % 2 != 0 {
        return Err("odd-length hex");
    }
    let mut decoded = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.chunks_exact(2) {
        let high = hex_value(pair[0]).ok_or("invalid hex")?;
        let low = hex_value(pair[1]).ok_or("invalid hex")?;
        decoded.push((high << 4) | low);
    }
    Ok(decoded)
}

fn hex_value(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn sample() -> ProtocolMessage {
        let mut message = ProtocolMessage::new(
            "data",
            "peer-a",
            4,
            TimestampOrExpiry::Timestamp(1_800_000_000_000),
            json!({"z": 9, "a": {"b": true, "a": "text"}}),
        )
        .unwrap();
        message.signature = "00".repeat(64);
        message
    }

    #[test]
    fn payload_is_jcs_and_message_wire_roundtrips() {
        let message = sample();
        assert_eq!(
            message.canonical_payload().unwrap().as_slice(),
            br#"{"a":{"a":"text","b":true},"z":9}"#
        );
        let wire = message.canonical_bytes().unwrap();
        let decoded = ProtocolMessage::from_canonical_bytes(&wire).unwrap();
        assert_eq!(decoded.epoch_id, message.epoch_id);
        assert_eq!(decoded.sender_id, message.sender_id);
        assert_eq!(decoded.message_id, message.message_id);
        assert_eq!(decoded.nonce, message.nonce);
        assert_eq!(decoded.signature, message.signature);
        assert_eq!(decoded.payload, message.payload);
    }

    #[test]
    fn signing_bytes_exclude_signature_but_bind_header_and_payload() {
        let message = ProtocolMessage::new(
            "data",
            "peer-a",
            4,
            TimestampOrExpiry::Timestamp(10),
            json!({"a": 1}),
        )
        .unwrap();
        let before = message.signing_bytes().unwrap();
        let mut changed = message.clone();
        changed.epoch_id += 1;
        assert_ne!(
            before.as_slice(),
            changed.signing_bytes().unwrap().as_slice()
        );
        assert!(before.starts_with(SIGNING_DOMAIN));
    }

    #[test]
    fn rejects_noncanonical_and_unsafe_json_integers() {
        let message = sample();
        let ordinary = serde_json::to_vec(&message).unwrap();
        assert!(matches!(
            ProtocolMessage::from_canonical_bytes(&ordinary),
            Err(CoreError::NonCanonicalMessage)
        ));
        let result = ProtocolMessage::new(
            "data",
            "peer-a",
            4,
            TimestampOrExpiry::Timestamp(1),
            json!({"too_large": 9_007_199_254_740_992_u64}),
        );
        assert!(matches!(result, Err(CoreError::InvalidMessage(_))));
    }

    #[test]
    fn debug_redacts_payload_and_zeroization_clears_nested_json() {
        let message = ProtocolMessage::new(
            "data",
            "peer-a",
            4,
            TimestampOrExpiry::Timestamp(1),
            json!({"secret": "highly sensitive", "nested": ["plaintext"]}),
        )
        .unwrap();
        let debug = format!("{message:?}");
        assert!(debug.contains("REDACTED"));
        assert!(!debug.contains("highly sensitive"));
        assert!(!debug.contains("plaintext"));

        let mut payload = json!({"secret-key": "secret-value", "nested": ["text"]});
        zeroize_json_value(&mut payload);
        assert!(payload.is_null());
    }
}
