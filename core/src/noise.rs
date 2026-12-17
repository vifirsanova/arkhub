//! Noise XX channel establishment and encrypted byte transport.
//!
//! Noise static keys are pinned X25519 identity keys. The caller maintains the
//! trusted mapping from `net::PeerId` to the expected X25519 public key; a
//! successful Noise handshake alone does not decide who is trusted.

use crate::{CoreError, config_verify::GroupPublicState, message::ProtocolMessage};
use net::{PeerId, Stream};
use snow::{Builder, HandshakeState, TransportState, params::NoiseParams};
use std::{
    fmt,
    sync::atomic::{AtomicBool, Ordering},
};
use tokio::sync::{Mutex, RwLock};
use zeroize::Zeroizing;

/// The standard Noise XX suite used by this crate. XX authenticates both
/// static keys and provides forward secrecy after the three-message handshake.
pub const NOISE_PATTERN: &str = "Noise_XX_25519_ChaChaPoly_SHA256";
const PROLOGUE_PREFIX: &[u8] = b"m1sa:ark:noise-xx:v1\0";
const NOISE_MAX_MESSAGE: usize = 65_535;
/// Noise adds a 16-byte ChaChaPoly tag to each transport message.
pub const NOISE_MAX_PLAINTEXT: usize = NOISE_MAX_MESSAGE - 16;

/// Long-lived local Noise static identity. The private key is held in a
/// zeroizing allocation and is never included in `Debug` output.
pub struct NoiseIdentity {
    private_key: Zeroizing<Vec<u8>>,
    public_key: [u8; 32],
}

impl NoiseIdentity {
    /// Generate a new X25519 static keypair with Snow's OS-backed CSPRNG.
    pub fn generate() -> Result<Self, CoreError> {
        let builder = Builder::new(noise_params()?);
        let snow::Keypair { private, public } = builder
            .generate_keypair()
            .map_err(|error| CoreError::Noise(error.to_string()))?;
        let private_key = Zeroizing::new(private);
        let public_key = public
            .as_slice()
            .try_into()
            .map_err(|_| CoreError::Noise("Snow returned a non-32-byte public key".into()))?;
        if private_key.len() != 32 {
            return Err(CoreError::Noise(
                "Snow returned a non-32-byte private key".into(),
            ));
        }
        Ok(Self {
            private_key,
            public_key,
        })
    }

    /// Import a stored keypair. `private_key` is moved into zeroizing memory.
    /// The caller must ensure the public and private halves correspond; the
    /// remote pin check will reject a mismatched local keypair.
    pub fn from_parts(private_key: Vec<u8>, public_key: Vec<u8>) -> Result<Self, CoreError> {
        let private_key = Zeroizing::new(private_key);
        if private_key.len() != 32 {
            return Err(CoreError::Noise(
                "Noise static private key must be exactly 32 bytes".into(),
            ));
        }
        let public_key: [u8; 32] = public_key
            .as_slice()
            .try_into()
            .map_err(|_| CoreError::Noise("Noise static public key must be 32 bytes".into()))?;
        Ok(Self {
            private_key,
            public_key,
        })
    }

    pub fn public_key(&self) -> &[u8; 32] {
        &self.public_key
    }

    /// Borrow the private key for caller-managed protected persistence. Never
    /// log or serialize this slice to an unprotected destination.
    pub fn private_key_bytes(&self) -> &[u8] {
        &self.private_key
    }
}

impl fmt::Debug for NoiseIdentity {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("NoiseIdentity")
            .field("private_key", &"[REDACTED]")
            .field("public_key", &"[public key]")
            .finish()
    }
}

/// Expected peer identity pinned by the caller before the handshake.
#[derive(Clone, Debug)]
pub struct ExpectedPeer {
    peer_id: PeerId,
    static_public_key: [u8; 32],
}

impl ExpectedPeer {
    pub fn new(peer_id: PeerId, static_public_key: [u8; 32]) -> Result<Self, CoreError> {
        validate_peer_id(&peer_id)?;
        Ok(Self {
            peer_id,
            static_public_key,
        })
    }

    pub fn peer_id(&self) -> &PeerId {
        &self.peer_id
    }

    pub fn static_public_key(&self) -> &[u8; 32] {
        &self.static_public_key
    }
}

/// Authenticated, encrypted, framed byte channel. Its public methods check the
/// lifecycle gate before calling `net::Stream`; after `close()` completes they
/// return `SessionClosed` without touching the stream.
pub struct NoiseSession {
    stream: Stream,
    state: Mutex<TransportState>,
    lifecycle: RwLock<()>,
    send_gate: Mutex<()>,
    recv_gate: Mutex<()>,
    closed: AtomicBool,
    local_peer_id: PeerId,
    remote_peer_id: PeerId,
}

impl fmt::Debug for NoiseSession {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("NoiseSession")
            .field("local_peer_id", &self.local_peer_id)
            .field("remote_peer_id", &self.remote_peer_id)
            .field("closed", &self.closed.load(Ordering::Acquire))
            .finish()
    }
}

impl NoiseSession {
    fn new(
        stream: Stream,
        state: TransportState,
        local_peer_id: PeerId,
        remote_peer_id: PeerId,
    ) -> Self {
        Self {
            stream,
            state: Mutex::new(state),
            lifecycle: RwLock::new(()),
            send_gate: Mutex::new(()),
            recv_gate: Mutex::new(()),
            closed: AtomicBool::new(false),
            local_peer_id,
            remote_peer_id,
        }
    }

    pub fn local_peer_id(&self) -> &PeerId {
        &self.local_peer_id
    }

    /// This peer ID is exposed only after its static key matched the pinned
    /// `ExpectedPeer` supplied to the handshake.
    pub fn remote_peer_id(&self) -> &PeerId {
        &self.remote_peer_id
    }

    pub fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire)
    }

    /// Encrypt and send one Noise transport message. One call maps to one
    /// `net::Stream` chunk; higher-level protocols must fit the Noise message
    /// size or provide their own bounded chunking.
    pub async fn send(&self, plaintext: &[u8]) -> Result<(), CoreError> {
        if plaintext.len() > NOISE_MAX_PLAINTEXT {
            return Err(CoreError::FrameTooLarge {
                actual: plaintext.len(),
                maximum: NOISE_MAX_PLAINTEXT,
            });
        }
        let _lifecycle = self.lifecycle.read().await;
        if self.closed.load(Ordering::Acquire) {
            return Err(CoreError::SessionClosed);
        }
        let _send_order = self.send_gate.lock().await;
        let mut ciphertext = Zeroizing::new(vec![0_u8; NOISE_MAX_MESSAGE]);
        let written = {
            let mut state = self.state.lock().await;
            state
                .write_message(plaintext, &mut ciphertext[..])
                .map_err(|error| CoreError::Noise(error.to_string()))?
        };
        ciphertext.truncate(written);
        self.stream.send(&ciphertext).await?;
        Ok(())
    }

    /// Receive and authenticate one Noise transport message. Decrypted
    /// plaintext is returned in a zeroizing buffer.
    pub async fn recv(&self) -> Result<Zeroizing<Vec<u8>>, CoreError> {
        let _lifecycle = self.lifecycle.read().await;
        if self.closed.load(Ordering::Acquire) {
            return Err(CoreError::SessionClosed);
        }
        let _recv_order = self.recv_gate.lock().await;
        let ciphertext = self.stream.recv().await?;
        if ciphertext.len() > NOISE_MAX_MESSAGE {
            return Err(CoreError::FrameTooLarge {
                actual: ciphertext.len(),
                maximum: NOISE_MAX_MESSAGE,
            });
        }
        let mut plaintext = Zeroizing::new(vec![0_u8; NOISE_MAX_MESSAGE]);
        let written = {
            let mut state = self.state.lock().await;
            state
                .read_message(&ciphertext, &mut plaintext[..])
                .map_err(|error| CoreError::Noise(error.to_string()))?
        };
        plaintext.truncate(written);
        Ok(plaintext)
    }

    /// Verify the group signature and bind sender ID to this local identity
    /// before transmitting a canonical `ProtocolMessage`.
    pub async fn send_protocol_message(
        &self,
        message: &ProtocolMessage,
        group: &GroupPublicState,
    ) -> Result<(), CoreError> {
        if message.sender_id != self.local_peer_id.as_str() {
            return Err(CoreError::PeerIdentityMismatch);
        }
        message.verify_signature(group)?;
        let bytes = message.canonical_bytes()?;
        self.send(&bytes).await
    }

    /// Receive strict canonical JSON, bind the sender to the authenticated
    /// remote peer, and verify the current FROST group signature and epoch.
    pub async fn recv_protocol_message(
        &self,
        group: &GroupPublicState,
    ) -> Result<ProtocolMessage, CoreError> {
        let bytes = self.recv().await?;
        let message = ProtocolMessage::from_canonical_bytes(&bytes)?;
        if message.sender_id != self.remote_peer_id.as_str() {
            return Err(CoreError::PeerIdentityMismatch);
        }
        message.verify_signature(group)?;
        Ok(message)
    }

    /// Close the channel after any in-flight send/receive finishes. The write
    /// lifecycle lock makes the state transition ordered: once this method
    /// returns, no later method can call `Stream::send` or `Stream::recv`.
    /// Callers should not wait on a pending `recv()` while concurrently
    /// invoking `close()`; `net::Stream` currently exposes no cancellation
    /// handle for a blocking read.
    pub async fn close(&self) {
        let _lifecycle = self.lifecycle.write().await;
        if !self.closed.swap(true, Ordering::AcqRel) {
            self.stream.close().await;
        }
    }
}

/// Noise XX initiator handshake. Both the local and expected remote peer IDs
/// are mixed into the Noise prologue, and the remote static key is pinned before
/// the transport state is returned.
pub async fn handshake_initiator(
    stream: Stream,
    local_identity: &NoiseIdentity,
    local_peer_id: PeerId,
    expected_peer: &ExpectedPeer,
) -> Result<NoiseSession, CoreError> {
    validate_peer_id(&local_peer_id)?;
    if local_peer_id == expected_peer.peer_id {
        stream.close().await;
        return Err(CoreError::InvalidRoster(
            "local and remote peer IDs are equal",
        ));
    }
    let prologue = match make_prologue(&local_peer_id, &expected_peer.peer_id, true) {
        Ok(prologue) => prologue,
        Err(error) => {
            stream.close().await;
            return Err(error);
        }
    };

    let result = async {
        let mut handshake = build_handshake(local_identity, &prologue, true)?;
        write_handshake(&stream, &mut handshake).await?;
        read_handshake(&stream, &mut handshake).await?;
        verify_remote_static(&handshake, expected_peer)?;
        write_handshake(&stream, &mut handshake).await?;
        finish_handshake(handshake)
    }
    .await;

    match result {
        Ok(transport) => Ok(NoiseSession::new(
            stream,
            transport,
            local_peer_id,
            expected_peer.peer_id.clone(),
        )),
        Err(error) => {
            stream.close().await;
            Err(error)
        }
    }
}

/// Noise XX responder handshake. The initiator identity is checked after the
/// final encrypted static-key message and before the session is exposed.
pub async fn handshake_responder(
    stream: Stream,
    local_identity: &NoiseIdentity,
    local_peer_id: PeerId,
    expected_peer: &ExpectedPeer,
) -> Result<NoiseSession, CoreError> {
    validate_peer_id(&local_peer_id)?;
    if local_peer_id == expected_peer.peer_id {
        stream.close().await;
        return Err(CoreError::InvalidRoster(
            "local and remote peer IDs are equal",
        ));
    }
    let prologue = match make_prologue(&local_peer_id, &expected_peer.peer_id, false) {
        Ok(prologue) => prologue,
        Err(error) => {
            stream.close().await;
            return Err(error);
        }
    };

    let result = async {
        let mut handshake = build_handshake(local_identity, &prologue, false)?;
        read_handshake(&stream, &mut handshake).await?;
        write_handshake(&stream, &mut handshake).await?;
        read_handshake(&stream, &mut handshake).await?;
        verify_remote_static(&handshake, expected_peer)?;
        finish_handshake(handshake)
    }
    .await;

    match result {
        Ok(transport) => Ok(NoiseSession::new(
            stream,
            transport,
            local_peer_id,
            expected_peer.peer_id.clone(),
        )),
        Err(error) => {
            stream.close().await;
            Err(error)
        }
    }
}

fn noise_params() -> Result<NoiseParams, CoreError> {
    NOISE_PATTERN
        .parse::<NoiseParams>()
        .map_err(|error| CoreError::Noise(error.to_string()))
}

fn build_handshake(
    identity: &NoiseIdentity,
    prologue: &[u8],
    initiator: bool,
) -> Result<HandshakeState, CoreError> {
    let builder = Builder::new(noise_params()?)
        .local_private_key(&identity.private_key)
        .map_err(|error| CoreError::Noise(error.to_string()))?
        .prologue(prologue)
        .map_err(|error| CoreError::Noise(error.to_string()))?;
    if initiator {
        builder
            .build_initiator()
            .map_err(|error| CoreError::Noise(error.to_string()))
    } else {
        builder
            .build_responder()
            .map_err(|error| CoreError::Noise(error.to_string()))
    }
}

async fn write_handshake(stream: &Stream, state: &mut HandshakeState) -> Result<(), CoreError> {
    let mut message = Zeroizing::new(vec![0_u8; NOISE_MAX_MESSAGE]);
    let written = state
        .write_message(&[], &mut message[..])
        .map_err(|error| CoreError::Noise(error.to_string()))?;
    message.truncate(written);
    stream.send(&message).await?;
    Ok(())
}

async fn read_handshake(stream: &Stream, state: &mut HandshakeState) -> Result<(), CoreError> {
    let message = stream.recv().await?;
    if message.len() > NOISE_MAX_MESSAGE {
        return Err(CoreError::FrameTooLarge {
            actual: message.len(),
            maximum: NOISE_MAX_MESSAGE,
        });
    }
    let mut payload = Zeroizing::new(vec![0_u8; NOISE_MAX_MESSAGE]);
    let written = state
        .read_message(&message, &mut payload[..])
        .map_err(|error| CoreError::Noise(error.to_string()))?;
    if written != 0 {
        return Err(CoreError::InvalidMessage(
            "Noise handshake payloads must be empty",
        ));
    }
    Ok(())
}

fn verify_remote_static(
    state: &HandshakeState,
    expected_peer: &ExpectedPeer,
) -> Result<(), CoreError> {
    match state.get_remote_static() {
        Some(actual) if actual == expected_peer.static_public_key => Ok(()),
        _ => Err(CoreError::PeerIdentityMismatch),
    }
}

fn finish_handshake(state: HandshakeState) -> Result<TransportState, CoreError> {
    if !state.is_handshake_finished() {
        return Err(CoreError::Noise("Noise XX handshake did not finish".into()));
    }
    state
        .into_transport_mode()
        .map_err(|error| CoreError::Noise(error.to_string()))
}

fn make_prologue(
    local_peer_id: &PeerId,
    remote_peer_id: &PeerId,
    local_is_initiator: bool,
) -> Result<Vec<u8>, CoreError> {
    validate_peer_id(local_peer_id)?;
    validate_peer_id(remote_peer_id)?;
    let (initiator, responder) = if local_is_initiator {
        (local_peer_id, remote_peer_id)
    } else {
        (remote_peer_id, local_peer_id)
    };
    let mut prologue = Vec::with_capacity(PROLOGUE_PREFIX.len() + 4 + 2 * 256);
    prologue.extend_from_slice(PROLOGUE_PREFIX);
    for peer_id in [initiator, responder] {
        let bytes = peer_id.as_str().as_bytes();
        let length = u16::try_from(bytes.len())
            .map_err(|_| CoreError::InvalidRoster("peer ID is too long"))?;
        prologue.extend_from_slice(&length.to_be_bytes());
        prologue.extend_from_slice(bytes);
    }
    Ok(prologue)
}

fn validate_peer_id(peer_id: &PeerId) -> Result<(), CoreError> {
    if peer_id.as_str().is_empty() || peer_id.as_str().len() > 256 {
        return Err(CoreError::InvalidRoster(
            "peer IDs must contain between 1 and 256 UTF-8 bytes",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn xx_handshake_authenticates_and_transports_messages() {
        let initiator = NoiseIdentity::generate().unwrap();
        let responder = NoiseIdentity::generate().unwrap();
        let initiator_id = PeerId::new("initiator");
        let responder_id = PeerId::new("responder");
        let expected_i = ExpectedPeer::new(responder_id.clone(), *responder.public_key()).unwrap();
        let expected_r = ExpectedPeer::new(initiator_id.clone(), *initiator.public_key()).unwrap();
        let (a, b) = crate::test_support::stream_pair().await;
        let (i, r) = tokio::join!(
            handshake_initiator(a, &initiator, initiator_id, &expected_i),
            handshake_responder(b, &responder, responder_id, &expected_r),
        );
        let i = i.unwrap();
        let r = r.unwrap();

        i.send(b"xx test").await.unwrap();
        assert_eq!(&*r.recv().await.unwrap(), b"xx test");
        r.send(b"reply").await.unwrap();
        assert_eq!(&*i.recv().await.unwrap(), b"reply");
    }

    #[tokio::test]
    async fn mismatched_pinned_static_key_rejects_handshake() {
        let initiator = NoiseIdentity::generate().unwrap();
        let responder = NoiseIdentity::generate().unwrap();
        let impostor = NoiseIdentity::generate().unwrap();
        let initiator_id = PeerId::new("initiator");
        let responder_id = PeerId::new("responder");
        let expected_i = ExpectedPeer::new(responder_id.clone(), *impostor.public_key()).unwrap();
        let expected_r = ExpectedPeer::new(initiator_id.clone(), *initiator.public_key()).unwrap();
        let (a, b) = crate::test_support::stream_pair().await;
        let (i, r) = tokio::join!(
            handshake_initiator(a, &initiator, initiator_id, &expected_i),
            handshake_responder(b, &responder, responder_id, &expected_r),
        );
        assert!(matches!(i, Err(CoreError::PeerIdentityMismatch)));
        assert!(r.is_err());
    }

    #[tokio::test]
    async fn closed_session_never_calls_stream_io_again() {
        let local = NoiseIdentity::generate().unwrap();
        let remote = NoiseIdentity::generate().unwrap();
        let local_id = PeerId::new("local");
        let remote_id = PeerId::new("remote");
        let expected_local = ExpectedPeer::new(local_id.clone(), *local.public_key()).unwrap();
        let expected_remote = ExpectedPeer::new(remote_id.clone(), *remote.public_key()).unwrap();
        let (a, b) = crate::test_support::stream_pair().await;
        let (left, right) = tokio::join!(
            handshake_initiator(a, &local, local_id, &expected_remote),
            handshake_responder(b, &remote, remote_id, &expected_local),
        );
        let left = left.unwrap();
        let right = right.unwrap();
        left.close().await;
        assert!(left.is_closed());
        assert!(matches!(
            left.send(b"after close").await,
            Err(CoreError::SessionClosed)
        ));
        assert!(matches!(left.recv().await, Err(CoreError::SessionClosed)));
        right.close().await;
    }

    #[test]
    fn identity_debug_redacts_private_key() {
        let identity = NoiseIdentity::generate().unwrap();
        let debug = format!("{identity:?}");
        assert!(debug.contains("REDACTED"));
        assert!(!debug.contains(&format!("{:02x?}", identity.private_key_bytes())));
    }
}
