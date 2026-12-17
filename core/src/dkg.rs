//! FROST DKG and proactive-refresh orchestration over authenticated Noise
//! sessions. Round one sends the same package bytes to every participant and
//! checks full-roster manifests; round two sends one recipient-specific package
//! over the already authenticated, encrypted peer channel.

use crate::{
    CoreError,
    canonical::{parse_canonical, to_zeroizing_vec},
    frost::{self, Identifier, KeyPackage, PublicKeyPackage},
    noise::{NOISE_MAX_PLAINTEXT, NoiseSession},
};
use net::PeerId;
use serde::{Deserialize, Serialize, de::DeserializeOwned, ser::SerializeSeq};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, HashSet},
    fmt,
};
use zeroize::Zeroizing;

const WIRE_VERSION: u16 = 1;

/// Immutable participant mapping established by the caller's trusted roster.
/// Every remote entry must match the `peer_id` authenticated by Noise.
#[derive(Clone, Debug)]
pub struct ParticipantRoster {
    members: BTreeMap<Identifier, PeerId>,
}

impl ParticipantRoster {
    pub fn new(members: BTreeMap<Identifier, PeerId>) -> Result<Self, CoreError> {
        if !(2..=255).contains(&members.len()) {
            return Err(CoreError::InvalidRoster(
                "participant count must be in 2..=255",
            ));
        }
        let mut peer_ids = HashSet::with_capacity(members.len());
        for peer_id in members.values() {
            if peer_id.as_str().is_empty() || peer_id.as_str().len() > 256 {
                return Err(CoreError::InvalidRoster("invalid peer_id in roster"));
            }
            if !peer_ids.insert(peer_id.as_str().to_owned()) {
                return Err(CoreError::InvalidRoster(
                    "one peer_id cannot own multiple FROST identifiers",
                ));
            }
        }
        Ok(Self { members })
    }

    pub fn members(&self) -> &BTreeMap<Identifier, PeerId> {
        &self.members
    }

    pub fn len(&self) -> usize {
        self.members.len()
    }

    pub fn is_empty(&self) -> bool {
        self.members.is_empty()
    }
}

/// Run one complete FROST DKG epoch. The returned public package must be
/// checked/persisted together with the local key package and epoch by the
/// caller before signing is enabled.
pub async fn run_dkg(
    local_identifier: Identifier,
    local_peer_id: &PeerId,
    roster: &ParticipantRoster,
    threshold: u16,
    epoch_id: u64,
    sessions: &BTreeMap<Identifier, NoiseSession>,
) -> Result<(KeyPackage, PublicKeyPackage), CoreError> {
    validate_inputs(local_identifier, local_peer_id, roster, sessions, threshold)?;
    let n = u16::try_from(roster.len())
        .map_err(|_| CoreError::InvalidRoster("participant count does not fit u16"))?;
    let mut rng = frost::FallibleOsRng;
    let (round1_secret, round1_local) =
        frost::dkg::dkg_part1(local_identifier, n, threshold, &mut rng)?;
    let round1_remote = run_round1(
        ProtocolKind::Dkg,
        local_identifier,
        roster,
        sessions,
        epoch_id,
        &round1_local,
    )
    .await?;

    let (round2_secret, round2_local) = frost::dkg::dkg_part2(round1_secret, &round1_remote)?;
    let round2_remote = run_round2(
        ProtocolKind::Dkg,
        local_identifier,
        roster,
        sessions,
        epoch_id,
        &round2_local,
    )
    .await?;
    let (key_package, public_key_package) =
        frost::dkg::dkg_part3(round2_secret, &round1_remote, &round2_remote)?;
    if public_key_package.min_signers() != Some(threshold) {
        return Err(CoreError::DkgInconsistent);
    }
    confirm_public_package(
        ProtocolKind::Dkg,
        local_identifier,
        roster,
        sessions,
        epoch_id,
        &public_key_package,
    )
    .await?;
    Ok((key_package, public_key_package))
}

/// Run a proactive refresh without changing the participant set, threshold, or
/// group verifying key. The new epoch is exactly `old_epoch + 1`.
pub async fn run_refresh(
    local_identifier: Identifier,
    local_peer_id: &PeerId,
    roster: &ParticipantRoster,
    old_epoch: u64,
    old_key_package: KeyPackage,
    old_public_key_package: PublicKeyPackage,
    sessions: &BTreeMap<Identifier, NoiseSession>,
) -> Result<(KeyPackage, PublicKeyPackage, u64), CoreError> {
    let threshold = old_public_key_package
        .min_signers()
        .ok_or(CoreError::InvalidPublicKeyPackage)?;
    validate_inputs(local_identifier, local_peer_id, roster, sessions, threshold)?;
    let new_epoch = old_epoch
        .checked_add(1)
        .ok_or(CoreError::InvalidRoster("epoch overflow"))?;
    let old_public_for_check = old_public_key_package.clone();
    let n = u16::try_from(roster.len())
        .map_err(|_| CoreError::InvalidRoster("participant count does not fit u16"))?;
    let mut rng = frost::FallibleOsRng;
    let (round1_secret, round1_local) =
        frost::refresh::refresh_part1(local_identifier, n, threshold, &mut rng)?;
    let round1_remote = run_round1(
        ProtocolKind::Refresh,
        local_identifier,
        roster,
        sessions,
        new_epoch,
        &round1_local,
    )
    .await?;

    let (round2_secret, round2_local) =
        frost::refresh::refresh_part2(round1_secret, &round1_remote)?;
    let round2_remote = run_round2(
        ProtocolKind::Refresh,
        local_identifier,
        roster,
        sessions,
        new_epoch,
        &round2_local,
    )
    .await?;
    let (key_package, public_key_package) = frost::refresh::refresh_shares(
        round2_secret,
        &round1_remote,
        &round2_remote,
        old_public_key_package,
        old_key_package,
    )?;
    if public_key_package.min_signers() != Some(threshold)
        || public_key_package.verifying_key() != old_public_for_check.verifying_key()
    {
        return Err(CoreError::DkgInconsistent);
    }
    confirm_public_package(
        ProtocolKind::Refresh,
        local_identifier,
        roster,
        sessions,
        new_epoch,
        &public_key_package,
    )
    .await?;
    Ok((key_package, public_key_package, new_epoch))
}

fn validate_inputs(
    local_identifier: Identifier,
    local_peer_id: &PeerId,
    roster: &ParticipantRoster,
    sessions: &BTreeMap<Identifier, NoiseSession>,
    threshold: u16,
) -> Result<(), CoreError> {
    if roster.members.get(&local_identifier) != Some(local_peer_id) {
        return Err(CoreError::InvalidRoster(
            "local identifier is not bound to the local peer_id",
        ));
    }
    let n = roster.members.len();
    if threshold < 2 || usize::from(threshold) > n {
        return Err(CoreError::InvalidRoster("invalid FROST threshold"));
    }
    if sessions.len() != n - 1 {
        return Err(CoreError::InvalidRoster(
            "one established Noise session is required for every other participant",
        ));
    }
    for (identifier, peer_id) in &roster.members {
        if *identifier == local_identifier {
            continue;
        }
        let session = sessions.get(identifier).ok_or(CoreError::InvalidRoster(
            "Noise session map does not match participant identifiers",
        ))?;
        if session.is_closed() {
            return Err(CoreError::SessionClosed);
        }
        // The roster entry binds a FROST identifier to a Noise-authenticated
        // peer on both ends of the channel, not only at the remote endpoint.
        if session.local_peer_id() != local_peer_id || session.remote_peer_id() != peer_id {
            return Err(CoreError::PeerIdentityMismatch);
        }
    }
    if sessions.contains_key(&local_identifier) {
        return Err(CoreError::InvalidRoster(
            "local participant must not have a self-session",
        ));
    }
    Ok(())
}

async fn run_round1<T>(
    protocol: ProtocolKind,
    local_identifier: Identifier,
    roster: &ParticipantRoster,
    sessions: &BTreeMap<Identifier, NoiseSession>,
    epoch_id: u64,
    local_package: &T,
) -> Result<BTreeMap<Identifier, T>, CoreError>
where
    T: Serialize + DeserializeOwned + Clone,
{
    let local_package_bytes = to_zeroizing_vec(local_package)?;
    let local_digest: [u8; 32] = Sha256::digest(&local_package_bytes).into();
    let local_frame = DkgFrame {
        version: WIRE_VERSION,
        protocol,
        epoch_id,
        sender_identifier: local_identifier.serialize(),
        body: FrameBody::Round1 {
            package: SecretBytes(Zeroizing::new(local_package_bytes.to_vec())),
        },
    };
    let local_wire = encode_frame(&local_frame)?;

    // The exact same serialized bytes are broadcast to each authenticated peer.
    for (identifier, _) in &roster.members {
        if *identifier != local_identifier {
            sessions
                .get(identifier)
                .ok_or(CoreError::InvalidRoster("missing round1 session"))?
                .send(&local_wire)
                .await?;
        }
    }

    let mut packages = BTreeMap::new();
    packages.insert(local_identifier, local_package.clone());
    let mut digests = BTreeMap::new();
    digests.insert(local_identifier, local_digest);

    for (identifier, _) in &roster.members {
        if *identifier == local_identifier {
            continue;
        }
        let session = sessions
            .get(identifier)
            .ok_or(CoreError::InvalidRoster("missing round1 session"))?;
        let frame = receive_frame(session).await?;
        validate_frame(&frame, protocol, epoch_id, *identifier)?;
        let package_bytes = match frame.body {
            FrameBody::Round1 { package } => package.0,
            _ => return Err(CoreError::DkgProtocol("expected round1 package")),
        };
        let package: T = serde_json::from_slice(&package_bytes)
            .map_err(|error| CoreError::Serialization(error.to_string()))?;
        let canonical = to_zeroizing_vec(&package)?;
        if canonical.as_slice() != package_bytes.as_slice() {
            return Err(CoreError::DkgProtocol("round1 package is not canonical"));
        }
        let digest: [u8; 32] = Sha256::digest(&package_bytes).into();
        packages.insert(*identifier, package);
        digests.insert(*identifier, digest);
    }

    let entries = digests
        .iter()
        .map(|(identifier, digest)| ManifestEntry {
            identifier: identifier.serialize(),
            digest: *digest,
        })
        .collect::<Vec<_>>();
    let manifest_frame = DkgFrame {
        version: WIRE_VERSION,
        protocol,
        epoch_id,
        sender_identifier: local_identifier.serialize(),
        body: FrameBody::Manifest {
            entries: entries.clone(),
        },
    };
    let manifest_wire = encode_frame(&manifest_frame)?;
    for (identifier, _) in &roster.members {
        if *identifier != local_identifier {
            sessions
                .get(identifier)
                .ok_or(CoreError::InvalidRoster("missing manifest session"))?
                .send(&manifest_wire)
                .await?;
        }
    }
    for (identifier, _) in &roster.members {
        if *identifier == local_identifier {
            continue;
        }
        let frame = receive_frame(
            sessions
                .get(identifier)
                .ok_or(CoreError::InvalidRoster("missing manifest session"))?,
        )
        .await?;
        validate_frame(&frame, protocol, epoch_id, *identifier)?;
        match frame.body {
            FrameBody::Manifest { entries: received } if received == entries => {}
            _ => return Err(CoreError::DkgInconsistent),
        }
    }

    packages.remove(&local_identifier);
    Ok(packages)
}

async fn run_round2<T>(
    protocol: ProtocolKind,
    local_identifier: Identifier,
    roster: &ParticipantRoster,
    sessions: &BTreeMap<Identifier, NoiseSession>,
    epoch_id: u64,
    local_packages: &BTreeMap<Identifier, T>,
) -> Result<BTreeMap<Identifier, T>, CoreError>
where
    T: Serialize + DeserializeOwned,
{
    if local_packages.len() != roster.len() - 1 {
        return Err(CoreError::DkgProtocol(
            "round2 package count does not match roster",
        ));
    }
    for (recipient, _) in &roster.members {
        if *recipient == local_identifier {
            continue;
        }
        let package = local_packages.get(recipient).ok_or(CoreError::DkgProtocol(
            "missing recipient-specific round2 package",
        ))?;
        let package_bytes = to_zeroizing_vec(package)?;
        let frame = DkgFrame {
            version: WIRE_VERSION,
            protocol,
            epoch_id,
            sender_identifier: local_identifier.serialize(),
            body: FrameBody::Round2 {
                recipient_identifier: recipient.serialize(),
                package: SecretBytes(Zeroizing::new(package_bytes.to_vec())),
            },
        };
        let wire = encode_frame(&frame)?;
        sessions
            .get(recipient)
            .ok_or(CoreError::InvalidRoster("missing round2 session"))?
            .send(&wire)
            .await?;
    }

    let mut packages = BTreeMap::new();
    for (sender, _) in &roster.members {
        if *sender == local_identifier {
            continue;
        }
        let frame = receive_frame(
            sessions
                .get(sender)
                .ok_or(CoreError::InvalidRoster("missing round2 session"))?,
        )
        .await?;
        validate_frame(&frame, protocol, epoch_id, *sender)?;
        let package_bytes = match frame.body {
            FrameBody::Round2 {
                recipient_identifier,
                package,
            } if recipient_identifier == local_identifier.serialize() => package.0,
            FrameBody::Round2 { .. } => {
                return Err(CoreError::DkgProtocol(
                    "round2 package addressed to another identifier",
                ));
            }
            _ => {
                return Err(CoreError::DkgProtocol(
                    "expected per-recipient round2 package",
                ));
            }
        };
        let package: T = serde_json::from_slice(&package_bytes)
            .map_err(|error| CoreError::Serialization(error.to_string()))?;
        let canonical = to_zeroizing_vec(&package)?;
        if canonical.as_slice() != package_bytes.as_slice() {
            return Err(CoreError::DkgProtocol("round2 package is not canonical"));
        }
        packages.insert(*sender, package);
    }
    Ok(packages)
}

async fn confirm_public_package(
    protocol: ProtocolKind,
    local_identifier: Identifier,
    roster: &ParticipantRoster,
    sessions: &BTreeMap<Identifier, NoiseSession>,
    epoch_id: u64,
    public_key_package: &PublicKeyPackage,
) -> Result<(), CoreError> {
    let canonical = to_zeroizing_vec(public_key_package)?;
    let digest: [u8; 32] = Sha256::digest(&canonical).into();
    let frame = DkgFrame {
        version: WIRE_VERSION,
        protocol,
        epoch_id,
        sender_identifier: local_identifier.serialize(),
        body: FrameBody::Complete {
            public_key_hash: digest,
        },
    };
    let wire = encode_frame(&frame)?;
    for (identifier, _) in &roster.members {
        if *identifier != local_identifier {
            sessions
                .get(identifier)
                .ok_or(CoreError::InvalidRoster("missing completion session"))?
                .send(&wire)
                .await?;
        }
    }
    for (identifier, _) in &roster.members {
        if *identifier == local_identifier {
            continue;
        }
        let frame = receive_frame(
            sessions
                .get(identifier)
                .ok_or(CoreError::InvalidRoster("missing completion session"))?,
        )
        .await?;
        validate_frame(&frame, protocol, epoch_id, *identifier)?;
        match frame.body {
            FrameBody::Complete {
                public_key_hash: received,
            } if received == digest => {}
            _ => return Err(CoreError::DkgInconsistent),
        }
    }
    Ok(())
}

async fn receive_frame(session: &NoiseSession) -> Result<DkgFrame, CoreError> {
    let bytes = session.recv().await?;
    parse_canonical(&bytes, NOISE_MAX_PLAINTEXT).map_err(|error| match error {
        CoreError::FrameTooLarge { actual, maximum } => {
            CoreError::FrameTooLarge { actual, maximum }
        }
        _ => CoreError::DkgProtocol("invalid or non-canonical DKG frame"),
    })
}

fn encode_frame(frame: &DkgFrame) -> Result<Zeroizing<Vec<u8>>, CoreError> {
    let bytes = to_zeroizing_vec(frame)?;
    if bytes.len() > NOISE_MAX_PLAINTEXT {
        return Err(CoreError::FrameTooLarge {
            actual: bytes.len(),
            maximum: NOISE_MAX_PLAINTEXT,
        });
    }
    Ok(bytes)
}

fn validate_frame(
    frame: &DkgFrame,
    protocol: ProtocolKind,
    epoch_id: u64,
    expected_sender: Identifier,
) -> Result<(), CoreError> {
    if frame.version != WIRE_VERSION || frame.protocol != protocol || frame.epoch_id != epoch_id {
        return Err(CoreError::DkgProtocol(
            "wrong version, protocol, or epoch in frame",
        ));
    }
    if frame.sender_identifier != expected_sender.serialize() {
        return Err(CoreError::PeerIdentityMismatch);
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum ProtocolKind {
    Dkg,
    Refresh,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct DkgFrame {
    version: u16,
    protocol: ProtocolKind,
    epoch_id: u64,
    sender_identifier: Vec<u8>,
    body: FrameBody,
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "phase", content = "payload", rename_all = "snake_case")]
enum FrameBody {
    Round1 {
        package: SecretBytes,
    },
    Manifest {
        entries: Vec<ManifestEntry>,
    },
    Round2 {
        recipient_identifier: Vec<u8>,
        package: SecretBytes,
    },
    Complete {
        public_key_hash: [u8; 32],
    },
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ManifestEntry {
    identifier: Vec<u8>,
    digest: [u8; 32],
}

/// Secret package serialization/deserialization that zeroizes its backing
/// buffer, including serde error paths.
struct SecretBytes(Zeroizing<Vec<u8>>);

impl fmt::Debug for SecretBytes {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_tuple("SecretBytes")
            .field(&format_args!("[REDACTED; {} bytes]", self.0.len()))
            .finish()
    }
}

impl Serialize for SecretBytes {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut sequence = serializer.serialize_seq(Some(self.0.len()))?;
        for byte in self.0.iter() {
            sequence.serialize_element(byte)?;
        }
        sequence.end()
    }
}

impl<'de> Deserialize<'de> for SecretBytes {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct SecretBytesVisitor;
        impl<'de> serde::de::Visitor<'de> for SecretBytesVisitor {
            type Value = SecretBytes;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a bounded byte sequence")
            }

            fn visit_seq<A: serde::de::SeqAccess<'de>>(
                self,
                mut sequence: A,
            ) -> Result<Self::Value, A::Error> {
                use serde::de::Error as _;
                let mut bytes = Zeroizing::new(Vec::new());
                while let Some(byte) = sequence.next_element::<u8>()? {
                    if bytes.len() >= NOISE_MAX_PLAINTEXT {
                        return Err(A::Error::custom("secret package exceeds frame limit"));
                    }
                    bytes.push(byte);
                }
                Ok(SecretBytes(bytes))
            }
        }
        deserializer.deserialize_seq(SecretBytesVisitor)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::noise::{ExpectedPeer, NoiseIdentity, handshake_initiator, handshake_responder};

    #[tokio::test]
    async fn roster_identifier_requires_local_and_remote_noise_peer_binding() {
        let local_identifier = Identifier::try_from(1_u16).unwrap();
        let remote_identifier = Identifier::try_from(2_u16).unwrap();
        let roster_local_peer = PeerId::new("roster-local");
        let actual_local_peer = PeerId::new("different-local");
        let remote_peer = PeerId::new("remote");
        let local_identity = NoiseIdentity::generate().unwrap();
        let remote_identity = NoiseIdentity::generate().unwrap();
        let expected_remote =
            ExpectedPeer::new(remote_peer.clone(), *remote_identity.public_key()).unwrap();
        let expected_local =
            ExpectedPeer::new(actual_local_peer.clone(), *local_identity.public_key()).unwrap();
        let (left_stream, right_stream) = crate::test_support::stream_pair().await;
        let (local_session, remote_session) = tokio::join!(
            handshake_initiator(
                left_stream,
                &local_identity,
                actual_local_peer,
                &expected_remote,
            ),
            handshake_responder(
                right_stream,
                &remote_identity,
                remote_peer.clone(),
                &expected_local,
            ),
        );
        let local_session = local_session.unwrap();
        let remote_session = remote_session.unwrap();
        let roster = ParticipantRoster::new(BTreeMap::from([
            (local_identifier, roster_local_peer.clone()),
            (remote_identifier, remote_peer),
        ]))
        .unwrap();
        let sessions = BTreeMap::from([(remote_identifier, local_session)]);

        assert!(matches!(
            validate_inputs(local_identifier, &roster_local_peer, &roster, &sessions, 2,),
            Err(CoreError::PeerIdentityMismatch)
        ));

        sessions.get(&remote_identifier).unwrap().close().await;
        remote_session.close().await;
    }
}
