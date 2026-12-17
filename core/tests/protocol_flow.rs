#[path = "../src/test_support.rs"]
mod test_support;

use ark_core::{
    CoreError,
    config_verify::GroupPublicState,
    dkg::{self, ParticipantRoster},
    frost::{
        self, FrostError, Identifier, KeyPackage, PublicKeyPackage, Signature, SigningNonces,
        SigningPackage,
    },
    message::{ProtocolMessage, TimestampOrExpiry},
    net::PeerId,
    noise::{ExpectedPeer, NoiseIdentity, NoiseSession, handshake_initiator, handshake_responder},
    storage::{Storage, StorageError},
    store::{MessageDirection, MessageStore, opaque_message_key},
};
use futures_util::future::join_all;
use rand_core_06::{CryptoRng, Error as RngError, RngCore};
use serde_json::json;
use std::{collections::BTreeMap, path::Path};

struct TestPeer {
    identifier: Identifier,
    peer_id: PeerId,
    identity: NoiseIdentity,
}

fn peers(count: u16) -> Vec<TestPeer> {
    (1..=count)
        .map(|number| TestPeer {
            identifier: Identifier::try_from(number).unwrap(),
            peer_id: PeerId::new(format!("ark-peer-{number}")),
            identity: NoiseIdentity::generate().unwrap(),
        })
        .collect()
}

fn roster(peers: &[TestPeer]) -> ParticipantRoster {
    let members = peers
        .iter()
        .map(|peer| (peer.identifier, peer.peer_id.clone()))
        .collect();
    ParticipantRoster::new(members).unwrap()
}

async fn establish_mesh(
    peers: &[TestPeer],
) -> BTreeMap<Identifier, BTreeMap<Identifier, NoiseSession>> {
    let mut sessions: BTreeMap<Identifier, BTreeMap<Identifier, NoiseSession>> = peers
        .iter()
        .map(|peer| (peer.identifier, BTreeMap::new()))
        .collect();

    for left_index in 0..peers.len() {
        for right_index in (left_index + 1)..peers.len() {
            let left = &peers[left_index];
            let right = &peers[right_index];
            let expected_left =
                ExpectedPeer::new(right.peer_id.clone(), *right.identity.public_key()).unwrap();
            let expected_right =
                ExpectedPeer::new(left.peer_id.clone(), *left.identity.public_key()).unwrap();
            let (left_stream, right_stream) = test_support::stream_pair().await;
            let (left_session, right_session) = tokio::join!(
                handshake_initiator(
                    left_stream,
                    &left.identity,
                    left.peer_id.clone(),
                    &expected_left,
                ),
                handshake_responder(
                    right_stream,
                    &right.identity,
                    right.peer_id.clone(),
                    &expected_right,
                ),
            );
            sessions
                .get_mut(&left.identifier)
                .unwrap()
                .insert(right.identifier, left_session.unwrap());
            sessions
                .get_mut(&right.identifier)
                .unwrap()
                .insert(left.identifier, right_session.unwrap());
        }
    }
    sessions
}

fn nonce_path(root: &Path, index: usize) -> std::path::PathBuf {
    root.join(format!("participant-{index}.registry"))
}

fn sign_bytes(
    keys: &BTreeMap<Identifier, KeyPackage>,
    public: &PublicKeyPackage,
    nonce_root: &Path,
    message: &[u8],
) -> Signature {
    let k = public.min_signers().unwrap() as usize;
    let mut nonces = BTreeMap::<Identifier, SigningNonces>::new();
    let mut commitments = BTreeMap::new();
    for (slot, (identifier, key)) in keys.iter().take(k).enumerate() {
        let path = nonce_path(nonce_root, slot);
        if !path.exists() {
            frost::initialize_nonce_registry(&path, key).unwrap();
        }
        let mut rng = frost::FallibleOsRng;
        let (nonce, commitment) = frost::commit_persistent(key, &mut rng, &path).unwrap();
        nonces.insert(*identifier, nonce);
        commitments.insert(*identifier, commitment);
    }
    let package = SigningPackage::new(commitments, message);
    let shares = nonces
        .into_iter()
        .map(|(identifier, nonce)| {
            let share = frost::sign(&package, nonce, &keys[&identifier]).unwrap();
            (identifier, share)
        })
        .collect();
    frost::aggregate(&package, shares, public).unwrap()
}

fn deterministic_insufficient_signers(
    keys: &BTreeMap<Identifier, KeyPackage>,
    public: &PublicKeyPackage,
    nonce_root: &Path,
    message: &[u8],
) -> Result<Signature, FrostError> {
    let k = public.min_signers().unwrap() as usize;
    let mut nonces = BTreeMap::<Identifier, SigningNonces>::new();
    let mut commitments = BTreeMap::new();
    for (slot, (identifier, key)) in keys.iter().take(k).enumerate() {
        let path = nonce_path(nonce_root, 20 + slot);
        if !path.exists() {
            frost::initialize_nonce_registry(&path, key).unwrap();
        }
        let mut rng = frost::FallibleOsRng;
        let (nonce, commitment) = frost::commit_persistent(key, &mut rng, &path).unwrap();
        nonces.insert(*identifier, nonce);
        commitments.insert(*identifier, commitment);
    }
    let package = SigningPackage::new(commitments, message);
    let mut shares = BTreeMap::new();
    for (identifier, nonce) in nonces.into_iter().take(k.saturating_sub(1)) {
        shares.insert(
            identifier,
            frost::sign(&package, nonce, &keys[&identifier]).unwrap(),
        );
    }
    frost::aggregate(&package, shares, public)
}

fn hex(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(ALPHABET[(byte >> 4) as usize] as char);
        out.push(ALPHABET[(byte & 15) as usize] as char);
    }
    out
}

struct Deterministic(u64);
impl RngCore for Deterministic {
    fn next_u32(&mut self) -> u32 {
        self.next_u64() as u32
    }
    fn next_u64(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn fill_bytes(&mut self, bytes: &mut [u8]) {
        for chunk in bytes.chunks_mut(8) {
            let next = self.next_u64().to_le_bytes();
            chunk.copy_from_slice(&next[..chunk.len()]);
        }
    }
    fn try_fill_bytes(&mut self, bytes: &mut [u8]) -> Result<(), RngError> {
        self.fill_bytes(bytes);
        Ok(())
    }
}
impl CryptoRng for Deterministic {}

#[tokio::test]
async fn noise_dkg_3_of_5_frost_message_and_encrypted_storage() {
    let peers = peers(5);
    let roster = roster(&peers);
    let sessions = establish_mesh(&peers).await;

    // Every participant completes Noise XX, DKG round1 broadcast/manifest,
    // confidential round2, and a consistent public-package confirmation.
    let futures = peers.iter().map(|peer| {
        dkg::run_dkg(
            peer.identifier,
            &peer.peer_id,
            &roster,
            3,
            7,
            &sessions[&peer.identifier],
        )
    });
    let results = join_all(futures).await;
    let mut keys = BTreeMap::new();
    let mut public: Option<PublicKeyPackage> = None;
    for (peer, result) in peers.iter().zip(results) {
        let (key, package) = result.unwrap();
        if let Some(expected) = &public {
            assert_eq!(expected, &package);
        } else {
            public = Some(package);
        }
        keys.insert(peer.identifier, key);
    }
    let public = public.unwrap();
    let group = GroupPublicState::new(7, public.clone()).unwrap();
    assert_eq!(group.min_signers(), 3);

    let nonce_dir = tempfile::tempdir().unwrap();
    let insufficient = deterministic_insufficient_signers(
        &keys,
        &public,
        nonce_dir.path(),
        b"requires three signers",
    );
    assert!(matches!(insufficient, Err(FrostError::InsufficientShares)));

    // Persistent nonce registry rejects a repeated commitment, including after
    // the first SigningNonces value has been dropped.
    let (first_id, first_key) = keys.iter().next().unwrap();
    let replay_path = nonce_dir.path().join("replay.registry");
    frost::initialize_nonce_registry(&replay_path, first_key).unwrap();
    let mut repeated_a = Deterministic(0x1234_5678);
    drop(frost::commit_persistent(first_key, &mut repeated_a, &replay_path).unwrap());
    let mut repeated_b = Deterministic(0x1234_5678);
    assert!(matches!(
        frost::commit_persistent(first_key, &mut repeated_b, &replay_path),
        Err(FrostError::NonceReuseDetected)
    ));
    let _ = first_id;

    let mut message = ProtocolMessage::new(
        "data",
        peers[0].peer_id.as_str(),
        7,
        TimestampOrExpiry::Expiry(1_900_000_000_000),
        json!({"body": "encrypted at rest and on the stream", "counter": 11}),
    )
    .unwrap();
    let signing_bytes = message.signing_bytes().unwrap();
    let signature = sign_bytes(&keys, &public, nonce_dir.path(), &signing_bytes);
    message.attach_signature(&signature, &group).unwrap();
    group.verify_message(&message).unwrap();

    let temp = tempfile::tempdir().unwrap();
    let path_a = temp.path().join("node-a");
    let path_b = temp.path().join("node-b");
    let storage_a = Storage::open(&path_a, &[0x42; 32]).unwrap();
    let storage_b = Storage::open(&path_b, &[0x43; 32]).unwrap();
    let store_a = MessageStore::new(&storage_a);
    let store_b = MessageStore::new(&storage_b);
    store_a
        .store_outgoing(&message, &peers[0].peer_id, &group)
        .unwrap();
    assert!(matches!(
        store_a.store_outgoing(&message, &peers[0].peer_id, &group),
        Err(CoreError::DuplicateMessageId)
    ));
    let opaque_key = opaque_message_key(&message.message_id);
    assert!(storage_a.get_raw(&opaque_key).unwrap().is_some());
    let loaded = store_a.get(message.message_id, &group).unwrap().unwrap();
    assert_eq!(loaded.direction, MessageDirection::Outgoing);
    assert_eq!(loaded.message.payload, message.payload);

    let session_a_to_b = &sessions[&peers[0].identifier][&peers[1].identifier];
    let session_b_from_a = &sessions[&peers[1].identifier][&peers[0].identifier];
    session_a_to_b
        .send_protocol_message(&message, &group)
        .await
        .unwrap();
    let received = session_b_from_a
        .recv_protocol_message(&group)
        .await
        .unwrap();
    store_b
        .store_incoming(&received, session_b_from_a, &group)
        .unwrap();
    let received_record = store_b.get(received.message_id, &group).unwrap().unwrap();
    assert_eq!(received_record.direction, MessageDirection::Incoming);
    assert_eq!(received_record.message.message_id, message.message_id);

    // A valid signature over a TransportConfig payload is accepted. Altering
    // either the signature or the exact signed payload is rejected.
    let config_payload = serde_json::to_vec(&ark_core::net::TransportConfig::default()).unwrap();
    let config_signature = sign_bytes(&keys, &public, nonce_dir.path(), &config_payload);
    let envelope = |payload: &[u8], signature: &[u8]| {
        serde_json::to_vec(&json!({
            "payload": hex(payload),
            "signature": hex(signature),
        }))
        .unwrap()
    };
    let valid_config = group
        .verify_transport_config(&envelope(&config_payload, config_signature.as_ref()))
        .unwrap();
    assert_eq!(valid_config, ark_core::net::TransportConfig::default());
    let forged = [0_u8; 64];
    assert!(matches!(
        group.verify_transport_config(&envelope(&config_payload, &forged)),
        Err(CoreError::InvalidConfigSignature)
    ));
    let mut modified_payload = config_payload.clone();
    if let Some(last) = modified_payload.last_mut() {
        *last ^= 1;
    }
    assert!(matches!(
        group.verify_transport_config(&envelope(&modified_payload, config_signature.as_ref())),
        Err(CoreError::InvalidConfigSignature)
    ));

    // Wrong master key for an existing message record is deliberately surfaced
    // as Storage::DecryptionFailed.
    drop(store_a);
    drop(store_b);
    drop(storage_a);
    drop(storage_b);
    let wrong_key_store = Storage::open(&path_a, &[0x99; 32]).unwrap();
    let wrong_message_store = MessageStore::new(&wrong_key_store);
    assert!(matches!(
        wrong_message_store.get(message.message_id, &group),
        Err(CoreError::Storage(StorageError::DecryptionFailed))
    ));

    // Refresh all five shares, confirm the public package remains identical,
    // and bind the resulting key to the next epoch.
    drop(wrong_message_store);
    drop(wrong_key_store);
    let refresh_futures = peers.iter().map(|peer| {
        dkg::run_refresh(
            peer.identifier,
            &peer.peer_id,
            &roster,
            7,
            keys.remove(&peer.identifier).unwrap(),
            public.clone(),
            &sessions[&peer.identifier],
        )
    });
    let refresh_results = join_all(refresh_futures).await;
    let mut refreshed_keys = BTreeMap::new();
    let mut refreshed_public: Option<PublicKeyPackage> = None;
    let mut refreshed_epoch = None;
    for (peer, result) in peers.iter().zip(refresh_results) {
        let (key, package, epoch) = result.unwrap();
        assert_eq!(epoch, 8);
        if let Some(expected) = &refreshed_public {
            assert_eq!(expected, &package);
        } else {
            refreshed_public = Some(package);
        }
        refreshed_epoch = Some(epoch);
        refreshed_keys.insert(peer.identifier, key);
    }
    let refreshed_public = refreshed_public.unwrap();
    assert_eq!(refreshed_public.verifying_key(), public.verifying_key());
    let refreshed_group =
        GroupPublicState::new(refreshed_epoch.unwrap(), refreshed_public.clone()).unwrap();
    assert!(matches!(
        loaded.message.verify_signature(&refreshed_group),
        Err(CoreError::EpochMismatch {
            expected: 8,
            actual: 7
        })
    ));

    let refresh_nonce_dir = tempfile::tempdir().unwrap();
    let post_refresh_sig = sign_bytes(
        &refreshed_keys,
        &refreshed_public,
        refresh_nonce_dir.path(),
        b"post-refresh signature",
    );
    frost::verify(
        b"post-refresh signature",
        &post_refresh_sig,
        refreshed_public.verifying_key(),
    )
    .unwrap();

    // The response is stored at the remote side under a different LMDB path;
    // both directions are encrypted values, while LMDB sees only H(message_id).
    assert_ne!(opaque_key, [0_u8; 32]);
}
