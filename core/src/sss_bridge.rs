//! Safe SSS hand-off between callers, Noise sessions, and encrypted Storage.
//!
//! The threshold is always an explicit trusted argument. Encoded metadata is
//! checked against it and never used to choose the reconstruction threshold.
//! Noise transport AEAD authenticates and encrypts each transferred envelope;
//! Storage's existing AEAD authenticates records at rest.

use crate::{CoreError, noise::NoiseSession};
use net::PeerId;
use rand_core::{CryptoRng, Rng};
use sha2::{Digest, Sha256};
use sss::Share;
use std::fmt;
use storage::Storage;
use zeroize::Zeroizing;

const RECORD_MAGIC: &[u8; 4] = b"ASSS";
const RECORD_VERSION: u8 = 1;
const RECORD_HEADER_LEN: usize = 9;
const SHARE_KEY_DOMAIN: &[u8] = b"m1sa:core:sss-store:v1\0";
const MAX_SHARE_LEN: usize = 1024;

/// Threshold trusted by the roster/configuration layer, independent of any
/// individual `sss::Share` or bytes received from the network.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TrustedThreshold {
    threshold: u8,
    participants: u8,
}

impl TrustedThreshold {
    pub fn new(threshold: u8, participants: u8) -> Result<Self, CoreError> {
        if threshold < 2 || participants < 2 || threshold > participants {
            return Err(CoreError::InvalidRoster(
                "SSS threshold must satisfy 2 <= k <= n <= 255",
            ));
        }
        Ok(Self {
            threshold,
            participants,
        })
    }

    pub fn threshold(self) -> u8 {
        self.threshold
    }

    pub fn participants(self) -> u8 {
        self.participants
    }
}

/// A share accepted only after authenticated Noise transport or encrypted
/// Storage has verified its record. The inner `sss::Share` cannot be extracted
/// by callers, so reconstruction cannot accidentally consume an unauthenticated
/// share returned by `split_secret` or constructed elsewhere.
#[derive(Debug)]
pub struct AuthenticatedShare {
    share: Share,
}

impl AuthenticatedShare {
    pub fn index(&self) -> u8 {
        self.share.index()
    }

    pub fn data(&self) -> &[u8] {
        self.share.data()
    }

    pub fn threshold(&self) -> u8 {
        self.share.threshold()
    }
}

/// Opaque, domain-separated key for a stored share slot. Raw peer names never
/// reach LMDB.
#[derive(Clone, Copy, Eq, PartialEq, Hash)]
pub struct OpaqueShareKey([u8; 32]);

impl OpaqueShareKey {
    pub fn for_peer(peer_id: &PeerId, epoch_id: u64, share_index: u8) -> Result<Self, CoreError> {
        if peer_id.as_str().is_empty() || peer_id.as_str().len() > 256 || share_index == 0 {
            return Err(CoreError::InvalidShareRecord);
        }
        let peer_bytes = peer_id.as_str().as_bytes();
        let peer_len =
            u16::try_from(peer_bytes.len()).map_err(|_| CoreError::InvalidShareRecord)?;
        let mut hasher = Sha256::new();
        hasher.update(SHARE_KEY_DOMAIN);
        hasher.update(peer_len.to_be_bytes());
        hasher.update(peer_bytes);
        hasher.update(epoch_id.to_be_bytes());
        hasher.update([share_index]);
        Ok(Self(hasher.finalize().into()))
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl fmt::Debug for OpaqueShareKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("OpaqueShareKey([SHA-256 digest])")
    }
}

/// Delegate splitting to the existing SSS implementation with a caller-owned
/// cryptographic RNG and a threshold taken from trusted configuration.
pub fn split_secret<R: Rng + CryptoRng>(
    secret: &[u8],
    trusted: TrustedThreshold,
    rng: &mut R,
) -> Result<Vec<Share>, CoreError> {
    Ok(sss::split(
        secret,
        trusted.threshold,
        trusted.participants,
        rng,
    )?)
}

/// Validate authenticated shares against the trusted threshold and delegate
/// length/index checks to the existing `sss` crate.
pub fn validate_shares(
    shares: &[AuthenticatedShare],
    trusted: TrustedThreshold,
    expected_len: Option<usize>,
) -> Result<(), CoreError> {
    for authenticated in shares {
        if authenticated.threshold() != trusted.threshold {
            return Err(CoreError::ThresholdMismatch {
                expected: trusted.threshold,
                actual: authenticated.threshold(),
            });
        }
        if authenticated.index() > trusted.participants {
            return Err(CoreError::InvalidShareRecord);
        }
    }
    let validation_copies = shares
        .iter()
        .map(|authenticated| {
            Share::from_parts(
                authenticated.index(),
                authenticated.data().to_vec(),
                authenticated.threshold(),
            )
        })
        .collect::<Result<Vec<_>, _>>()?;
    sss::validate(&validation_copies, expected_len)?;
    Ok(())
}

/// Reconstruct from exactly `trusted.threshold` authenticated shares. The
/// shares are consumed so their zeroizing payloads are dropped after use.
pub fn reconstruct_secret(
    shares: Vec<AuthenticatedShare>,
    trusted: TrustedThreshold,
) -> Result<Zeroizing<Vec<u8>>, CoreError> {
    validate_shares(&shares, trusted, None)?;
    let shares = shares
        .into_iter()
        .map(|authenticated| authenticated.share)
        .collect::<Vec<_>>();
    Ok(sss::reconstruct(&shares)?)
}

/// Send a share through the already authenticated Noise channel. The complete
/// envelope, including threshold/index/length metadata, is protected by Noise's
/// transport AEAD and the peer identities pinned during the XX handshake.
pub async fn send_share(
    session: &NoiseSession,
    share: &Share,
    trusted: TrustedThreshold,
) -> Result<(), CoreError> {
    let record = encode_share_record(share, trusted)?;
    session.send(&record).await
}

/// Receive a share only after Noise authenticates and decrypts its frame. The
/// embedded threshold is compared with the independent trusted value.
pub async fn receive_share(
    session: &NoiseSession,
    trusted: TrustedThreshold,
    expected_len: Option<usize>,
) -> Result<AuthenticatedShare, CoreError> {
    let record = session.recv().await?;
    decode_share_record(&record, trusted, expected_len)
}

/// Store a share using only the opaque slot key. The complete record is the
/// encrypted Storage *value*, so its threshold/index/data fields are covered by
/// Storage's XChaCha20-Poly1305 tag.
pub fn store_share(
    storage: &Storage,
    key: &OpaqueShareKey,
    share: &Share,
    trusted: TrustedThreshold,
) -> Result<(), CoreError> {
    let record = encode_share_record(share, trusted)?;
    if !crate::store::insert_if_absent(storage, key.as_bytes(), &record)? {
        return Err(CoreError::DuplicateShare);
    }
    Ok(())
}

/// Load a storage-AEAD-authenticated share and rebuild it using only the
/// trusted threshold, never the threshold byte from the stored value.
pub fn load_share(
    storage: &Storage,
    key: &OpaqueShareKey,
    trusted: TrustedThreshold,
    expected_len: Option<usize>,
) -> Result<Option<AuthenticatedShare>, CoreError> {
    let Some(record) = storage.get(key.as_bytes())? else {
        return Ok(None);
    };
    decode_share_record(&record, trusted, expected_len).map(Some)
}

fn encode_share_record(
    share: &Share,
    trusted: TrustedThreshold,
) -> Result<Zeroizing<Vec<u8>>, CoreError> {
    if share.threshold() != trusted.threshold {
        return Err(CoreError::ThresholdMismatch {
            expected: trusted.threshold,
            actual: share.threshold(),
        });
    }
    if share.index() == 0
        || share.index() > trusted.participants
        || share.data().is_empty()
        || share.data().len() > MAX_SHARE_LEN
    {
        return Err(CoreError::InvalidShareRecord);
    }
    let length = u16::try_from(share.data().len()).map_err(|_| CoreError::InvalidShareRecord)?;
    let mut record = Zeroizing::new(Vec::with_capacity(RECORD_HEADER_LEN + share.data().len()));
    record.extend_from_slice(RECORD_MAGIC);
    record.push(RECORD_VERSION);
    record.push(trusted.threshold);
    record.push(share.index());
    record.extend_from_slice(&length.to_be_bytes());
    record.extend_from_slice(share.data());
    Ok(record)
}

fn decode_share_record(
    record: &[u8],
    trusted: TrustedThreshold,
    expected_len: Option<usize>,
) -> Result<AuthenticatedShare, CoreError> {
    if record.len() < RECORD_HEADER_LEN
        || record.get(..4) != Some(RECORD_MAGIC.as_slice())
        || record.get(4).copied() != Some(RECORD_VERSION)
    {
        return Err(CoreError::InvalidShareRecord);
    }
    let actual_threshold = *record.get(5).ok_or(CoreError::InvalidShareRecord)?;
    if actual_threshold != trusted.threshold {
        return Err(CoreError::ThresholdMismatch {
            expected: trusted.threshold,
            actual: actual_threshold,
        });
    }
    let index = *record.get(6).ok_or(CoreError::InvalidShareRecord)?;
    if index == 0 || index > trusted.participants {
        return Err(CoreError::InvalidShareRecord);
    }
    let length_bytes: [u8; 2] = record
        .get(7..9)
        .ok_or(CoreError::InvalidShareRecord)?
        .try_into()
        .map_err(|_| CoreError::InvalidShareRecord)?;
    let data_len = usize::from(u16::from_be_bytes(length_bytes));
    if data_len == 0 || data_len > MAX_SHARE_LEN || record.len() != RECORD_HEADER_LEN + data_len {
        return Err(CoreError::InvalidShareRecord);
    }
    let share = Share::from_parts(
        index,
        record[RECORD_HEADER_LEN..].to_vec(),
        trusted.threshold,
    )?;
    let validation_copy =
        Share::from_parts(share.index(), share.data().to_vec(), share.threshold())?;
    sss::validate(std::slice::from_ref(&validation_copy), expected_len)?;
    Ok(AuthenticatedShare { share })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn threshold_metadata_is_checked_against_trusted_value() {
        use sss::SssError;

        let trusted = TrustedThreshold::new(3, 5).unwrap();
        let shares = split_secret(b"secret", trusted, &mut rand::rng()).unwrap();
        let record = encode_share_record(&shares[0], trusted).unwrap();

        // The record is received through Noise in production, but metadata is
        // still checked against the independent trusted roster threshold.
        let mut tampered = record.to_vec();
        tampered[5] = 2;
        assert!(matches!(
            decode_share_record(&tampered, trusted, Some(6)),
            Err(CoreError::ThresholdMismatch {
                expected: 3,
                actual: 2
            })
        ));

        let unauthenticated = shares
            .iter()
            .take(2)
            .map(|share| AuthenticatedShare {
                share: Share::from_parts(share.index(), share.data().to_vec(), share.threshold())
                    .unwrap(),
            })
            .collect();
        let short = reconstruct_secret(unauthenticated, trusted).unwrap_err();
        assert!(matches!(
            short,
            CoreError::Sss(SssError::InsufficientShares)
        ));
    }

    #[tokio::test]
    async fn shares_transfer_over_noise_and_persist_under_opaque_keys() {
        use crate::noise::{ExpectedPeer, NoiseIdentity, handshake_initiator, handshake_responder};

        let trusted = TrustedThreshold::new(2, 3).unwrap();
        let shares = split_secret(b"secret share bridge", trusted, &mut rand::rng()).unwrap();
        let identity_a = NoiseIdentity::generate().unwrap();
        let identity_b = NoiseIdentity::generate().unwrap();
        let peer_a = PeerId::new("share-a");
        let peer_b = PeerId::new("share-b");
        let expected_a = ExpectedPeer::new(peer_b.clone(), *identity_b.public_key()).unwrap();
        let expected_b = ExpectedPeer::new(peer_a.clone(), *identity_a.public_key()).unwrap();
        let (stream_a, stream_b) = crate::test_support::stream_pair().await;
        let (session_a, session_b) = tokio::join!(
            handshake_initiator(stream_a, &identity_a, peer_a.clone(), &expected_a),
            handshake_responder(stream_b, &identity_b, peer_b.clone(), &expected_b),
        );
        let session_a = session_a.unwrap();
        let session_b = session_b.unwrap();
        let (sent, received) = tokio::join!(
            send_share(&session_a, &shares[0], trusted),
            receive_share(&session_b, trusted, Some(b"secret share bridge".len())),
        );
        sent.unwrap();
        let received = received.unwrap();
        assert_eq!(received.index(), shares[0].index());
        assert_eq!(received.data(), shares[0].data());
        assert_eq!(received.threshold(), trusted.threshold());

        let (sent_second, received_second) = tokio::join!(
            send_share(&session_a, &shares[1], trusted),
            receive_share(&session_b, trusted, Some(b"secret share bridge".len())),
        );
        sent_second.unwrap();
        let received_second = received_second.unwrap();
        assert_eq!(received_second.index(), shares[1].index());
        assert_eq!(received_second.data(), shares[1].data());
        let reconstructed = reconstruct_secret(vec![received, received_second], trusted).unwrap();
        assert_eq!(&**reconstructed, b"secret share bridge");

        let directory = tempfile::tempdir().unwrap();
        let storage = Storage::open(&directory.path().join("shares"), &[0x61; 32]).unwrap();
        let key = OpaqueShareKey::for_peer(&peer_a, 9, shares[0].index()).unwrap();
        let second_key = OpaqueShareKey::for_peer(&peer_a, 9, shares[1].index()).unwrap();
        store_share(&storage, &key, &shares[0], trusted).unwrap();
        store_share(&storage, &second_key, &shares[1], trusted).unwrap();
        assert!(matches!(
            store_share(&storage, &key, &shares[0], trusted),
            Err(CoreError::DuplicateShare)
        ));
        let loaded = load_share(&storage, &key, trusted, Some(b"secret share bridge".len()))
            .unwrap()
            .unwrap();
        let loaded_second = load_share(
            &storage,
            &second_key,
            trusted,
            Some(b"secret share bridge".len()),
        )
        .unwrap()
        .unwrap();
        assert_eq!(loaded.data(), shares[0].data());
        assert_eq!(loaded_second.data(), shares[1].data());
        let reconstructed_from_storage =
            reconstruct_secret(vec![loaded, loaded_second], trusted).unwrap();
        assert_eq!(&**reconstructed_from_storage, b"secret share bridge");
        assert!(
            !key.as_bytes()
                .windows(peer_a.as_str().len())
                .any(|window| window == peer_a.as_str().as_bytes())
        );
        session_a.close().await;
        session_b.close().await;
    }
}
