//! Durable nonce reservation. The file is never created implicitly: a missing,
//! truncated, corrupt or unreadable registry fails closed. Rollback detection,
//! backups, file permissions, directory protection and registry uniqueness are
//! application responsibilities. Never use different paths for one participant.
use super::*;
use crate::{
    rng::CheckedRng,
    storage::{nofollow, parent, sync_dir},
};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeSet,
    fs::OpenOptions,
    io::{Read, Seek, SeekFrom, Write},
};
const MAGIC: &[u8; 8] = b"FROSTNR1";
const HEADER: usize = 40;
const RECORD: usize = 96;
const MAX: usize = 64 * 1024 * 1024;
fn binding(key: &KeyPackage) -> Result<[u8; 32], FrostError> {
    let mut h = Sha256::new();
    h.update(b"ark-frost-nonce-registry-v1");
    h.update(key.identifier().serialize());
    h.update(key.verifying_key().serialize().map_err(protocol)?);
    Ok(h.finalize().into())
}
/// Initialize once for this identity and group. Fails if the path already exists.
/// Application must protect the parent directory, reject rollback, keep this
/// registry for the entire lifetime of a signing share and all of its clones.
pub fn initialize_nonce_registry(path: &Path, key: &KeyPackage) -> Result<(), FrostError> {
    let bind = binding(key)?;
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    nofollow(&mut opts);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts
        .open(path)
        .map_err(|_| FrostError::RegistryUnavailable)?;
    f.write_all(MAGIC)
        .and_then(|_| f.write_all(&bind))
        .and_then(|_| f.sync_all())
        .map_err(|_| FrostError::RegistryUnavailable)?;
    sync_dir(parent(path)).map_err(|_| FrostError::RegistryUnavailable)?;
    Ok(())
}
/// Generates nonces and reserves both commitments under an exclusive filesystem
/// lock. The reservation is fsync'd before returning the secret nonce.
pub fn commit_persistent(
    key: &KeyPackage,
    rng: &mut (impl RngCore + CryptoRng),
    path: &Path,
) -> Result<(SigningNonces, SigningCommitments), FrostError> {
    let mut checked = CheckedRng::new(rng);
    let (n, c) = frost_ed25519::round1::commit(key.signing_share(), &mut checked);
    if checked.failed {
        return Err(FrostError::EntropyFailure);
    }
    let h = c.hiding().serialize().map_err(protocol)?;
    let b = c.binding().serialize().map_err(protocol)?;
    if h.len() != 32 || b.len() != 32 || h == b {
        return Err(FrostError::NonceReuseDetected);
    }
    let mut opts = OpenOptions::new();
    opts.read(true).write(true);
    nofollow(&mut opts);
    let mut f = opts
        .open(path)
        .map_err(|_| FrostError::RegistryUnavailable)?;
    f.lock().map_err(|_| FrostError::RegistryUnavailable)?;
    let meta = f.metadata().map_err(|_| FrostError::RegistryUnavailable)?;
    if !meta.is_file() || meta.len() as usize > MAX {
        return Err(FrostError::RegistryUnavailable);
    }
    let mut data = Vec::new();
    f.read_to_end(&mut data)
        .map_err(|_| FrostError::RegistryUnavailable)?;
    if data.len() < HEADER
        || (data.len() - HEADER) % RECORD != 0
        || &data[..8] != MAGIC
        || data[8..40] != binding(key)?
    {
        return Err(FrostError::RegistryUnavailable);
    }
    let mut seen = BTreeSet::new();
    let mut previous: [u8; 32] = Sha256::digest(&data[..HEADER]).into();
    for rec in data[HEADER..].chunks_exact(RECORD) {
        let mut hash = Sha256::new();
        hash.update(previous);
        hash.update(&rec[..64]);
        let next: [u8; 32] = hash.finalize().into();
        if next != rec[64..96]
            || !seen.insert(rec[..32].to_vec())
            || !seen.insert(rec[32..64].to_vec())
        {
            return Err(FrostError::RegistryUnavailable);
        }
        previous = next;
    }
    if seen.contains(&h) || seen.contains(&b) {
        return Err(FrostError::NonceReuseDetected);
    }
    if data.len() + RECORD > MAX {
        return Err(FrostError::RegistryUnavailable);
    }
    let mut record = Vec::with_capacity(RECORD);
    record.extend_from_slice(&h);
    record.extend_from_slice(&b);
    let mut hash = Sha256::new();
    hash.update(previous);
    hash.update(&record);
    record.extend_from_slice(&hash.finalize());
    f.seek(SeekFrom::End(0))
        .and_then(|_| f.write_all(&record))
        .and_then(|_| f.sync_all())
        .map_err(|_| FrostError::RegistryUnavailable)?;
    Ok((SigningNonces(n), c))
}
