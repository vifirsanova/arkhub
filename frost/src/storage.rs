//! Plaintext key encoding and atomic file helpers. Encryption and authenticated
//! access control are mandatory at the application boundary. SHA-256 is not a MAC.
use super::*;
use sha2::{Digest, Sha256};
use std::{
    fs::{File, OpenOptions},
    io::{Read, Write},
};
use zeroize::Zeroizing;
const MAX_FILE: usize = 1_048_576;
const VERSION: u8 = 1;

/// Encode key material for immediate application-level authenticated encryption.
/// Returned buffer zeroizes on drop; any copies made by the caller must also be cleared.
pub fn encode_key_package(
    package: &KeyPackage,
    id: Identifier,
    epoch: u64,
) -> Result<Zeroizing<Vec<u8>>, FrostError> {
    if package.identifier() != &id.0 {
        return Err(FrostError::IdentifierMismatch);
    }
    let payload =
        Zeroizing::new(serde_json::to_vec(package).map_err(|_| FrostError::InvalidKeyFile)?);
    if payload.len() > MAX_FILE - 77 {
        return Err(FrostError::InvalidKeyFile);
    }
    let mut out = Zeroizing::new(Vec::with_capacity(1 + 8 + 32 + 4 + payload.len() + 32));
    out.push(VERSION);
    out.extend_from_slice(&epoch.to_le_bytes());
    out.extend_from_slice(&id.serialize());
    out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    out.extend_from_slice(&payload);
    let digest = Sha256::digest(&*out);
    out.extend_from_slice(&digest);
    Ok(out)
}
/// Decode a plaintext buffer already authenticated and decrypted by the application.
pub fn decode_key_package(bytes: &[u8]) -> Result<(KeyPackage, Identifier, u64), FrostError> {
    if bytes.len() < 77 || bytes.len() > MAX_FILE || bytes[0] != VERSION {
        return Err(FrostError::InvalidKeyFile);
    }
    let end = bytes.len() - 32;
    let hash = Sha256::digest(&bytes[..end]);
    if hash.as_slice() != &bytes[end..] {
        return Err(FrostError::InvalidKeyFile);
    }
    let epoch = u64::from_le_bytes(
        bytes[1..9]
            .try_into()
            .map_err(|_| FrostError::InvalidKeyFile)?,
    );
    let id = Identifier::deserialize(&bytes[9..41]).map_err(|_| FrostError::InvalidKeyFile)?;
    let len = u32::from_le_bytes(
        bytes[41..45]
            .try_into()
            .map_err(|_| FrostError::InvalidKeyFile)?,
    ) as usize;
    if len != end - 45 {
        return Err(FrostError::InvalidKeyFile);
    }
    let key: KeyPackage =
        serde_json::from_slice(&bytes[45..end]).map_err(|_| FrostError::InvalidKeyFile)?;
    if key.identifier() != &id.0 {
        return Err(FrostError::IdentifierMismatch);
    }
    let derived = frost_ed25519::keys::VerifyingShare::from(*key.signing_share());
    if &derived != key.verifying_share() || *key.min_signers() < 2 {
        return Err(FrostError::InvalidKeyFile);
    }
    Ok((key, id, epoch))
}
/// Writes **plaintext** using a same-directory temporary file + sync + rename.
/// Use only on an app-encrypted volume, or prefer `encode_key_package` + AEAD.
pub fn save_key_package(
    path: &Path,
    package: &KeyPackage,
    id: Identifier,
) -> Result<(), FrostError> {
    save_key_package_epoch(path, package, id, 0)
}
pub fn save_key_package_epoch(
    path: &Path,
    package: &KeyPackage,
    id: Identifier,
    epoch: u64,
) -> Result<(), FrostError> {
    let buf = encode_key_package(package, id, epoch)?;
    let dir = parent(path);
    let mut tmp = tempfile::NamedTempFile::new_in(dir).map_err(io_err)?;
    tmp.write_all(&buf).map_err(io_err)?;
    tmp.as_file().sync_all().map_err(io_err)?;
    tmp.persist(path).map_err(|e| io_err(e.error))?;
    sync_dir(dir).map_err(io_err)?;
    Ok(())
}
pub fn load_key_package(path: &Path) -> Result<(KeyPackage, Identifier), FrostError> {
    let (k, i, _) = load_key_package_epoch(path)?;
    Ok((k, i))
}
pub fn load_key_package_epoch(path: &Path) -> Result<(KeyPackage, Identifier, u64), FrostError> {
    let f = open_read_nofollow(path).map_err(io_err)?;
    if !f.metadata().map_err(io_err)?.is_file() {
        return Err(FrostError::InvalidKeyFile);
    }
    let mut data = Zeroizing::new(Vec::new());
    f.take((MAX_FILE + 1) as u64)
        .read_to_end(&mut data)
        .map_err(io_err)?;
    decode_key_package(&data)
}
pub(crate) fn parent(path: &Path) -> &Path {
    path.parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."))
}
pub(crate) fn sync_dir(path: &Path) -> std::io::Result<()> {
    File::open(path)?.sync_all()
}
pub(crate) fn nofollow(opts: &mut OpenOptions) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW);
    }
}
fn open_read_nofollow(path: &Path) -> std::io::Result<File> {
    let mut o = OpenOptions::new();
    o.read(true);
    nofollow(&mut o);
    o.open(path)
}
