use frost_demo::dkg::*;
use frost_demo::refresh::*;
use frost_demo::*;
use rand_core::{CryptoRng, Error, RngCore};
use std::{collections::BTreeMap, num::NonZeroU32, path::Path};

fn dkg_cycle() -> (BTreeMap<Identifier, KeyPackage>, PublicKeyPackage) {
    let ids: Vec<_> = (1..=5).map(|v| Identifier::try_from(v).unwrap()).collect();
    let mut first = BTreeMap::new();
    let mut round1 = BTreeMap::new();
    for &id in &ids {
        let (s, p) = dkg_part1(id, 5, 3, &mut FallibleOsRng).unwrap();
        first.insert(id, s);
        round1.insert(id, p);
    }
    let mut second = BTreeMap::new();
    let mut outgoing = BTreeMap::new();
    for (id, s) in first {
        let r = round1
            .iter()
            .filter(|(i, _)| **i != id)
            .map(|(i, p)| (*i, p.clone()))
            .collect();
        let (s, p) = dkg_part2(s, &r).unwrap();
        second.insert(id, s);
        outgoing.insert(id, p);
    }
    let mut keys = BTreeMap::new();
    let mut public = None;
    for (id, s) in second {
        let r1 = round1
            .iter()
            .filter(|(i, _)| **i != id)
            .map(|(i, p)| (*i, p.clone()))
            .collect();
        let r2 = outgoing
            .iter()
            .filter(|(i, _)| **i != id)
            .map(|(i, p)| (*i, p[&id].clone()))
            .collect();
        let (k, p) = dkg_part3(s, &r1, &r2).unwrap();
        if let Some(ref old) = public {
            assert_eq!(old, &p)
        } else {
            public = Some(p)
        }
        keys.insert(id, k);
    }
    (keys, public.unwrap())
}
fn sign_with(
    keys: &BTreeMap<Identifier, KeyPackage>,
    pubkey: &PublicKeyPackage,
    dir: &Path,
    message: &[u8],
) -> Signature {
    let mut ns = BTreeMap::new();
    let mut cs = BTreeMap::new();
    for (id, key) in keys.iter().take(3) {
        let path = dir.join(format!("{}.reg", id.serialize()[0]));
        initialize_nonce_registry(&path, key).unwrap();
        let (n, c) = commit_persistent(key, &mut FallibleOsRng, &path).unwrap();
        ns.insert(*id, n);
        cs.insert(*id, c);
    }
    let p = SigningPackage::new(cs, message);
    let shares = ns
        .into_iter()
        .map(|(id, n)| (id, sign(&p, n, &keys[&id]).unwrap()))
        .collect();
    aggregate(&p, shares, pubkey).unwrap()
}
#[test]
fn dkg_full_cycle() {
    let (k, p) = dkg_cycle();
    let dir = tempfile::tempdir().unwrap();
    let sig = sign_with(&k, &p, dir.path(), b"test");
    assert_eq!(verify(b"test", &sig, p.verifying_key()), Ok(()));
    assert_eq!(
        verify(b"bad", &sig, p.verifying_key()),
        Err(FrostError::VerificationFailed)
    );
}
#[test]
fn dkg_insufficient_participants() {
    assert!(matches!(
        dkg_part1(1u16.try_into().unwrap(), 1, 1, &mut FallibleOsRng),
        Err(FrostError::InvalidParameters)
    ));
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
    fn fill_bytes(&mut self, b: &mut [u8]) {
        for c in b.chunks_mut(8) {
            let n = self.next_u64().to_le_bytes();
            c.copy_from_slice(&n[..c.len()])
        }
    }
    fn try_fill_bytes(&mut self, b: &mut [u8]) -> Result<(), Error> {
        self.fill_bytes(b);
        Ok(())
    }
}
impl CryptoRng for Deterministic {}
struct Failed;
impl RngCore for Failed {
    fn next_u32(&mut self) -> u32 {
        panic!("not used")
    }
    fn next_u64(&mut self) -> u64 {
        panic!("not used")
    }
    fn fill_bytes(&mut self, _: &mut [u8]) {
        panic!("not used")
    }
    fn try_fill_bytes(&mut self, _: &mut [u8]) -> Result<(), Error> {
        Err(Error::from(NonZeroU32::new(Error::CUSTOM_START).unwrap()))
    }
}
impl CryptoRng for Failed {}
#[test]
fn fallible_rng_returns_error() {
    assert!(matches!(
        dkg_part1(1u16.try_into().unwrap(), 5, 3, &mut Failed),
        Err(FrostError::EntropyFailure)
    ));
    let (k, _) = dkg_cycle();
    let dir = tempfile::tempdir().unwrap();
    let key = k.values().next().unwrap();
    let path = dir.path().join("nonces");
    initialize_nonce_registry(&path, key).unwrap();
    assert!(matches!(
        commit_persistent(key, &mut Failed, &path),
        Err(FrostError::EntropyFailure)
    ));
}
#[test]
fn persistent_nonce_reuse_detected() {
    let (k, _) = dkg_cycle();
    let key = k.values().next().unwrap();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("nr");
    initialize_nonce_registry(&path, key).unwrap();
    let first = commit_persistent(key, &mut Deterministic(98), &path).unwrap();
    drop(first);
    assert!(matches!(
        commit_persistent(key, &mut Deterministic(98), &path),
        Err(FrostError::NonceReuseDetected)
    ));
}
#[test]
fn save_load_key_package() {
    let (mut keys, p) = dkg_cycle();
    let id = *keys.keys().next().unwrap();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("key");
    save_key_package_epoch(&path, &keys[&id], id, 42).unwrap();
    let (key, loaded, epoch) = load_key_package_epoch(&path).unwrap();
    assert_eq!((id, 42), (loaded, epoch));
    keys.insert(id, key);
    let sig = sign_with(&keys, &p, dir.path(), b"test");
    assert!(verify(b"test", &sig, p.verifying_key()).is_ok());
}
#[test]
fn save_load_corrupted_file() {
    let (k, _) = dkg_cycle();
    let id = *k.keys().next().unwrap();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("key");
    save_key_package(&path, &k[&id], id).unwrap();
    let mut bytes = std::fs::read(&path).unwrap();
    bytes[51] ^= 1;
    std::fs::write(&path, bytes).unwrap();
    assert!(matches!(
        load_key_package(&path),
        Err(FrostError::InvalidKeyFile)
    ));
}
#[test]
fn registry_corruption_fails_closed() {
    let (k, _) = dkg_cycle();
    let key = k.values().next().unwrap();
    let d = tempfile::tempdir().unwrap();
    let path = d.path().join("r");
    initialize_nonce_registry(&path, key).unwrap();
    let _ = commit_persistent(key, &mut Deterministic(42), &path).unwrap();
    let mut data = std::fs::read(&path).unwrap();
    data[50] ^= 1;
    std::fs::write(&path, data).unwrap();
    assert!(matches!(
        commit_persistent(key, &mut Deterministic(43), &path),
        Err(FrostError::RegistryUnavailable)
    ));
    std::fs::remove_file(&path).unwrap();
    assert!(matches!(
        commit_persistent(key, &mut Deterministic(43), &path),
        Err(FrostError::RegistryUnavailable)
    ));
}
#[test]
fn refresh_cycle_preserves_group_key() {
    let (keys, pubkey) = dkg_cycle();
    let ids: Vec<_> = keys.keys().copied().collect();
    let mut first = BTreeMap::new();
    let mut packages = BTreeMap::new();
    for &id in &ids {
        let (s, p) = refresh_part1(id, 5, 3, &mut FallibleOsRng).unwrap();
        first.insert(id, s);
        packages.insert(id, p);
    }
    let mut second = BTreeMap::new();
    let mut outgoing = BTreeMap::new();
    for (id, s) in first {
        let r1 = packages
            .iter()
            .filter(|(i, _)| **i != id)
            .map(|(i, p)| (*i, p.clone()))
            .collect();
        let (s, p) = refresh_part2(s, &r1).unwrap();
        second.insert(id, s);
        outgoing.insert(id, p);
    }
    let mut newkeys = BTreeMap::new();
    let mut newpublic = None;
    for (id, s) in second {
        let r1 = packages
            .iter()
            .filter(|(i, _)| **i != id)
            .map(|(i, p)| (*i, p.clone()))
            .collect();
        let r2 = outgoing
            .iter()
            .filter(|(i, _)| **i != id)
            .map(|(i, p)| (*i, p[&id].clone()))
            .collect();
        let (k, p) = refresh_shares(s, &r1, &r2, pubkey.clone(), keys[&id].clone()).unwrap();
        assert_eq!(p.verifying_key(), pubkey.verifying_key());
        if let Some(ref old) = newpublic {
            assert_eq!(old, &p)
        } else {
            newpublic = Some(p)
        }
        newkeys.insert(id, k);
    }
    let dir = tempfile::tempdir().unwrap();
    let sig = sign_with(
        &newkeys,
        newpublic.as_ref().unwrap(),
        dir.path(),
        b"refresh",
    );
    assert!(verify(b"refresh", &sig, pubkey.verifying_key()).is_ok());
}
#[test]
fn zeroize_on_drop_types() {
    fn assert_zeroize<T: zeroize::ZeroizeOnDrop>() {}
    assert_zeroize::<KeyPackage>();
    assert_zeroize::<SigningNonces>();
    assert_zeroize::<Round1Secret>();
    assert_zeroize::<Round2Secret>();
}
#[test]
fn nonce_replay_child() {
    let Ok(dir) = std::env::var("ARK_NONCE_CHILD") else {
        return;
    };
    let path = std::path::PathBuf::from(dir);
    let (key, _) = load_key_package(&path.join("key")).unwrap();
    assert!(matches!(
        commit_persistent(&key, &mut Deterministic(897), &path.join("registry")),
        Err(FrostError::NonceReuseDetected)
    ));
}
#[test]
fn nonce_replay_across_process_restart() {
    let (keys, _) = dkg_cycle();
    let (id, key) = keys.iter().next().unwrap();
    let d = tempfile::tempdir().unwrap();
    let p = d.path().join("registry");
    save_key_package(&d.path().join("key"), key, *id).unwrap();
    initialize_nonce_registry(&p, key).unwrap();
    drop(commit_persistent(key, &mut Deterministic(897), &p).unwrap());
    let status = std::process::Command::new(std::env::current_exe().unwrap())
        .arg("--exact")
        .arg("nonce_replay_child")
        .env("ARK_NONCE_CHILD", d.path())
        .status()
        .unwrap();
    assert!(status.success());
}
#[test]
fn concurrent_duplicate_is_reserved_once() {
    let (k, _) = dkg_cycle();
    let key = k.values().next().unwrap().clone();
    let d = tempfile::tempdir().unwrap();
    let p = d.path().join("nr");
    initialize_nonce_registry(&p, &key).unwrap();
    let handles: Vec<_> = (0..2)
        .map(|_| {
            let key = key.clone();
            let p = p.clone();
            std::thread::spawn(
                move || match commit_persistent(&key, &mut Deterministic(919), &p) {
                    Ok(_) => 0,
                    Err(FrostError::NonceReuseDetected) => 1,
                    _ => 2,
                },
            )
        })
        .collect();
    let mut results: Vec<_> = handles.into_iter().map(|h| h.join().unwrap()).collect();
    results.sort();
    assert_eq!(results, vec![0, 1]);
}
#[test]
fn invalid_identifier_and_missing_commitment() {
    assert_eq!(Identifier::try_from(0), Err(FrostError::InvalidIdentifier));
    let (k, _) = dkg_cycle();
    let mut it = k.iter();
    let (id, key) = it.next().unwrap();
    let (id2, key2) = it.next().unwrap();
    let d = tempfile::tempdir().unwrap();
    let p = d.path().join("a");
    let q = d.path().join("b");
    initialize_nonce_registry(&p, key).unwrap();
    initialize_nonce_registry(&q, key2).unwrap();
    let (n, _) = commit_persistent(key, &mut FallibleOsRng, &p).unwrap();
    let (_, c) = commit_persistent(key2, &mut FallibleOsRng, &q).unwrap();
    let pkg = SigningPackage::new(BTreeMap::from([(*id2, c)]), b"test");
    assert_eq!(sign(&pkg, n, key), Err(FrostError::MissingCommitment));
    assert_ne!(id, id2);
}
#[test]
fn aggregation_rejects_insufficient_and_tampered_shares() {
    let (keys, public) = dkg_cycle();
    let dir = tempfile::tempdir().unwrap();
    let mut commitments = BTreeMap::new();
    let mut nonces = BTreeMap::new();
    for (id, key) in keys.iter().take(3) {
        let path = dir.path().join(format!("{}.nonce", id.serialize()[0]));
        initialize_nonce_registry(&path, key).unwrap();
        let (nonce, commitment) = commit_persistent(key, &mut FallibleOsRng, &path).unwrap();
        nonces.insert(*id, nonce);
        commitments.insert(*id, commitment);
    }
    let pkg = SigningPackage::new(commitments, b"aggregate");
    let mut shares: BTreeMap<_, _> = nonces
        .into_iter()
        .map(|(id, nonce)| (id, sign(&pkg, nonce, &keys[&id]).unwrap()))
        .collect();
    let id = *shares.keys().next().unwrap();
    let mut fewer = shares.clone();
    fewer.remove(&id);
    assert_eq!(
        aggregate(&pkg, fewer, &public),
        Err(FrostError::InsufficientShares)
    );
    let mut bytes = shares[&id].serialize();
    bytes[0] ^= 1;
    shares.insert(id, SignatureShare::deserialize(&bytes).unwrap());
    assert_eq!(
        aggregate(&pkg, shares, &public),
        Err(FrostError::InvalidSignatureShare { identifier: id })
    );
}
