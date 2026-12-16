//! Distributed key generation. Broadcast identical round-1 messages to every
//! peer using authenticated, consistent broadcast. Round 2 is per-recipient
//! and MUST use confidential authenticated channels. Neither is provided here.
use super::*;
use crate::rng::CheckedRng;
use frost_ed25519::keys::dkg as d;

/// Secret state. No Clone; inner package implements ZeroizeOnDrop.
#[must_use]
pub struct Round1Secret(pub(crate) d::round1::SecretPackage);
/// Secret state. No Clone; inner package implements ZeroizeOnDrop.
#[must_use]
pub struct Round2Secret {
    pub(crate) inner: d::round2::SecretPackage,
    pub(crate) round1: BTreeMap<Identifier, Round1Package>,
}
pub type Round1Package = d::round1::Package;
pub type Round2Package = d::round2::Package;
fn raw1(m: &BTreeMap<Identifier, Round1Package>) -> BTreeMap<frost_ed25519::Identifier, Round1Package> {
    m.iter().map(|(i, p)| (i.0, p.clone())).collect()
}
fn raw2(m: &BTreeMap<Identifier, Round2Package>) -> BTreeMap<frost_ed25519::Identifier, Round2Package> {
    m.iter().map(|(i, p)| (i.0, p.clone())).collect()
}

pub fn dkg_part1(
    id: Identifier,
    n: u16,
    k: u16,
    rng: &mut (impl RngCore + CryptoRng),
) -> Result<(Round1Secret, Round1Package), FrostError> {
    if !(2..=255).contains(&n) || k < 2 || k > n {
        return Err(FrostError::InvalidParameters);
    }
    let mut checked = CheckedRng::new(rng);
    let result = d::part1(id.0, n, k, &mut checked);
    if checked.failed {
        return Err(FrostError::EntropyFailure);
    }
    let (s, p) = result.map_err(protocol)?;
    Ok((Round1Secret(s), p))
}
pub fn dkg_part2(
    secret: Round1Secret,
    round1: &BTreeMap<Identifier, Round1Package>,
) -> Result<(Round2Secret, BTreeMap<Identifier, Round2Package>), FrostError> {
    let (s, p) = d::part2(secret.0, &raw1(round1)).map_err(protocol)?;
    Ok((
        Round2Secret {
            inner: s,
            round1: round1.clone(),
        },
        p.into_iter().map(|(i, p)| (Identifier(i), p)).collect(),
    ))
}
pub fn dkg_part3(
    secret: Round2Secret,
    round1: &BTreeMap<Identifier, Round1Package>,
    round2: &BTreeMap<Identifier, Round2Package>,
) -> Result<(KeyPackage, PublicKeyPackage), FrostError> {
    if &secret.round1 != round1 {
        return Err(FrostError::InvalidSignerSet);
    }
    d::part3(&secret.inner, &raw1(round1), &raw2(round2)).map_err(protocol)
}
pub(crate) fn native1(
    m: &BTreeMap<Identifier, Round1Package>,
) -> BTreeMap<frost_ed25519::Identifier, Round1Package> {
    raw1(m)
}
pub(crate) fn native2(
    m: &BTreeMap<Identifier, Round2Package>,
) -> BTreeMap<frost_ed25519::Identifier, Round2Package> {
    raw2(m)
}
impl zeroize::ZeroizeOnDrop for Round1Secret {}
impl zeroize::ZeroizeOnDrop for Round2Secret {}
