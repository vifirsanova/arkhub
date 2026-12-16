//! DKG-based proactive share refresh. All original participants must cooperate.
//! This does NOT add/remove participants or change the threshold.
//! Use consistent authenticated broadcast (round 1), and confidential,
//! authenticated per-recipient channels (round 2); include epoch in transport.
use super::*;
use crate::{
    dkg::{Round1Package, Round2Package, native1, native2},
    rng::CheckedRng,
};
use frost_ed25519::keys::dkg;
use frost_ed25519::keys::refresh as r;
#[must_use]
pub struct RefreshRound1(dkg::round1::SecretPackage);
#[must_use]
pub struct RefreshRound2 {
    inner: dkg::round2::SecretPackage,
    round1: BTreeMap<Identifier, Round1Package>,
}
pub fn refresh_part1(
    id: Identifier,
    n: u16,
    k: u16,
    rng: &mut (impl RngCore + CryptoRng),
) -> Result<(RefreshRound1, Round1Package), FrostError> {
    if !(2..=255).contains(&n) || k < 2 || k > n {
        return Err(FrostError::InvalidParameters);
    }
    let mut checked = CheckedRng::new(rng);
    let result = r::refresh_dkg_part1(id.0, n, k, &mut checked);
    if checked.failed {
        return Err(FrostError::EntropyFailure);
    }
    let (s, p) = result.map_err(protocol)?;
    Ok((RefreshRound1(s), p))
}
pub fn refresh_part2(
    secret: RefreshRound1,
    round1: &BTreeMap<Identifier, Round1Package>,
) -> Result<(RefreshRound2, BTreeMap<Identifier, Round2Package>), FrostError> {
    let (s, p) = r::refresh_dkg_part2(secret.0, &native1(round1)).map_err(protocol)?;
    Ok((
        RefreshRound2 {
            inner: s,
            round1: round1.clone(),
        },
        p.into_iter().map(|(i, p)| (Identifier(i), p)).collect(),
    ))
}
/// Completes one participant's refresh; application must atomically coordinate
/// the epoch switch across participants and retain the old verifying key.
pub fn refresh_shares(
    secret: RefreshRound2,
    round1: &BTreeMap<Identifier, Round1Package>,
    round2: &BTreeMap<Identifier, Round2Package>,
    old_public: PublicKeyPackage,
    old_key: KeyPackage,
) -> Result<(KeyPackage, PublicKeyPackage), FrostError> {
    if &secret.round1 != round1 {
        return Err(FrostError::InvalidSignerSet);
    }
    let expected: std::collections::BTreeSet<_> =
        old_public.verifying_shares().keys().copied().collect();
    let mut proposed: std::collections::BTreeSet<_> = round1.keys().map(|id| id.0).collect();
    let self_is_new = proposed.insert(*old_key.identifier());
    if !self_is_new
        || expected != proposed
        || round2
            .keys()
            .copied()
            .collect::<std::collections::BTreeSet<_>>()
            != round1.keys().copied().collect()
        || usize::from(*secret.inner.max_signers()) != expected.len()
        || old_public.min_signers() != Some(*old_key.min_signers())
        || secret.inner.min_signers() != old_key.min_signers()
        || secret.inner.identifier() != old_key.identifier()
        || old_public.verifying_key() != old_key.verifying_key()
        || old_public.verifying_shares().get(old_key.identifier())
            != Some(old_key.verifying_share())
    {
        return Err(FrostError::InvalidSignerSet);
    }
    let old_vk = *old_public.verifying_key();
    let (key, public) = r::refresh_dkg_shares(
        &secret.inner,
        &native1(round1),
        &native2(round2),
        old_public,
        old_key,
    )
    .map_err(protocol)?;
    if public.verifying_key() != &old_vk
        || public
            .verifying_shares()
            .keys()
            .copied()
            .collect::<std::collections::BTreeSet<_>>()
            != expected
        || public.verifying_shares().get(key.identifier()) != Some(key.verifying_share())
    {
        return Err(FrostError::VerificationFailed);
    }
    Ok((key, public))
}
impl zeroize::ZeroizeOnDrop for RefreshRound1 {}
impl zeroize::ZeroizeOnDrop for RefreshRound2 {}
