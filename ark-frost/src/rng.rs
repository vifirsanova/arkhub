use rand_core::{CryptoRng, Error, RngCore};
use std::panic::{AssertUnwindSafe, catch_unwind};
/// Adapter whose fallible `try_fill_bytes` forwards to OS entropy.
/// Its infallible methods conform to RngCore and may panic if used directly;
/// pass it only to this crate's APIs, which use the fallible method.
pub struct FallibleOsRng;
impl RngCore for FallibleOsRng {
    fn next_u32(&mut self) -> u32 {
        rand_core::OsRng.next_u32()
    }
    fn next_u64(&mut self) -> u64 {
        rand_core::OsRng.next_u64()
    }
    fn fill_bytes(&mut self, b: &mut [u8]) {
        rand_core::OsRng.fill_bytes(b)
    }
    fn try_fill_bytes(&mut self, b: &mut [u8]) -> Result<(), Error> {
        rand_core::OsRng.try_fill_bytes(b)
    }
}
impl CryptoRng for FallibleOsRng {}
/// Upstream consumes infallible RngCore calls; record errors and discard all outputs.
pub(crate) struct CheckedRng<'a, R> {
    inner: &'a mut R,
    pub failed: bool,
    counter: u64,
}
impl<'a, R> CheckedRng<'a, R> {
    pub fn new(inner: &'a mut R) -> Self {
        Self {
            inner,
            failed: false,
            counter: 0,
        }
    }
}
impl<R: RngCore> RngCore for CheckedRng<'_, R> {
    fn next_u32(&mut self) -> u32 {
        let mut b = [0; 4];
        self.fill_bytes(&mut b);
        u32::from_le_bytes(b)
    }
    fn next_u64(&mut self) -> u64 {
        let mut b = [0; 8];
        self.fill_bytes(&mut b);
        u64::from_le_bytes(b)
    }
    fn fill_bytes(&mut self, b: &mut [u8]) {
        if !self.failed
            && matches!(
                catch_unwind(AssertUnwindSafe(|| self.inner.try_fill_bytes(b))),
                Ok(Ok(()))
            )
        {
            return;
        }
        self.failed = true;
        use sha2::{Digest, Sha256};
        for chunk in b.chunks_mut(32) {
            let hash = Sha256::digest(self.counter.to_le_bytes());
            self.counter = self.counter.wrapping_add(1);
            chunk.copy_from_slice(&hash[..chunk.len()]);
        }
    }
    fn try_fill_bytes(&mut self, b: &mut [u8]) -> Result<(), Error> {
        self.fill_bytes(b);
        if self.failed {
            Err(Error::from(
                std::num::NonZeroU32::new(Error::CUSTOM_START).expect("nonzero"),
            ))
        } else {
            Ok(())
        }
    }
}
impl<R: CryptoRng + RngCore> CryptoRng for CheckedRng<'_, R> {}
