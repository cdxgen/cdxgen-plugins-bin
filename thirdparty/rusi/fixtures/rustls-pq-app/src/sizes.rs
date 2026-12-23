use rsa::RsaPrivateKey;

mod limits;

const SHORT_BITS: usize = 1_024;
const ALIASED_BITS: usize = limits::STRONG_BITS;

pub fn keys(rng: &mut R, chosen: usize) {
    use limits::LEGACY_BITS as OLD;
    let _ = RsaPrivateKey::new(rng, SHORT_BITS);
    let _ = RsaPrivateKey::new(rng, ALIASED_BITS);
    let _ = RsaPrivateKey::new(rng, OLD);
    let _ = RsaPrivateKey::new(rng, crate::sizes::limits::STRONG_BITS);
    let _ = RsaPrivateKey::new(rng, chosen);
    let _ = RsaPrivateKey::new(rng, 2 * 1024);
}
