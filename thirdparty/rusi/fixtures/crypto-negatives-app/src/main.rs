//! Names that look like the crypto APIs of other crates and are not them.

mod kx_group {
    pub const X25519: u8 = 1;
    pub const X25519MLKEM768: u8 = 2;
}

mod ring {
    pub mod agreement {
        pub const X25519: u8 = 3;
    }
}

mod rsa {
    pub struct RsaPrivateKey;
    impl RsaPrivateKey {
        pub fn new(_rng: u8, _bits: usize) {}
    }
}

struct Aes128Gcm;

impl Aes128Gcm {
    fn new_from_slice(_key: &[u8]) {}
}

mod shadowed {
    use ring::agreement::*;

    // A local item shadows the glob import.
    const X25519: u8 = 4;

    pub fn read() -> u8 {
        X25519
    }
}

use blake3::hash;

fn main() {
    // kx_group::X25519MLKEM768 and rustls::version::TLS13 in a comment.
    let _ = "aws_lc_rs::agreement::X25519 Aes256Gcm::new_from_slice";
    let _ = (kx_group::X25519, kx_group::X25519MLKEM768);
    let _ = ring::agreement::X25519;
    let _ = rsa::RsaPrivateKey::new(0, 512);
    let _ = Aes128Gcm::new_from_slice(&[0u8; 16]);
    let _ = crate::kx_group::X25519;
    let _ = builder().digest().with_protocol_versions();
    // A variable with the name of an imported function.
    let hash = 7;
    let _ = hash;
}

#[cfg(test)]
mod tests {
    use aes_gcm::Aes256Gcm;

    #[test]
    fn keys() {
        let _ = Aes256Gcm::new_from_slice(&[0u8; 32]);
        let _ = rsa::RsaPrivateKey::new(&mut rng, 512);
    }
}

struct ClientConfig;

impl ClientConfig {
    fn builder_with_provider(_provider: u8) -> Self {
        Self
    }
}

fn unrelated() {
    let _ = ClientConfig::builder_with_provider(kx_group::X25519);
}
