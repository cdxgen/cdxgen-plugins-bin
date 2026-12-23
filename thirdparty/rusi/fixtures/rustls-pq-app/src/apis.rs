use aes::Aes192;
use aes_gcm::AesGcm;
use aes_gcm_siv::Aes128GcmSiv;
use aws_lc_rs::{agreement as ka, aead::*, kem, unstable::signature::MLDSA_65_SIGNING};
use aws_lc_rs::rsa::{KeyPair as RsaPair, KeySize};
use chacha20poly1305::XChaCha20Poly1305;
use hmac::{Hmac, Mac};
use ml_dsa::{KeyGen, MlDsa87};
use ml_kem::{KemCore, MlKem768};
use ring::{agreement, digest, signature::{self, ED25519}};
use rsa::RsaPrivateKey as Key;
use sha2::Sha384;

type HmacSha384 = Hmac<Sha384>;

pub fn agreements() {
    let _ = ka::PrivateKey::generate(&ka::ECDH_P521);
    let _ = &agreement::ECDH_P256;
    let _ = kem::DecapsulationKey::generate(&kem::ML_KEM_1024);
    let _ = &MLDSA_65_SIGNING;
}

pub fn symmetric() {
    let _ = &AES_256_GCM;
    let _ = AesGcm::<Aes192, U12>::new_from_slice(&[0u8; 24]);
    let _ = Aes128GcmSiv::new_from_slice(&[0u8; 16]);
    let _ = XChaCha20Poly1305::new_from_slice(&[0u8; 32]);
    let _ = HmacSha384::new_from_slice(b"k");
    let _ = digest::digest(&digest::SHA512, b"x");
}

pub fn signatures() {
    let _ = &ED25519;
    let _ = &signature::RSA_PSS_2048_8192_SHA256;
    let _ = &signature::ECDSA_P384_SHA384_ASN1_SIGNING;
    let _ = MlKem768::generate(&mut rand::thread_rng());
    let _ = MlDsa87::key_gen(&mut rand::thread_rng());
    let _ = slh_dsa::SigningKey::<slh_dsa::Shake256f>::new(&mut rand::thread_rng());
    let _ = RsaPair::generate(KeySize::Rsa3072);
}

pub fn exponent(rng: &mut R, e: &BigUint) {
    let _ = Key::new_with_exp(rng, 1536, e);
}

pub fn local_provider() {
    let versions = &[&rustls::version::TLS13];
    let _ = rustls::ServerConfig::builder_with_protocol_versions(versions);
}
