//! How an algorithm is chosen, one case per line. The source is analyzed and
//! never built. Each `want` comment states the `algorithmArgumentKind`, and
//! the key, of the crypto records on its line; `absent` means neither field.

mod consts;

use aws_lc_rs::rsa::{KeyPair, KeySize};
use sha2::Digest;
use hmac::Hmac;
use ring::digest::{self, Algorithm};
use ring::{aead, signature};
use rsa::RsaPrivateKey;
use sha2::Sha256 as Renamed;
use std::env;

const ALG: &Algorithm = &digest::SHA256; // want: constant
static FIXED: &Algorithm = &digest::SHA384; // want: constant
static mut SWAPPED: &Algorithm = &digest::SHA512; // want: absent
const BITS: usize = 2048;
const SIZE_VARIABLE: &str = "RSA_BITS";

type Alias = sha2::Sha512; // want: literal

fn literals(data: &[u8], key: &[u8]) {
    sha2::Sha256::digest(data); // want: literal
    sha2::Sha256::new(); // want: literal
    Renamed::digest(data); // want: literal
    Alias::digest(data);
    ring::digest::digest(&digest::SHA256, data); // want: literal
    aead::UnboundKey::new(&aead::AES_256_GCM, key); // want: literal
    Hmac::<sha2::Sha256>::new_from_slice(key); // want: literal
    signature::UnparsedPublicKey::new(&signature::ED25519, key); // want: literal
    md5::compute(data); // want: literal
    verify(&[&signature::ED25519]); // want: literal
    let size = digest::SHA256.output_len; // want: absent
    let listed = [&digest::SHA256, &digest::SHA384]; // want: absent
}

fn returned() -> &'static Algorithm {
    &digest::SHA256 // want: absent
}

fn constants(key: &[u8], rng: &mut Rng) {
    let held = &digest::SHA256; // want: constant
    let mut moved = &digest::SHA384; // want: absent
    moved = &digest::SHA512; // want: absent
    aead::UnboundKey::new(HELD_KEY, key); // want: absent
    let cipher = &aead::AES_128_GCM; // want: constant
    aead::UnboundKey::new(cipher, key); // want: constant
    let mut other = &aead::AES_128_GCM; // want: absent
    aead::UnboundKey::new(other, key); // want: absent
    RsaPrivateKey::new(rng, 4096); // want: literal
    RsaPrivateKey::new(rng, BITS); // want: constant
    RsaPrivateKey::new(rng, consts::SHARED_BITS); // want: constant
    RsaPrivateKey::new(rng, 1024); // want: literal
    RsaPrivateKey::new(rng, consts::SHORT_BITS); // want: constant
    let bits = 1024;
    RsaPrivateKey::new(rng, bits); // want: constant
    RsaPrivateKey::new(rng, other_crate::BITS); // want: absent
    RsaPrivateKey::new(rng, BITS * 2); // want: absent
    let size = KeySize::Rsa3072; // want: constant
    KeyPair::generate(size); // want: constant
    KeyPair::generate(KeySize::Rsa4096); // want: literal
}

fn parameters<D: Digest>(rng: &mut Rng, bits: usize, key: &[u8], alg: &'static aead::Algorithm) {
    Hmac::<D>::new_from_slice(key); // want: parameter
    pbkdf2::pbkdf2_hmac::<D>(key, key, 1, out); // want: parameter
    RsaPrivateKey::new(rng, bits); // want: parameter
    KeyPair::generate(bits); // want: parameter
    aead::UnboundKey::new(alg, key); // want: parameter
    signature::EcdsaKeyPair::from_pkcs8(alg, key); // want: parameter
    Hmac::<Self::Output>::new_from_slice(key); // want: absent
}

struct Signer<H>(H);

impl<H: Digest> Signer<H> {
    fn mac(&self, key: &[u8]) {
        Hmac::<H>::new_from_slice(key); // want: parameter
    }
}

fn reassigned(rng: &mut Rng, mut bits: usize, other: usize, out: &mut usize) {
    bits += 1;
    RsaPrivateKey::new(rng, bits); // want: absent
    let other = other.max(2048);
    RsaPrivateKey::new(rng, other); // want: absent
    RsaPrivateKey::new(rng, *out); // want: absent
}

fn converted(rng: &mut Rng, text: &str, wide: Option<usize>) {
    RsaPrivateKey::new(rng, text.parse().unwrap()); // want: absent
    RsaPrivateKey::new(rng, wide.clone()); // want: parameter
}

fn shadowed(rng: &mut Rng, bits: usize, maybe: Option<usize>) {
    {
        let bits = 2048;
        RsaPrivateKey::new(rng, bits); // want: constant
    }
    RsaPrivateKey::new(rng, bits); // want: parameter
    if let Some(bits) = maybe {
        RsaPrivateKey::new(rng, bits); // want: absent
    }
    let closure = |bits: usize| RsaPrivateKey::new(rng, bits); // want: absent
    define!(bits, 512);
    RsaPrivateKey::new(rng, bits); // want: absent
    fn nested(rng: &mut Rng) {
        RsaPrivateKey::new(rng, bits); // want: absent
    }
}

fn gated(rng: &mut Rng, bits: usize) {
    #[cfg(feature = "big")]
    let bits = 8192;
    RsaPrivateKey::new(rng, bits); // want: absent
}

fn conditionals(fast: bool, name: &str, data: &[u8], key: &[u8]) {
    let picked = match name {
        "sha384" => &digest::SHA384, // want: conditional
        "sha512" => &digest::SHA512, // want: conditional
        _ => &digest::SHA256, // want: conditional
    };
    let branch = if fast {
        &aead::AES_128_GCM // want: conditional
    } else {
        &aead::AES_256_GCM // want: conditional
    };
    aead::UnboundKey::new(branch, key); // want: conditional
    ring::digest::digest(if fast { &digest::SHA256 } else { &digest::SHA384 }, data); // want: conditional
    let wrapped = match name {
        "sha1" => Some(&digest::SHA384), // want: conditional
        "sha2" => Some(&digest::SHA256), // want: conditional
        _ => return,
    };
    let mixed = match name {
        "a" => &digest::SHA256, // want: absent
        _ => choose(name),
    };
    let nested = match std::env::var("OUTER") {
        Ok(_) => {
            if fast {
                &digest::SHA384 // want: conditional
            } else {
                &digest::SHA512 // want: conditional
            }
        }
        Err(_) => &digest::SHA256, // want: conditional
    };
    let both = if std::env::var("STRICT").is_ok() {
        &digest::SHA512 // want: conditional
    } else if fast {
        &digest::SHA384 // want: conditional
    } else {
        &digest::SHA256 // want: conditional
    };
    // A call written in an arm names its algorithm itself.
    if fast {
        sha2::Sha256::digest(data); // want: literal
    }
    let mut late = if fast {
        &digest::SHA256 // want: absent
    } else {
        &digest::SHA384 // want: absent
    };
}

fn configured(rng: &mut Rng, key: &[u8]) -> Result<(), Error> {
    let picked = match env::var("DIGEST").as_deref() {
        Ok("sha384") => &digest::SHA384, // want: configuration DIGEST
        _ => &digest::SHA256, // want: configuration DIGEST
    };
    let name = std::env::var("CIPHER").unwrap_or_else(|_| "aes".to_string());
    let cipher = match name.as_str() {
        "chacha" => &aead::CHACHA20_POLY1305, // want: configuration CIPHER
        _ => &aead::AES_256_GCM, // want: configuration CIPHER
    };
    aead::UnboundKey::new(cipher, key); // want: configuration CIPHER
    let strict = if env::var_os("FIPS").is_some() {
        &digest::SHA512 // want: configuration FIPS
    } else {
        &digest::SHA256 // want: configuration FIPS
    };
    let bits = env::var(SIZE_VARIABLE)?.parse::<usize>()?;
    RsaPrivateKey::new(rng, bits); // want: configuration RSA_BITS
    let bits = env::var("BITS").ok().and_then(|v| v.parse().ok()).unwrap_or(2048);
    RsaPrivateKey::new(rng, bits); // want: configuration BITS
    let bits = env::var("B").unwrap_or_default().parse().unwrap();
    RsaPrivateKey::new(rng, bits); // want: configuration B
    let bits = match env::var("MODULUS") {
        Ok(value) => value.parse()?,
        Err(_) => 3072,
    };
    RsaPrivateKey::new(rng, bits); // want: configuration MODULUS
    RsaPrivateKey::new(rng, env::var("N")?.parse()?); // want: configuration N
    let bits = env::var("RAW").map(|v| v.len()).unwrap_or(2048);
    RsaPrivateKey::new(rng, bits); // want: absent
    let bits = env::var("D").ok().and_then(|v| v.parse().ok()).unwrap_or(fallback());
    RsaPrivateKey::new(rng, bits); // want: absent
    Ok(())
}

mod own {
    mod env {
        pub fn var(_name: &str) -> String {
            String::new()
        }
    }

    fn not_the_environment(rng: &mut super::Rng) {
        let bits = env::var("BITS").parse().unwrap();
        rsa::RsaPrivateKey::new(rng, bits); // want: absent
    }
}
