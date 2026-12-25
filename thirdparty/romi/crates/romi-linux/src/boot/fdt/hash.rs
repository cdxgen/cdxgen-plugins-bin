//! The hash algorithms that FIT images name in their hash nodes.

use md5::Md5;
use romi_core::checksum::crc32;
use romi_core::hex;
use sha1::Sha1;
use sha2::{Digest, Sha256, Sha384, Sha512};

/// The hash of `data` in hexadecimal, or none for an algorithm that is not
/// supported.
pub(super) fn hash(algorithm: &str, data: &[u8]) -> Option<String> {
    Some(match algorithm {
        "crc32" => hex(&crc32(data).to_be_bytes()),
        "md5" => hex(&Md5::digest(data)),
        "sha1" => hex(&Sha1::digest(data)),
        "sha256" => hex(&Sha256::digest(data)),
        "sha384" => hex(&Sha384::digest(data)),
        "sha512" => hex(&Sha512::digest(data)),
        _ => return None,
    })
}
