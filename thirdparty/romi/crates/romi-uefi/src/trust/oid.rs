//! Object identifiers and the names that are commonly used for them.

use crate::trust::der::malformed;
use romi_core::Result;
use std::fmt::Write;

/// Most bytes of an identifier that is converted to text.
const MAX_LENGTH: usize = 64;

/// The dotted form of an encoded identifier (X.690 section 8.19).
pub(crate) fn dotted(content: &[u8]) -> Result<String> {
    if content.is_empty() || content.len() > MAX_LENGTH {
        return Err(malformed("an object identifier has an unusable length"));
    }
    let mut out = String::new();
    let mut value = 0_u64;
    let mut pending = false;
    for byte in content {
        if value > u64::MAX >> 7 {
            return Err(malformed("an object identifier arc is too large"));
        }
        value = value << 7 | u64::from(byte & 0x7f);
        pending = byte & 0x80 != 0;
        if pending {
            continue;
        }
        if out.is_empty() {
            let first = (value / 40).min(2);
            write!(out, "{first}.{}", value - first * 40).ok();
        } else {
            write!(out, ".{value}").ok();
        }
        value = 0;
    }
    if pending {
        return Err(malformed("an object identifier is cut short"));
    }
    Ok(out)
}

/// The name of a signature or digest algorithm, or the identifier itself.
pub(crate) fn algorithm(oid: String) -> String {
    let name = match oid.as_str() {
        "1.2.840.113549.1.1.1" => "rsaEncryption",
        "1.2.840.113549.1.1.4" => "md5WithRSAEncryption",
        "1.2.840.113549.1.1.5" => "sha1WithRSAEncryption",
        "1.2.840.113549.1.1.10" => "rsassaPss",
        "1.2.840.113549.1.1.11" => "sha256WithRSAEncryption",
        "1.2.840.113549.1.1.12" => "sha384WithRSAEncryption",
        "1.2.840.113549.1.1.13" => "sha512WithRSAEncryption",
        "1.2.840.10045.2.1" => "ecPublicKey",
        "1.2.840.10045.4.1" => "ecdsa-with-SHA1",
        "1.2.840.10045.4.3.2" => "ecdsa-with-SHA256",
        "1.2.840.10045.4.3.3" => "ecdsa-with-SHA384",
        "1.2.840.10045.4.3.4" => "ecdsa-with-SHA512",
        "1.2.840.10040.4.1" => "dsa",
        "1.2.840.10040.4.3" => "dsa-with-SHA1",
        "1.3.101.112" => "Ed25519",
        "1.3.101.113" => "Ed448",
        "2.16.840.1.101.3.4.3.17" => "ML-DSA-44",
        "2.16.840.1.101.3.4.3.18" => "ML-DSA-65",
        "2.16.840.1.101.3.4.3.19" => "ML-DSA-87",
        "1.2.840.113549.2.5" => "md5",
        "1.3.14.3.2.26" => "sha1",
        "2.16.840.1.101.3.4.2.1" => "sha256",
        "2.16.840.1.101.3.4.2.2" => "sha384",
        "2.16.840.1.101.3.4.2.3" => "sha512",
        "2.16.840.1.101.3.4.2.4" => "sha224",
        "1.2.156.10197.1.401" => "sm3",
        _ => return oid,
    };
    name.to_owned()
}

/// The name of an elliptic curve, or the identifier itself.
pub(crate) fn curve(oid: String) -> String {
    let name = match oid.as_str() {
        "1.2.840.10045.3.1.1" => "P-192",
        "1.3.132.0.33" => "P-224",
        "1.2.840.10045.3.1.7" => "P-256",
        "1.3.132.0.34" => "P-384",
        "1.3.132.0.35" => "P-521",
        "1.3.132.0.10" => "secp256k1",
        "1.2.156.10197.1.301" => "SM2",
        _ => return oid,
    };
    name.to_owned()
}

/// The short name of an attribute of a distinguished name (RFC 4519).
pub(crate) fn name_attribute(oid: &str) -> Option<&'static str> {
    Some(match oid {
        "2.5.4.3" => "CN",
        "2.5.4.4" => "SN",
        "2.5.4.5" => "serialNumber",
        "2.5.4.6" => "C",
        "2.5.4.7" => "L",
        "2.5.4.8" => "ST",
        "2.5.4.9" => "street",
        "2.5.4.10" => "O",
        "2.5.4.11" => "OU",
        "2.5.4.12" => "title",
        "2.5.4.17" => "postalCode",
        "2.5.4.42" => "GN",
        "2.5.4.97" => "organizationIdentifier",
        "1.2.840.113549.1.9.1" => "emailAddress",
        "0.9.2342.19200300.100.1.25" => "DC",
        "0.9.2342.19200300.100.1.1" => "UID",
        _ => return None,
    })
}
