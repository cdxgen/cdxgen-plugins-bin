//! X.509 certificates (RFC 5280). The facts are reported; nothing is verified.

use crate::trust::der::{
    self, BIT_STRING, BOOLEAN, Der, INTEGER, OCTET_STRING, SEQUENCE, SET, Value, context,
    magnitude, malformed,
};
use crate::trust::guid::hex;
use crate::trust::{oid, time};
use romi_core::{Cx, Format, Kind, Match, Origin, Parser, Result};
use serde_json::{Map, Value as Json};
use sha2::{Digest, Sha256};

/// Longest part of a distinguished name. X.520 limits most parts to 64
/// characters.
const MAX_NAME_PART: usize = 1024;
/// Most parts of a distinguished name that are read.
const MAX_NAME_PARTS: usize = 64;
/// Most extensions of a certificate that are read.
const MAX_EXTENSIONS: usize = 256;

#[derive(Debug, Default)]
pub(crate) struct Certificate {
    pub subject: String,
    pub common_name: Option<String>,
    pub issuer: String,
    pub serial_number: String,
    pub not_before: String,
    pub not_after: String,
    pub public_key_algorithm: String,
    pub public_key_size: Option<u64>,
    pub public_exponent: Option<String>,
    pub curve: Option<String>,
    pub signature_algorithm: String,
    pub sha256: String,
    pub is_ca: bool,
    pub path_length: Option<u64>,
}

impl Certificate {
    /// The attributes of the certificate, in the report's names.
    pub fn fields(&self) -> Vec<(&'static str, Json)> {
        let mut out: Vec<(&'static str, Json)> = vec![
            ("subject", self.subject.clone().into()),
            ("issuer", self.issuer.clone().into()),
            ("serialNumber", self.serial_number.clone().into()),
            ("notBefore", self.not_before.clone().into()),
            ("notAfter", self.not_after.clone().into()),
            (
                "publicKeyAlgorithm",
                self.public_key_algorithm.clone().into(),
            ),
            (
                "signatureAlgorithm",
                self.signature_algorithm.clone().into(),
            ),
            ("sha256Fingerprint", self.sha256.clone().into()),
            ("isCa", self.is_ca.into()),
        ];
        if let Some(size) = self.public_key_size {
            out.push(("publicKeySize", size.into()));
        }
        if let Some(exponent) = &self.public_exponent {
            out.push(("publicExponent", exponent.clone().into()));
        }
        if let Some(curve) = &self.curve {
            out.push(("publicKeyCurve", curve.clone().into()));
        }
        if let Some(length) = self.path_length {
            out.push(("pathLength", length.into()));
        }
        out
    }

    pub fn json(&self) -> Json {
        let fields = self.fields().into_iter();
        Json::Object(Map::from_iter(
            fields.map(|(name, value)| (name.to_owned(), value)),
        ))
    }
}

/// Reads a certificate that fills all of `der`.
pub(crate) fn read(der: &[u8]) -> Result<Certificate> {
    let mut outer = Der::new(der);
    let certificate = outer.expect(SEQUENCE)?;
    if !outer.is_empty() {
        return Err(malformed("bytes follow the certificate"));
    }
    let mut fields = certificate.fields();
    let tbs = fields.expect(SEQUENCE)?;
    let algorithm = fields.expect(SEQUENCE)?;
    fields.expect(BIT_STRING)?;

    let mut tbs = tbs.fields();
    tbs.optional(context(0))?;
    let serial = tbs.expect(INTEGER)?;
    tbs.expect(SEQUENCE)?;
    let issuer = tbs.expect(SEQUENCE)?;
    let mut validity = tbs.expect(SEQUENCE)?.fields();
    let not_before = time::asn1(validity.any()?)?;
    let not_after = time::asn1(validity.any()?)?;
    let subject = tbs.expect(SEQUENCE)?;
    let key = tbs.expect(SEQUENCE)?;

    let mut out = Certificate {
        issuer: name(issuer)?.0,
        serial_number: serial_number(serial.content),
        not_before,
        not_after,
        signature_algorithm: algorithm_name(algorithm)?,
        sha256: hex(&Sha256::digest(der)),
        ..Certificate::default()
    };
    (out.subject, out.common_name) = name(subject)?;
    public_key(key, &mut out)?;
    // Unique identifiers may precede the extensions (RFC 5280 section 4.1).
    while !tbs.is_empty() {
        let value = tbs.any()?;
        if value.tag == context(3) {
            extensions(value, &mut out)?;
        }
    }
    Ok(out)
}

/// The lower case hexadecimal form of a serial number.
pub(crate) fn serial_number(content: &[u8]) -> String {
    hex(magnitude(content))
}

/// The algorithm of an `AlgorithmIdentifier`, by name when it is well known.
pub(crate) fn algorithm_name(value: Value<'_>) -> Result<String> {
    Ok(oid::algorithm(value.fields().any()?.oid()?))
}

/// The text of a distinguished name in the order of its encoding, and its last
/// common name.
pub(crate) fn name(value: Value<'_>) -> Result<(String, Option<String>)> {
    let mut parts = Vec::new();
    let mut common_name = None;
    let mut names = value.fields();
    while !names.is_empty() {
        let mut attributes = names.expect(SET)?.fields();
        while !attributes.is_empty() {
            if parts.len() == MAX_NAME_PARTS {
                return Err(malformed("a name has too many parts"));
            }
            let mut attribute = attributes.expect(SEQUENCE)?.fields();
            let oid = attribute.any()?.oid()?;
            let text = string(attribute.any()?)?;
            let label = oid::name_attribute(&oid).unwrap_or(&oid);
            parts.push(format!("{label}={}", escape(&text)));
            if label == "CN" {
                common_name = Some(text);
            }
        }
    }
    Ok((parts.join(", "), common_name))
}

fn escape(text: &str) -> String {
    text.replace('\\', "\\\\")
        .replace(',', "\\,")
        .replace('=', "\\=")
}

/// A value of one of the string types of X.520, or its bytes in hexadecimal.
fn string(value: Value<'_>) -> Result<String> {
    let content = value.content;
    if content.len() > MAX_NAME_PART {
        return Err(malformed("a part of a name is too long"));
    }
    Ok(match value.tag {
        // UTF8String, NumericString, PrintableString, IA5String and
        // VisibleString are all subsets of UTF-8.
        0x0c | 0x12 | 0x13 | 0x16 | 0x1a => String::from_utf8_lossy(content).into_owned(),
        // TeletexString, read as Latin-1.
        0x14 => content.iter().map(|byte| char::from(*byte)).collect(),
        // BMPString is UTF-16BE.
        0x1e => {
            let units = content.as_chunks::<2>().0;
            char::decode_utf16(units.iter().map(|pair| u16::from_be_bytes(*pair)))
                .map(|c| c.unwrap_or(char::REPLACEMENT_CHARACTER))
                .collect()
        }
        // UniversalString is UTF-32BE.
        0x1c => content
            .as_chunks::<4>()
            .0
            .iter()
            .map(|unit| {
                char::from_u32(u32::from_be_bytes(*unit)).unwrap_or(char::REPLACEMENT_CHARACTER)
            })
            .collect(),
        _ => format!("#{}", hex(value.encoded)),
    })
}

fn public_key(info: Value<'_>, out: &mut Certificate) -> Result<()> {
    let mut info = info.fields();
    let mut algorithm = info.expect(SEQUENCE)?.fields();
    let id = algorithm.any()?.oid()?;
    let parameters = algorithm.peek().map(|_| algorithm.any()).transpose()?;
    let bits = info.expect(BIT_STRING)?;
    // The first byte of a bit string counts the unused bits.
    let key = bits.content.get(1..).unwrap_or_default();
    match id.as_str() {
        "1.2.840.113549.1.1.1" | "1.2.840.113549.1.1.10" => {
            out.public_key_algorithm = "RSA".into();
            let mut numbers = Der::new(key).expect(SEQUENCE)?.fields();
            let modulus = magnitude(numbers.expect(INTEGER)?.content);
            out.public_key_size = bit_length(modulus);
            let exponent = magnitude(numbers.expect(INTEGER)?.content);
            out.public_exponent = (exponent.len() <= 8).then(|| {
                let value = exponent
                    .iter()
                    .fold(0_u64, |value, byte| value << 8 | u64::from(*byte));
                value.to_string()
            });
        }
        "1.2.840.10045.2.1" => {
            out.public_key_algorithm = "EC".into();
            let named = parameters.filter(|value| value.tag == der::OID);
            out.curve = named.map(|value| value.oid().map(oid::curve)).transpose()?;
        }
        "1.2.840.10040.4.1" => {
            out.public_key_algorithm = "DSA".into();
            let prime = parameters
                .filter(|value| value.tag == SEQUENCE)
                .map(|value| value.fields().expect(INTEGER))
                .transpose()?;
            out.public_key_size = prime.and_then(|prime| bit_length(magnitude(prime.content)));
        }
        _ => out.public_key_algorithm = oid::algorithm(id),
    }
    Ok(())
}

/// The number of bits of an unsigned big-endian number.
fn bit_length(number: &[u8]) -> Option<u64> {
    let first = number.first()?;
    let bytes = u64::try_from(number.len()).ok()?;
    bytes
        .checked_mul(8)
        .map(|bits| bits - u64::from(first.leading_zeros()))
}

fn extensions(value: Value<'_>, out: &mut Certificate) -> Result<()> {
    let mut list = value.fields().expect(SEQUENCE)?.fields();
    for _ in 0..MAX_EXTENSIONS {
        if list.is_empty() {
            return Ok(());
        }
        let mut extension = list.expect(SEQUENCE)?.fields();
        let id = extension.any()?.oid()?;
        extension.optional(BOOLEAN)?;
        let content = extension.expect(OCTET_STRING)?.content;
        // basicConstraints (RFC 5280 section 4.2.1.9).
        if id == "2.5.29.19" {
            let mut constraints = Der::new(content).expect(SEQUENCE)?.fields();
            let ca = constraints.optional(BOOLEAN)?;
            out.is_ca = ca.is_some_and(|ca| ca.content.iter().any(|byte| *byte != 0));
            out.path_length = constraints.optional(INTEGER)?.and_then(|length| {
                let number = magnitude(length.content);
                (number.len() <= 4).then(|| {
                    number
                        .iter()
                        .fold(0_u64, |value, byte| value << 8 | u64::from(*byte))
                })
            });
        }
    }
    Err(malformed("a certificate has too many extensions"))
}

/// Describes the certificate in `cx.data()` on the node itself.
pub(crate) fn describe(cx: &mut Cx<'_>) -> Result<()> {
    let certificate = read(cx.data())?;
    if cx.name().is_none() {
        let name = certificate.common_name.as_ref();
        cx.set_name(name.unwrap_or(&certificate.subject).clone());
    }
    for (name, value) in certificate.fields() {
        cx.attr(name, value);
    }
    Ok(())
}

/// One certificate in DER form (RFC 5280). It is only reached when a parent
/// states that its payload is a certificate.
pub(crate) struct X509;

impl Parser for X509 {
    fn format(&self) -> Format {
        Format {
            id: "x509",
            kind: Kind::Blob,
            version: 1,
            description: "X.509 certificate in DER form (RFC 5280)",
        }
    }

    fn probe(&self, _: &[u8], _: Origin<'_>) -> Option<Match> {
        None
    }

    fn parse(&self, cx: &mut Cx<'_>) -> Result<()> {
        let data = cx.data().clone();
        let size = Der::new(&data).expect(SEQUENCE)?.encoded.len();
        if size == data.len() {
            return describe(cx);
        }
        cx.child(
            romi_core::Child::new(Kind::Blob, "x509"),
            0_u32,
            size as u64,
            describe,
        )?;
        cx.gap(size..data.len())
    }
}
