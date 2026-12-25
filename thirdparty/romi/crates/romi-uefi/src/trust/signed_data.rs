//! PKCS#7 signed data (RFC 2315, RFC 5652), as used by Authenticode, capsule
//! authentication and variable updates. The facts are reported; no signature
//! is verified.

use crate::trust::certificate;
use crate::trust::der::{
    self, Der, INTEGER, OCTET_STRING, SEQUENCE, SET, Value, context, malformed,
};
use crate::trust::guid::hex;
use crate::trust::time;
use romi_core::Result;
use serde_json::{Map, Value as Json, json};
use sha2::{Digest, Sha256};

/// Most certificates that are described.
const MAX_CERTIFICATES: usize = 64;
/// Most signers that are described.
const MAX_SIGNERS: usize = 16;
/// Most attributes of one signer that are read.
const MAX_ATTRIBUTES: usize = 64;

const SIGNED_DATA: &str = "1.2.840.113549.1.7.2";
const MESSAGE_DIGEST: &str = "1.2.840.113549.1.9.4";
const SIGNING_TIME: &str = "1.2.840.113549.1.9.5";
/// The PKCS#9 countersignature and Microsoft's RFC 3161 time stamp.
const TIMESTAMPS: [&str; 2] = ["1.2.840.113549.1.9.6", "1.3.6.1.4.1.311.3.3.1"];
/// Further signatures that Microsoft tools store in an unsigned attribute.
const NESTED_SIGNATURE: &str = "1.3.6.1.4.1.311.2.4.1";

#[derive(Debug)]
pub(crate) struct Signer<'a> {
    pub digest_algorithm: String,
    /// The `messageDigest` attribute, when the signer has signed attributes.
    pub message_digest: Option<&'a [u8]>,
    json: Json,
}

#[derive(Debug)]
pub(crate) struct SignedData<'a> {
    pub content_type: String,
    /// The value inside the `[0]` wrapper of the encapsulated content.
    pub content: Option<Value<'a>>,
    pub digest_algorithms: Vec<String>,
    pub signers: Vec<Signer<'a>>,
    certificates: Vec<Json>,
    certificate_count: usize,
    signer_count: usize,
    /// Encoded `ContentInfo` values of further signatures.
    pub nested: Vec<&'a [u8]>,
}

impl SignedData<'_> {
    pub fn json(&self) -> Map<String, Json> {
        let mut out = Map::new();
        out.insert("contentType".into(), self.content_type.clone().into());
        if let Some(content) = &self.content {
            out.insert("contentSize".into(), content.content.len().into());
        }
        let algorithms = self.digest_algorithms.clone();
        out.insert("digestAlgorithms".into(), algorithms.into());
        let signers: Vec<Json> = self.signers.iter().map(|s| s.json.clone()).collect();
        out.insert("signers".into(), signers.into());
        out.insert("certificates".into(), self.certificates.clone().into());
        if self.certificate_count > self.certificates.len() {
            out.insert("certificateCount".into(), self.certificate_count.into());
        }
        if self.signer_count > self.signers.len() {
            out.insert("signerCount".into(), self.signer_count.into());
        }
        out
    }
}

/// Reads `SignedData`, with or without its `ContentInfo` wrapper. Bytes after
/// it are padding and are ignored.
pub(crate) fn read(data: &[u8]) -> Result<SignedData<'_>> {
    let mut outer = Der::new(data).expect(SEQUENCE)?.fields();
    if outer.peek() == Some(der::OID) {
        let id = outer.any()?.oid()?;
        if id != SIGNED_DATA {
            return Err(malformed("the content is not signed data"));
        }
        let wrapped = outer.expect(context(0))?;
        outer = wrapped.fields().expect(SEQUENCE)?.fields();
    }
    outer.expect(INTEGER)?;
    let mut algorithms = outer.expect(SET)?.fields();
    let mut digest_algorithms = Vec::new();
    while !algorithms.is_empty() && digest_algorithms.len() < MAX_SIGNERS {
        digest_algorithms.push(certificate::algorithm_name(algorithms.expect(SEQUENCE)?)?);
    }
    let mut encapsulated = outer.expect(SEQUENCE)?.fields();
    let content_type = content_type(encapsulated.any()?.oid()?);
    let content = encapsulated
        .optional(context(0))?
        .map(|wrapper| wrapper.fields().any())
        .transpose()?;
    let certificates = outer.optional(context(0))?;
    outer.optional(context(1))?;
    let signer_infos = outer.expect(SET)?;

    let mut out = SignedData {
        content_type,
        content,
        digest_algorithms,
        signers: Vec::new(),
        certificates: Vec::new(),
        certificate_count: 0,
        signer_count: 0,
        nested: Vec::new(),
    };
    if let Some(certificates) = certificates {
        describe_certificates(certificates.fields(), &mut out)?;
    }
    let mut signers = signer_infos.fields();
    while !signers.is_empty() {
        let signer = signers.expect(SEQUENCE)?;
        out.signer_count += 1;
        if out.signers.len() < MAX_SIGNERS {
            let signer = read_signer(signer, &mut out.nested)?;
            out.signers.push(signer);
        }
    }
    Ok(out)
}

fn content_type(oid: String) -> String {
    match oid.as_str() {
        "1.2.840.113549.1.7.1" => "data".into(),
        "1.3.6.1.4.1.311.2.1.4" => "spcIndirectData".into(),
        _ => oid,
    }
}

fn describe_certificates(mut list: Der<'_>, out: &mut SignedData<'_>) -> Result<()> {
    while !list.is_empty() {
        let value = list.any()?;
        out.certificate_count += 1;
        if out.certificates.len() == MAX_CERTIFICATES {
            continue;
        }
        let described = match certificate::read(value.encoded) {
            Ok(certificate) => certificate.json(),
            Err(error) => json!({
                "sha256Fingerprint": hex(&Sha256::digest(value.encoded)),
                "error": error.message,
            }),
        };
        out.certificates.push(described);
    }
    Ok(())
}

fn read_signer<'a>(signer: Value<'a>, nested: &mut Vec<&'a [u8]>) -> Result<Signer<'a>> {
    let mut fields = signer.fields();
    fields.expect(INTEGER)?;
    let mut json = Map::new();
    // SignerIdentifier is an issuer with a serial number, or a key identifier.
    let identifier = fields.any()?;
    if identifier.tag == SEQUENCE {
        let mut identifier = identifier.fields();
        let issuer = certificate::name(identifier.expect(SEQUENCE)?)?.0;
        let serial = certificate::serial_number(identifier.expect(INTEGER)?.content);
        json.insert("issuer".into(), issuer.into());
        json.insert("serialNumber".into(), serial.into());
    } else {
        json.insert(
            "subjectKeyIdentifier".into(),
            hex(identifier.content).into(),
        );
    }
    let digest_algorithm = certificate::algorithm_name(fields.expect(SEQUENCE)?)?;
    json.insert("digestAlgorithm".into(), digest_algorithm.clone().into());
    let signed = fields.optional(context(0))?;
    let signature = certificate::algorithm_name(fields.expect(SEQUENCE)?)?;
    json.insert("signatureAlgorithm".into(), signature.into());
    fields.expect(OCTET_STRING)?;
    let unsigned = fields.optional(context(1))?;

    let mut message_digest = None;
    for (id, mut values) in attributes(signed)? {
        if id == MESSAGE_DIGEST {
            let digest = values.expect(OCTET_STRING)?.content;
            message_digest = Some(digest);
            json.insert("messageDigest".into(), hex(digest).into());
        } else if id == SIGNING_TIME {
            let time = time::asn1(values.any()?)?;
            json.insert("signingTime".into(), time.into());
        }
    }
    for (id, mut values) in attributes(unsigned)? {
        if TIMESTAMPS.contains(&id.as_str()) {
            json.insert("timestamped".into(), true.into());
        } else if id == NESTED_SIGNATURE {
            while !values.is_empty() && nested.len() < MAX_SIGNERS {
                nested.push(values.expect(SEQUENCE)?.encoded);
            }
        }
    }
    Ok(Signer {
        digest_algorithm,
        message_digest,
        json: json.into(),
    })
}

/// The identifier and values of each attribute of a `[0]` or `[1]` set.
fn attributes(set: Option<Value<'_>>) -> Result<Vec<(String, Der<'_>)>> {
    let mut out = Vec::new();
    let Some(set) = set else {
        return Ok(out);
    };
    let mut list = set.fields();
    while !list.is_empty() {
        if out.len() == MAX_ATTRIBUTES {
            return Err(malformed("a signer has too many attributes"));
        }
        let mut attribute = list.expect(SEQUENCE)?.fields();
        let id = attribute.any()?.oid()?;
        out.push((id, attribute.expect(SET)?.fields()));
    }
    Ok(out)
}
