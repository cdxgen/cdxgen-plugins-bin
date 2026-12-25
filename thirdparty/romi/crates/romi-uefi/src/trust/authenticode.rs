//! Authenticode signatures in the certificate table of a PE image: the
//! `WIN_CERTIFICATE` entries of the PE/COFF specification and the
//! `SpcIndirectDataContent` of the Authenticode PE signature format.
//!
//! The digest in each signature is compared with the digest of the image. No
//! signature is verified and no certificate is judged.

use crate::trust::certificate;
use crate::trust::der::{OCTET_STRING, SEQUENCE, malformed};
use crate::trust::pe_digest::authenticode_digest;
use crate::trust::signed_data::{self, SignedData};
use romi_core::{Code, Cx, Error, Reader, Result, hex};
use serde_json::{Map, Value, json};
use sha1::Sha1;
use sha2::{Digest, Sha256, Sha384, Sha512};
use std::collections::BTreeMap;

/// Most entries of one certificate table that are read.
const MAX_ENTRIES: usize = 16;
/// Most signatures that are described, counting nested ones.
const MAX_SIGNATURES: usize = 32;
/// `WIN_CERT_TYPE_PKCS_SIGNED_DATA`.
const PKCS_SIGNED_DATA: u16 = 2;

/// What the certificate table of one image says.
#[derive(Debug)]
pub struct Authenticode {
    /// One object for each signature.
    pub signatures: Vec<Value>,
    /// The SHA-256 Authenticode digest of the image, which revocation lists
    /// such as `dbx` name.
    pub sha256: String,
    /// Whether every digest that could be compared matches the image.
    pub digest_matches: Option<bool>,
    /// What could not be read, and digests that do not match.
    pub problems: Vec<Error>,
}

/// Describes the signatures in the certificate table of `pe`, which starts at
/// the file offset `offset` and has `size` bytes.
pub fn authenticode_signatures(pe: &[u8], offset: u32, size: u32) -> Result<Authenticode> {
    let mut reader = Reader::at(pe, offset)?;
    let mut table = Reader::new(reader.take(size)?);
    let mut walk = Walk {
        pe,
        digests: BTreeMap::new(),
        out: Authenticode {
            signatures: Vec::new(),
            sha256: hex(&authenticode_digest(pe, "sha256")?),
            digest_matches: None,
            problems: Vec::new(),
        },
    };
    for _ in 0..MAX_ENTRIES {
        if table.remaining() < 8 {
            return Ok(walk.out);
        }
        let start = table.pos();
        let length = table.u32_le()?;
        let revision = table.u16_le()?;
        let kind = table.u16_le()?;
        let Some(body) = length.checked_sub(8) else {
            let message = "a certificate entry is shorter than its header";
            walk.out.problems.push(malformed(message));
            return Ok(walk.out);
        };
        let Some(body) = walk.keep(table.take(body)) else {
            return Ok(walk.out);
        };
        walk.entry(revision, kind, body);
        // Entries start at multiples of eight bytes.
        let next = start.saturating_add(usize::try_from(length).unwrap_or(usize::MAX));
        let next = next.checked_next_multiple_of(8).unwrap_or(usize::MAX);
        if table.seek(next).is_err() {
            return Ok(walk.out);
        }
    }
    if table.remaining() >= 8 {
        let message = "the certificate table has more entries than are read";
        walk.out.problems.push(Error::new(Code::ItemLimit, message));
    }
    Ok(walk.out)
}

struct Walk<'a> {
    pe: &'a [u8],
    /// Digests of the image that were computed, by algorithm.
    digests: BTreeMap<String, Vec<u8>>,
    out: Authenticode,
}

impl Walk<'_> {
    fn entry(&mut self, revision: u16, kind: u16, body: &[u8]) {
        let mut json = Map::new();
        json.insert("revision".into(), format!("0x{revision:04x}").into());
        if kind != PKCS_SIGNED_DATA {
            json.insert("certificateType".into(), format!("0x{kind:04x}").into());
            let message = "a certificate entry has a type that is not read";
            self.out
                .problems
                .push(Error::new(Code::FormatUnsupported, message));
            self.out.signatures.push(json.into());
            return;
        }
        json.insert("certificateType".into(), "pkcsSignedData".into());
        self.signature(json, body, false);
    }

    fn signature(&mut self, mut json: Map<String, Value>, der: &[u8], nested: bool) {
        if self.out.signatures.len() >= MAX_SIGNATURES {
            let message = "there are more signatures than are described";
            self.out.problems.push(Error::new(Code::ItemLimit, message));
            return;
        }
        if nested {
            json.insert("nested".into(), true.into());
        }
        let signed = match signed_data::read(der) {
            Ok(signed) => signed,
            Err(error) => {
                json.insert("structureValid".into(), false.into());
                self.out.signatures.push(json.into());
                self.out.problems.push(error);
                return;
            }
        };
        json.extend(signed.json());
        let compared = self.compare(&signed, &mut json);
        // A digest algorithm that is not supported says nothing about the
        // structure.
        let valid = !matches!(&compared, Err(error) if error.code.category() == "parse-failed");
        self.keep(compared);
        json.insert("structureValid".into(), valid.into());
        self.out.signatures.push(json.into());
        if !nested {
            for further in &signed.nested {
                let mut json = Map::new();
                json.insert("certificateType".into(), "pkcsSignedData".into());
                self.signature(json, further, true);
            }
        }
    }

    fn keep<T>(&mut self, result: Result<T>) -> Option<T> {
        result.map_err(|error| self.out.problems.push(error)).ok()
    }

    /// Compares the digests that the signature holds with the image.
    fn compare(&mut self, signed: &SignedData<'_>, json: &mut Map<String, Value>) -> Result<()> {
        if signed.content_type != "spcIndirectData" {
            return Err(malformed("the signature does not sign an image digest"));
        }
        let content = signed
            .content
            .ok_or_else(|| malformed("the signature has no content"))?;
        let mut fields = content.fields();
        fields.expect(SEQUENCE)?;
        let mut digest_info = fields.expect(SEQUENCE)?.fields();
        let algorithm = certificate::algorithm_name(digest_info.expect(SEQUENCE)?)?;
        let digest = digest_info.expect(OCTET_STRING)?.content;
        json.insert("digestAlgorithm".into(), algorithm.clone().into());
        json.insert("digest".into(), hex(digest).into());

        let computed = match self.digests.get(&algorithm) {
            Some(computed) => computed.clone(),
            None => {
                let computed = authenticode_digest(self.pe, &algorithm)?;
                self.digests.insert(algorithm, computed.clone());
                computed
            }
        };
        json.insert("computedDigest".into(), hex(&computed).into());
        self.record(computed == digest, "the digest of the image");
        json.insert("digestMatches".into(), (computed == digest).into());

        // The signer signs a hash of the content without its tag and length
        // (RFC 2315 section 9.3).
        if let Some(signer) = signed.signers.first() {
            let expected = signer.message_digest;
            let actual = hash(&signer.digest_algorithm, content.content);
            if let (Some(expected), Some(actual)) = (expected, actual) {
                let matches = expected == actual;
                json.insert("messageDigestMatches".into(), matches.into());
                if !matches {
                    self.record(false, "the digest of the signed content");
                }
            }
        }
        Ok(())
    }

    fn record(&mut self, matches: bool, what: &str) {
        let all = self.out.digest_matches.unwrap_or(true) && matches;
        self.out.digest_matches = Some(all);
        if !matches {
            let message = format!("{what} does not match the signature");
            self.out
                .problems
                .push(Error::new(Code::DigestMismatch, message));
        }
    }
}

fn hash(algorithm: &str, data: &[u8]) -> Option<Vec<u8>> {
    Some(match algorithm {
        "sha1" => Sha1::digest(data).to_vec(),
        "sha256" => Sha256::digest(data).to_vec(),
        "sha384" => Sha384::digest(data).to_vec(),
        "sha512" => Sha512::digest(data).to_vec(),
        _ => return None,
    })
}

/// Records the Authenticode signatures of the PE image in `cx.data()`. Called
/// by the PE parser when the image has a certificate table, whose file offset
/// and size are `offset` and `size`.
pub fn authenticode(cx: &mut Cx<'_>, offset: u32, size: u32) -> Result<()> {
    if size == 0 {
        return Ok(());
    }
    cx.tick()?;
    let data = cx.data().clone();
    let found = authenticode_signatures(&data, offset, size)?;
    cx.attr("signatures", json!(found.signatures));
    cx.attr("authenticodeSha256", found.sha256);
    cx.attr_opt("digestMatches", found.digest_matches);
    for problem in found.problems {
        cx.diag(problem);
    }
    Ok(())
}
