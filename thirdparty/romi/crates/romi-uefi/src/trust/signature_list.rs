//! The signature databases of Secure Boot: `EFI_SIGNATURE_LIST` (UEFI
//! specification section 32.4.1, and `ImageAuthentication.h` of EDK II).

use crate::trust::certificate;
use crate::trust::guid::{Guid, hex};
use romi_core::{Child, Cx, Error, Kind, Reader, Result};
use serde_json::{Map, Value, json};

/// Most hashes of one type that are listed. All are counted.
const MAX_SAMPLES: usize = 8;
/// The `SignatureOwner` before the signature itself.
const OWNER: u32 = 16;
/// The fixed part of `EFI_SIGNATURE_LIST`.
const HEADER: u32 = 28;

const X509: Guid = Guid::new(
    0xa5c059a1,
    0x94e4,
    0x4aa7,
    [0x87, 0xb5, 0xab, 0x15, 0x5c, 0x2b, 0xf0, 0x72],
);

/// The signature types other than certificates, by GUID and name.
const TYPES: [(Guid, &str); 14] = [
    (
        guid(
            0xc1c41626,
            0x504c,
            0x4092,
            [0xac, 0xa9, 0x41, 0xf9, 0x36, 0x93, 0x43, 0x28],
        ),
        "sha256",
    ),
    (
        guid(
            0x826ca512,
            0xcf10,
            0x4ac9,
            [0xb1, 0x87, 0xbe, 0x01, 0x49, 0x66, 0x31, 0xbd],
        ),
        "sha1",
    ),
    (
        guid(
            0x0b6e5233,
            0xa65c,
            0x44c9,
            [0x94, 0x07, 0xd9, 0xab, 0x83, 0xbf, 0xc8, 0xbd],
        ),
        "sha224",
    ),
    (
        guid(
            0xff3e5307,
            0x9fd0,
            0x48c9,
            [0x85, 0xf1, 0x8a, 0xd5, 0x6c, 0x70, 0x1e, 0x01],
        ),
        "sha384",
    ),
    (
        guid(
            0x093e0fae,
            0xa6c4,
            0x4f50,
            [0x9f, 0x1b, 0xd4, 0x1e, 0x2b, 0x89, 0xc1, 0x9a],
        ),
        "sha512",
    ),
    (
        guid(
            0x57347f87,
            0x7a9b,
            0x403a,
            [0xb9, 0x3c, 0xdc, 0x4a, 0xfb, 0x7a, 0x0e, 0xbc],
        ),
        "sm3",
    ),
    (
        guid(
            0x3c5766e8,
            0x269c,
            0x4e34,
            [0xaa, 0x14, 0xed, 0x77, 0x6e, 0x85, 0xb3, 0xb6],
        ),
        "rsa2048",
    ),
    (
        guid(
            0xe2b36190,
            0x879b,
            0x4a3d,
            [0xad, 0x8d, 0xf2, 0xe7, 0xbb, 0xa3, 0x27, 0x84],
        ),
        "rsa2048Sha256",
    ),
    (
        guid(
            0x67f8444f,
            0x8743,
            0x48f1,
            [0xa3, 0x28, 0x1e, 0xaa, 0xb8, 0x73, 0x60, 0x80],
        ),
        "rsa2048Sha1",
    ),
    (
        guid(
            0x3bd2a492,
            0x96c0,
            0x4079,
            [0xb4, 0x20, 0xfc, 0xf9, 0x8e, 0xf1, 0x03, 0xed],
        ),
        "x509Sha256",
    ),
    (
        guid(
            0x7076876e,
            0x80c2,
            0x4ee6,
            [0xaa, 0xd2, 0x28, 0xb3, 0x49, 0xa6, 0x86, 0x5b],
        ),
        "x509Sha384",
    ),
    (
        guid(
            0x446dbf63,
            0x2502,
            0x4cda,
            [0xbc, 0xfa, 0x24, 0x65, 0xd2, 0xb0, 0xfe, 0x9d],
        ),
        "x509Sha512",
    ),
    (
        guid(
            0x60d807e5,
            0x10b4,
            0x49a9,
            [0x93, 0x31, 0xe4, 0x04, 0x37, 0x88, 0x8d, 0x37],
        ),
        "x509Sm3",
    ),
    (
        guid(
            0x4aafd29d,
            0x68df,
            0x49ee,
            [0x8a, 0xa9, 0x34, 0x7d, 0x37, 0x56, 0x65, 0xa7],
        ),
        "pkcs7",
    ),
];

const fn guid(a: u32, b: u16, c: u16, d: [u8; 8]) -> Guid {
    Guid::new(a, b, c, d)
}

#[derive(Default)]
struct Tally {
    count: u64,
    samples: Vec<Value>,
}

/// Describes the signature lists that fill the `size` bytes at `offset` of
/// `cx.data()`: certificates become `x509` children, and the other entries are
/// counted by type on the node itself.
pub(crate) fn describe(cx: &mut Cx<'_>, offset: usize, size: usize, deleted: bool) -> Result<()> {
    let data = cx.data().clone();
    let mut reader = Reader::at(&data, offset)?;
    let lists = reader.take(size)?;
    let mut lists = Reader::new(lists);
    let mut tallies: Vec<(String, Tally)> = Vec::new();
    let mut total = 0_u64;
    let result = walk(cx, &mut lists, offset, deleted, &mut tallies, &mut total);
    cx.attr("signatureCount", total);
    let tallies: Vec<Value> = tallies
        .into_iter()
        .map(|(name, tally)| {
            let mut entry = Map::new();
            entry.insert("type".into(), name.into());
            entry.insert("count".into(), tally.count.into());
            if !tally.samples.is_empty() {
                entry.insert("samples".into(), tally.samples.into());
            }
            entry.into()
        })
        .collect();
    cx.attr("signatureTypes", tallies);
    result
}

fn walk(
    cx: &mut Cx<'_>,
    lists: &mut Reader<'_>,
    base: usize,
    deleted: bool,
    tallies: &mut Vec<(String, Tally)>,
    total: &mut u64,
) -> Result<()> {
    while !lists.is_empty() {
        cx.tick()?;
        let kind = Guid(lists.array()?);
        let list_size = lists.u32_le()?;
        let header_size = lists.u32_le()?;
        let entry_size = lists.u32_le()?;
        let entries = list_size
            .checked_sub(HEADER)
            .and_then(|left| left.checked_sub(header_size))
            .filter(|left| entry_size >= OWNER && left % entry_size == 0)
            .ok_or_else(|| Error::malformed("a signature list has impossible sizes"))?;
        lists.skip(header_size)?;
        let name = if kind == X509 {
            "x509".to_owned()
        } else {
            TYPES
                .iter()
                .find(|(guid, _)| *guid == kind)
                .map_or_else(|| kind.text(), |(_, name)| (*name).to_owned())
        };
        for _ in 0..entries / entry_size {
            cx.tick()?;
            let owner = Guid(lists.array()?);
            let at = lists.pos();
            let data = lists.take(entry_size - OWNER)?;
            *total += 1;
            let index = match tallies.iter().position(|(known, _)| *known == name) {
                Some(index) => index,
                None if tallies.len() < 64 => {
                    tallies.push((name.clone(), Tally::default()));
                    tallies.len() - 1
                }
                None => return Err(Error::malformed("too many signature types")),
            };
            let Some((_, tally)) = tallies.get_mut(index) else {
                continue;
            };
            tally.count += 1;
            if kind == X509 {
                add_certificate(cx, base.saturating_add(at), data.len(), owner, deleted)?;
            } else if tally.samples.len() < MAX_SAMPLES {
                tally.samples.push(sample(&name, data, owner));
            }
        }
    }
    Ok(())
}

/// One entry that is not a certificate. A certificate hash is followed by the
/// time of revocation.
fn sample(kind: &str, data: &[u8], owner: Guid) -> Value {
    let hashed = if kind.starts_with("x509") {
        data.len().saturating_sub(16)
    } else {
        data.len()
    };
    let (digest, rest) = data.split_at_checked(hashed).unwrap_or((data, &[]));
    let mut entry = json!({ "owner": owner.text() });
    // A key or a signature is described by its digest, not repeated.
    if digest.len() <= 64 {
        entry["value"] = hex(digest).into();
    } else {
        entry["size"] = digest.len().into();
    }
    if let Ok(time) = <&[u8; 16]>::try_from(rest)
        && let Ok(Some(time)) = crate::trust::time::efi(time)
    {
        entry["revocationTime"] = time.into();
    }
    entry
}

fn add_certificate(
    cx: &mut Cx<'_>,
    offset: usize,
    size: usize,
    owner: Guid,
    deleted: bool,
) -> Result<()> {
    let child = Child::new(Kind::Blob, "x509");
    cx.child(child, offset as u64, size as u64, |cx| {
        cx.attr("signatureOwner", owner.text());
        if deleted {
            cx.attr("deleted", true);
        }
        certificate::describe(cx)
    })
}
