//! Concise Software Identification tags (RFC 9393), one or several in a row,
//! as `.sbom` sections of PE images, uSWID containers and `.coswid` files hold
//! them. Signed tags (COSE_Sign1) are recognized; their signature is not
//! verified.

mod model;

use crate::cbor::{self, Item};
use romi_core::{
    Child, Code, Confidence, Cx, Error, Format, Kind, Match, Origin, Parser, Result, Select,
};
use serde_json::Value;

/// The CBOR tag of a CoSWID (RFC 9393 section 8), "SWID" as a number.
const COSWID_TAG: u64 = 1_398_229_316;
const COSWID_MAGIC: &[u8] = &[0xda, 0x53, 0x57, 0x49, 0x44];
/// The CBOR tag of COSE_Sign1 (RFC 9052 section 2).
const SIGN1_TAG: u64 = 18;
/// Most tags that one payload may hold.
const MAX_TAGS: usize = 4096;

pub(crate) struct Coswid;

impl Parser for Coswid {
    fn format(&self) -> Format {
        Format {
            id: "coswid",
            kind: Kind::Blob,
            version: 1,
            description: "Concise SWID tags in CBOR (RFC 9393)",
        }
    }

    fn probe(&self, data: &[u8], origin: Origin<'_>) -> Option<Match> {
        if data.starts_with(COSWID_MAGIC) {
            return Some(Match::new(Confidence::High, None));
        }
        let named = origin.path.is_some_and(|path| path.ends_with(".coswid"));
        let map_or_tag = data.first().is_some_and(|byte| matches!(byte >> 5, 5 | 6));
        (named && map_or_tag).then(|| Match::new(Confidence::Medium, None))
    }

    fn parse(&self, cx: &mut Cx<'_>) -> Result<()> {
        let data = cx.data().clone();
        let mut tags = Vec::new();
        let mut offset = 0;
        let mut failure = None;
        while offset < data.len() {
            cx.tick()?;
            let rest = data.get(offset..).unwrap_or_default();
            if is_padding(rest) {
                break;
            }
            match Tag::read(rest) {
                Ok(tag) => {
                    let length = tag.length;
                    tags.push((offset, tag));
                    offset = offset.saturating_add(length);
                }
                Err(error) => {
                    failure = Some(error);
                    break;
                }
            }
            if tags.len() == MAX_TAGS {
                failure = Some(Error::new(Code::SbomMalformed, "there are too many tags"));
                break;
            }
        }
        report(cx, &tags)?;
        match failure {
            Some(error) => Err(error),
            None if tags.is_empty() => Err(Error::new(Code::SbomMalformed, "there is no tag")),
            None => cx.gap(offset..data.len()),
        }
    }
}

fn is_padding(rest: &[u8]) -> bool {
    rest.first()
        .is_some_and(|first| matches!(first, 0 | 0xff) && rest.iter().all(|byte| byte == first))
}

/// One tag, which a child describes when it does not fill the payload.
fn report(cx: &mut Cx<'_>, tags: &[(usize, Tag)]) -> Result<()> {
    if let [(0, tag)] = tags
        && tag.length == cx.data().len()
    {
        return tag.describe(cx);
    }
    if tags.len() > 1 {
        cx.attr("tagCount", tags.len());
    }
    for (offset, tag) in tags {
        let child = Child::new(Kind::Blob, "coswid").name(tag.name());
        cx.child(child, *offset as u64, tag.length as u64, |cx| {
            tag.describe(cx)
        })?;
    }
    Ok(())
}

struct Tag {
    length: usize,
    document: Value,
    signed: bool,
    cose_algorithm: Option<i64>,
    problems: Vec<&'static str>,
}

impl Tag {
    fn read(data: &[u8]) -> Result<Self> {
        let (item, length) = cbor::read(data)?;
        let mut signed = false;
        let mut cose_algorithm = None;
        let mut item = match item {
            Item::Tag(COSWID_TAG, inner) => *inner,
            item => item,
        };
        if let Item::Tag(SIGN1_TAG, inner) = item {
            signed = true;
            item = payload(*inner, &mut cose_algorithm)?;
        }
        if item.get(0).is_none() || item.get(1).is_none() {
            return Err(Error::new(
                Code::SbomMalformed,
                "a map has no tag identifier and software name",
            ));
        }
        let mut problems = Vec::new();
        Ok(Self {
            length,
            document: model::tag(&item, &mut problems),
            signed,
            cose_algorithm,
            problems,
        })
    }

    fn text(&self, field: &str) -> Option<&str> {
        self.document.get(field).and_then(Value::as_str)
    }

    fn name(&self) -> String {
        self.text("softwareName").unwrap_or_default().to_owned()
    }

    fn describe(&self, cx: &mut Cx<'_>) -> Result<()> {
        let data = cx.data().clone();
        let raw = data
            .get(..self.length)
            .ok_or_else(|| Error::truncated("a tag extends past the end of its node"))?;
        for field in ["tagId", "softwareName", "softwareVersion"] {
            cx.attr_opt(field, self.text(field));
        }
        if self.signed {
            cx.attr("signed", true);
            cx.attr_opt("coseAlgorithm", self.cose_algorithm);
        }
        if cx.name().is_none() {
            cx.set_name(self.name());
        }
        for problem in &self.problems {
            cx.diag(Error::new(Code::SbomMalformed, *problem));
        }
        cx.sbom("coswid", None, raw, Some(self.document.clone()));
        cx.artifact(Select::Sboms, "coswid", raw);
        Ok(())
    }
}

/// The tag inside a `COSE_Sign1` structure (RFC 9393 section 7).
fn payload(item: Item, algorithm: &mut Option<i64>) -> Result<Item> {
    let wrong = || {
        Error::new(
            Code::SbomMalformed,
            "a signed tag is not a COSE_Sign1 array",
        )
    };
    let Item::Array(parts) = item else {
        return Err(wrong());
    };
    let [
        Item::Bytes(protected),
        _,
        Item::Bytes(payload),
        Item::Bytes(_),
    ] = parts.as_slice()
    else {
        return Err(wrong());
    };
    // Label 1 of the protected header names the algorithm (RFC 9052).
    if let Ok((header, _)) = cbor::read(protected) {
        *algorithm = header.get(1).and_then(Item::integer);
    }
    let (inner, length) = cbor::read(payload)?;
    if length != payload.len() {
        return Err(wrong());
    }
    Ok(match inner {
        Item::Tag(COSWID_TAG, inner) => *inner,
        item => item,
    })
}
