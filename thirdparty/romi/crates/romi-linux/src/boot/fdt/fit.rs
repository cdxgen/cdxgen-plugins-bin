//! Flattened Image Tree, the image format of U-Boot's verified boot, as
//! U-Boot's doc/usage/fit/source_file_format.rst and the Flat Image Tree
//! specification describe it. The images are inside the tree or follow it.

use super::hash::hash;
use super::tree::{self, Node, Tree};
use crate::boot::compressed;
use crate::boot::util::hex;
use romi_core::{
    Bytes, Child, Code, Confidence, Cx, Error, Format, Kind, Magic, Match, Mode, Origin, Parser,
    Result, slice,
};
use serde_json::{Map, Value};

const MAGICS: &[Magic] = &[Magic {
    bytes: tree::MAGIC,
    offset: 0,
    align: 4,
}];
const MAX_IMAGES: usize = 256;
const MAX_CONFIGURATIONS: usize = 256;
const MAX_HASHES: usize = 8;

pub(super) struct Fit;

/// Where the data of an image is, counted from the start of the FIT.
#[derive(Debug, Clone, Copy)]
struct Location {
    offset: usize,
    size: usize,
}

/// External data offsets count from the end of the tree, rounded up to four
/// bytes; `data-position` counts from the start.
fn location(node: &Node<'_>, total: usize) -> Option<Location> {
    if let Some(data) = node.property("data") {
        return Some(Location {
            offset: data.offset,
            size: data.value.len(),
        });
    }
    let size = usize::try_from(node.number("data-size")?).ok()?;
    let offset = if let Some(position) = node.number("data-position") {
        usize::try_from(position).ok()?
    } else {
        let offset = usize::try_from(node.number("data-offset")?).ok()?;
        total.checked_next_multiple_of(4)?.checked_add(offset)?
    };
    Some(Location { offset, size })
}

/// The end of the tree or of the furthest external data.
fn extent(tree: &Tree<'_>, total: usize) -> Option<usize> {
    let images = tree.child(tree.root()?, "images")?;
    let ends = tree
        .children(images)
        .take(MAX_IMAGES)
        .filter(|image| image.property("data").is_none())
        .filter_map(|image| location(image, total))
        .filter_map(|at| at.offset.checked_add(at.size));
    Some(ends.fold(total, usize::max))
}

fn set(out: &mut Map<String, Value>, name: &str, value: Option<impl Into<Value>>) {
    if let Some(value) = value {
        out.insert(name.into(), value.into());
    }
}

/// The properties that signature nodes of images and configurations share.
fn signature(node: &Node<'_>) -> Value {
    let mut out = Map::new();
    set(&mut out, "algorithm", node.string("algo"));
    set(&mut out, "keyNameHint", node.string("key-name-hint"));
    set(&mut out, "padding", node.string("padding"));
    set(&mut out, "signerName", node.string("signer-name"));
    set(&mut out, "signerVersion", node.string("signer-version"));
    set(&mut out, "timestamp", node.number("timestamp"));
    let signed = node.strings("sign-images");
    if !signed.is_empty() {
        out.insert("signedImages".into(), signed.into());
    }
    set(
        &mut out,
        "valueSize",
        node.property("value").map(|value| value.value.len()),
    );
    Value::Object(out)
}

fn signatures(tree: &Tree<'_>, node: &Node<'_>) -> Vec<Value> {
    tree.children(node)
        .filter(|child| child.name.starts_with(b"signature"))
        .take(MAX_HASHES)
        .map(signature)
        .collect()
}

/// Checks each hash node against the image data.
fn hashes(cx: &mut Cx<'_>, tree: &Tree<'_>, image: &Node<'_>) -> Result<()> {
    let data = cx.data().clone();
    let mut out = Vec::new();
    let nodes = tree
        .children(image)
        .filter(|child| child.name.starts_with(b"hash"));
    for node in nodes.take(MAX_HASHES) {
        cx.tick()?;
        let algorithm = node.string("algo").unwrap_or_default();
        let stored = node.property("value").map(|value| hex(value.value));
        let computed = hash(&algorithm, &data);
        let mut entry = Map::new();
        entry.insert("algorithm".into(), algorithm.clone().into());
        set(&mut entry, "value", stored.clone());
        match (computed, stored) {
            (Some(computed), Some(stored)) => {
                entry.insert("verified".into(), (computed == stored).into());
                if computed != stored {
                    cx.diag(Error::new(
                        Code::ChecksumMismatch,
                        format!("the {algorithm} hash does not match the image data"),
                    ));
                }
            }
            (None, _) => cx.diag(Error::new(
                Code::FormatUnsupported,
                format!("the hash algorithm {algorithm:?} is not supported"),
            )),
            (_, None) => {}
        }
        out.push(Value::Object(entry));
    }
    if !out.is_empty() {
        cx.attr("hashes", out);
    }
    Ok(())
}

/// The compression id that names the parser for a FIT `compression` value.
fn codec(compression: &str) -> Option<&'static str> {
    Some(match compression {
        "gzip" => "gzip",
        "bzip2" => "bzip2",
        "lzma" => "lzma",
        "lzo" => "lzop",
        "lz4" => "lz4",
        "zstd" => "zstd",
        _ => return None,
    })
}

fn describe_image(cx: &mut Cx<'_>, tree: &Tree<'_>, image: &Node<'_>) -> Result<()> {
    let kind = image.string("type");
    let compression = image.string("compression");
    for (property, attribute) in [
        ("description", "description"),
        ("type", "imageType"),
        ("arch", "arch"),
        ("os", "os"),
        ("compression", "declaredCompression"),
    ] {
        cx.attr_opt(attribute, image.string(property));
    }
    cx.attr_opt(
        "loadAddress",
        image.number("load").map(|a| format!("0x{a:x}")),
    );
    cx.attr_opt(
        "entryPoint",
        image.number("entry").map(|a| format!("0x{a:x}")),
    );
    hashes(cx, tree, image)?;
    let signatures = signatures(tree, image);
    if !signatures.is_empty() {
        cx.attr("signatures", signatures);
    }
    let data: Bytes = cx.data().clone();
    if kind.as_deref() == Some("flat_dt") && tree::header(&data).is_some() {
        return cx.descend(Mode::As("device-tree"));
    }
    match compression.as_deref().and_then(codec) {
        // A ramdisk may be left compressed for the kernel while the tree says
        // "none", and the other way round, so only trust a matching header.
        Some(id) if compressed::sniff(&data) == Some(id) => cx.descend(Mode::As(id)),
        Some(id) => {
            cx.diag(Error::new(
                Code::DecompressionFailed,
                format!("the data does not start with a {id} stream"),
            ));
            compressed::content(cx)
        }
        None => compressed::content(cx),
    }
}

fn configuration(tree: &Tree<'_>, node: &Node<'_>) -> Value {
    let mut out = Map::new();
    out.insert("name".into(), node.name_text().into());
    for name in ["description", "kernel", "ramdisk", "firmware", "script"] {
        set(&mut out, name, node.string(name));
    }
    for name in ["fdt", "loadables", "compatible", "fpga"] {
        let values = node.strings(name);
        if !values.is_empty() {
            out.insert(name.into(), values.into());
        }
    }
    let signatures = signatures(tree, node);
    if !signatures.is_empty() {
        out.insert("signatures".into(), signatures.into());
    }
    Value::Object(out)
}

fn describe_root(cx: &mut Cx<'_>, tree: &Tree<'_>, root: &Node<'_>) {
    cx.attr_opt("description", root.string("description"));
    cx.attr_opt("timestamp", root.number("timestamp"));
    let Some(configurations) = tree.child(root, "configurations") else {
        return;
    };
    cx.attr_opt("defaultConfiguration", configurations.string("default"));
    let mut list: Vec<_> = tree
        .children(configurations)
        .take(MAX_CONFIGURATIONS + 1)
        .map(|node| configuration(tree, node))
        .collect();
    if list.len() > MAX_CONFIGURATIONS {
        list.truncate(MAX_CONFIGURATIONS);
        cx.diag(Error::new(Code::NodeLimit, "too many FIT configurations"));
    }
    cx.attr("configurations", list);
}

impl Parser for Fit {
    fn format(&self) -> Format {
        Format {
            id: "fit",
            kind: Kind::Image,
            version: 1,
            description: "Flattened Image Tree of U-Boot",
        }
    }

    fn magics(&self) -> &'static [Magic] {
        MAGICS
    }

    fn probe(&self, data: &[u8], _origin: Origin<'_>) -> Option<Match> {
        let header = tree::header(data)?;
        if !tree::has_top_node(data, header, b"images") {
            return None;
        }
        Some(Match::new(Confidence::High, size_of_fit(data)))
    }

    fn parse(&self, cx: &mut Cx<'_>) -> Result<()> {
        let data = cx.data().clone();
        let tree = tree::parse(cx, &data)?;
        let total = tree::header(&data).map_or(data.len(), |header| header.total);
        let Some(root) = tree.root() else {
            return Ok(());
        };
        describe_root(cx, &tree, root);
        let images = tree
            .child(root, "images")
            .ok_or_else(|| Error::malformed("a FIT has an images node"))?;
        let mut parts = Vec::new();
        for image in tree.children(images) {
            cx.tick()?;
            if parts.len() == MAX_IMAGES {
                cx.diag(Error::new(Code::NodeLimit, "too many FIT images"));
                break;
            }
            match location(image, total) {
                Some(at) => parts.push((at, image)),
                None => cx.diag(Error::malformed(format!(
                    "the image {} has no data",
                    image.name_text()
                ))),
            }
        }
        parts.sort_by_key(|(at, _)| at.offset);
        // Images that share bytes would be hashed over and over.
        let mut used = 0;
        let mut end = total;
        for (at, image) in parts {
            if at.offset < used {
                cx.diag(Error::malformed(format!(
                    "the data of the image {} overlaps another image",
                    image.name_text()
                )));
                continue;
            }
            used = at.offset.saturating_add(at.size);
            if at.offset > end {
                gap(cx, &data, end, at.offset)?;
            }
            end = end.max(at.offset.saturating_add(at.size));
            let child = Child::new(Kind::Blob, "unknown").name(image.name_text());
            let result = cx.child(child, at.offset, at.size, |cx| {
                describe_image(cx, &tree, image)
            });
            cx.keep(result)?;
        }
        Ok(())
    }
}

/// Reports bytes between external images that are not padding.
fn gap(cx: &mut Cx<'_>, data: &Bytes, from: usize, to: usize) -> Result<()> {
    let Ok(range) = slice(data, from, to - from) else {
        return Ok(());
    };
    let padding = range.iter().all(|byte| *byte == 0) || range.iter().all(|byte| *byte == 0xff);
    if padding {
        return Ok(());
    }
    let result = cx.gap(from..to);
    cx.keep(result).map(|_| ())
}

/// The size of a FIT including external data, read by the probe.
fn size_of_fit(data: &[u8]) -> Option<u64> {
    let header = tree::header(data)?;
    let tree = tree::parse_quietly(data)?;
    extent(&tree, header.total).map(|end| end as u64)
}
