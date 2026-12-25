//! A bounded reader for flattened device trees, following chapter 5 of the
//! Devicetree Specification v0.4.

use crate::boot::util::line_at;
use romi_core::{Code, Cx, Error, Reader, Result};

pub(crate) const MAGIC: &[u8] = &0xd00d_feed_u32.to_be_bytes();
const HEADER: usize = 40;
const BEGIN_NODE: u32 = 1;
const END_NODE: u32 = 2;
const PROP: u32 = 3;
const NOP: u32 = 4;
const END: u32 = 9;

const MAX_DEPTH: usize = 64;
const MAX_NODES: usize = 1 << 16;
const MAX_PROPERTIES: usize = 1 << 18;
const MAX_NAME: usize = 256;

#[derive(Debug, Clone, Copy)]
pub(crate) struct Header {
    pub total: usize,
    pub structure: usize,
    pub strings: usize,
    pub structure_end: usize,
    pub version: u32,
}

/// Reads and checks the header at the start of `data`. The data may be shorter
/// than the total size that the header states.
pub(crate) fn header(data: &[u8]) -> Option<Header> {
    let mut reader = Reader::new(data);
    if reader.take(4).ok()? != MAGIC {
        return None;
    }
    let total = usize::try_from(reader.u32_be().ok()?).ok()?;
    let structure = usize::try_from(reader.u32_be().ok()?).ok()?;
    let strings = usize::try_from(reader.u32_be().ok()?).ok()?;
    let reservations = usize::try_from(reader.u32_be().ok()?).ok()?;
    let version = reader.u32_be().ok()?;
    let compatible = reader.u32_be().ok()?;
    let _boot_cpu = reader.u32_be().ok()?;
    let strings_size = usize::try_from(reader.u32_be().ok()?).ok()?;
    // Version 17 added the size of the structure block.
    let structure_end = match reader.u32_be().ok() {
        Some(size) if version >= 17 => structure.checked_add(usize::try_from(size).ok()?)?,
        _ => total,
    };
    let valid = total >= HEADER
        && (16..=17).contains(&version)
        && compatible <= 17
        && structure.is_multiple_of(4)
        && structure >= HEADER
        && structure_end <= total
        && strings >= HEADER
        && strings
            .checked_add(strings_size)
            .is_some_and(|end| end <= total)
        && reservations >= HEADER
        && reservations < total;
    valid.then_some(Header {
        total,
        structure,
        strings,
        structure_end,
        version,
    })
}

#[derive(Debug)]
pub(crate) struct Property<'a> {
    pub name: &'a [u8],
    pub value: &'a [u8],
    /// Offset of the value in the blob.
    pub offset: usize,
}

#[derive(Debug)]
pub(crate) struct Node<'a> {
    pub name: &'a [u8],
    pub properties: Vec<Property<'a>>,
    pub children: Vec<usize>,
}

/// The nodes of a device tree. The root is the first one.
#[derive(Debug)]
pub(crate) struct Tree<'a> {
    nodes: Vec<Node<'a>>,
}

impl<'a> Tree<'a> {
    pub fn root(&self) -> Option<&Node<'a>> {
        self.nodes.first()
    }

    pub fn children<'t>(&'t self, node: &'t Node<'a>) -> impl Iterator<Item = &'t Node<'a>> {
        node.children
            .iter()
            .filter_map(|index| self.nodes.get(*index))
    }

    pub fn child<'t>(&'t self, node: &'t Node<'a>, name: &str) -> Option<&'t Node<'a>> {
        self.children(node)
            .find(|child| child.name == name.as_bytes())
    }
}

impl<'a> Node<'a> {
    pub fn property(&self, name: &str) -> Option<&Property<'a>> {
        self.properties
            .iter()
            .find(|property| property.name == name.as_bytes())
    }

    /// The first string of a property.
    pub fn string(&self, name: &str) -> Option<String> {
        self.strings(name).into_iter().next()
    }

    /// A property as a list of NUL terminated strings.
    pub fn strings(&self, name: &str) -> Vec<String> {
        let Some(property) = self.property(name) else {
            return Vec::new();
        };
        property
            .value
            .split(|byte| *byte == 0)
            .filter(|text| !text.is_empty())
            .take(64)
            .map(|text| String::from_utf8_lossy(text).chars().take(1024).collect())
            .collect()
    }

    /// A property holding one or two cells, as a number.
    pub fn number(&self, name: &str) -> Option<u64> {
        let value = self.property(name)?.value;
        match value.len() {
            4 => Some(u32::from_be_bytes(value.try_into().ok()?).into()),
            8 => Some(u64::from_be_bytes(value.try_into().ok()?)),
            _ => None,
        }
    }

    pub fn name_text(&self) -> String {
        String::from_utf8_lossy(self.name).into_owned()
    }
}

/// Reads the whole tree. `data` starts with the blob and may be longer.
pub(crate) fn parse<'a>(cx: &mut Cx<'_>, data: &'a [u8]) -> Result<Tree<'a>> {
    read(data, || cx.tick())
}

/// Like [`parse`] for probes, which have no walk to charge. The limits on
/// nodes and properties still hold.
pub(crate) fn parse_quietly(data: &[u8]) -> Option<Tree<'_>> {
    read(data, || Ok(())).ok()
}

fn read<'a>(data: &'a [u8], mut tick: impl FnMut() -> Result<()>) -> Result<Tree<'a>> {
    let header = header(data).ok_or_else(|| Error::malformed("not a device tree header"))?;
    let blob = data
        .get(..header.total)
        .ok_or_else(|| Error::truncated("the device tree is longer than the data"))?;
    let mut reader = Reader::at(blob, header.structure)?;
    let mut nodes: Vec<Node<'a>> = Vec::new();
    let mut open: Vec<usize> = Vec::new();
    let mut properties = 0;
    loop {
        tick()?;
        if reader.pos() >= header.structure_end {
            return Err(Error::truncated("the structure block has no end token"));
        }
        match reader.u32_be()? {
            BEGIN_NODE => {
                let start = reader.pos();
                let name = until_nul(blob, start)?;
                reader.skip(name.len() + 1)?;
                reader.align(4)?;
                if nodes.is_empty() == open.is_empty() {
                    if open.len() >= MAX_DEPTH || nodes.len() >= MAX_NODES {
                        return Err(Error::new(Code::ItemLimit, "the device tree is too large"));
                    }
                    let index = nodes.len();
                    if let Some(parent) = open.last().and_then(|i| nodes.get_mut(*i)) {
                        parent.children.push(index);
                    }
                    nodes.push(Node {
                        name,
                        properties: Vec::new(),
                        children: Vec::new(),
                    });
                    open.push(index);
                } else {
                    return Err(Error::malformed("a device tree has one root node"));
                }
            }
            END_NODE => {
                open.pop()
                    .ok_or_else(|| Error::malformed("a node is closed twice"))?;
            }
            PROP => {
                let length = reader.u32_be()?;
                let name_offset = usize::try_from(reader.u32_be()?)
                    .ok()
                    .and_then(|offset| header.strings.checked_add(offset))
                    .ok_or_else(|| Error::malformed("a property name is out of range"))?;
                let name = until_nul(blob, name_offset)?;
                let offset = reader.pos();
                let value = reader.take(length)?;
                reader.align(4)?;
                properties += 1;
                if properties > MAX_PROPERTIES {
                    return Err(Error::new(
                        Code::ItemLimit,
                        "too many device tree properties",
                    ));
                }
                let node = open
                    .last()
                    .and_then(|i| nodes.get_mut(*i))
                    .ok_or_else(|| Error::malformed("a property is outside all nodes"))?;
                node.properties.push(Property {
                    name,
                    value,
                    offset,
                });
            }
            NOP => {}
            END => break,
            _ => return Err(Error::malformed("unknown token in the structure block")),
        }
    }
    if !open.is_empty() || nodes.is_empty() {
        return Err(Error::malformed("the structure block is unbalanced"));
    }
    Ok(Tree { nodes })
}

fn until_nul(data: &[u8], at: usize) -> Result<&[u8]> {
    let rest = data.get(at..).unwrap_or_default();
    let end = rest
        .iter()
        .take(MAX_NAME)
        .position(|byte| *byte == 0)
        .ok_or_else(|| Error::malformed("a name has no end"))?;
    Ok(rest.get(..end).unwrap_or_default())
}

/// Whether the root has a child called `name`, looking no further than its
/// first nodes. Used by probes.
pub(crate) fn has_top_node(data: &[u8], header: Header, name: &[u8]) -> bool {
    let end = header.structure_end.min(data.len());
    let Ok(mut reader) = Reader::at(data.get(..end).unwrap_or_default(), header.structure) else {
        return false;
    };
    let mut depth = 0_u32;
    for _ in 0..4096 {
        let Ok(token) = reader.u32_be() else {
            return false;
        };
        let result = match token {
            BEGIN_NODE => {
                let found = line_at(data, reader.pos(), MAX_NAME);
                if depth == 1 && found == name {
                    return true;
                }
                depth += 1;
                reader.skip(found.len() + 1).and_then(|()| reader.align(4))
            }
            END_NODE => {
                depth = depth.saturating_sub(1);
                Ok(())
            }
            PROP => reader.u32_be().and_then(|length| {
                reader.skip(4)?;
                reader.skip(length)?;
                reader.align(4)
            }),
            NOP => Ok(()),
            _ => return false,
        };
        if result.is_err() {
            return false;
        }
    }
    false
}
