//! The U-Boot environment block: a CRC-32, an optional flag byte of redundant
//! environments, then `name=value` strings ending with an empty one. An
//! environment can hold passwords, so only the values of a few variables that
//! describe the boot are reported, and secrets in them are masked.

use crate::boot::util::{find, mask_secrets};
use romi_core::checksum::crc32_raw;
use romi_core::{Confidence, Cx, Error, Format, Kind, Magic, Match, Origin, Parser, Result};
use serde_json::{Map, Value};

/// Variables whose values are reported.
const REPORTED: &[&str] = &["arch", "board", "bootargs", "bootcmd", "ver", "version"];
/// The largest environment that is checked.
const MAX_SIZE: usize = 256 << 10;
const MAX_VARIABLES: usize = 1024;

/// Offsets of the first variable, after the CRC and after the flag byte.
const PLAIN: usize = 4;
const REDUNDANT: usize = 5;

macro_rules! magics {
    ($($text:literal),*) => {
        &[
            // Any payload may start with an environment, whatever its first
            // variable is called.
            Magic { bytes: b"", offset: 0, align: 0 },
            $(
            Magic { bytes: $text, offset: PLAIN, align: 4096 },
            Magic { bytes: $text, offset: REDUNDANT, align: 4096 },
        )*]
    };
}

/// Environments are saved sorted by name, so these names tend to be first.
/// Searching unknown data relies on them.
const MAGICS: &[Magic] = magics!(
    b"arch=",
    b"baudrate=",
    b"bootargs=",
    b"bootcmd=",
    b"bootdelay="
);

pub(super) struct Environment;

struct Block {
    size: usize,
    start: usize,
    crc_big_endian: bool,
}

/// The sizes that an environment can have: the whole payload, or one of the
/// usual sizes of flash sectors.
fn sizes(length: usize) -> impl Iterator<Item = usize> {
    let mut sizes: Vec<usize> = (10..=18).map(|shift| 1 << shift).collect();
    sizes.extend([0x1f000, 0x3f000, length.min(MAX_SIZE)]);
    sizes.retain(|size| *size <= length.min(MAX_SIZE));
    sizes.sort_unstable();
    sizes.dedup();
    sizes.into_iter()
}

/// The environment whose checksum matches at the start of `data`.
fn block(data: &[u8]) -> Option<Block> {
    let stored: [u8; 4] = data.get(..PLAIN)?.try_into().ok()?;
    for start in [PLAIN, REDUNDANT] {
        let first = data.get(start..)?;
        let name = first.iter().take(64).position(|byte| *byte == b'=')?;
        if name == 0 || !first.iter().take(name).all(|b| b.is_ascii_graphic()) {
            continue;
        }
        let mut raw = !0;
        let mut fed = start;
        for size in sizes(data.len()) {
            if size <= fed {
                continue;
            }
            raw = crc32_raw(raw, data.get(fed..size)?);
            fed = size;
            let big = !raw == u32::from_be_bytes(stored);
            if big || !raw == u32::from_le_bytes(stored) {
                return Some(Block {
                    size,
                    start,
                    crc_big_endian: big,
                });
            }
        }
    }
    None
}

impl Parser for Environment {
    fn format(&self) -> Format {
        Format {
            id: "u-boot-env",
            kind: Kind::Region,
            version: 1,
            description: "U-Boot environment block",
        }
    }

    fn magics(&self) -> &'static [Magic] {
        MAGICS
    }

    fn probe(&self, data: &[u8], origin: Origin<'_>) -> Option<Match> {
        // Data found by searching needs one of the usual first variables.
        let usual = || {
            MAGICS.iter().filter(|magic| magic.align > 0).any(|magic| {
                data.get(magic.offset..)
                    .is_some_and(|rest| rest.starts_with(magic.bytes))
            })
        };
        if origin.carved && !usual() {
            return None;
        }
        block(data).map(|block| Match::new(Confidence::High, Some(block.size as u64)))
    }

    fn parse(&self, cx: &mut Cx<'_>) -> Result<()> {
        let data = cx.data().clone();
        let block = block(&data)
            .ok_or_else(|| Error::malformed("the environment checksum does not match"))?;
        cx.attr("environmentSize", block.size);
        cx.attr("redundant", block.start == REDUNDANT);
        let order = if block.crc_big_endian {
            "big"
        } else {
            "little"
        };
        cx.attr("checksumByteOrder", order);
        let area = data.get(block.start..block.size).unwrap_or_default();
        let end = find(area, &[0, 0], 0).unwrap_or(area.len());
        let mut names = Vec::new();
        let mut values = Map::new();
        for entry in area.get(..end).unwrap_or_default().split(|b| *b == 0) {
            cx.tick()?;
            let text = String::from_utf8_lossy(entry);
            let Some((name, value)) = text.split_once('=') else {
                continue;
            };
            if names.len() == MAX_VARIABLES {
                cx.diag(Error::new(
                    romi_core::Code::ItemLimit,
                    "too many environment variables",
                ));
                break;
            }
            names.push(Value::from(name));
            if REPORTED.contains(&name) {
                let value: String = mask_secrets(value).chars().take(2048).collect();
                values.insert(name.to_owned(), value.into());
            }
        }
        cx.attr("variableNames", names);
        cx.attr("variables", values);
        Ok(())
    }
}
