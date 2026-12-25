//! coreboot's filesystem (CBFS): a chain of `LARCHIVE` files, found by the
//! FMAP area that holds it or by the first file.

mod contents;
mod header;
#[cfg(test)]
mod tests;
mod text;

use header::{ALIGNMENT, File, MAGIC};
use romi_core::*;

/// Most files that are walked to find the size of a filesystem.
const MAX_FILES: usize = 4096;
/// Most positions searched for a further file after a damaged header.
const MAX_DAMAGED: usize = 1024;

pub(super) struct Cbfs;

const MAGICS: &[Magic] = &[Magic {
    bytes: MAGIC,
    offset: 0,
    align: ALIGNMENT,
}];

/// The end of the last file in a run of files that starts at the beginning. A
/// damaged header does not end the run when another file follows closely.
fn extent(data: &[u8]) -> usize {
    let mut at = 0;
    let mut end = 0;
    let mut damaged = 0;
    for _ in 0..MAX_FILES {
        let Some(rest) = data.get(at..) else {
            break;
        };
        let next = match header::read(rest) {
            Some(file) => {
                end = at + file.data_offset as usize + file.length as usize;
                damaged = 0;
                end.checked_next_multiple_of(ALIGNMENT)
            }
            None if damaged > 0 || rest.starts_with(MAGIC) => {
                damaged += 1;
                (damaged <= MAX_DAMAGED).then_some(at + ALIGNMENT)
            }
            None => None,
        };
        let Some(next) = next else {
            break;
        };
        at = next;
    }
    end
}

impl Parser for Cbfs {
    fn format(&self) -> Format {
        Format {
            id: "cbfs",
            kind: Kind::Volume,
            version: 1,
            description: "coreboot filesystem",
        }
    }

    fn magics(&self) -> &'static [Magic] {
        MAGICS
    }

    fn probe(&self, data: &[u8], _origin: Origin<'_>) -> Option<Match> {
        let first = header::read(data)?;
        // The size of a filesystem is only known by walking it.
        let size = extent(data);
        let confidence = if first.data_offset.is_multiple_of(4) {
            Confidence::High
        } else {
            Confidence::Medium
        };
        Some(Match::new(confidence, Some(size as u64)))
    }

    fn parse(&self, cx: &mut Cx<'_>) -> Result<()> {
        let data = cx.data().clone();
        let mut at = 0;
        let mut end = 0;
        let mut count = 0usize;
        let mut build = text::Build::default();
        while at < data.len() {
            cx.tick()?;
            // A filesystem may hold stale or damaged files between good ones.
            let Some(file) = data.get(at..).and_then(header::read) else {
                if data.get(at..).is_some_and(|rest| rest.starts_with(MAGIC)) {
                    cx.diag(Error::malformed(format!(
                        "the file header at offset {at:#x} is not valid"
                    )));
                }
                at += ALIGNMENT;
                continue;
            };
            // More than the padding up to the next file belongs to no file.
            if at - end >= ALIGNMENT {
                cx.gap(end..at)?;
            }
            let start = at + file.data_offset as usize;
            let next_end = start + file.length as usize;
            count += 1;
            let bytes = slice(&data, start, file.length)?;
            build.read(cx, &file, &bytes)?;
            open(cx, at, start, &file)?;
            end = next_end;
            let Some(next) = next_end.checked_next_multiple_of(ALIGNMENT) else {
                break;
            };
            at = next;
        }
        if count == 0 {
            return Err(Error::malformed("no file in the filesystem"));
        }
        cx.attr("fileCount", count);
        build.finish(cx);
        if data.get(end..).is_some_and(|rest| !rest.is_empty()) {
            cx.gap(end..data.len())?;
        }
        Ok(())
    }
}

fn open(cx: &mut Cx<'_>, header: usize, start: usize, file: &File<'_>) -> Result<()> {
    let name = if file.name.is_empty() {
        header::type_name(file.kind).map_or_else(String::new, |kind| format!("({kind})"))
    } else {
        file.name.clone()
    };
    let child = Child::new(Kind::File, "cbfs-file").name(name);
    cx.child(child, start as u64, u64::from(file.length), |cx| {
        cx.attr("headerOffset", header);
        contents::describe(cx, file)
    })
}
