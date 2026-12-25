//! The compressed kernel inside a self-extracting image.

use crate::boot::compressed::{self, Stream};
use romi_core::{Bytes, Child, Cx, Kind, Result};

/// Most places that are tried when looking for the kernel in a zImage.
const MAX_ATTEMPTS: usize = 8;

/// Opens a child for the compressed stream of `length` bytes at `offset`.
pub(super) fn open(
    cx: &mut Cx<'_>,
    id: &'static str,
    offset: usize,
    input: &Bytes,
    stream: Stream,
) -> Result<()> {
    let child = Child::new(Kind::Section, id).name("payload");
    let used = if id == "lzma" {
        input.len()
    } else {
        stream.consumed.min(input.len())
    };
    let packed = input.slice(..used);
    cx.child(child, offset, used, |cx| {
        compressed::open(cx, stream, &packed)
    })
}

/// Finds the first compressed stream after `from` that decompresses, as the
/// self-extracting code of a zImage does not state where its payload is. When
/// none does and a limit stopped one of them, that limit is the error.
pub(super) fn search(cx: &mut Cx<'_>, data: &Bytes, from: usize) -> Result<bool> {
    let mut attempts = 0;
    let mut limit = None;
    for offset in from..data.len() {
        let rest = &data[offset..];
        if !matches!(
            rest.first(),
            Some(0x1f | 0xfd | 0x89 | 0x28 | 0x02 | 0x5d | b'B')
        ) {
            continue;
        }
        let Some(id) = compressed::sniff(rest) else {
            continue;
        };
        cx.tick()?;
        attempts += 1;
        match compressed::expand(cx, id, rest) {
            Ok(stream) if !stream.data.is_empty() => {
                let input = data.slice(offset..);
                open(cx, id, offset, &input, stream)?;
                return Ok(true);
            }
            Err(error) if error.code.ends_walk() => return Err(error),
            Err(error) if error.code.category() == "limit-reached" => {
                limit.get_or_insert(error);
            }
            _ => {}
        }
        if attempts == MAX_ATTEMPTS {
            break;
        }
    }
    limit.map_or(Ok(false), Err)
}
