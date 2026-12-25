//! Finding the erase block size and the extent of a UBI image.

use super::layout::{EC_MAGIC, EraseCounter, HEADER, Header, erase_counter};

/// Smallest distance between two erase blocks that is tried.
const STEP: usize = 1024;
/// How far the headers of the next blocks are looked for.
const WINDOW: usize = 16 << 20;
/// Headers used to determine the block size.
const SAMPLES: usize = 16;
/// Most consecutive blocks without a UBI header inside an image, for bad blocks.
const MAX_FOREIGN: usize = 32;

/// The layout that every block of one image shares.
#[derive(Debug, Clone, Copy)]
pub(super) struct Geometry {
    pub block: usize,
    pub first: EraseCounter,
}

fn gcd(a: usize, b: usize) -> usize {
    if b == 0 { a } else { gcd(b, a % b) }
}

/// True when `header` belongs to the image that starts with `first`.
pub(super) fn same_image(header: &EraseCounter, first: &EraseCounter) -> bool {
    header.vid_offset == first.vid_offset
        && header.data_offset == first.data_offset
        && header.image_seq == first.image_seq
}

/// Determines the block size from the distances between headers. A single block
/// is as large as the data.
pub(super) fn geometry(data: &[u8]) -> Option<Geometry> {
    let Header::Valid(first) = erase_counter(data) else {
        return None;
    };
    let end = data.len().min(WINDOW);
    let mut block = 0;
    let mut samples = 0;
    for offset in (STEP..end).step_by(STEP) {
        let Some(rest) = data.get(offset..) else {
            break;
        };
        if !rest.starts_with(EC_MAGIC) {
            continue;
        }
        if let Header::Valid(header) = erase_counter(rest)
            && same_image(&header, &first)
        {
            block = gcd(offset, block);
            samples += 1;
            if samples == SAMPLES {
                break;
            }
        }
    }
    let block = if block == 0 { data.len() } else { block };
    let data_offset = usize::try_from(first.data_offset).ok()?;
    let vid_offset = usize::try_from(first.vid_offset).ok()?;
    let plausible = vid_offset >= HEADER
        && data_offset >= vid_offset.checked_add(HEADER)?
        && data_offset < block;
    plausible.then_some(Geometry { block, first })
}

/// The length of the image: it ends after the last block with a header of the
/// image, allowing for erased and bad blocks in between.
pub(super) fn extent(data: &[u8], geometry: Geometry) -> usize {
    let mut end = 0;
    let mut foreign = 0;
    for (index, block) in data.chunks(geometry.block).enumerate() {
        let next = index
            .saturating_add(1)
            .saturating_mul(geometry.block)
            .min(data.len());
        match erase_counter(block) {
            Header::Valid(header) if same_image(&header, &geometry.first) => {
                end = next;
                foreign = 0;
            }
            // Erased blocks belong to the image only when more of it follows.
            Header::Erased => {}
            _ => {
                foreign += 1;
                if foreign > MAX_FOREIGN {
                    break;
                }
            }
        }
    }
    end
}
