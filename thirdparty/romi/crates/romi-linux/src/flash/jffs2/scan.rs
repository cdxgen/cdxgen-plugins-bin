//! Walking the nodes of an area of flash. Nodes start at multiples of four
//! bytes, with erased space and the remains of obsolete data between them.

use super::node::{Endian, HEADER, Header, header};

/// Most bytes that are neither erased, zero nor part of a node before the end
/// of an area is assumed, when its extent is measured.
const MAX_JUNK: usize = 64 << 10;
/// A damaged node is at most a little longer than a memory page, so a longer
/// run of such bytes is worth noting.
const NOTED_JUNK: usize = 4 << 10;

pub(super) enum Step {
    Node {
        offset: usize,
        header: Header,
    },
    /// A magic number that is not followed by a header with a correct CRC.
    Damaged,
    /// A node that claims to be longer than the data.
    Truncated,
}

pub(super) struct Scanner<'a> {
    data: &'a [u8],
    endian: Endian,
    offset: usize,
    /// Bytes skipped since the last node that are neither erased nor zero.
    junk: usize,
    /// Most such bytes after which the walk stops.
    max_junk: usize,
    /// End of the last node.
    pub end: usize,
    /// Whether a long run of unknown bytes was skipped.
    pub skipped: bool,
}

impl<'a> Scanner<'a> {
    /// A walk over all of `data`.
    pub fn new(data: &'a [u8], endian: Endian) -> Self {
        Self {
            data,
            endian,
            offset: 0,
            junk: 0,
            max_junk: usize::MAX,
            end: 0,
            skipped: false,
        }
    }

    /// A walk that stops where the area seems to end.
    pub fn until_junk(data: &'a [u8], endian: Endian) -> Self {
        Self {
            max_junk: MAX_JUNK,
            ..Self::new(data, endian)
        }
    }

    /// Steps over a word that does not start a node.
    fn skip(&mut self) {
        self.offset += 4;
        self.junk += 4;
        self.skipped |= self.junk > NOTED_JUNK;
    }
}

impl Iterator for Scanner<'_> {
    type Item = Step;

    fn next(&mut self) -> Option<Step> {
        while self.junk <= self.max_junk {
            let rest = self.data.get(self.offset..)?;
            if rest.len() < HEADER {
                return None;
            }
            let word: [u8; 4] = rest.first_chunk().copied()?;
            if word == [0xff; 4] || word == [0; 4] {
                self.offset += 4;
                continue;
            }
            if let Some(header) = header(rest, self.endian) {
                let offset = self.offset;
                if header.length > rest.len() {
                    self.skip();
                    return Some(Step::Truncated);
                }
                self.offset += header.length.next_multiple_of(4);
                self.junk = 0;
                self.end = self.offset.min(self.data.len());
                return Some(Step::Node { offset, header });
            }
            self.skip();
            if Endian::of(&word) == Some(self.endian) {
                return Some(Step::Damaged);
            }
        }
        None
    }
}
