//! Walking the nodes of an area of flash. Nodes start at multiples of four
//! bytes, with erased space and the remains of obsolete data between them.

use super::node::{Endian, HEADER, Header, header};

/// Most bytes without a node that are neither erased nor part of one. A damaged
/// node is at most a little longer than a memory page.
const MAX_JUNK: usize = 64 << 10;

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
    junk: usize,
    /// End of the last node.
    pub end: usize,
}

impl<'a> Scanner<'a> {
    pub fn new(data: &'a [u8], endian: Endian) -> Self {
        Self {
            data,
            endian,
            offset: 0,
            junk: 0,
            end: 0,
        }
    }
}

impl Iterator for Scanner<'_> {
    type Item = Step;

    fn next(&mut self) -> Option<Step> {
        while self.junk <= MAX_JUNK {
            let rest = self.data.get(self.offset..)?;
            if rest.len() < HEADER {
                return None;
            }
            let word: [u8; 4] = rest.first_chunk().copied()?;
            if word == [0xff; 4] {
                self.offset += 4;
                continue;
            }
            if let Some(header) = header(rest, self.endian) {
                let offset = self.offset;
                if header.length > rest.len() {
                    self.offset += 4;
                    self.junk += 4;
                    return Some(Step::Truncated);
                }
                self.offset += header.length.next_multiple_of(4);
                self.junk = 0;
                self.end = self.offset.min(self.data.len());
                return Some(Step::Node { offset, header });
            }
            self.offset += 4;
            self.junk += 4;
            if Endian::of(&word) == Some(self.endian) {
                return Some(Step::Damaged);
            }
        }
        None
    }
}
