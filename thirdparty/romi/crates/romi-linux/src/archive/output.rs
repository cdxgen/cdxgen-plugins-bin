//! Where the content of a file goes: into the entry that reports it, or into
//! memory for directories and link targets, which are compressed like files.

use crate::holes::Holes;
use romi_core::{Algo, Code, Cx, EntryWriter, Error, Result};

pub(super) trait Output {
    fn write(&mut self, data: &[u8]) -> Result<()>;
    fn zeros(&mut self, count: u64) -> Result<()>;
    fn decode(&mut self, algo: Algo, input: &[u8], cap: u64) -> Result<Vec<u8>>;
}

/// The content of a file, whose holes are bounded for the whole filesystem.
pub(super) struct File<'a, 'w> {
    pub out: &'a mut EntryWriter<'w>,
    pub holes: &'a mut Holes,
}

impl Output for File<'_, '_> {
    fn write(&mut self, data: &[u8]) -> Result<()> {
        self.out.write(data)
    }

    fn zeros(&mut self, count: u64) -> Result<()> {
        self.holes.zeros(self.out, count)
    }

    fn decode(&mut self, algo: Algo, input: &[u8], cap: u64) -> Result<Vec<u8>> {
        self.out.decode(algo, input, cap)
    }
}

/// Largest content that is collected in memory.
pub(super) const MAX_BUFFER: u64 = 64 << 20;

/// Collects content in memory.
pub(super) struct Buffer<'a, 's> {
    pub cx: &'a mut Cx<'s>,
    pub bytes: Vec<u8>,
}

impl<'a, 's> Buffer<'a, 's> {
    pub fn new(cx: &'a mut Cx<'s>) -> Self {
        Self {
            cx,
            bytes: Vec::new(),
        }
    }

    fn room(&self, count: u64) -> Result<()> {
        if count > MAX_BUFFER.saturating_sub(self.bytes.len() as u64) {
            return Err(Error::new(
                Code::SectionBudget,
                "a directory or link is too large",
            ));
        }
        Ok(())
    }
}

impl Output for Buffer<'_, '_> {
    fn write(&mut self, data: &[u8]) -> Result<()> {
        self.cx.tick()?;
        self.room(data.len() as u64)?;
        self.bytes.extend_from_slice(data);
        Ok(())
    }

    fn zeros(&mut self, _: u64) -> Result<()> {
        Err(Error::malformed("a directory or link has a hole"))
    }

    fn decode(&mut self, algo: Algo, input: &[u8], cap: u64) -> Result<Vec<u8>> {
        Ok(self.cx.decode_up_to(algo, input, cap)?.data)
    }
}
