//! Cluster chains in the file allocation table.

use super::boot::{BootSector, Variant};
use romi_core::{Code, Error, Result};
use std::collections::BTreeSet;

pub(super) struct Table<'a> {
    data: &'a [u8],
    pub boot: &'a BootSector,
}

impl<'a> Table<'a> {
    pub fn new(data: &'a [u8], boot: &'a BootSector) -> Self {
        Self { data, boot }
    }

    /// The bytes of a data cluster.
    pub fn cluster(&self, number: u32) -> Result<&'a [u8]> {
        self.check(number)?;
        let size = u64::from(self.boot.cluster_size());
        let from = self.boot.data_start() + u64::from(number - 2) * size;
        usize::try_from(from)
            .ok()
            .zip(usize::try_from(from + size).ok())
            .and_then(|(from, to)| self.data.get(from..to))
            .ok_or_else(|| {
                Error::truncated(format!("cluster {number} is past the end of the data"))
            })
    }

    fn check(&self, number: u32) -> Result<()> {
        if number >= 2 && number - 2 < self.boot.clusters {
            Ok(())
        } else {
            Err(Error::malformed(format!("cluster {number} does not exist")))
        }
    }

    /// The cluster after `number`, or `None` at the end of the chain.
    fn next(&self, number: u32) -> Result<Option<u32>> {
        let start = self.boot.fat_start();
        let index = number as usize;
        let read = |at: usize, count: usize| {
            start
                .checked_add(at)
                .and_then(|from| self.data.get(from..from.checked_add(count)?))
                .ok_or_else(|| Error::truncated("the allocation table is cut short"))
        };
        let (value, end) = match self.boot.variant {
            Variant::Fat12 => {
                let pair = read(index + index / 2, 2)?;
                let value = u32::from(pair[0]) | u32::from(pair[1]) << 8;
                let value = if index.is_multiple_of(2) {
                    value & 0xfff
                } else {
                    value >> 4
                };
                (value, 0xff8)
            }
            Variant::Fat16 => {
                let pair = read(index * 2, 2)?;
                (u32::from(pair[0]) | u32::from(pair[1]) << 8, 0xfff8)
            }
            Variant::Fat32 => {
                let mut raw = [0; 4];
                raw.copy_from_slice(read(index * 4, 4)?);
                (u32::from_le_bytes(raw) & 0x0fff_ffff, 0x0fff_fff8)
            }
        };
        if value >= end {
            return Ok(None);
        }
        self.check(value)
            .map_err(|_| Error::malformed("a cluster chain leads to a free or bad cluster"))?;
        Ok(Some(value))
    }

    /// The clusters of a chain, until `visit` asks to stop.
    pub fn follow(
        &self,
        first: u32,
        visit: &mut dyn FnMut(&'a [u8]) -> Result<bool>,
    ) -> Result<()> {
        let mut seen = BTreeSet::new();
        let mut cluster = first;
        loop {
            let bytes = self.cluster(cluster)?;
            if !seen.insert(cluster) {
                return Err(Error::new(Code::Cycle, "a cluster chain forms a loop"));
            }
            if !visit(bytes)? {
                return Ok(());
            }
            match self.next(cluster)? {
                Some(next) => cluster = next,
                None => return Ok(()),
            }
        }
    }
}
