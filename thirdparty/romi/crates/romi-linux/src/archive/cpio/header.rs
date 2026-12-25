//! The fixed headers of the three formats, which write numbers as text.

use romi_core::{Error, Reader, Result};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Variant {
    Newc,
    Crc,
    Odc,
}

impl Variant {
    pub fn name(self) -> &'static str {
        match self {
            Variant::Newc => "newc",
            Variant::Crc => "crc",
            Variant::Odc => "odc",
        }
    }
}

pub(super) struct Header {
    pub variant: Variant,
    /// The position of the header.
    start: usize,
    /// The bytes of the header without the name.
    length: usize,
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
    pub links: u32,
    /// The device and inode numbers, which hard links share.
    pub inode: (u64, u64, u64),
    pub device: (u32, u32),
    pub check: u32,
    name_size: u64,
    file_size: u64,
}

/// A number of `width` digits in the given base.
fn number(reader: &mut Reader<'_>, width: usize, base: u32) -> Result<u64> {
    let digits = reader.take(width)?;
    digits
        .iter()
        .try_fold(0u64, |value, digit| {
            let digit = char::from(*digit).to_digit(base)?;
            value
                .checked_mul(u64::from(base))?
                .checked_add(u64::from(digit))
        })
        .ok_or_else(|| Error::malformed("a header field is not a number"))
}

fn small(reader: &mut Reader<'_>, width: usize, base: u32) -> Result<u32> {
    u32::try_from(number(reader, width, base)?)
        .map_err(|_| Error::malformed("a header field is too large"))
}

impl Header {
    pub fn read(data: &[u8], start: usize) -> Result<Self> {
        let mut reader = Reader::at(data, start)?;
        let variant = match reader.take(6)? {
            b"070701" => Variant::Newc,
            b"070702" => Variant::Crc,
            b"070707" => Variant::Odc,
            _ => return Err(Error::malformed("not a CPIO header")),
        };
        let mut header = Self {
            variant,
            start,
            length: 0,
            mode: 0,
            uid: 0,
            gid: 0,
            links: 0,
            inode: (0, 0, 0),
            device: (0, 0),
            check: 0,
            name_size: 0,
            file_size: 0,
        };
        if variant == Variant::Odc {
            header.read_odc(&mut reader)?;
        } else {
            header.read_newc(&mut reader)?;
        }
        header.length = reader.pos() - start;
        // A name holds at least its NUL and no more than a path may.
        if !(1..=4097).contains(&header.name_size) {
            return Err(Error::malformed("a file name has an impossible length"));
        }
        Ok(header)
    }

    fn read_newc(&mut self, reader: &mut Reader<'_>) -> Result<()> {
        let inode = number(reader, 8, 16)?;
        self.mode = small(reader, 8, 16)?;
        self.uid = small(reader, 8, 16)?;
        self.gid = small(reader, 8, 16)?;
        self.links = small(reader, 8, 16)?;
        number(reader, 8, 16)?; // Modification time.
        self.file_size = number(reader, 8, 16)?;
        let major = number(reader, 8, 16)?;
        let minor = number(reader, 8, 16)?;
        self.device = (small(reader, 8, 16)?, small(reader, 8, 16)?);
        self.name_size = number(reader, 8, 16)?;
        self.check = small(reader, 8, 16)?;
        self.inode = (major, minor, inode);
        Ok(())
    }

    fn read_odc(&mut self, reader: &mut Reader<'_>) -> Result<()> {
        let device = number(reader, 6, 8)?;
        let inode = number(reader, 6, 8)?;
        self.mode = small(reader, 6, 8)?;
        self.uid = small(reader, 6, 8)?;
        self.gid = small(reader, 6, 8)?;
        self.links = small(reader, 6, 8)?;
        let node = small(reader, 6, 8)?;
        self.device = (node >> 8, node & 0xff);
        number(reader, 11, 8)?; // Modification time.
        self.name_size = number(reader, 6, 8)?;
        self.file_size = number(reader, 11, 8)?;
        self.inode = (device, 0, inode);
        Ok(())
    }

    /// `newc` pads the header with its name, and the data, to 4 bytes.
    fn align(&self, position: u64) -> u64 {
        match self.variant {
            Variant::Odc => position,
            _ => position.next_multiple_of(4),
        }
    }

    /// Where the data of the entry begins and how long it is.
    pub fn data_span(&self) -> (u64, u64) {
        let end = (self.start as u64)
            .saturating_add(self.length as u64)
            .saturating_add(self.name_size);
        // Alignment counts from the start of the archive, which is itself
        // aligned.
        (self.align(end), self.file_size)
    }

    /// Where the next header begins, or the end of the data.
    pub fn next(&self, length: u64) -> usize {
        let (offset, size) = self.data_span();
        let next = self.align(offset.saturating_add(size)).min(length);
        usize::try_from(next).unwrap_or(usize::MAX)
    }

    /// The name without its NUL.
    pub fn name<'a>(&self, data: &'a [u8]) -> Result<&'a [u8]> {
        let mut reader = Reader::at(data, self.start)?;
        reader.skip(self.length)?;
        let name = reader.take(self.name_size)?;
        match name.split_last() {
            Some((0, name)) => Ok(name),
            _ => Err(Error::malformed("a file name is not terminated")),
        }
    }

    pub fn name_is_terminated(&self, data: &[u8]) -> Option<()> {
        self.name(data).ok().map(|_| ())
    }
}
