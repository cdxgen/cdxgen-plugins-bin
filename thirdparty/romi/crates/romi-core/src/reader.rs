//! Bounds-checked access to untrusted bytes.

use crate::diag::{Error, Result};
use bytes::Bytes;

macro_rules! ints {
    ($($le:ident $be:ident $ty:ty;)*) => {$(
        pub fn $le(&mut self) -> Result<$ty> { Ok(<$ty>::from_le_bytes(self.array()?)) }
        pub fn $be(&mut self) -> Result<$ty> { Ok(<$ty>::from_be_bytes(self.array()?)) }
    )*};
}

/// A cursor whose every read is checked. It never panics.
#[derive(Debug, Clone)]
pub struct Reader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    pub fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    /// A cursor at `offset`, or an error when that is past the end.
    pub fn at(data: &'a [u8], offset: impl TryInto<usize>) -> Result<Self> {
        let mut reader = Self::new(data);
        reader.seek(offset)?;
        Ok(reader)
    }

    pub fn pos(&self) -> usize {
        self.pos
    }

    pub fn remaining(&self) -> usize {
        self.data.len() - self.pos
    }

    pub fn is_empty(&self) -> bool {
        self.remaining() == 0
    }

    pub fn seek(&mut self, offset: impl TryInto<usize>) -> Result<()> {
        match offset.try_into() {
            Ok(offset) if offset <= self.data.len() => {
                self.pos = offset;
                Ok(())
            }
            _ => Err(Error::truncated("offset is past the end of the data")),
        }
    }

    pub fn skip(&mut self, count: impl TryInto<usize>) -> Result<()> {
        self.take(count).map(|_| ())
    }

    /// Moves forward to a multiple of `align` from the start of the data.
    pub fn align(&mut self, align: usize) -> Result<()> {
        let next = self
            .pos
            .checked_next_multiple_of(align)
            .unwrap_or(usize::MAX);
        self.seek(next)
    }

    pub fn take(&mut self, count: impl TryInto<usize>) -> Result<&'a [u8]> {
        let end = count
            .try_into()
            .ok()
            .and_then(|count| self.pos.checked_add(count));
        match end.and_then(|end| self.data.get(self.pos..end).map(|bytes| (end, bytes))) {
            Some((end, bytes)) => {
                self.pos = end;
                Ok(bytes)
            }
            None => Err(Error::truncated(format!(
                "a field at offset {} extends past the end of the data",
                self.pos
            ))),
        }
    }

    pub fn rest(&mut self) -> &'a [u8] {
        let rest = &self.data[self.pos..];
        self.pos = self.data.len();
        rest
    }

    pub fn array<const N: usize>(&mut self) -> Result<[u8; N]> {
        let mut out = [0; N];
        out.copy_from_slice(self.take(N)?);
        Ok(out)
    }

    pub fn u8(&mut self) -> Result<u8> {
        Ok(self.array::<1>()?[0])
    }

    /// A 24-bit little-endian integer, common in UEFI headers.
    pub fn u24_le(&mut self) -> Result<u32> {
        let [a, b, c] = self.array()?;
        Ok(u32::from_le_bytes([a, b, c, 0]))
    }

    ints! {
        u16_le u16_be u16;
        u32_le u32_be u32;
        u64_le u64_be u64;
    }
}

/// A shared slice of `data`, checked against its length.
pub fn slice(
    data: &Bytes,
    offset: impl TryInto<usize>,
    size: impl TryInto<usize>,
) -> Result<Bytes> {
    let range = offset
        .try_into()
        .ok()
        .zip(size.try_into().ok())
        .and_then(|(offset, size)| Some(offset..offset.checked_add(size)?))
        .filter(|range| range.end <= data.len());
    match range {
        Some(range) => Ok(data.slice(range)),
        None => Err(Error::truncated(
            "a payload extends past the end of its parent",
        )),
    }
}

/// Text up to the first NUL. Bytes that are not UTF-8 become U+FFFD.
pub fn lossy(bytes: &[u8]) -> String {
    let end = bytes
        .iter()
        .position(|byte| *byte == 0)
        .unwrap_or(bytes.len());
    String::from_utf8_lossy(&bytes[..end]).into_owned()
}

/// UTF-16LE text up to the first NUL.
pub fn utf16le(bytes: &[u8]) -> String {
    let units = bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| u16::from_le_bytes(*pair))
        .take_while(|unit| *unit != 0);
    char::decode_utf16(units)
        .map(|c| c.unwrap_or(char::REPLACEMENT_CHARACTER))
        .collect()
}
