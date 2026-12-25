//! EFI 1.1 and Tiano decompression.
//!
//! Both are the LZ77 and Huffman coding of the UEFI specification, chapter
//! "Compression Algorithm Specification". They differ only in the width of the
//! field that gives the number of code lengths of the position set: EFI 1.1
//! uses 4 bits and Tiano 5, which lets Tiano refer further back.
//!
//! A stream starts with the size of the compressed data and the size of the
//! result, both 32 bits and little-endian.

use crate::diag::{Code, Error, Result};

/// Longest Huffman code.
const MAX_BITS: usize = 16;
/// Shortest and longest match.
const MIN_MATCH: usize = 3;
const MAX_MATCH: usize = 256;
/// Symbols of the "char and length" set: 256 bytes and the match lengths.
const CHARS: usize = 256 + MAX_MATCH - MIN_MATCH + 1;
/// Symbols of the "extra" set, which codes the lengths of the char set.
const EXTRAS: usize = MAX_BITS + 3;
/// Symbols of the "position" set.
const POSITIONS: usize = 31;

pub(super) fn decompress(input: &[u8], cap: usize, tiano: bool) -> Result<Vec<u8>> {
    let mut header = crate::Reader::new(input);
    let compressed = header.u32_le()?;
    let size = header.u32_le()?;
    let stream = header
        .take(compressed)
        .map_err(|_| Error::truncated("the compressed data ends early"))?;
    let size = usize::try_from(size)
        .ok()
        .filter(|size| *size <= cap)
        .ok_or_else(|| {
            Error::new(
                Code::SectionBudget,
                format!("the payload is larger than {cap} bytes when decompressed"),
            )
        })?;
    let mut decoder = Decoder {
        bits: Bits::new(stream),
        position_width: if tiano { 5 } else { 4 },
    };
    decoder.run(size)
}

fn corrupt(message: &'static str) -> Error {
    Error::new(Code::DecompressionFailed, message)
}

/// Bits of the stream, most significant first.
struct Bits<'a> {
    data: &'a [u8],
    used: usize,
}

impl<'a> Bits<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, used: 0 }
    }

    fn bit(&mut self) -> Result<u32> {
        let byte = self
            .data
            .get(self.used / 8)
            .ok_or_else(|| corrupt("the compressed stream ends early"))?;
        let bit = u32::from(byte >> (7 - self.used % 8) & 1);
        self.used += 1;
        Ok(bit)
    }

    /// Up to 32 bits as a number.
    fn take(&mut self, count: u32) -> Result<u32> {
        let mut value = 0;
        for _ in 0..count {
            value = value << 1 | self.bit()?;
        }
        Ok(value)
    }
}

/// A canonical Huffman code, or the one symbol that a block repeats without
/// spending bits on it.
enum Huffman {
    Single(usize),
    Coded {
        count: [u16; MAX_BITS + 1],
        /// Symbols ordered by code length, then by value.
        symbols: Vec<u16>,
    },
}

impl Huffman {
    fn new(lengths: &[u8]) -> Result<Self> {
        let mut count = [0u16; MAX_BITS + 1];
        for length in lengths {
            let slot = count
                .get_mut(usize::from(*length))
                .ok_or_else(|| corrupt("a code is longer than 16 bits"))?;
            *slot += 1;
        }
        let used: u32 = count
            .iter()
            .enumerate()
            .skip(1)
            .map(|(length, count)| u32::from(*count) << (MAX_BITS - length))
            .sum();
        // The code must be complete. An empty code is allowed and fails only
        // when something is read with it.
        if used != 0 && used != 1 << MAX_BITS {
            return Err(corrupt("the code lengths do not form a code"));
        }
        let mut symbols = Vec::new();
        for length in 1..=MAX_BITS {
            symbols.extend(
                lengths
                    .iter()
                    .enumerate()
                    .filter(|(_, l)| usize::from(**l) == length)
                    .map(|(symbol, _)| symbol as u16),
            );
        }
        Ok(Huffman::Coded { count, symbols })
    }

    fn read(&self, bits: &mut Bits<'_>) -> Result<usize> {
        let (count, symbols) = match self {
            Huffman::Single(symbol) => return Ok(*symbol),
            Huffman::Coded { count, symbols } => (count, symbols),
        };
        let (mut code, mut first, mut index) = (0u32, 0u32, 0u32);
        for count in count.iter().skip(1) {
            code |= bits.bit()?;
            let count = u32::from(*count);
            if code.wrapping_sub(first) < count {
                return symbols
                    .get((index + code - first) as usize)
                    .map(|symbol| usize::from(*symbol))
                    .ok_or_else(|| corrupt("a code has no symbol"));
            }
            index += count;
            first = (first + count) << 1;
            code <<= 1;
        }
        Err(corrupt("a code has no symbol"))
    }
}

struct Decoder<'a> {
    bits: Bits<'a>,
    position_width: u32,
}

/// The codes of one block.
struct Block {
    left: u32,
    chars: Huffman,
    positions: Huffman,
}

impl Decoder<'_> {
    fn run(&mut self, size: usize) -> Result<Vec<u8>> {
        // Grow with the data: the size is only a claim until it is produced.
        let mut out = Vec::with_capacity(size.min(1 << 20));
        let mut block: Option<Block> = None;
        while out.len() < size {
            let current = match block.take().filter(|block| block.left > 0) {
                Some(current) => current,
                None => self.block()?,
            };
            let current = block.insert(current);
            current.left -= 1;
            let symbol = current.chars.read(&mut self.bits)?;
            if symbol < 256 {
                out.push(symbol as u8);
                continue;
            }
            let length = symbol - 256 + MIN_MATCH;
            let distance = self.distance(&current.positions)?;
            let start = out
                .len()
                .checked_sub(distance)
                .ok_or_else(|| corrupt("a match starts before the data"))?;
            // A match may overlap the bytes that it produces.
            for at in start..start + length.min(size - out.len()) {
                if let Some(&byte) = out.get(at) {
                    out.push(byte);
                }
            }
        }
        Ok(out)
    }

    /// How far back a match starts: at least 1.
    fn distance(&mut self, positions: &Huffman) -> Result<usize> {
        let class = positions.read(&mut self.bits)?;
        let position = match class {
            0 | 1 => class as u32,
            2..POSITIONS => {
                let extra = class as u32 - 1;
                (1 << extra) + self.bits.take(extra)?
            }
            _ => return Err(corrupt("a position is out of range")),
        };
        Ok(position as usize + 1)
    }

    fn block(&mut self) -> Result<Block> {
        let left = self.bits.take(16)?;
        if left == 0 {
            return Err(corrupt("a block has no symbols"));
        }
        let extra = self.lengths(EXTRAS, 5, Some(3))?;
        let chars = self.char_lengths(&extra)?;
        let positions = self.lengths(POSITIONS, self.position_width, None)?;
        Ok(Block {
            left,
            chars,
            positions,
        })
    }

    /// The code lengths of the extra or position set. After the third length
    /// of the extra set, two bits give a run of unused symbols.
    fn lengths(&mut self, symbols: usize, width: u32, special: Option<usize>) -> Result<Huffman> {
        let number = self.bits.take(width)? as usize;
        if number == 0 {
            return self.single(symbols, width);
        }
        if number > symbols {
            return Err(corrupt("there are too many code lengths"));
        }
        let mut lengths = vec![0u8; symbols];
        let mut index = 0;
        while index < number {
            let mut length = self.bits.take(3)?;
            if length == 7 {
                // Each further one adds to the length, up to a zero.
                while self.bits.bit()? == 1 {
                    length += 1;
                    if length > MAX_BITS as u32 {
                        return Err(corrupt("a code is longer than 16 bits"));
                    }
                }
            }
            if let Some(slot) = lengths.get_mut(index) {
                *slot = length as u8;
            }
            index += 1;
            if Some(index) == special {
                index += self.bits.take(2)? as usize;
            }
        }
        Huffman::new(&lengths)
    }

    fn single(&mut self, symbols: usize, width: u32) -> Result<Huffman> {
        let symbol = self.bits.take(width)? as usize;
        if symbol >= symbols {
            return Err(corrupt("a symbol is out of range"));
        }
        Ok(Huffman::Single(symbol))
    }

    fn char_lengths(&mut self, extra: &Huffman) -> Result<Huffman> {
        const WIDTH: u32 = 9;
        let number = self.bits.take(WIDTH)? as usize;
        if number == 0 {
            return self.single(CHARS, WIDTH);
        }
        if number > CHARS {
            return Err(corrupt("there are too many code lengths"));
        }
        let mut lengths = vec![0u8; CHARS];
        let mut index = 0;
        while index < number {
            // Symbols 0 to 2 are runs of unused symbols, the others are a
            // length plus 2.
            let code = extra.read(&mut self.bits)?;
            let skipped = match code {
                0 => 1,
                1 => self.bits.take(4)? as usize + 3,
                2 => self.bits.take(WIDTH)? as usize + 20,
                _ => {
                    if let Some(slot) = lengths.get_mut(index) {
                        *slot = (code - 2) as u8;
                    }
                    1
                }
            };
            index += skipped;
        }
        Huffman::new(&lengths)
    }
}

#[cfg(test)]
mod tests;
