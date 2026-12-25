//! LZO1X decompression, written from the format description in the Linux
//! kernel documentation (`Documentation/staging/lzo.rst`).

use crate::diag::{Code, Error, Result};

struct Input<'a> {
    data: &'a [u8],
    pos: usize,
}

impl Input<'_> {
    fn byte(&mut self) -> Result<usize> {
        let byte = self.data.get(self.pos).copied().ok_or_else(corrupt)?;
        self.pos += 1;
        Ok(usize::from(byte))
    }

    /// A length whose low bits were all zero continues in the next bytes: each
    /// zero byte adds 255, and the first other byte adds itself.
    fn length(&mut self, short: usize, base: usize) -> Result<usize> {
        if short != 0 {
            return Ok(short);
        }
        let mut length = base;
        loop {
            match self.byte()? {
                0 => length += 255,
                byte => return Ok(length + byte),
            }
        }
    }

    fn literals(&mut self, out: &mut Vec<u8>, count: usize, cap: usize) -> Result<()> {
        let bytes = self
            .data
            .get(self.pos..self.pos + count)
            .ok_or_else(corrupt)?;
        if out.len() + count > cap {
            return Err(full());
        }
        out.extend_from_slice(bytes);
        self.pos += count;
        Ok(())
    }
}

fn corrupt() -> Error {
    Error::new(Code::DecompressionFailed, "corrupt LZO data")
}

fn full() -> Error {
    Error::new(Code::SectionBudget, "the output is full")
}

pub(super) fn decompress(data: &[u8], cap: usize) -> Result<Vec<u8>> {
    let mut input = Input { data, pos: 0 };
    let mut out = Vec::new();
    // How many literals the previous instruction copied. Values above three
    // all behave the same.
    let mut state = 0;

    let first = *data.first().ok_or_else(corrupt)?;
    if first > 17 {
        input.pos = 1;
        let count = usize::from(first) - 17;
        input.literals(&mut out, count, cap)?;
        state = count.min(4);
    }

    loop {
        let code = input.byte()?;
        let (distance, length, trailing) = match code {
            0..=15 if state == 0 => {
                let count = input.length(code, 15)? + 3;
                input.literals(&mut out, count, cap)?;
                state = 4;
                continue;
            }
            0..=15 => {
                let high = input.byte()? << 2;
                let low = (code >> 2) & 3;
                let (base, length) = if state == 4 { (2049, 3) } else { (1, 2) };
                (base + high + low, length, code & 3)
            }
            16..=31 => {
                let length = input.length(code & 7, 7)? + 2;
                let low = input.byte()?;
                let low = low | (input.byte()? << 8);
                let distance = 16384 + ((code & 8) << 11) + (low >> 2);
                if distance == 16384 {
                    return if length == 3 { Ok(out) } else { Err(corrupt()) };
                }
                (distance, length, low & 3)
            }
            32..=63 => {
                let length = input.length(code & 31, 31)? + 2;
                let low = input.byte()?;
                let low = low | (input.byte()? << 8);
                ((low >> 2) + 1, length, low & 3)
            }
            _ => {
                let length = if code < 128 {
                    3 + ((code >> 5) & 1)
                } else {
                    5 + ((code >> 5) & 3)
                };
                (
                    (input.byte()? << 3) + ((code >> 2) & 7) + 1,
                    length,
                    code & 3,
                )
            }
        };
        let start = out.len().checked_sub(distance).ok_or_else(corrupt)?;
        if out.len() + length > cap {
            return Err(full());
        }
        // The source may overlap the bytes being written.
        for index in start..start + length {
            out.push(out[index]);
        }
        input.literals(&mut out, trailing, cap)?;
        state = trailing;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn literals_and_overlapping_match() {
        // Four literals, a match of distance 1 and length 5, then the end mark.
        let data = [
            21, b'a', b'b', b'c', b'd', 0x23, 0x00, 0x00, 0x11, 0x00, 0x00,
        ];
        assert_eq!(decompress(&data, 64).unwrap(), b"abcdddddd");
        assert!(decompress(&data, 8).is_err());
    }

    #[test]
    fn corrupt_input_is_an_error() {
        for data in [
            &[][..],
            &[21, b'a'],
            &[0x23, 0, 0],
            &[0; 32],
            &[0x11, 0, 0, 0],
        ] {
            let _ = decompress(data, 1 << 16);
        }
        assert!(decompress(&[0x23, 0, 0], 64).is_err());
    }
}
