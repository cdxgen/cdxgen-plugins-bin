//! The run-length method of JFFS2. The data is a sequence of pairs: a byte,
//! and the number of bytes to repeat that followed the previous occurrence of
//! that byte in the output.

use crate::diag::{Code, Error, Result};

pub(super) fn decompress(input: &[u8], cap: usize) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    // For each byte value, the output length just after its last occurrence.
    let mut after = [0usize; 256];
    let (pairs, rest) = input.as_chunks::<2>();
    if !rest.is_empty() {
        return Err(failed("an rtime stream ends in half a pair"));
    }
    for &[value, repeat] in pairs {
        if out.len() + 1 + usize::from(repeat) > cap {
            return Err(Error::new(Code::SectionBudget, "the output is full"));
        }
        out.push(value);
        let slot = &mut after[usize::from(value)];
        let from = std::mem::replace(slot, out.len());
        // The source may overlap the bytes being written, so copy one at a time.
        for index in from..from + usize::from(repeat) {
            let byte = *out
                .get(index)
                .ok_or_else(|| failed("an rtime stream repeats bytes that do not exist"))?;
            out.push(byte);
        }
    }
    Ok(out)
}

fn failed(message: &'static str) -> Error {
    Error::new(Code::DecompressionFailed, message)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn repeats_what_followed_the_previous_occurrence() {
        // "ab", then the byte 'a' again, which repeats the "b" that followed it.
        assert_eq!(decompress(b"a\0b\0a\x01", 16).unwrap(), b"abab");
        // A run: the copy overlaps what it writes.
        assert_eq!(decompress(b"x\0x\x05", 16).unwrap(), b"xxxxxxx");
    }

    #[test]
    fn rejects_streams_that_do_not_fit() {
        assert!(decompress(b"a", 4).is_err());
        assert!(decompress(b"a\x0a", 4).is_err());
    }
}
