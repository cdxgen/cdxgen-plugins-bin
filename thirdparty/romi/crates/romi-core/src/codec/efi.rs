//! EFI 1.1 and Tiano decompression.

use crate::diag::{Code, Error, Result};

pub(super) fn decompress(_input: &[u8], _cap: usize, _tiano: bool) -> Result<Vec<u8>> {
    Err(Error::new(Code::CompressionUnsupported, "EFI compression"))
}
