//! The run-length method of JFFS2.

use crate::diag::{Code, Error, Result};

pub(super) fn decompress(_input: &[u8], _cap: usize) -> Result<Vec<u8>> {
    Err(Error::new(
        Code::CompressionUnsupported,
        "rtime compression",
    ))
}
