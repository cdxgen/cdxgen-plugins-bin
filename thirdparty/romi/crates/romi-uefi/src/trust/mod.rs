//! Variable stores, certificates and signatures. Facts only: whether a key
//! should be trusted is for the consumer to decide.

use romi_core::{Code, Cx, Error, Registry, Result};
use serde_json::Value;

/// Adds the parsers of this module.
pub fn register(_registry: &mut Registry) {}

/// Describes one X.509 certificate in DER form.
pub fn certificate(_der: &[u8]) -> Result<Value> {
    Err(Error::new(Code::SignatureMalformed, "not supported yet"))
}

/// Describes PKCS#7 signed data in DER form.
pub fn signed_data(_der: &[u8]) -> Result<Value> {
    Err(Error::new(Code::SignatureMalformed, "not supported yet"))
}

/// Records the Authenticode signatures of the PE image in `cx.data()`. Called
/// by the PE parser when the image has a certificate table, whose file offset
/// and size are `offset` and `size`.
pub fn authenticode(_cx: &mut Cx<'_>, _offset: u32, _size: u32) -> Result<()> {
    Ok(())
}
