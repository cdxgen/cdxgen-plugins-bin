//! Variable stores, certificates and signatures. Facts only: whether a key
//! should be trusted is for the consumer to decide.

mod authenticode;
mod certificate;
mod der;
mod ftw;
mod guid;
mod nvar;
mod oid;
mod pe_digest;
mod signature_list;
mod signed_data;
mod time;
mod variable_store;
mod variables;

pub use authenticode::{Authenticode, authenticode, authenticode_signatures};
pub use pe_digest::authenticode_digest;

use romi_core::{Registry, Result};
use serde_json::Value;

/// Adds the parsers of this module.
pub fn register(registry: &mut Registry) {
    registry.add(variables::Variables);
    registry.add(certificate::X509);
}

/// Describes one X.509 certificate in DER form.
pub fn certificate(der: &[u8]) -> Result<Value> {
    certificate::read(der).map(|certificate| certificate.json())
}

/// Describes PKCS#7 signed data in DER form, with or without its
/// `ContentInfo` wrapper. Bytes after it are ignored.
pub fn signed_data(der: &[u8]) -> Result<Value> {
    signed_data::read(der).map(|signed| Value::Object(signed.json()))
}

#[cfg(test)]
mod tests;
