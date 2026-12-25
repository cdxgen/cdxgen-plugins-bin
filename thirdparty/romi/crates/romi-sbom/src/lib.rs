//! Embedded SBOM formats for romi.

mod cbor;
mod coswid;
mod json_documents;
mod time;
mod uswid;

use romi_core::Registry;

/// Adds every parser in this crate to `registry`.
pub fn register(registry: &mut Registry) {
    registry.add(uswid::Uswid);
    registry.add(coswid::Coswid);
    registry.add(json_documents::Document::CYCLONEDX);
    registry.add(json_documents::Document::SPDX);
}

#[cfg(test)]
mod tests;
