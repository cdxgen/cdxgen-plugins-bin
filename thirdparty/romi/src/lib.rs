//! romi, the ROM inspector. The binary is a thin layer over this library, so
//! that tests and fuzzers run the same code.

use romi_core::{Bytes, Extractor, Limits, Registry, Report};
use std::collections::BTreeMap;
use std::sync::Arc;

pub use romi_core as core;

/// Every format this build understands.
pub fn registry() -> Registry {
    let mut registry = Registry::default();
    romi_uefi::register(&mut registry);
    romi_linux::register(&mut registry);
    romi_sbom::register(&mut registry);
    registry
}

/// Describes an image that is already in memory.
pub fn scan(name: &str, data: Bytes, limits: &Limits, extractor: Option<Extractor>) -> Report {
    romi_core::scan(
        name,
        data,
        Arc::new(registry()),
        limits,
        databases(),
        extractor,
    )
}

/// Versions of the embedded data that influences reports.
pub fn databases() -> BTreeMap<String, String> {
    BTreeMap::new()
}
