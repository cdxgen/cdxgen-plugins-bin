//! romi, the ROM inspector. The binary is a thin layer over this library, so
//! that tests and fuzzers run the same code.

use romi_core::{Bytes, Options, Registry, Report};
use std::collections::BTreeMap;

pub use romi_core as core;
pub use romi_linux as linux;
pub use romi_sbom as sbom;
pub use romi_uefi as uefi;

/// Every format this build understands.
pub fn registry() -> Registry {
    let mut registry = Registry::default();
    // Of two equally good matches the first wins. Linux kernels and GRUB are
    // also valid PE files, so the more specific formats come first.
    linux::register(&mut registry);
    uefi::register(&mut registry);
    sbom::register(&mut registry);
    registry
}

/// Versions of the embedded data that influences reports.
pub fn databases() -> BTreeMap<String, String> {
    BTreeMap::from([(
        "edk2Guids".to_owned(),
        uefi::volume::database_version().to_owned(),
    )])
}

/// Describes an image with every format. The report names the databases.
pub fn scan(name: &str, data: Bytes, options: Options) -> Report {
    core::scan(
        name,
        data,
        registry(),
        Options {
            databases: databases(),
            ..options
        },
    )
}
