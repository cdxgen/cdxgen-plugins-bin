//! Boot images, compressed payloads, kernels, bootloaders and device trees.

mod android;
mod compressed;
mod fdt;
mod fip;
mod kernel;
mod loaders;
mod openwrt;
mod trx;
mod uimage;
mod util;

#[cfg(test)]
mod testutil;

use romi_core::Registry;

/// Adds the parsers of this module.
///
/// Where two formats recognize the same bytes with the same confidence, the one
/// that was added first wins, so the loaders that are only known by their
/// version strings come last.
pub fn register(registry: &mut Registry) {
    compressed::register(registry);
    uimage::register(registry);
    fdt::register(registry);
    trx::register(registry);
    android::register(registry);
    openwrt::register(registry);
    fip::register(registry);
    kernel::register(registry);
    loaders::register(registry);
}
