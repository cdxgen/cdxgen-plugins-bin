//! Embedded Linux containers and filesystems for romi.

pub mod archive;
pub mod boot;
pub mod disk;
pub mod flash;
mod holes;

use romi_core::Registry;

/// Adds every parser in this crate to `registry`.
pub fn register(registry: &mut Registry) {
    boot::register(registry);
    archive::register(registry);
    disk::register(registry);
    flash::register(registry);
}
