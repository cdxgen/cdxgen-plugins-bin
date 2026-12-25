//! UEFI and PC firmware formats for romi.

pub mod platform;
pub mod trust;
pub mod volume;

use romi_core::Registry;

/// Adds every parser in this crate to `registry`.
pub fn register(registry: &mut Registry) {
    volume::register(registry);
    platform::register(registry);
    trust::register(registry);
}
