//! Flattened device trees and the FIT images built from them.

mod device_tree;
mod fit;
mod hash;
pub(super) mod tree;

#[cfg(test)]
mod tests;

use romi_core::Registry;

/// A FIT is a device tree too, so it is added first.
pub(super) fn register(registry: &mut Registry) {
    registry.add(fit::Fit);
    registry.add(device_tree::DeviceTree);
}
