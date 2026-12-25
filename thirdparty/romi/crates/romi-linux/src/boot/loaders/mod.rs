//! Bootloaders and secure firmware that are recognized by their version
//! strings or by a small header.

mod env;
mod optee;
mod text;
mod u_boot;

#[cfg(test)]
mod tests;

use romi_core::Registry;

/// Added last: a version string says less than a header.
pub(super) fn register(registry: &mut Registry) {
    registry.add(env::Environment);
    registry.add(optee::Optee);
    registry.add(u_boot::UBoot);
    registry.add(text::BAREBOX);
    registry.add(text::GRUB);
    registry.add(text::OPENSBI);
    registry.add(text::SKIBOOT);
}
