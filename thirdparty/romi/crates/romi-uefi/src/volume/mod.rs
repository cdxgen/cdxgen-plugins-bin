//! Firmware volumes, their files and sections, and PE and TE executables, as
//! the UEFI Platform Initialization specification, volume 3, and the PE/COFF
//! specification describe them.

mod database;
mod debug_path;
mod depex;
mod ffs;
mod fv;
mod guid;
mod identity;
pub(crate) mod image;
mod pe;
mod sections;
#[cfg(test)]
mod tests;

use romi_core::Registry;

pub use database::database_version;

/// Adds the parsers of this module.
pub fn register(registry: &mut Registry) {
    registry.add(fv::Volume);
    registry.add(pe::Pe);
    registry.add(pe::Te);
}
