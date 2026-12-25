//! Capsules, flash descriptors, option ROMs, coreboot and vendor components.

mod amd_microcode;
mod amd_psp;
mod capsule;
mod cbfs;
mod fmap;
mod intel_csme;
mod intel_flash;
mod intel_fsp;
mod intel_microcode;
mod layout;
mod option_rom;
#[cfg(test)]
mod testkit;
mod util;

use romi_core::Registry;

/// Adds the parsers of this module.
pub fn register(registry: &mut Registry) {
    registry.add(capsule::Capsule);
    // A flash map describes a whole image, including its Intel descriptor and
    // AMD directories, so it is asked first.
    registry.add(fmap::Fmap);
    registry.add(intel_flash::IntelFlash);
    registry.add(amd_psp::AmdPsp);
    registry.add(cbfs::Cbfs);
    registry.add(option_rom::OptionRom);
    registry.add(intel_csme::Csme);
    registry.add(intel_fsp::IntelFsp);
    registry.add(intel_microcode::IntelMicrocode);
    registry.add(amd_microcode::AmdMicrocode);
}
