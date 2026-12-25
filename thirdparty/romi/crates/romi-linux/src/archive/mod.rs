//! Read-only filesystems and archives: SquashFS, CPIO, EROFS, CramFS, RomFS and tar.

mod bits;
mod cpio;
mod cramfs;
mod erofs;
mod output;
mod romfs;
mod squashfs;
mod tar;
#[cfg(test)]
mod testkit;
mod time;
mod tree;

use romi_core::Registry;

/// Adds the parsers of this module.
pub fn register(registry: &mut Registry) {
    registry.add(squashfs::Squashfs);
    registry.add(cpio::Cpio);
    registry.add(erofs::Erofs);
    registry.add(cramfs::Cramfs);
    registry.add(romfs::Romfs);
    registry.add(tar::Tar);
}
