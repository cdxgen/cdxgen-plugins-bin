//! Raw flash filesystems: UBI, UBIFS, JFFS2 and YAFFS2.

mod crc;
mod jffs2;
mod tree;
mod ubi;
mod ubifs;
mod yaffs2;

use romi_core::Registry;

/// Adds the parsers of this module.
pub fn register(registry: &mut Registry) {
    registry.add(ubi::Ubi);
    registry.add(ubifs::Ubifs);
    registry.add(jffs2::Jffs2);
    registry.add(yaffs2::Yaffs2);
}
