//! Partition tables and disk filesystems: GPT, MBR, ext2 to ext4 and FAT.

mod bytes;
mod crc;
mod ext;
mod fat;
mod table;

use romi_core::Registry;

/// Adds the parsers of this module.
pub fn register(registry: &mut Registry) {
    // A disk with a GUID partition table also starts with a master boot record,
    // so the first of the two must win.
    registry.add(table::Gpt);
    registry.add(table::Mbr);
    registry.add(ext::Ext);
    registry.add(fat::Fat);
}

#[cfg(test)]
mod testdata {
    /// An image that a reference tool made, stored compressed.
    pub fn unpack(packed: &[u8]) -> Vec<u8> {
        use std::io::Read;
        let mut image = Vec::new();
        flate2::read::ZlibDecoder::new(packed)
            .read_to_end(&mut image)
            .expect("the fixture is a zlib stream");
        image
    }
}
