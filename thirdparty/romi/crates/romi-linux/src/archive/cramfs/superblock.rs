//! The superblock and the root inode after it.

use super::inode::Inode;
use romi_core::checksum::crc32_raw;
use romi_core::{Code, Cx, Error, Reader, Result, lossy};

const MAGIC: u32 = 0x28cd_3d45;
const SIGNATURE: &[u8; 16] = b"Compressed ROMFS";
/// The image states a checksum, an edition and counts.
const FSID_VERSION_2: u32 = 0x1;
/// Block pointers may mark uncompressed and direct blocks.
pub(super) const EXT_BLOCK_POINTERS: u32 = 0x800;
/// Bytes of the superblock with its root inode.
const LENGTH: u64 = 76;

pub(super) struct Superblock {
    pub big: bool,
    /// Where the superblock is: 0, or 512 after a boot block.
    start: usize,
    size: u32,
    flags: u32,
    checksum: u32,
    edition: u32,
    files: u32,
    name: [u8; 16],
    pub root: Inode,
}

impl Superblock {
    pub fn read(data: &[u8]) -> Result<Self> {
        for start in [0, 512] {
            if let Ok(superblock) = Self::read_at(data, start) {
                return Ok(superblock);
            }
        }
        Err(Error::malformed("no CramFS superblock"))
    }

    fn read_at(data: &[u8], start: usize) -> Result<Self> {
        let mut r = Reader::at(data, start)?;
        let magic = r.array()?;
        let big = if u32::from_le_bytes(magic) == MAGIC {
            false
        } else if u32::from_be_bytes(magic) == MAGIC {
            true
        } else {
            return Err(Error::malformed("no CramFS magic"));
        };
        let mut word = || if big { r.u32_be() } else { r.u32_le() };
        let size = word()?;
        let flags = word()?;
        word()?; // Reserved for the future.
        if r.take(16)? != SIGNATURE {
            return Err(Error::malformed("no CramFS signature"));
        }
        let mut word = || if big { r.u32_be() } else { r.u32_le() };
        let checksum = word()?;
        let edition = word()?;
        word()?; // Number of blocks.
        let files = word()?;
        let name = r.array()?;
        let root = Inode::read(&mut r, big)?;
        if u64::from(size) < LENGTH {
            return Err(Error::malformed("the size is too small"));
        }
        Ok(Self {
            big,
            start,
            size,
            flags,
            checksum,
            edition,
            files,
            name,
            root,
        })
    }

    pub fn size(&self) -> u64 {
        u64::from(self.size)
    }

    pub fn extended_pointers(&self) -> bool {
        self.flags & EXT_BLOCK_POINTERS != 0
    }

    pub fn describe(&self, cx: &mut Cx<'_>) {
        cx.attr("byteOrder", if self.big { "big" } else { "little" });
        cx.attr("blockSize", super::inode::BLOCK);
        cx.attr("compressors", vec!["zlib"]);
        if self.flags & FSID_VERSION_2 != 0 {
            cx.attr("formatVersion", 2);
            cx.attr("edition", self.edition);
            cx.attr("inodes", self.files);
        }
        let name = lossy(&self.name);
        cx.attr_opt("label", Some(name).filter(|name| !name.is_empty()));
    }

    /// Checks the CRC32 that version 2 stores, and the length of the data.
    pub fn check(&self, cx: &mut Cx<'_>, data: &[u8]) {
        let end = usize::try_from(self.size).unwrap_or(usize::MAX);
        let Some(image) = data.get(self.start..end) else {
            cx.diag(Error::truncated("the filesystem is larger than its data"));
            return;
        };
        if self.flags & FSID_VERSION_2 == 0 {
            return;
        }
        // The checksum covers the filesystem with its own field zero.
        let (Some(before), Some(after)) = (image.get(..32), image.get(36..)) else {
            return;
        };
        let sum = crc32_raw(crc32_raw(!0, before), &[0; 4]);
        if !crc32_raw(sum, after) != self.checksum {
            cx.diag(Error::new(
                Code::ChecksumMismatch,
                "the filesystem checksum does not match",
            ));
        }
    }
}
