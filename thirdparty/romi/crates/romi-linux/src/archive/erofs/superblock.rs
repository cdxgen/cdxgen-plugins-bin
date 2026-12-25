//! The superblock at byte 1024.

use crate::archive::bits::{CRC32C, crc32};
use crate::archive::time::rfc3339;
use romi_core::{Code, Cx, Error, Reader, Result, lossy};
use serde_json::Value;

pub(super) const SUPER_OFFSET: usize = 1024;
pub(super) const MAGIC: [u8; 4] = 0xe0f5_e1e2_u32.to_le_bytes();

const COMPAT_CHECKSUM: u32 = 0x1;
pub(super) const INCOMPAT_LZ4_0PADDING: u32 = 0x1;
const INCOMPAT_COMPR_CFGS: u32 = 0x2;
/// The bits of the features that are read, up to the long attribute prefixes.
const INCOMPAT_KNOWN: u32 = 0x7f;

#[derive(Debug, Clone)]
pub(super) struct Superblock {
    checksum: u32,
    compatible: u32,
    pub incompatible: u32,
    pub block_bits: u8,
    pub directory_bits: u8,
    pub root: u64,
    inodes: u64,
    created: u64,
    blocks: u32,
    pub meta_block: u32,
    pub xattr_block: u32,
    uuid: [u8; 16],
    label: [u8; 16],
    algorithms: u16,
    pub extra_devices: u16,
    pub packed_nid: u64,
}

impl Superblock {
    pub fn read(data: &[u8]) -> Result<Self> {
        let mut r = Reader::at(data, SUPER_OFFSET)?;
        if r.array()? != MAGIC {
            return Err(Error::malformed("no EROFS magic"));
        }
        let checksum = r.u32_le()?;
        let compatible = r.u32_le()?;
        let block_bits = r.u8()?;
        r.u8()?; // Extension slots.
        let root = u64::from(r.u16_le()?);
        let inodes = r.u64_le()?;
        let epoch = r.u64_le()?;
        r.u32_le()?; // Nanoseconds of compact inodes.
        let blocks = r.u32_le()?;
        let meta_block = r.u32_le()?;
        let xattr_block = r.u32_le()?;
        let uuid = r.array()?;
        let label = r.array()?;
        let incompatible = r.u32_le()?;
        let algorithms = r.u16_le()?;
        let extra_devices = r.u16_le()?;
        r.u16_le()?; // Device table position.
        let directory_bits = r.u8()?;
        r.skip(5)?;
        let packed_nid = r.u64_le()?;
        r.skip(4)?;
        let build_time = r.u32_le()?;
        if !(9..=16).contains(&block_bits) || directory_bits > 7 {
            return Err(Error::malformed("the block size is not valid"));
        }
        Ok(Self {
            checksum,
            compatible,
            incompatible,
            block_bits,
            directory_bits,
            root,
            inodes,
            created: epoch.saturating_add(u64::from(build_time)),
            blocks,
            meta_block,
            xattr_block,
            uuid,
            label,
            algorithms,
            extra_devices,
            packed_nid,
        })
    }

    pub fn block_size(&self) -> u64 {
        1 << self.block_bits
    }

    /// The size that the superblock states, which is zero when it does not.
    pub fn size(&self) -> u64 {
        u64::from(self.blocks) << self.block_bits
    }

    /// The position of the inode with the given number.
    pub fn inode_position(&self, nid: u64) -> u64 {
        (u64::from(self.meta_block) << self.block_bits).saturating_add(nid.saturating_mul(32))
    }

    /// Compares the stored CRC32-C, when the image has one. It covers the rest
    /// of the block that holds the superblock, with the field itself zero.
    pub fn checksum_matches(&self, data: &[u8]) -> Option<bool> {
        if self.compatible & COMPAT_CHECKSUM == 0 {
            return None;
        }
        let block = usize::try_from(self.block_size()).ok()?;
        let end = (SUPER_OFFSET / block + 1).checked_mul(block)?;
        let covered = data.get(SUPER_OFFSET..end)?;
        let (before, after) = (covered.get(..4)?, covered.get(8..)?);
        Some(crc32(CRC32C, &[before, &[0; 4], after]) == self.checksum)
    }

    /// Reports a wrong checksum and fails for features that cannot be read.
    pub fn check(&self, cx: &mut Cx<'_>, data: &[u8]) -> Result<()> {
        if self.checksum_matches(data) == Some(false) {
            cx.diag(Error::new(
                Code::ChecksumMismatch,
                "the superblock checksum does not match",
            ));
        }
        let unknown = self.incompatible & !INCOMPAT_KNOWN;
        if unknown != 0 {
            return Err(Error::new(
                Code::FilesystemUnsupported,
                format!("unsupported EROFS features 0x{unknown:x}"),
            ));
        }
        Ok(())
    }

    pub fn describe(&self, cx: &mut Cx<'_>) {
        cx.attr("blockSize", self.block_size());
        cx.attr("inodeCount", self.inodes);
        cx.attr_opt("created", rfc3339(self.created));
        let label = lossy(&self.label);
        cx.attr_opt("label", Some(label).filter(|label| !label.is_empty()));
        if self.uuid != [0; 16] {
            cx.attr("uuid", uuid(&self.uuid));
        }
        // Without the configuration feature the field has another meaning.
        if self.incompatible & INCOMPAT_COMPR_CFGS != 0 {
            let names: Vec<Value> = ["lz4", "lzma", "deflate", "zstd"]
                .iter()
                .enumerate()
                .filter(|(bit, _)| self.algorithms & (1 << bit) != 0)
                .map(|(_, name)| (*name).into())
                .collect();
            if !names.is_empty() {
                cx.attr("compression", names);
            }
        }
    }
}

/// The text form of a UUID, in upper case.
fn uuid(bytes: &[u8; 16]) -> String {
    let mut text = String::new();
    for (index, byte) in bytes.iter().enumerate() {
        if matches!(index, 4 | 6 | 8 | 10) {
            text.push('-');
        }
        text.push_str(&format!("{byte:02X}"));
    }
    text
}
