//! The superblock ("Super Block" in the kernel documentation).

use crate::disk::bytes::{split32, u16_at, u32_at};
use crate::disk::crc::crc32c;
use romi_core::{Error, Result};

/// Where the superblock starts.
pub(super) const OFFSET: usize = 1024;
const SIZE: usize = 1024;
const MAGIC: u16 = 0xef53;
const CHECKSUM: usize = 0x3fc;

pub(super) mod compat {
    pub const SPARSE_SUPER2: u32 = 0x200;
    pub const HAS_JOURNAL: u32 = 0x4;
}

pub(super) mod incompat {
    pub const COMPRESSION: u32 = 0x1;
    pub const FILETYPE: u32 = 0x2;
    pub const RECOVER: u32 = 0x4;
    pub const JOURNAL_DEV: u32 = 0x8;
    pub const META_BG: u32 = 0x10;
    pub const EXTENTS: u32 = 0x40;
    pub const SIXTY_FOUR_BIT: u32 = 0x80;
    pub const FLEX_BG: u32 = 0x200;
    pub const DIRDATA: u32 = 0x1000;
    pub const CSUM_SEED: u32 = 0x2000;
    pub const INLINE_DATA: u32 = 0x8000;
}

pub(super) mod ro_compat {
    pub const SPARSE_SUPER: u32 = 0x1;
    pub const HUGE_FILE: u32 = 0x8;
    pub const BIGALLOC: u32 = 0x200;
    pub const METADATA_CSUM: u32 = 0x400;
}

const COMPAT_NAMES: &[(u32, &str)] = &[
    (0x1, "dir_prealloc"),
    (0x2, "imagic_inodes"),
    (0x4, "has_journal"),
    (0x8, "ext_attr"),
    (0x10, "resize_inode"),
    (0x20, "dir_index"),
    (0x40, "lazy_bg"),
    (0x80, "exclude_inode"),
    (0x100, "exclude_bitmap"),
    (0x200, "sparse_super2"),
    (0x400, "fast_commit"),
    (0x800, "stable_inodes"),
    (0x1000, "orphan_file"),
];

const INCOMPAT_NAMES: &[(u32, &str)] = &[
    (0x1, "compression"),
    (0x2, "filetype"),
    (0x4, "recover"),
    (0x8, "journal_dev"),
    (0x10, "meta_bg"),
    (0x40, "extent"),
    (0x80, "64bit"),
    (0x100, "mmp"),
    (0x200, "flex_bg"),
    (0x400, "ea_inode"),
    (0x1000, "dirdata"),
    (0x2000, "metadata_csum_seed"),
    (0x4000, "large_dir"),
    (0x8000, "inline_data"),
    (0x10000, "encrypt"),
    (0x20000, "casefold"),
];

const RO_COMPAT_NAMES: &[(u32, &str)] = &[
    (0x1, "sparse_super"),
    (0x2, "large_file"),
    (0x4, "btree_dir"),
    (0x8, "huge_file"),
    (0x10, "uninit_bg"),
    (0x20, "dir_nlink"),
    (0x40, "extra_isize"),
    (0x80, "has_snapshot"),
    (0x100, "quota"),
    (0x200, "bigalloc"),
    (0x400, "metadata_csum"),
    (0x800, "replica"),
    (0x1000, "read-only"),
    (0x2000, "project"),
    (0x4000, "shared_blocks"),
    (0x8000, "verity"),
    (0x10000, "orphan_present"),
];

#[derive(Debug, Clone)]
pub(super) struct Superblock {
    pub inodes: u32,
    pub blocks: u64,
    pub first_data_block: u32,
    pub block_size: u32,
    pub cluster_size: u32,
    pub blocks_per_group: u32,
    pub inodes_per_group: u32,
    pub inode_size: u16,
    pub compat: u32,
    pub incompat: u32,
    pub ro_compat: u32,
    pub uuid: [u8; 16],
    pub label: [u8; 16],
    pub last_mounted: [u8; 64],
    pub creator_os: u32,
    pub created: u32,
    pub descriptor_size: u16,
    pub first_meta_bg: u32,
    pub backup_groups: [u32; 2],
    pub block_group: u16,
    /// The seed of the metadata checksums.
    pub seed: u32,
    /// Whether the superblock checksum matches, when there is one.
    pub checksum: Option<bool>,
}

impl Superblock {
    pub fn read(data: &[u8]) -> Result<Self> {
        let raw = data
            .get(OFFSET..OFFSET + SIZE)
            .ok_or_else(|| Error::truncated("there is no room for a superblock"))?;
        if u16_at(raw, 0x38)? != MAGIC {
            return Err(Error::malformed("there is no ext superblock"));
        }
        let implausible = || Error::malformed("the superblock is implausible");
        let revision = u32_at(raw, 0x4c)?;
        let log_block_size = u32_at(raw, 0x18)?;
        if revision > 1 || log_block_size > 6 {
            return Err(implausible());
        }
        let block_size = 1024 << log_block_size;
        let incompat = u32_at(raw, 0x60)?;
        let ro_compat = u32_at(raw, 0x64)?;
        let compat = u32_at(raw, 0x5c)?;
        let log_cluster_size = u32_at(raw, 0x1c)?;
        let cluster_size = if ro_compat & ro_compat::BIGALLOC != 0 {
            if !(log_block_size..=20).contains(&log_cluster_size) {
                return Err(implausible());
            }
            1024 << log_cluster_size
        } else {
            block_size
        };
        let wide = incompat & incompat::SIXTY_FOUR_BIT != 0;
        let high = if wide { u32_at(raw, 0x150)? } else { 0 };
        let descriptor_size = if wide { u16_at(raw, 0xfe)? } else { 32 };
        let inode_size = if revision == 0 {
            128
        } else {
            u16_at(raw, 0x58)?
        };
        let uuid: [u8; 16] = array(raw, 0x68)?;
        let seed = if incompat & incompat::CSUM_SEED != 0 {
            u32_at(raw, 0x270)?
        } else {
            crc32c(!0, &uuid)
        };
        let checksum = if ro_compat & ro_compat::METADATA_CSUM != 0 {
            let stored = u32_at(raw, CHECKSUM)?;
            let covered = raw.get(..CHECKSUM).ok_or_else(implausible)?;
            Some(crc32c(!0, covered) == stored)
        } else {
            None
        };
        let sb = Self {
            inodes: u32_at(raw, 0)?,
            blocks: u64::from(high) << 32 | u64::from(u32_at(raw, 4)?),
            first_data_block: u32_at(raw, 0x14)?,
            block_size,
            cluster_size,
            blocks_per_group: u32_at(raw, 0x20)?,
            inodes_per_group: u32_at(raw, 0x28)?,
            inode_size,
            compat,
            incompat,
            ro_compat,
            uuid,
            label: array(raw, 0x78)?,
            last_mounted: array(raw, 0x88)?,
            creator_os: u32_at(raw, 0x48)?,
            created: u32_at(raw, 0x108)?,
            descriptor_size,
            first_meta_bg: u32_at(raw, 0x104)?,
            backup_groups: [u32_at(raw, 0x24c)?, u32_at(raw, 0x250)?],
            block_group: u16_at(raw, 0x5a)?,
            seed,
            checksum,
        };
        let clusters_per_group = u32_at(raw, 0x24)?;
        let bitmap = block_size * 8;
        let plausible = sb.inodes > 0
            && sb.blocks > u64::from(sb.first_data_block)
            && sb.blocks <= u64::MAX / u64::from(block_size)
            && sb.first_data_block <= 1
            && sb.blocks_per_group > 0
            && clusters_per_group > 0
            && clusters_per_group <= bitmap
            && (1..=bitmap).contains(&sb.inodes_per_group)
            && sb.inode_size.is_power_of_two()
            && (128..=block_size).contains(&u32::from(sb.inode_size))
            && (32..=block_size).contains(&u32::from(sb.descriptor_size))
            && sb.descriptor_size.is_power_of_two();
        plausible.then_some(sb).ok_or_else(implausible)
    }

    /// The size of the filesystem in bytes.
    pub fn size(&self) -> u64 {
        self.blocks * u64::from(self.block_size)
    }

    pub fn needs_recovery(&self) -> bool {
        self.incompat & incompat::RECOVER != 0
    }

    pub fn groups(&self) -> u64 {
        (self.blocks - u64::from(self.first_data_block)).div_ceil(self.blocks_per_group.into())
    }

    /// Why the files cannot be listed, if so.
    pub fn unsupported(&self) -> Option<String> {
        let known = INCOMPAT_NAMES.iter().fold(0, |all, (bit, _)| all | bit);
        let unknown = self.incompat & !known;
        if unknown != 0 {
            return Some(format!("unknown incompatible features 0x{unknown:x}"));
        }
        let refused =
            self.incompat & (incompat::COMPRESSION | incompat::JOURNAL_DEV | incompat::DIRDATA);
        (refused != 0).then(|| {
            let names = names(refused, INCOMPAT_NAMES);
            format!("the features {} are not supported", names.join(", "))
        })
    }

    /// The oldest of ext2, ext3 and ext4 that can have the features.
    pub fn variant(&self) -> &'static str {
        let ext4_incompat = incompat::EXTENTS
            | incompat::SIXTY_FOUR_BIT
            | incompat::FLEX_BG
            | incompat::INLINE_DATA
            | incompat::CSUM_SEED;
        let ext4_ro = ro_compat::HUGE_FILE | ro_compat::BIGALLOC | ro_compat::METADATA_CSUM;
        if self.incompat & ext4_incompat != 0 || self.ro_compat & ext4_ro != 0 {
            "ext4"
        } else if self.compat & compat::HAS_JOURNAL != 0 {
            "ext3"
        } else {
            "ext2"
        }
    }

    pub fn feature_names(&self) -> Vec<String> {
        [
            (self.compat, COMPAT_NAMES, "compat"),
            (self.incompat, INCOMPAT_NAMES, "incompat"),
            (self.ro_compat, RO_COMPAT_NAMES, "ro_compat"),
        ]
        .into_iter()
        .flat_map(|(bits, table, word)| {
            let known = table.iter().fold(0, |all, (bit, _)| all | bit);
            let unknown = bits & !known;
            let extra = (unknown != 0).then(|| format!("{word}:0x{unknown:x}"));
            names(bits, table)
                .into_iter()
                .map(str::to_owned)
                .chain(extra)
        })
        .collect()
    }

    pub fn uuid_text(&self) -> String {
        let mut text = String::with_capacity(36);
        for (index, byte) in self.uuid.iter().enumerate() {
            if matches!(index, 4 | 6 | 8 | 10) {
                text.push('-');
            }
            text.push_str(&format!("{byte:02X}"));
        }
        text
    }

    /// Whether uid and gid have their high halves in the Linux position.
    pub fn linux_inodes(&self) -> bool {
        self.creator_os == 0
    }

    /// The 32-bit value of the high and low halves of an id.
    pub fn id(&self, high: u16, low: u16) -> u32 {
        if self.linux_inodes() {
            split32(high, low)
        } else {
            low.into()
        }
    }
}

fn names(bits: u32, table: &[(u32, &'static str)]) -> Vec<&'static str> {
    table
        .iter()
        .filter(|(bit, _)| bits & bit != 0)
        .map(|(_, name)| *name)
        .collect()
}

fn array<const N: usize>(raw: &[u8], offset: usize) -> Result<[u8; N]> {
    romi_core::Reader::at(raw, offset)?.array()
}
