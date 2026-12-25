//! The boot sector and its BIOS parameter block.

use crate::disk::bytes::{u16_at, u32_at, u64_at};
use romi_core::lossy;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Variant {
    Fat12,
    Fat16,
    Fat32,
}

impl Variant {
    pub fn name(self) -> &'static str {
        match self {
            Variant::Fat12 => "fat12",
            Variant::Fat16 => "fat16",
            Variant::Fat32 => "fat32",
        }
    }
}

#[derive(Debug, Clone)]
pub(super) struct BootSector {
    pub variant: Variant,
    pub sector_size: u16,
    sectors_per_cluster: u8,
    reserved: u16,
    fats: u8,
    fat_sectors: u32,
    pub root_entries: u16,
    total_sectors: u32,
    pub media: u8,
    pub clusters: u32,
    /// The first cluster of the FAT32 root directory.
    pub root_cluster: u32,
    /// Which table is current when the FAT32 tables are not mirrored.
    active: u8,
    pub volume_id: Option<u32>,
    pub label: Option<String>,
    oem: [u8; 8],
}

impl BootSector {
    pub fn read(data: &[u8]) -> Option<Self> {
        let sector = data.get(..512)?;
        let jump = matches!(sector[..3], [0xeb, _, 0x90] | [0xe9, _, _]);
        if !jump || sector.get(510..)? != [0x55, 0xaa] {
            return None;
        }
        let sector_size = u16_at(sector, 11).ok()?;
        let sectors_per_cluster = sector[13];
        let reserved = u16_at(sector, 14).ok()?;
        let fats = sector[16];
        let root_entries = u16_at(sector, 17).ok()?;
        let media = sector[21];
        let small = u16_at(sector, 19).ok()?;
        let total_sectors = match small {
            0 => u32_at(sector, 32).ok()?,
            small => small.into(),
        };
        let fat16_sectors = u16_at(sector, 22).ok()?;
        let wide = fat16_sectors == 0;
        let fat_sectors = if wide {
            u32_at(sector, 36).ok()?
        } else {
            fat16_sectors.into()
        };
        let plausible = matches!(sector_size, 512 | 1024 | 2048 | 4096)
            && sectors_per_cluster.is_power_of_two()
            && reserved > 0
            && (1..=4).contains(&fats)
            && (media == 0xf0 || media >= 0xf8)
            && fat_sectors > 0
            && wide == (root_entries == 0);
        if !plausible {
            return None;
        }
        let root_sectors = (u32::from(root_entries) * 32).div_ceil(sector_size.into());
        let data_start = u64::from(reserved)
            + u64::from(fats) * u64::from(fat_sectors)
            + u64::from(root_sectors);
        let data_sectors = u64::from(total_sectors).checked_sub(data_start)?;
        let clusters = u32::try_from(data_sectors / u64::from(sectors_per_cluster)).ok()?;
        if clusters == 0 {
            return None;
        }
        // The specification decides between FAT12 and FAT16 by the number of
        // clusters. FAT32 is recognized by its layout, as operating systems do.
        let variant = if wide {
            Variant::Fat32
        } else if clusters < 4085 {
            Variant::Fat12
        } else {
            Variant::Fat16
        };
        let extended = if wide { 64 } else { 36 };
        let signature = sector[extended + 2];
        let volume_id = matches!(signature, 0x28 | 0x29)
            .then(|| u32_at(sector, extended + 3).ok())
            .flatten();
        let label = (signature == 0x29)
            .then(|| {
                lossy(sector.get(extended + 7..extended + 18)?)
                    .trim_end()
                    .to_owned()
                    .into()
            })
            .flatten()
            .filter(|label: &String| !label.is_empty() && label != "NO NAME");
        let flags = u16_at(sector, 40).ok()?;
        Some(Self {
            variant,
            sector_size,
            sectors_per_cluster,
            reserved,
            fats,
            fat_sectors,
            root_entries,
            total_sectors,
            media,
            clusters,
            root_cluster: if wide { u32_at(sector, 44).ok()? } else { 0 },
            active: if wide && flags & 0x80 != 0 {
                (flags & 0xf) as u8
            } else {
                0
            },
            volume_id,
            label,
            oem: sector.get(3..11)?.try_into().ok()?,
        })
    }

    pub fn oem_name(&self) -> Option<String> {
        let name = lossy(&self.oem);
        let name = name.trim_end();
        (!name.is_empty()).then(|| name.to_owned())
    }

    pub fn size(&self) -> u64 {
        u64::from(self.total_sectors) * u64::from(self.sector_size)
    }

    pub fn cluster_size(&self) -> u32 {
        u32::from(self.sectors_per_cluster) * u32::from(self.sector_size)
    }

    fn fat_bytes(&self) -> u64 {
        u64::from(self.fat_sectors) * u64::from(self.sector_size)
    }

    /// Offset of the current allocation table.
    pub fn fat_start(&self) -> usize {
        let table = u64::from(self.active.min(self.fats - 1));
        let start = u64::from(self.reserved) * u64::from(self.sector_size);
        usize::try_from(start + table * self.fat_bytes()).unwrap_or(usize::MAX)
    }

    /// Offset of the root directory of FAT12 and FAT16.
    pub fn root_start(&self) -> u64 {
        u64::from(self.reserved) * u64::from(self.sector_size)
            + u64::from(self.fats) * self.fat_bytes()
    }

    /// Offset of the first cluster, which is number 2.
    pub fn data_start(&self) -> u64 {
        let root =
            (u64::from(self.root_entries) * 32).next_multiple_of(u64::from(self.sector_size));
        self.root_start() + root
    }
}

/// The size of an exFAT volume, if `data` starts with its boot sector
/// (Microsoft, "exFAT file system specification", section 3.1).
pub(super) fn exfat_size(data: &[u8]) -> Option<u64> {
    let sector = data.get(..512)?;
    let marked = sector.starts_with(&[0xeb, 0x76, 0x90])
        && sector.get(3..11)? == b"EXFAT   "
        && sector.get(11..64)?.iter().all(|byte| *byte == 0)
        && sector.get(510..)? == [0x55, 0xaa];
    let shift = *sector.get(108)?;
    if !marked || !(9..=12).contains(&shift) {
        return None;
    }
    u64_at(sector, 72).ok()?.checked_mul(1 << shift)
}
