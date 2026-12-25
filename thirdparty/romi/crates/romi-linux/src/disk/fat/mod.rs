//! The FAT12, FAT16 and FAT32 filesystems of Microsoft's "FAT32 File System
//! Specification" (fatgen103), with long names. exFAT is recognized only.

mod boot;
mod chain;
mod dir;
mod walk;

use boot::BootSector;
use romi_core::{Code, Confidence, Cx, Error, Format, Kind, Magic, Match, Origin, Parser, Result};

const MAGICS: &[Magic] = &[Magic {
    bytes: &[0x55, 0xaa],
    offset: 510,
    align: 512,
}];

/// Whether `data` starts with a FAT or exFAT boot sector, which ends with the
/// same signature as a master boot record.
pub(super) fn is_boot_sector(data: &[u8]) -> bool {
    BootSector::read(data).is_some() || boot::exfat_size(data).is_some()
}

pub(super) struct Fat;

impl Parser for Fat {
    fn format(&self) -> Format {
        Format {
            id: "fat",
            kind: Kind::Filesystem,
            version: 1,
            description: "FAT12, FAT16 and FAT32 filesystem (Microsoft fatgen103)",
        }
    }

    fn magics(&self) -> &'static [Magic] {
        MAGICS
    }

    fn probe(&self, data: &[u8], _: Origin<'_>) -> Option<Match> {
        if let Some(size) = boot::exfat_size(data) {
            return Some(Match::new(Confidence::Medium, Some(size)));
        }
        let boot = BootSector::read(data)?;
        // The first entry of the table repeats the media descriptor.
        let repeated = data.get(boot.fat_start()).copied() == Some(boot.media);
        let confidence = if repeated {
            Confidence::High
        } else {
            Confidence::Medium
        };
        Some(Match::new(confidence, Some(boot.size())))
    }

    fn parse(&self, cx: &mut Cx<'_>) -> Result<()> {
        let data = cx.data().clone();
        if boot::exfat_size(&data).is_some() {
            cx.attr("variant", "exfat");
            return Err(Error::new(
                Code::FilesystemUnsupported,
                "exFAT files are not listed",
            ));
        }
        let Some(boot) = BootSector::read(&data) else {
            return Err(Error::malformed("there is no FAT boot sector"));
        };
        cx.attr("variant", boot.variant.name());
        cx.attr("sectorSize", boot.sector_size);
        cx.attr("clusterSize", boot.cluster_size());
        cx.attr("clusters", boot.clusters);
        cx.attr_opt("volumeId", boot.volume_id.map(|id| format!("0x{id:08x}")));
        cx.attr_opt("oemName", boot.oem_name());
        if boot.size() > data.len() as u64 {
            cx.diag(Error::truncated(
                "the filesystem is larger than the data that holds it",
            ));
        }
        walk::list(cx, &data, &boot)
    }
}

#[cfg(test)]
mod tests;
