//! Small helpers that several boot formats use.

use romi_core::{Cx, Evidence, Identity, Subject};

/// The first place at or after `from` where `needle` starts.
pub(super) fn find(data: &[u8], needle: &[u8], from: usize) -> Option<usize> {
    let first = *needle.first()?;
    let mut at = from;
    loop {
        let rest = data.get(at..)?;
        let found = at + rest.iter().position(|byte| *byte == first)?;
        if data.get(found..)?.starts_with(needle) {
            return Some(found);
        }
        at = found + 1;
    }
}

/// CRC-32 as used by zlib.
pub(super) fn crc32(data: &[u8]) -> u32 {
    let mut crc = flate2::Crc::new();
    crc.update(data);
    crc.sum()
}

pub(super) fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// True for a path inside a filesystem whose file may be part of the boot
/// process. Filesystems hold thousands of compressed manual pages, fonts and
/// kernel modules, which are not worth opening.
pub(super) fn is_boot_material(path: &str) -> bool {
    let path = path.trim_start_matches('/');
    let under_boot = path.starts_with("boot/") || path.contains("/boot/");
    let firmware = path.starts_with("lib/firmware/") || path.contains("/lib/firmware/");
    let name = path.rsplit('/').next().unwrap_or(path);
    let lower = name.to_ascii_lowercase();
    under_boot
        || firmware
        || ["initrd", "initramfs", "vmlinu", "ucode"]
            .iter()
            .any(|part| lower.contains(part))
        || ["Image", "uImage"].iter().any(|part| name.contains(part))
        || lower
            .split(|c: char| !c.is_ascii_alphanumeric())
            .any(|word| word == "fit" || word == "itb")
}

/// Records an identity whose evidence is a string in the node's data.
pub(super) fn string_identity(
    cx: &mut Cx<'_>,
    subject: Subject,
    name: &str,
    version: Option<String>,
    confidence: f64,
    value: &str,
    offset: usize,
) {
    let mut identity = Identity::new(subject, name, confidence);
    identity.version = version;
    identity.evidence.push(Evidence {
        source: "version-string",
        technique: "binary-analysis",
        confidence,
        value: value.chars().take(512).collect(),
        offset: Some(offset as u64),
    });
    cx.identity(identity);
}

/// The printable text from `at` up to a NUL, a line break or `limit` bytes.
pub(super) fn line_at(data: &[u8], at: usize, limit: usize) -> &[u8] {
    let rest = data.get(at..).unwrap_or_default();
    let end = rest
        .iter()
        .take(limit)
        .position(|byte| *byte < 0x20 && *byte != b'\t')
        .unwrap_or(rest.len().min(limit));
    rest.get(..end).unwrap_or_default()
}

/// True when the data looks like a disk, flash or filesystem image that holds
/// other images, so that a string in it does not describe the whole of it.
pub(super) fn holds_other_images(data: &[u8]) -> bool {
    let magic_at = |offset: usize, magic: &[u8]| {
        data.get(offset..)
            .is_some_and(|rest| rest.starts_with(magic))
    };
    // A partition table or FAT boot sector, ext, tar and cpio.
    if magic_at(510, &[0x55, 0xaa])
        || magic_at(1080, &[0x53, 0xef])
        || magic_at(257, b"ustar")
        || magic_at(0, b"07070")
        || starts_other_image(data)
    {
        return true;
    }
    // SquashFS, UBI or a uImage header on a 4 KiB boundary.
    (4096..data.len())
        .step_by(4096)
        .any(|offset| starts_other_image(data.get(offset..).unwrap_or_default()))
}

/// True at the start of a SquashFS, UBI or uImage image. The magic of uImage
/// also occurs inside programs, so its header checksum must hold.
pub(super) fn starts_other_image(data: &[u8]) -> bool {
    data.starts_with(b"hsqs") || data.starts_with(b"UBI#") || crate::boot::uimage::is_header(data)
}
