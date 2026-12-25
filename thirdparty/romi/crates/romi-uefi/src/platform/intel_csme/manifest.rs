//! The `$MN2` manifest header of ME, TXE and CSE partitions, whose layout is
//! that of UEFITool's `intel_me_manifest.h`.

use super::super::util::{ascii, bcd_date};
use romi_core::*;

const SIGNATURE: &[u8] = b"$MN2";
/// Where the signature sits in the header.
const SIGNATURE_AT: usize = 28;
const HEADER_SIZE: usize = 48;
const VENDOR_INTEL: u32 = 0x8086;

#[derive(Debug, Clone)]
pub(super) struct Manifest {
    pub header_version: u32,
    pub vendor: u32,
    pub date: Option<String>,
    pub version: String,
    pub security_version: u32,
}

/// The manifest at the start of `data`, if there is one.
pub(super) fn read(data: &[u8]) -> Option<Manifest> {
    if data.get(SIGNATURE_AT..SIGNATURE_AT + SIGNATURE.len()) != Some(SIGNATURE) {
        return None;
    }
    let mut reader = Reader::new(data.get(..HEADER_SIZE)?);
    reader.skip(8).ok()?;
    let header_version = reader.u32_le().ok()?;
    reader.skip(4).ok()?;
    let vendor = reader.u32_le().ok()?;
    let date = reader.u32_le().ok()?;
    reader.seek(36).ok()?;
    let [major, minor, hotfix, build] = [
        reader.u16_le().ok()?,
        reader.u16_le().ok()?,
        reader.u16_le().ok()?,
        reader.u16_le().ok()?,
    ];
    let security_version = reader.u32_le().ok()?;
    if vendor != VENDOR_INTEL {
        return None;
    }
    let [day, month, low, high] = date.to_le_bytes();
    Some(Manifest {
        header_version,
        vendor,
        date: bcd_date(u16::from_le_bytes([low, high]), month, day),
        version: format!("{major}.{minor}.{hotfix}.{build}"),
        security_version,
    })
}

/// A four or twelve byte name padded with NUL bytes.
pub(super) fn name(bytes: &[u8]) -> Option<String> {
    ascii(bytes)
        .filter(|name| !name.is_empty())
        .map(str::to_owned)
}
