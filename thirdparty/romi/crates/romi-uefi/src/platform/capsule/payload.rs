//! One FMP payload item: the image header, the optional authentication and
//! dependency headers, the `MSS1` payload header of EDK II's `FmpDevicePkg`,
//! the image and the vendor code.

use super::dependency;
use crate::trust;
use romi_core::*;

/// Bits of `ImageCapsuleSupport`.
const SUPPORT_AUTHENTICATION: u64 = 1;
const SUPPORT_DEPENDENCY: u64 = 2;
/// `wRevision` and `wCertificateType` of an authenticated image header.
const CERTIFICATE_REVISION: u16 = 0x0200;
const CERTIFICATE_TYPE_EFI_GUID: u16 = 0x0ef1;
/// `dwLength`, `wRevision`, `wCertificateType` and `CertType` before the data.
const CERTIFICATE_HEADER: u32 = 24;
const PKCS7_GUID: &str = "4AAFD29D-68DF-49EE-8AA9-347D375665A7";
const PAYLOAD_SIGNATURE: &[u8; 4] = b"MSS1";
const PAYLOAD_HEADER_SIZE: u32 = 16;

pub(super) fn parse(cx: &mut Cx<'_>) -> Result<()> {
    let data = cx.data().clone();
    let mut reader = Reader::new(&data);
    let version = reader.u32_le()?;
    cx.attr("headerVersion", version);
    if !(1..=3).contains(&version) {
        return Err(Error::new(
            Code::FormatUnsupported,
            format!("FMP image header version {version} is not supported"),
        ));
    }
    let image_type = Guid(reader.array()?).to_string();
    let index = reader.u8()?;
    reader.skip(3)?;
    let image_size = reader.u32_le()?;
    let vendor_size = reader.u32_le()?;
    cx.attr("imageTypeId", image_type.clone());
    cx.attr("imageIndex", index);
    cx.attr("imageSize", image_size);
    cx.attr("vendorCodeSize", vendor_size);
    if version >= 2 {
        let instance = reader.u64_le()?;
        cx.attr("hardwareInstance", format!("0x{instance:x}"));
    }
    let support = if version >= 3 {
        let support = reader.u64_le()?;
        cx.attr("imageCapsuleSupport", format!("0x{support:x}"));
        Some(support)
    } else {
        None
    };

    let start = reader.pos();
    let size = usize::try_from(image_size).unwrap_or(usize::MAX);
    if size > reader.remaining() {
        cx.diag(Error::truncated(
            "the image is longer than the payload item",
        ));
    }
    let size = size.min(reader.remaining());
    let image = slice(&data, start, size)?;
    let version = headers(cx, &image, support, &image_type);
    let skip = cx.keep(version)?.unwrap_or(0);
    let rest = image.len().saturating_sub(skip);
    if rest > 0 {
        let child = Child::new(Kind::Blob, "unknown").name("image");
        cx.child(child, (start + skip) as u64, rest as u64, |cx| {
            cx.descend(Mode::Search)
        })?;
    }

    let vendor_start = start + size;
    let vendor = usize::try_from(vendor_size).unwrap_or(usize::MAX);
    if vendor > data.len() - vendor_start {
        cx.diag(Error::truncated("the vendor code extends past the capsule"));
    }
    let vendor = vendor.min(data.len() - vendor_start);
    if vendor > 0 {
        let child = Child::new(Kind::Blob, "unknown").name("vendorCode");
        cx.child(child, vendor_start as u64, vendor as u64, |_| Ok(()))?;
    }
    let end = vendor_start + vendor;
    if end < data.len() {
        cx.gap(end..data.len())?;
    }
    Ok(())
}

/// Reads what stands in front of the image and returns its length.
fn headers(cx: &mut Cx<'_>, image: &[u8], support: Option<u64>, image_type: &str) -> Result<usize> {
    let mut reader = Reader::new(image);
    let authenticated = match support {
        Some(support) => support & SUPPORT_AUTHENTICATION != 0,
        None => looks_authenticated(image),
    };
    if authenticated {
        authentication(cx, &mut reader)?;
    }
    if support.is_some_and(|support| support & SUPPORT_DEPENDENCY != 0) {
        let operations = dependency::read(&mut reader)?;
        cx.attr("dependency", operations);
    }
    let start = reader.pos();
    if reader.clone().take(4).ok() != Some(PAYLOAD_SIGNATURE.as_slice()) {
        return Ok(start);
    }
    reader.skip(4)?;
    let size = reader.u32_le()?;
    let firmware = reader.u32_le()?;
    let lowest = reader.u32_le()?;
    if size < PAYLOAD_HEADER_SIZE {
        return Err(Error::malformed("the payload header is too small"));
    }
    reader.seek(start)?;
    reader.skip(size)?;
    cx.attr("firmwareVersion", format!("0x{firmware:08x}"));
    cx.attr("lowestSupportedVersion", format!("0x{lowest:08x}"));
    let mut identity = Identity::new(Subject::Firmware, image_type, 0.9);
    identity.version = Some(format!("0x{firmware:08x}"));
    identity.evidence.push(Evidence {
        source: "fmp-payload-header",
        technique: "binary-analysis",
        confidence: 0.9,
        value: format!("MSS1 firmware version 0x{firmware:08x}"),
        offset: Some(start as u64),
    });
    cx.identity(identity);
    Ok(reader.pos())
}

fn looks_authenticated(image: &[u8]) -> bool {
    let Ok(mut reader) = Reader::at(image, 12) else {
        return false;
    };
    reader.u16_le().ok() == Some(CERTIFICATE_REVISION)
        && reader.u16_le().ok() == Some(CERTIFICATE_TYPE_EFI_GUID)
}

/// `EFI_FIRMWARE_IMAGE_AUTHENTICATION`.
fn authentication(cx: &mut Cx<'_>, reader: &mut Reader<'_>) -> Result<()> {
    let count = reader.u64_le()?;
    let length = reader.u32_le()?;
    let revision = reader.u16_le()?;
    let kind = reader.u16_le()?;
    let kind_guid = Guid(reader.array()?).to_string();
    cx.attr("monotonicCount", count.to_string());
    cx.attr("certificateRevision", format!("0x{revision:04x}"));
    cx.attr("certificateType", format!("0x{kind:04x}"));
    cx.attr("certificateTypeGuid", kind_guid.clone());
    let data_length = length
        .checked_sub(CERTIFICATE_HEADER)
        .ok_or_else(|| Error::malformed("the certificate is shorter than its header"))?;
    let certificate = reader.take(data_length)?;
    if kind_guid == PKCS7_GUID {
        match trust::signed_data(certificate) {
            Ok(signature) => cx.attr("signature", signature),
            Err(error) => cx.diag(error),
        }
    } else {
        cx.diag(Error::new(
            Code::SignatureMalformed,
            "the certificate type is not PKCS#7",
        ));
    }
    Ok(())
}
