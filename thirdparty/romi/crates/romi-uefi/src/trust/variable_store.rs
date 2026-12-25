//! The variable store of EDK II (`MdeModulePkg/Include/Guid/VariableFormat.h`)
//! and the variables in it.

use crate::trust::guid::Guid;
use crate::trust::{ftw, time, variables};
use romi_core::{Child, Confidence, Cx, Error, Kind, Match, Reader, Result, utf16le};

/// `gEfiAuthenticatedVariableGuid`.
pub(crate) const AUTHENTICATED: Guid = Guid::new(
    0xaaf32c78,
    0x947b,
    0x439a,
    [0xa1, 0x80, 0x2e, 0x14, 0x4e, 0xc3, 0x77, 0x92],
);
/// `gEfiVariableGuid`.
pub(crate) const PLAIN: Guid = Guid::new(
    0xddcf3616,
    0x3275,
    0x4164,
    [0x98, 0xb6, 0xfe, 0x85, 0x70, 0x7f, 0xfe, 0x7d],
);

/// `sizeof (VARIABLE_STORE_HEADER)`.
const STORE_HEADER: usize = 28;
/// `sizeof (VARIABLE_HEADER)` and `sizeof (AUTHENTICATED_VARIABLE_HEADER)`.
const PLAIN_HEADER: usize = 32;
const AUTHENTICATED_HEADER: usize = 60;
/// `VARIABLE_DATA`, the start of every variable.
const START: u16 = 0x55aa;
/// `VARIABLE_STORE_FORMATTED` and `VARIABLE_STORE_HEALTHY`.
const FORMATTED: u8 = 0x5a;
const HEALTHY: u8 = 0xfe;

struct Header {
    signature: Guid,
    size: u32,
    format: u8,
    state: u8,
    reserved: bool,
}

fn header(data: &[u8]) -> Result<Header> {
    let mut reader = Reader::new(data);
    let signature = Guid(reader.array()?);
    let size = reader.u32_le()?;
    let format = reader.u8()?;
    let state = reader.u8()?;
    let reserved = reader.u16_le()? != 0 || reader.u32_le()? != 0;
    Ok(Header {
        signature,
        size,
        format,
        state,
        reserved,
    })
}

pub(crate) fn is_store(data: &[u8]) -> bool {
    data.get(..16)
        .is_some_and(|signature| signature == AUTHENTICATED.0 || signature == PLAIN.0)
}

pub(crate) fn probe(data: &[u8]) -> Option<Match> {
    let header = header(data).ok().filter(|_| is_store(data))?;
    let plausible = header.format == FORMATTED
        && header.state == HEALTHY
        && !header.reserved
        && header.size >= STORE_HEADER as u32;
    // The store is followed by other parts of the same volume, so it takes all
    // the data.
    plausible.then(|| Match::new(Confidence::High, None))
}

pub(crate) fn parse(cx: &mut Cx<'_>) -> Result<()> {
    let data = cx.data().clone();
    let header = header(&data)?;
    let authenticated = header.signature == AUTHENTICATED;
    cx.attr(
        "storeType",
        if authenticated {
            "edk2-authenticated"
        } else {
            "edk2"
        },
    );
    cx.attr("storeSize", header.size);
    cx.attr("storeFormat", format!("0x{:02x}", header.format));
    cx.attr("storeState", format!("0x{:02x}", header.state));
    if header.format != FORMATTED || header.state != HEALTHY {
        cx.diag(Error::malformed(
            "the store is not marked as formatted and healthy",
        ));
    }
    let size = usize::try_from(header.size).unwrap_or(usize::MAX);
    if size < STORE_HEADER {
        return Err(Error::malformed("the store is smaller than its header"));
    }
    if size > data.len() {
        cx.diag(Error::truncated(
            "the store extends past the end of the data",
        ));
    }
    let end = size.min(data.len());
    let count = walk(cx, &data, end, authenticated)?;
    cx.attr("variableCount", count);
    ftw::describe(cx, end)
}

/// Opens one child for each variable up to `end`, and returns their number.
fn walk(cx: &mut Cx<'_>, data: &[u8], end: usize, authenticated: bool) -> Result<u64> {
    let header_size = if authenticated {
        AUTHENTICATED_HEADER
    } else {
        PLAIN_HEADER
    };
    let store = data.get(..end).unwrap_or(data);
    let mut offset = STORE_HEADER;
    let mut count = 0;
    loop {
        cx.tick()?;
        let start = store.get(offset..).unwrap_or_default();
        if Reader::new(start).u16_le().ok() != Some(START) {
            break;
        }
        let variable = match Variable::read(start, header_size) {
            Ok(variable) => variable,
            Err(error) => {
                cx.diag(error);
                return Ok(count);
            }
        };
        let child = Child::new(Kind::Variable, "uefi-variable").name(variable.name.clone());
        cx.child(child, offset as u64, variable.size as u64, |cx| {
            variable.describe(cx)
        })?;
        count += 1;
        let next = offset.saturating_add(variable.size);
        offset = next.checked_next_multiple_of(4).unwrap_or(usize::MAX);
    }
    let rest = store.get(offset..).unwrap_or_default();
    if rest.iter().any(|byte| *byte != 0xff) {
        cx.diag(Error::malformed(
            "the space after the last variable is not erased",
        ));
        cx.gap(offset..end)?;
    }
    Ok(count)
}

struct Variable {
    name: String,
    state: u8,
    attributes: u32,
    vendor: Guid,
    header_size: usize,
    name_size: usize,
    data_size: usize,
    /// Header, name and data.
    size: usize,
    authentication: Option<Authentication>,
}

struct Authentication {
    monotonic_count: u64,
    time: Option<String>,
    public_key_index: u32,
}

impl Variable {
    fn read(data: &[u8], header_size: usize) -> Result<Self> {
        let mut reader = Reader::new(data);
        reader.skip(2_u32)?;
        let state = reader.u8()?;
        reader.skip(1_u32)?;
        let attributes = reader.u32_le()?;
        let authentication = if header_size == AUTHENTICATED_HEADER {
            let monotonic_count = reader.u64_le()?;
            let time = time::efi(&reader.array()?)?;
            let public_key_index = reader.u32_le()?;
            Some(Authentication {
                monotonic_count,
                time,
                public_key_index,
            })
        } else {
            None
        };
        let name_size = usize::try_from(reader.u32_le()?).unwrap_or(usize::MAX);
        let data_size = usize::try_from(reader.u32_le()?).unwrap_or(usize::MAX);
        let vendor = Guid(reader.array()?);
        let size = header_size
            .checked_add(name_size)
            .and_then(|size| size.checked_add(data_size))
            .filter(|size| *size <= data.len())
            .ok_or_else(|| Error::truncated("a variable extends past the end of the store"))?;
        let name = reader.take(name_size)?;
        Ok(Self {
            name: utf16le(name),
            state,
            attributes,
            vendor,
            header_size,
            name_size,
            data_size,
            size,
            authentication,
        })
    }

    fn describe(&self, cx: &mut Cx<'_>) -> Result<()> {
        cx.attr("vendorGuid", self.vendor.text());
        let state = state_name(self.state);
        cx.attr("state", state);
        cx.attr("stateValue", format!("0x{:02x}", self.state));
        cx.attr("attributes", format!("0x{:x}", self.attributes));
        cx.attr("attributeNames", attribute_names(self.attributes));
        if let Some(authentication) = &self.authentication {
            cx.attr("monotonicCount", authentication.monotonic_count);
            cx.attr_opt("timestamp", authentication.time.clone());
            cx.attr("publicKeyIndex", authentication.public_key_index);
        }
        if !self.name_size.is_multiple_of(2) {
            cx.diag(Error::malformed("the name is not made of UTF-16 units"));
        }
        let offset = self.header_size.saturating_add(self.name_size);
        let database = variables::is_signature_database(&self.name, self.vendor);
        variables::describe_data(cx, offset, self.data_size, database, state == "deleted")
    }
}

/// What the cleared bits of the state byte mean (`VariableFormat.h`). Flash
/// writes can only clear bits, so each step of a variable clears one more.
fn state_name(state: u8) -> &'static str {
    let added = state & 0x40 == 0;
    let deleted = state & 0x02 == 0;
    let in_transition = state & 0x01 == 0;
    match (added, deleted, in_transition) {
        _ if deleted => "deleted",
        (true, _, true) => "inDeletedTransition",
        (true, _, false) => "added",
        _ if state & 0x80 == 0 => "headerValidOnly",
        _ => "unwritten",
    }
}

/// The names of the bits of `Attributes` (UEFI specification section 8.2).
fn attribute_names(attributes: u32) -> Vec<&'static str> {
    const NAMES: [&str; 8] = [
        "nonVolatile",
        "bootServiceAccess",
        "runtimeAccess",
        "hardwareErrorRecord",
        "authenticatedWriteAccess",
        "timeBasedAuthenticatedWriteAccess",
        "appendWrite",
        "enhancedAuthenticatedAccess",
    ];
    NAMES
        .iter()
        .enumerate()
        .filter(|(bit, _)| attributes & (1 << bit) != 0)
        .map(|(_, name)| *name)
        .collect()
}
