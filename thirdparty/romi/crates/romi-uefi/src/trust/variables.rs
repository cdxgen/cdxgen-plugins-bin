//! UEFI variable stores, as the firmware image holds them: the authenticated
//! and plain stores of EDK II (`VariableFormat.h`), its fault tolerant write
//! area, and AMI's NVAR store.
//!
//! The content of a variable is not copied into the report, only its size and
//! SHA-256. Signature databases are the exception: their certificates and
//! hashes are described, because they are public and decide what may boot.

use crate::trust::guid::{Guid, hex};
use crate::trust::{nvar, signature_list, variable_store};
use romi_core::{Code, Cx, Error, Format, Kind, Magic, Match, Origin, Parser, Result};
use sha2::{Digest, Sha256};

/// `gEfiGlobalVariableGuid`.
const GLOBAL: Guid = Guid::new(
    0x8be4df61,
    0x93ca,
    0x11d2,
    [0xaa, 0x0d, 0x00, 0xe0, 0x98, 0x03, 0x2b, 0x8c],
);
/// `gEfiImageSecurityDatabaseGuid`.
const IMAGE_SECURITY: Guid = Guid::new(
    0xd719b2cb,
    0x3d3a,
    0x4596,
    [0xa3, 0xbc, 0xda, 0xd0, 0x0e, 0x67, 0x65, 0x6f],
);

const MAGICS: &[Magic] = &[
    Magic {
        bytes: &variable_store::AUTHENTICATED.0,
        offset: 0,
        align: 4,
    },
    Magic {
        bytes: &variable_store::PLAIN.0,
        offset: 0,
        align: 4,
    },
    Magic {
        bytes: nvar::SIGNATURE,
        offset: 0,
        align: 0,
    },
];

/// The variable store of a firmware image: the content of a firmware volume
/// after its header, or a store on its own.
pub(crate) struct Variables;

impl Parser for Variables {
    fn format(&self) -> Format {
        Format {
            id: "uefi-variables",
            kind: Kind::Region,
            version: 1,
            description: "UEFI variable store (EDK II VariableFormat.h) or AMI NVAR store",
        }
    }

    fn magics(&self) -> &'static [Magic] {
        MAGICS
    }

    fn probe(&self, data: &[u8], _: Origin<'_>) -> Option<Match> {
        variable_store::probe(data).or_else(|| nvar::probe(data))
    }

    fn parse(&self, cx: &mut Cx<'_>) -> Result<()> {
        let data = cx.data().clone();
        if variable_store::is_store(&data) {
            variable_store::parse(cx)
        } else if data.starts_with(nvar::SIGNATURE) {
            nvar::parse(cx)
        } else {
            let start = data.get(..16).unwrap_or(&data);
            cx.attr("signature", hex(start));
            Err(Error::new(
                Code::FormatUnsupported,
                "no variable store of a known format starts the data",
            ))
        }
    }
}

/// Whether the variable holds signature lists (UEFI specification section
/// 32.4.1 and the defaults of section 3.3).
pub(crate) fn is_signature_database(name: &str, vendor: Guid) -> bool {
    let base = name.strip_suffix("Default").unwrap_or(name);
    match base {
        "PK" | "KEK" => vendor == GLOBAL,
        "db" | "dbx" | "dbt" | "dbr" => {
            // The defaults are global variables.
            vendor == IMAGE_SECURITY || (vendor == GLOBAL && name != base)
        }
        _ => false,
    }
}

/// The facts that all stores report about a variable's content, which is the
/// `size` bytes at `offset` of the variable's node.
pub(crate) fn describe_data(
    cx: &mut Cx<'_>,
    offset: usize,
    size: usize,
    database: bool,
    superseded: bool,
) -> Result<()> {
    let data = cx.data().clone();
    let content = data
        .get(offset..)
        .and_then(|rest| rest.get(..size))
        .ok_or_else(|| Error::truncated("the data of a variable is cut short"))?;
    cx.attr("dataSize", content.len());
    cx.attr("dataSha256", hex(&Sha256::digest(content)));
    if database {
        signature_list::describe(cx, offset, size, superseded)?;
    }
    Ok(())
}
