//! The FMP dependency expression of the UEFI specification (section 23.1.2),
//! a postfix list of operations that ends with `END`.

use super::super::util::guid;
use romi_core::*;

/// Most operations listed.
const MAX_OPERATIONS: usize = 64;

/// Reads an expression and returns its operations as text.
pub(super) fn read(reader: &mut Reader<'_>) -> Result<Vec<String>> {
    let mut operations = Vec::new();
    loop {
        if operations.len() == MAX_OPERATIONS {
            return Err(Error::malformed("the dependency expression is too long"));
        }
        let operation = match reader.u8()? {
            0x00 => format!("PUSH_GUID {}", guid(&reader.array()?)),
            0x01 => format!("PUSH_VERSION 0x{:08x}", reader.u32_le()?),
            0x02 => format!("VERSION_STR {}", text(reader)?),
            0x03 => "AND".to_owned(),
            0x04 => "OR".to_owned(),
            0x05 => "NOT".to_owned(),
            0x06 => "TRUE".to_owned(),
            0x07 => "FALSE".to_owned(),
            0x08 => "EQ".to_owned(),
            0x09 => "GT".to_owned(),
            0x0a => "GTE".to_owned(),
            0x0b => "LT".to_owned(),
            0x0c => "LTE".to_owned(),
            0x0d => return Ok(operations),
            0x0e => format!("DECLARE_LENGTH {}", reader.u32_le()?),
            other => {
                return Err(Error::malformed(format!(
                    "unknown dependency operation 0x{other:02x}"
                )));
            }
        };
        operations.push(operation);
    }
}

fn text(reader: &mut Reader<'_>) -> Result<String> {
    let mut bytes = Vec::new();
    while bytes.len() < 128 {
        match reader.u8()? {
            0 => return Ok(String::from_utf8_lossy(&bytes).into_owned()),
            byte => bytes.push(byte),
        }
    }
    Err(Error::malformed("a version string is not terminated"))
}
