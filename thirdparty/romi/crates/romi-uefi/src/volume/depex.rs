//! Dependency expressions (PI volume 2 and 3, "Dependency Expressions").

use super::guid::Guid;
use romi_core::{Error, Reader, Result};

/// Most operations that are listed.
const MAX_OPERATIONS: usize = 256;
const END: u8 = 0x08;

/// The operations of an expression in the order they are stored.
pub fn decode(data: &[u8]) -> (Vec<String>, Option<Error>) {
    let mut operations = Vec::new();
    let error = read(data, &mut operations).err();
    (operations, error)
}

fn read(data: &[u8], operations: &mut Vec<String>) -> Result<()> {
    let mut reader = Reader::new(data);
    while !reader.is_empty() {
        if operations.len() == MAX_OPERATIONS {
            return Err(Error::malformed("the dependency expression is too long"));
        }
        let code = reader.u8()?;
        let name = match code {
            0x00 => "BEFORE",
            0x01 => "AFTER",
            0x02 => "PUSH",
            0x03 => "AND",
            0x04 => "OR",
            0x05 => "NOT",
            0x06 => "TRUE",
            0x07 => "FALSE",
            END => "END",
            0x09 => "SOR",
            _ => return Err(Error::malformed("an unknown dependency operation")),
        };
        operations.push(match code {
            0x00..=0x02 => format!("{name} {}", Guid::read(&mut reader)?),
            _ => name.to_owned(),
        });
        if code == END {
            return Ok(());
        }
    }
    Err(Error::malformed("the dependency expression has no end"))
}
