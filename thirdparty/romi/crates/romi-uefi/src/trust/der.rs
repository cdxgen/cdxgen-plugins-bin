//! A reader for the DER encoding of ASN.1 (ITU-T X.690), as far as
//! certificates and signatures need it. Only definite lengths are accepted,
//! because DER has no other.

use romi_core::{Code, Error, Reader, Result};

pub(crate) const BOOLEAN: u8 = 0x01;
pub(crate) const INTEGER: u8 = 0x02;
pub(crate) const BIT_STRING: u8 = 0x03;
pub(crate) const OCTET_STRING: u8 = 0x04;
pub(crate) const OID: u8 = 0x06;
pub(crate) const UTC_TIME: u8 = 0x17;
pub(crate) const GENERALIZED_TIME: u8 = 0x18;
pub(crate) const SEQUENCE: u8 = 0x30;
pub(crate) const SET: u8 = 0x31;

/// The tag of a constructed, context specific field such as `[0]`.
pub(crate) const fn context(number: u8) -> u8 {
    0xa0 | number
}

pub(crate) fn malformed(message: &'static str) -> Error {
    Error::new(Code::SignatureMalformed, message)
}

/// One encoded value.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Value<'a> {
    pub tag: u8,
    pub content: &'a [u8],
    /// The value with its tag and length.
    pub encoded: &'a [u8],
}

impl<'a> Value<'a> {
    /// The values inside a constructed value.
    pub fn fields(&self) -> Der<'a> {
        Der::new(self.content)
    }

    /// The dotted form of an object identifier.
    pub fn oid(&self) -> Result<String> {
        if self.tag != OID {
            return Err(malformed("an object identifier was expected"));
        }
        crate::trust::oid::dotted(self.content)
    }
}

/// A sequence of values that are read in order.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Der<'a> {
    rest: &'a [u8],
}

impl<'a> Der<'a> {
    pub fn new(data: &'a [u8]) -> Self {
        Self { rest: data }
    }

    pub fn is_empty(&self) -> bool {
        self.rest.is_empty()
    }

    /// The tag of the next value.
    pub fn peek(&self) -> Option<u8> {
        self.rest.first().copied()
    }

    /// The next value, whatever it is.
    pub fn any(&mut self) -> Result<Value<'a>> {
        let mut reader = Reader::new(self.rest);
        let tag = reader.u8().map_err(|_| malformed("a value is missing"))?;
        if tag & 0x1f == 0x1f {
            return Err(malformed("a tag has more than one byte"));
        }
        let first = reader.u8().map_err(|_| malformed("a length is missing"))?;
        let length = match first {
            0..=0x7f => usize::from(first),
            0x81..=0x84 => {
                let mut length = 0_usize;
                for _ in 0..(first & 0x7f) {
                    let byte = reader
                        .u8()
                        .map_err(|_| malformed("a length is cut short"))?;
                    length = length
                        .checked_mul(256)
                        .and_then(|length| length.checked_add(usize::from(byte)))
                        .ok_or_else(|| malformed("a length is too large"))?;
                }
                length
            }
            _ => return Err(malformed("a length is indefinite or too long")),
        };
        let header = reader.pos();
        let content = reader
            .take(length)
            .map_err(|_| malformed("a value extends past the end of its parent"))?;
        let (encoded, rest) = self
            .rest
            .split_at_checked(header + length)
            .ok_or_else(|| malformed("a value extends past the end of its parent"))?;
        self.rest = rest;
        Ok(Value {
            tag,
            content,
            encoded,
        })
    }

    /// The next value, which must have this tag.
    pub fn expect(&mut self, tag: u8) -> Result<Value<'a>> {
        let value = self.any()?;
        if value.tag != tag {
            return Err(malformed("a value has an unexpected tag"));
        }
        Ok(value)
    }

    /// The next value if it has this tag.
    pub fn optional(&mut self, tag: u8) -> Result<Option<Value<'a>>> {
        if self.peek() == Some(tag) {
            self.any().map(Some)
        } else {
            Ok(None)
        }
    }
}

/// The content of an integer without the zero byte that keeps it positive.
pub(crate) fn magnitude(content: &[u8]) -> &[u8] {
    match content {
        [0, rest @ ..] if !rest.is_empty() => rest,
        _ => content,
    }
}
