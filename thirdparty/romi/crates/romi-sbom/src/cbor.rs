//! A reader for CBOR (RFC 8949) that is bounded in depth and in the number of
//! items, and never allocates from a length in the input.

use romi_core::{Code, Error, Reader, Result};

/// Deepest nesting that is read.
const MAX_DEPTH: u32 = 32;
/// Most items in one value. A tag with a thousand files has some ten thousand.
const MAX_ITEMS: usize = 1 << 18;

/// One data item.
#[derive(Debug, Clone, PartialEq)]
pub(crate) enum Item {
    Unsigned(u64),
    /// The negative number `-1 - n`.
    Negative(u64),
    Bytes(Vec<u8>),
    Text(String),
    Array(Vec<Item>),
    Map(Vec<(Item, Item)>),
    Tag(u64, Box<Item>),
    Bool(bool),
    Null,
    Float(f64),
    Simple(u8),
}

impl Item {
    /// The value of an integer that fits.
    pub fn integer(&self) -> Option<i64> {
        match self {
            Item::Unsigned(value) => i64::try_from(*value).ok(),
            Item::Negative(value) => i64::try_from(*value).ok().map(|value| -1 - value),
            _ => None,
        }
    }

    pub fn get(&self, key: u64) -> Option<&Item> {
        let Item::Map(entries) = self else {
            return None;
        };
        entries
            .iter()
            .find(|(k, _)| *k == Item::Unsigned(key))
            .map(|(_, value)| value)
    }
}

fn malformed(message: &'static str) -> Error {
    Error::new(Code::SbomMalformed, message)
}

/// Reads the item at the start of `data`, and returns it with its length.
pub(crate) fn read(data: &[u8]) -> Result<(Item, usize)> {
    let mut decoder = Decoder {
        reader: Reader::new(data),
        items: 0,
    };
    let item = decoder.item(0)?;
    Ok((item, decoder.reader.pos()))
}

struct Decoder<'a> {
    reader: Reader<'a>,
    items: usize,
}

/// The argument of a head, or `None` for an indefinite length.
type Argument = Option<u64>;

impl Decoder<'_> {
    fn byte(&mut self) -> Result<u8> {
        self.reader
            .u8()
            .map_err(|_| malformed("the data ends inside an item"))
    }

    fn take(&mut self, count: u64) -> Result<&[u8]> {
        self.reader
            .take(count)
            .map_err(|_| malformed("a length extends past the end of the data"))
    }

    fn head(&mut self) -> Result<(u8, u8, Argument)> {
        let first = self.byte()?;
        let (major, info) = (first >> 5, first & 0x1f);
        let argument = match info {
            0..=23 => Some(u64::from(info)),
            24..=27 => {
                let mut value = 0;
                for _ in 0..1_u32 << (info - 24) {
                    value = value << 8 | u64::from(self.byte()?);
                }
                Some(value)
            }
            31 if (2..=5).contains(&major) || major == 7 => None,
            _ => return Err(malformed("an item has a reserved length")),
        };
        Ok((major, info, argument))
    }

    /// True, and moves past it, when a break code is next.
    fn end(&mut self) -> Result<bool> {
        let mut ahead = self.reader.clone();
        let next = ahead
            .u8()
            .map_err(|_| malformed("the data ends inside an item"))?;
        if next == 0xff {
            self.reader = ahead;
        }
        Ok(next == 0xff)
    }

    fn item(&mut self, depth: u32) -> Result<Item> {
        if depth > MAX_DEPTH {
            return Err(Error::new(
                Code::DepthLimit,
                "the items are nested too deeply",
            ));
        }
        self.items += 1;
        if self.items > MAX_ITEMS {
            return Err(Error::new(
                Code::ItemLimit,
                "the value holds too many items",
            ));
        }
        let (major, info, argument) = self.head()?;
        Ok(match (major, argument) {
            (0, Some(value)) => Item::Unsigned(value),
            (1, Some(value)) => Item::Negative(value),
            (2, length) => Item::Bytes(self.string(2, length)?),
            (3, length) => {
                let bytes = self.string(3, length)?;
                let text = String::from_utf8(bytes);
                Item::Text(text.map_err(|_| malformed("a text string is not UTF-8"))?)
            }
            (4, length) => {
                let mut items = Vec::new();
                while self.more(length, items.len())? {
                    items.push(self.item(depth + 1)?);
                }
                Item::Array(items)
            }
            (5, length) => {
                let mut entries = Vec::new();
                while self.more(length, entries.len())? {
                    let key = self.item(depth + 1)?;
                    entries.push((key, self.item(depth + 1)?));
                }
                Item::Map(entries)
            }
            (6, Some(tag)) => Item::Tag(tag, Box::new(self.item(depth + 1)?)),
            (7, Some(value)) => match info {
                20 => Item::Bool(false),
                21 => Item::Bool(true),
                22 | 23 => Item::Null,
                25 => Item::Float(half(value)),
                26 => Item::Float(f64::from(f32::from_bits(
                    u32::try_from(value).unwrap_or_default(),
                ))),
                27 => Item::Float(f64::from_bits(value)),
                _ => Item::Simple(u8::try_from(value).unwrap_or_default()),
            },
            _ => return Err(malformed("an item has no value")),
        })
    }

    /// Whether another element follows in an array or map that has `have`.
    fn more(&mut self, length: Argument, have: usize) -> Result<bool> {
        match length {
            Some(length) => Ok((have as u64) < length),
            None => Ok(!self.end()?),
        }
    }

    /// The content of a byte or text string, which may come in chunks.
    fn string(&mut self, major: u8, length: Argument) -> Result<Vec<u8>> {
        if let Some(length) = length {
            return Ok(self.take(length)?.to_vec());
        }
        let mut out = Vec::new();
        while !self.end()? {
            let (kind, _, length) = self.head()?;
            let Some(length) = length.filter(|_| kind == major) else {
                return Err(malformed("a chunk of a string has the wrong type"));
            };
            out.extend_from_slice(self.take(length)?);
        }
        Ok(out)
    }
}

/// A half precision number (RFC 8949 appendix D).
fn half(bits: u64) -> f64 {
    let exponent = (bits >> 10) & 0x1f;
    let mantissa = (bits & 0x3ff) as f64;
    let value = match exponent {
        0 => mantissa * 2_f64.powi(-24),
        31 if mantissa == 0.0 => f64::INFINITY,
        31 => f64::NAN,
        _ => (mantissa + 1024.0) * 2_f64.powi(i32::try_from(exponent).unwrap_or_default() - 25),
    };
    if bits & 0x8000 != 0 { -value } else { value }
}
