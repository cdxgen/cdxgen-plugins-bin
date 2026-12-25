//! The CoSWID vocabulary (RFC 9393) as JSON with readable names. Indexes that
//! the RFC does not define stay numbers.

use crate::cbor::Item;
use crate::time;
use serde_json::{Map, Number, Value};

/// How the value of an index is written.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Form {
    Plain,
    /// One map or several, always written as an array.
    Maps,
    TagId,
    Hash,
    Date,
    Role,
    Rel,
    VersionScheme,
    Ownership,
    Use,
}

/// The name and form of an index (RFC 9393 sections 2.3 to 2.9).
fn index(key: u64) -> Option<(&'static str, Form)> {
    use Form::{Date, Hash, Maps, Ownership, Plain, Rel, Role, TagId, Use, VersionScheme};
    Some(match key {
        0 => ("tagId", TagId),
        1 => ("softwareName", Plain),
        2 => ("entity", Maps),
        3 => ("evidence", Plain),
        4 => ("link", Maps),
        5 => ("softwareMeta", Maps),
        6 => ("payload", Plain),
        7 => ("hash", Hash),
        8 => ("corpus", Plain),
        9 => ("patch", Plain),
        10 => ("media", Plain),
        11 => ("supplemental", Plain),
        12 => ("tagVersion", Plain),
        13 => ("softwareVersion", Plain),
        14 => ("versionScheme", VersionScheme),
        15 => ("lang", Plain),
        16 => ("directory", Maps),
        17 => ("file", Maps),
        18 => ("process", Maps),
        19 => ("resource", Maps),
        20 => ("size", Plain),
        21 => ("fileVersion", Plain),
        22 => ("key", Plain),
        23 => ("location", Plain),
        24 => ("fsName", Plain),
        25 => ("root", Plain),
        26 => ("pathElements", Plain),
        27 => ("processName", Plain),
        28 => ("pid", Plain),
        29 => ("type", Plain),
        31 => ("entityName", Plain),
        32 => ("regId", Plain),
        33 => ("role", Role),
        34 => ("thumbprint", Hash),
        35 => ("date", Date),
        36 => ("deviceId", Plain),
        37 => ("artifact", Plain),
        38 => ("href", Plain),
        39 => ("ownership", Ownership),
        40 => ("rel", Rel),
        41 => ("mediaType", Plain),
        42 => ("use", Use),
        43 => ("activationStatus", Plain),
        44 => ("channelType", Plain),
        45 => ("colloquialVersion", Plain),
        46 => ("description", Plain),
        47 => ("edition", Plain),
        48 => ("entitlementDataRequired", Plain),
        49 => ("entitlementKey", Plain),
        50 => ("generator", TagId),
        51 => ("persistentId", Plain),
        52 => ("product", Plain),
        53 => ("productFamily", Plain),
        54 => ("revision", Plain),
        55 => ("summary", Plain),
        56 => ("unspscCode", Plain),
        57 => ("unspscVersion", Plain),
        _ => return None,
    })
}

/// The registered name of an enumeration value (RFC 9393 section 4).
fn name(form: Form, value: i64) -> Option<&'static str> {
    let names: &[&str] = match form {
        Form::Role => &[
            "tag-creator",
            "software-creator",
            "aggregator",
            "distributor",
            "licensor",
            "maintainer",
        ],
        Form::Rel => &[
            "ancestor",
            "component",
            "feature",
            "installationmedia",
            "packageinstaller",
            "parent",
            "patches",
            "requires",
            "see-also",
            "supersedes",
            "supplemental",
        ],
        Form::VersionScheme if value == 16384 => return Some("semver"),
        Form::VersionScheme => &[
            "multipartnumeric",
            "multipartnumeric-suffix",
            "alphanumeric",
            "decimal",
        ],
        Form::Ownership => &["abandon", "private", "shared"],
        Form::Use => &["optional", "required", "recommended"],
        _ => return None,
    };
    let index = usize::try_from(value.checked_sub(1)?).ok()?;
    names.get(index).copied()
}

/// The names of hash algorithms in the IANA "Named Information" registry that
/// `hash-entry` refers to.
fn hash_algorithm(value: i64) -> Option<&'static str> {
    let names = [
        "sha-256",
        "sha-256-128",
        "sha-256-120",
        "sha-256-96",
        "sha-256-64",
        "sha-256-32",
        "sha-384",
        "sha-512",
        "sha3-224",
        "sha3-256",
        "sha3-384",
        "sha3-512",
    ];
    let index = usize::try_from(value.checked_sub(1)?).ok()?;
    names.get(index).copied()
}

/// Converts a `concise-swid-tag` map. `problems` collects what had to be
/// changed or left out.
pub(crate) fn tag(item: &Item, problems: &mut Vec<&'static str>) -> Value {
    let mut tag = map(item, problems);
    name_uswid_relations(&mut tag);
    tag
}

/// python-uswid writes `compiler` and `license` links with indexes of the
/// private range, so they are only named in tags that it generated.
fn name_uswid_relations(tag: &mut Value) {
    let generated = tag["softwareMeta"]
        .as_array()
        .is_some_and(|meta| meta.iter().any(|meta| meta["generator"] == "uSWID"));
    if !generated {
        return;
    }
    let Some(links) = tag.get_mut("link").and_then(Value::as_array_mut) else {
        return;
    };
    for link in links {
        let name = match link["rel"].as_i64() {
            Some(-1) => "compiler",
            Some(-2) => "license",
            _ => continue,
        };
        link["uswidRel"] = name.into();
    }
}

fn map(item: &Item, problems: &mut Vec<&'static str>) -> Value {
    let Item::Map(entries) = item else {
        return plain(item, problems);
    };
    let mut out = Map::new();
    for (key, value) in entries {
        let (label, form) = match key {
            Item::Unsigned(key) => match index(*key) {
                Some((label, form)) => (label.to_owned(), form),
                None => (key.to_string(), Form::Plain),
            },
            Item::Text(key) => (key.clone(), Form::Plain),
            _ => match key.integer() {
                Some(key) => (key.to_string(), Form::Plain),
                None => {
                    problems.push("a map key is neither a number nor text");
                    continue;
                }
            },
        };
        let value = field(value, form, problems);
        if out.insert(label, value).is_some() {
            problems.push("a map repeats a key");
        }
    }
    out.into()
}

fn field(item: &Item, form: Form, problems: &mut Vec<&'static str>) -> Value {
    match form {
        Form::Maps => match item {
            Item::Array(items) => items.iter().map(|item| map(item, problems)).collect(),
            item => vec![map(item, problems)].into(),
        },
        Form::TagId => match item {
            Item::Bytes(bytes) => identifier(bytes).into(),
            item => plain(item, problems),
        },
        Form::Hash => hash(item, problems),
        Form::Date => date(item, problems),
        Form::Role => match item {
            Item::Array(items) => items
                .iter()
                .map(|item| enumerated(item, form, problems))
                .collect(),
            item => vec![enumerated(item, form, problems)].into(),
        },
        Form::Rel | Form::VersionScheme | Form::Ownership | Form::Use => {
            enumerated(item, form, problems)
        }
        Form::Plain => match item {
            Item::Map(_) => map(item, problems),
            Item::Array(items) => items.iter().map(|item| map(item, problems)).collect(),
            item => plain(item, problems),
        },
    }
}

fn enumerated(item: &Item, form: Form, problems: &mut Vec<&'static str>) -> Value {
    match item.integer().and_then(|value| name(form, value)) {
        Some(name) => name.into(),
        None => plain(item, problems),
    }
}

/// `hash-entry`: the algorithm and the digest.
fn hash(item: &Item, problems: &mut Vec<&'static str>) -> Value {
    if let Item::Array(parts) = item
        && let [algorithm, Item::Bytes(digest)] = parts.as_slice()
        && let Some(number) = algorithm.integer()
    {
        let mut out = Map::new();
        let named = hash_algorithm(number).map_or_else(|| Value::from(number), Value::from);
        out.insert("algorithm".into(), named);
        out.insert("value".into(), hex(digest).into());
        return out.into();
    }
    problems.push("a hash entry is not an algorithm and a digest");
    plain(item, problems)
}

/// `integer-time`, a tagged number of seconds since 1970. Some writers leave
/// the tag out or use a float.
fn date(item: &Item, problems: &mut Vec<&'static str>) -> Value {
    let item = match item {
        Item::Tag(1, value) => value,
        item => item,
    };
    let seconds = match item {
        Item::Float(value) if value.is_finite() => Some(*value as i64),
        item => item.integer(),
    };
    match seconds.and_then(time::rfc3339) {
        Some(time) => time.into(),
        None => plain(item, problems),
    }
}

/// A value without a special meaning.
fn plain(item: &Item, problems: &mut Vec<&'static str>) -> Value {
    match item {
        Item::Unsigned(value) => (*value).into(),
        Item::Negative(_) => match item.integer() {
            Some(value) => value.into(),
            None => {
                problems.push("a negative number is too small");
                Value::Null
            }
        },
        Item::Bytes(bytes) => hex(bytes).into(),
        Item::Text(text) => text.clone().into(),
        Item::Array(items) => items.iter().map(|item| plain(item, problems)).collect(),
        Item::Map(_) => map(item, problems),
        Item::Tag(_, value) => plain(value, problems),
        Item::Bool(value) => (*value).into(),
        Item::Float(value) => Number::from_f64(*value).map_or(Value::Null, Value::Number),
        Item::Null | Item::Simple(_) => Value::Null,
    }
}

/// Sixteen bytes are a UUID (RFC 4122); other lengths are shown in hex.
fn identifier(bytes: &[u8]) -> String {
    let Ok(uuid) = <[u8; 16]>::try_from(bytes) else {
        return hex(bytes);
    };
    let text = hex(&uuid);
    [
        &text[..8],
        &text[8..12],
        &text[12..16],
        &text[16..20],
        &text[20..],
    ]
    .join("-")
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}
