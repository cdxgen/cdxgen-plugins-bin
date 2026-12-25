//! CycloneDX and SPDX documents in JSON, as files or as payloads of a uSWID
//! container. Only the facts that identify them are reported; the document
//! itself is not repeated.

use romi_core::{Code, Confidence, Cx, Error, Format, Kind, Match, Origin, Parser, Result, Select};
use serde_json::Value;

/// Largest document that is decoded. A parsed document takes several times its
/// size in memory.
const MAX_DOCUMENT: usize = 64 << 20;
/// Where the field that says what a document is has to be, for a probe.
const PROBE_WINDOW: usize = 4096;
/// Most components that are counted.
const MAX_COMPONENTS: usize = 1 << 20;

/// What one kind of document says about itself.
struct Facts {
    spec_version: String,
    name: Option<String>,
    components: usize,
    serial_number: Option<String>,
}

struct Kinds {
    format: &'static str,
    description: &'static str,
    /// Text that the start of such a document holds.
    markers: &'static [&'static str],
    /// File name endings that say what a document is.
    suffixes: &'static [&'static str],
    facts: fn(&Value) -> Option<Facts>,
}

const CYCLONEDX: Kinds = Kinds {
    format: "cyclonedx",
    description: "CycloneDX bill of materials in JSON",
    markers: &["\"bomFormat\""],
    suffixes: &[".cdx.json"],
    facts: cyclonedx,
};

const SPDX: Kinds = Kinds {
    format: "spdx",
    description: "SPDX 2 or 3 document in JSON",
    markers: &["\"spdxVersion\"", "spdx.org/rdf/3."],
    suffixes: &[".spdx.json"],
    facts: spdx,
};

pub(crate) struct Document(&'static Kinds);

impl Document {
    pub const CYCLONEDX: Document = Document(&CYCLONEDX);
    pub const SPDX: Document = Document(&SPDX);
}

/// The text of `data` after a byte order mark and spaces.
fn object(data: &[u8]) -> Option<&[u8]> {
    let data = data.strip_prefix(b"\xef\xbb\xbf").unwrap_or(data);
    let start = data.iter().position(|byte| !byte.is_ascii_whitespace())?;
    data.get(start..).filter(|data| data.starts_with(b"{"))
}

impl Parser for Document {
    fn format(&self) -> Format {
        Format {
            id: self.0.format,
            kind: Kind::Blob,
            version: 1,
            description: self.0.description,
        }
    }

    fn probe(&self, data: &[u8], origin: Origin<'_>) -> Option<Match> {
        let text = object(data)?;
        let window = text.get(..PROBE_WINDOW).unwrap_or(text);
        let marked = self.0.markers.iter().any(|marker| {
            window
                .windows(marker.len())
                .any(|part| part == marker.as_bytes())
        });
        let named = origin.path.is_some_and(|path| {
            let path = path.to_ascii_lowercase();
            self.0.suffixes.iter().any(|suffix| path.ends_with(suffix))
        });
        (marked || named).then(|| Match::new(Confidence::High, None))
    }

    fn parse(&self, cx: &mut Cx<'_>) -> Result<()> {
        let data = cx.data().clone();
        if data.len() > MAX_DOCUMENT {
            return Err(Error::new(
                Code::SectionBudget,
                "the document is too large to read",
            ));
        }
        // A section may pad the document with zero bytes.
        let used = data
            .iter()
            .rposition(|byte| *byte != 0)
            .map_or(0, |at| at + 1);
        let text = data.get(..used).unwrap_or_default();
        let text = text.strip_prefix(b"\xef\xbb\xbf").unwrap_or(text);
        let wrong = || {
            let message = format!("the data is not a {} document", self.0.format);
            Error::new(Code::SbomMalformed, message)
        };
        let document: Value = serde_json::from_slice(text).map_err(|error| {
            Error::new(
                Code::SbomMalformed,
                format!("the JSON is not valid: {error}"),
            )
        })?;
        let facts = (self.0.facts)(&document).ok_or_else(wrong)?;
        cx.attr("specVersion", facts.spec_version.clone());
        cx.attr_opt("documentName", facts.name);
        cx.attr_opt("serialNumber", facts.serial_number);
        cx.attr("componentCount", facts.components);
        cx.sbom(self.0.format, Some(facts.spec_version), &data, None);
        cx.artifact(Select::Sboms, "json", &data);
        Ok(())
    }
}

fn text(value: &Value) -> Option<String> {
    value.as_str().map(str::to_owned)
}

fn cyclonedx(document: &Value) -> Option<Facts> {
    if document.get("bomFormat")?.as_str()? != "CycloneDX" {
        return None;
    }
    let mut components = 0;
    let mut pending: Vec<&Value> = vec![document];
    // Components may hold components.
    while let Some(parent) = pending.pop() {
        for component in parent["components"].as_array().into_iter().flatten() {
            if components == MAX_COMPONENTS {
                break;
            }
            components += 1;
            pending.push(component);
        }
    }
    Some(Facts {
        spec_version: text(&document["specVersion"])?,
        name: text(&document["metadata"]["component"]["name"]),
        components,
        serial_number: text(&document["serialNumber"]),
    })
}

fn spdx(document: &Value) -> Option<Facts> {
    match document.get("spdxVersion") {
        Some(version) => spdx2(document, version.as_str()?),
        None => spdx3(document),
    }
}

fn spdx2(document: &Value, version: &str) -> Option<Facts> {
    Some(Facts {
        spec_version: version.strip_prefix("SPDX-")?.to_owned(),
        name: text(&document["name"]),
        components: document["packages"].as_array().map_or(0, Vec::len),
        serial_number: text(&document["documentNamespace"]),
    })
}

/// SPDX 3 is JSON-LD: the context names the version and the elements are in
/// `@graph`.
fn spdx3(document: &Value) -> Option<Facts> {
    let context = match &document["@context"] {
        Value::Array(contexts) => contexts.iter().find_map(Value::as_str),
        context => context.as_str(),
    }?;
    let version = context
        .strip_prefix("https://spdx.org/rdf/")?
        .split('/')
        .next()
        .filter(|version| version.starts_with("3."))?;
    let graph = document["@graph"].as_array()?;
    let named = graph
        .iter()
        .find(|element| element["type"] == "SpdxDocument");
    let packages = graph
        .iter()
        .filter(|element| element["type"] == "software_Package");
    Some(Facts {
        spec_version: version.to_owned(),
        name: named.and_then(|element| text(&element["name"])),
        components: packages.count(),
        serial_number: named.and_then(|element| text(&element["spdxId"])),
    })
}
