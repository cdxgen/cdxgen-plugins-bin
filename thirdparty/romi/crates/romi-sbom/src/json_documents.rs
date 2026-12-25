//! CycloneDX and SPDX documents in JSON, as files or as payloads of a uSWID
//! container. Only the facts that identify them are reported; the document
//! itself is not repeated.

use romi_core::{Code, Confidence, Cx, Error, Format, Kind, Match, Origin, Parser, Result, Select};
use serde::Deserialize;
use serde::de::{Deserializer, IgnoredAny, MapAccess, SeqAccess, Visitor};
use std::fmt;

/// Largest document that is decoded.
const MAX_DOCUMENT: usize = 64 << 20;
/// Where the field that says what a document is has to be, for a probe.
const PROBE_WINDOW: usize = 4096;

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
    facts: fn(Fields) -> Option<Facts>,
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
        let document: Fields = serde_json::from_slice(text).map_err(|error| {
            Error::new(
                Code::SbomMalformed,
                format!("the JSON is not valid: {error}"),
            )
        })?;
        let facts = (self.0.facts)(document).ok_or_else(wrong)?;
        cx.attr("specVersion", facts.spec_version.clone());
        cx.attr_opt("documentName", facts.name);
        cx.attr_opt("serialNumber", facts.serial_number);
        cx.attr("componentCount", facts.components);
        cx.sbom(self.0.format, Some(facts.spec_version), text, None);
        cx.artifact(Select::Sboms, "json", text);
        Ok(())
    }
}

/// The fields that are read. Everything else is skipped without being kept, so
/// that a small file of many tiny objects takes little memory.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Fields {
    bom_format: Option<String>,
    spec_version: Option<String>,
    serial_number: Option<String>,
    metadata: Option<Metadata>,
    #[serde(default)]
    components: Components,
    spdx_version: Option<String>,
    name: Option<String>,
    document_namespace: Option<String>,
    #[serde(default)]
    packages: Length,
    #[serde(default, rename = "@context")]
    context: Context,
    #[serde(default, rename = "@graph")]
    graph: Graph,
}

#[derive(Deserialize)]
struct Metadata {
    component: Option<Named>,
}

#[derive(Deserialize)]
struct Named {
    name: Option<String>,
}

/// The number of components, with those inside other components.
#[derive(Default)]
struct Components(usize);

#[derive(Deserialize)]
struct Component {
    #[serde(default)]
    components: Components,
}

#[derive(Default)]
struct Length(usize);

/// The first string in a JSON-LD context.
#[derive(Default)]
struct Context(Option<String>);

/// What the elements of an SPDX 3 graph say.
#[derive(Default)]
struct Graph {
    present: bool,
    packages: usize,
    document: Option<Element>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Element {
    r#type: Option<String>,
    name: Option<String>,
    spdx_id: Option<String>,
}

/// Reads an array, or null, element by element.
macro_rules! array {
    ($name:ident, $item:ty, |$out:ident, $element:ident| $add:expr) => {
        impl<'de> Deserialize<'de> for $name {
            fn deserialize<D: Deserializer<'de>>(from: D) -> Result<Self, D::Error> {
                struct Items;
                impl<'de> Visitor<'de> for Items {
                    type Value = $name;

                    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                        f.write_str("an array")
                    }

                    fn visit_unit<E>(self) -> Result<$name, E> {
                        Ok($name::default())
                    }

                    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<$name, A::Error> {
                        let mut $out = $name::default();
                        while let Some($element) = seq.next_element::<$item>()? {
                            $add;
                        }
                        Ok($out)
                    }
                }
                from.deserialize_any(Items)
            }
        }
    };
}

array!(Components, Component, |out, component| out.0 +=
    1 + component.components.0);
array!(Length, IgnoredAny, |out, _item| out.0 += 1);
array!(Graph, Element, |out, element| {
    out.present = true;
    match element.r#type.as_deref() {
        Some("software_Package") => out.packages += 1,
        Some("SpdxDocument") if out.document.is_none() => out.document = Some(element),
        _ => {}
    }
});

impl<'de> Deserialize<'de> for Context {
    fn deserialize<D: Deserializer<'de>>(from: D) -> Result<Self, D::Error> {
        struct First;
        impl<'de> Visitor<'de> for First {
            type Value = Context;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a context")
            }

            fn visit_unit<E>(self) -> Result<Context, E> {
                Ok(Context(None))
            }

            fn visit_str<E>(self, text: &str) -> Result<Context, E> {
                Ok(Context(Some(text.to_owned())))
            }

            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Context, A::Error> {
                let mut first = None;
                while let Some(Context(text)) = seq.next_element()? {
                    first = first.or(text);
                }
                Ok(Context(first))
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Context, A::Error> {
                while map.next_entry::<IgnoredAny, IgnoredAny>()?.is_some() {}
                Ok(Context(None))
            }
        }
        from.deserialize_any(First)
    }
}

fn cyclonedx(document: Fields) -> Option<Facts> {
    if document.bom_format? != "CycloneDX" {
        return None;
    }
    let component = document.metadata.and_then(|metadata| metadata.component);
    Some(Facts {
        spec_version: document.spec_version?,
        name: component.and_then(|component| component.name),
        components: document.components.0,
        serial_number: document.serial_number,
    })
}

fn spdx(document: Fields) -> Option<Facts> {
    let Some(version) = &document.spdx_version else {
        return spdx3(document);
    };
    Some(Facts {
        spec_version: version.strip_prefix("SPDX-")?.to_owned(),
        name: document.name,
        components: document.packages.0,
        serial_number: document.document_namespace,
    })
}

/// SPDX 3 is JSON-LD: the context names the version and the elements are in
/// `@graph`.
fn spdx3(document: Fields) -> Option<Facts> {
    let version = document
        .context
        .0
        .as_deref()?
        .strip_prefix("https://spdx.org/rdf/")?
        .split('/')
        .next()
        .filter(|version| version.starts_with("3."))?
        .to_owned();
    let graph = document.graph;
    if !graph.present {
        return None;
    }
    let (name, spdx_id) = graph
        .document
        .map_or((None, None), |element| (element.name, element.spdx_id));
    Some(Facts {
        spec_version: version,
        name,
        components: graph.packages,
        serial_number: spdx_id,
    })
}
