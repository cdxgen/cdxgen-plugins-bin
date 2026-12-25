//! The `romi/1` report. `JSON_ATTRIBUTE_REFERENCE.md` describes every field.

use serde::Serialize;
use serde_json::Value;
use std::collections::BTreeMap;

pub const SCHEMA: &str = "romi/1";

/// Broad kind of a node. The format says exactly what it is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    /// A wrapper with named parts, such as a capsule or a FIT image.
    Image,
    /// A range of a flash or disk image.
    Region,
    /// A UEFI firmware volume, a UBI volume or a coreboot filesystem.
    Volume,
    /// A file in a firmware volume or coreboot filesystem.
    File,
    /// A section of a firmware file, or a compressed payload.
    Section,
    /// A filesystem with paths.
    Filesystem,
    /// A path in a filesystem.
    Entry,
    /// A UEFI or bootloader variable.
    Variable,
    /// Anything else, including executables and unknown data.
    Blob,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Report {
    pub schema: &'static str,
    pub romi: Tool,
    pub input: Input,
    pub nodes: Vec<Node>,
    pub identities: Vec<Identity>,
    pub sboms: Vec<Sbom>,
    pub diagnostics: Vec<Diagnostic>,
    pub stats: Stats,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Tool {
    pub version: &'static str,
    /// Versions of embedded data, such as the EDK II module database.
    pub databases: BTreeMap<String, String>,
}

#[derive(Debug, Serialize)]
pub struct Input {
    /// File name without its directory, so that reports do not depend on where
    /// the image is stored.
    pub name: String,
    pub size: u64,
    pub sha256: String,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Node {
    /// Position in the tree: `0` is the input and `0.2` its third child.
    pub id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub parent: Option<String>,
    pub kind: Kind,
    pub format: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Offset in the parent's data, which is its decompressed data when the
    /// parent has a `compression`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub offset: Option<u64>,
    pub size: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub compression: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub decoded_size: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub decoded_sha256: Option<String>,
    /// How a node was found when its parent does not declare it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub carved: Option<&'static str>,
    /// Path below the extraction destination, with `/` separators.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub extracted_to: Option<String>,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub attributes: BTreeMap<&'static str, Value>,
}

/// What an identity is about.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Subject {
    /// The node itself is this firmware module.
    Module,
    /// The node itself is this program, such as a kernel or bootloader.
    Program,
    /// The node contains this library.
    Library,
    /// The node is a build or release of this firmware as a whole.
    Firmware,
}

/// What a node is, or what it contains, with the reasons.
#[derive(Debug, Clone, Serialize)]
pub struct Identity {
    /// Filled in by the walker.
    pub node: String,
    pub subject: Subject,
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    /// Package or source tree that `name` belongs to, such as `NetworkPkg`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub group: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub purl: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cpe: Option<String>,
    /// Between 0 and 1, as in CycloneDX.
    pub confidence: f64,
    /// Strongest first.
    pub evidence: Vec<Evidence>,
}

impl Identity {
    pub fn new(subject: Subject, name: impl Into<String>, confidence: f64) -> Self {
        Self {
            node: String::new(),
            subject,
            name: name.into(),
            version: None,
            group: None,
            purl: None,
            cpe: None,
            confidence,
            evidence: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct Evidence {
    /// Where the value comes from, such as `debug-path` or `version-string`.
    pub source: &'static str,
    /// A CycloneDX identity evidence technique, such as `binary-analysis`.
    pub technique: &'static str,
    pub confidence: f64,
    pub value: String,
    /// Offset in the node's data.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub offset: Option<u64>,
}

/// One SBOM document or tag found in the image.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Sbom {
    /// Filled in by the walker.
    pub node: String,
    /// `coswid`, `cyclonedx` or `spdx`.
    pub format: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub spec_version: Option<String>,
    pub size: u64,
    pub sha256: String,
    /// The decoded tag. Documents that are already JSON are not repeated.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub document: Option<Value>,
}

#[derive(Debug, Serialize)]
pub struct Diagnostic {
    pub code: &'static str,
    pub category: &'static str,
    pub node: String,
    /// How often this code occurred on this node. The message is the first.
    pub count: u64,
    pub message: String,
}

#[derive(Debug, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Stats {
    /// False when a limit left part of the input unread.
    pub complete: bool,
    pub nodes: u64,
    pub decoded_bytes: u64,
    pub entry_bytes: u64,
    /// Nodes for each format.
    pub formats: BTreeMap<String, u64>,
    /// Occurrences for each diagnostic code.
    pub diagnostics: BTreeMap<&'static str, u64>,
}
