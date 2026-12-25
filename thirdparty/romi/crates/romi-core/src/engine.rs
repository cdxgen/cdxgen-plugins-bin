//! The walker.

mod entry;
mod search;

pub use entry::{Entry, EntryKind, EntryWriter};

use crate::codec::{Algo, Budget, Decoded};
use crate::diag::{Code, Error, Result};
use crate::extract::Extractor;
use crate::limits::Limits;
use crate::parser::{Confidence, Registry};
use crate::reader::slice;
use crate::report::{Diagnostic, Identity, Input, Kind, Node, Report, SCHEMA, Sbom, Stats, Tool};
use crate::text::{clip, hex};
use aho_corasick::AhoCorasick;
use bytes::Bytes;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::sync::Arc;

/// Stack for the walk. Nesting is bounded by `Limits::max_depth`.
const STACK: usize = 64 << 20;

/// How to interpret a payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    /// Recognize a format at the start, or else search the whole payload.
    Search,
    /// Recognize a format at the start only. When it ends before the payload
    /// does, the rest is searched.
    Exact,
    /// Use this format, because the parent says what the payload is.
    As(&'static str),
}

/// About how much memory a value takes besides its own size.
fn text_size(value: &Value) -> usize {
    match value {
        Value::String(text) => text.len(),
        Value::Array(items) => items.iter().map(|item| 32 + text_size(item)).sum(),
        // The smallest node of a map has room for eleven entries.
        Value::Object(map) if map.is_empty() => 0,
        Value::Object(map) => map
            .iter()
            .map(|(key, item)| 32 + key.len() + text_size(item))
            .fold(640, usize::saturating_add),
        _ => 0,
    }
}

struct State {
    registry: Arc<Registry>,
    finder: AhoCorasick,
    /// For each pattern of `finder`: parser index, offset and alignment.
    patterns: Vec<(usize, usize, usize)>,
    budget: Budget,
    nodes: Vec<Node>,
    children: Vec<u32>,
    identities: Vec<Identity>,
    sboms: Vec<Sbom>,
    diagnostics: Vec<Diagnostic>,
    diagnostic_index: BTreeMap<(usize, Code), usize>,
    extractor: Option<Extractor>,
}

impl State {
    fn diag(&mut self, node: usize, error: &Error) {
        if let Some(index) = self.diagnostic_index.get(&(node, error.code)) {
            self.diagnostics[*index].count += 1;
            return;
        }
        self.diagnostic_index
            .insert((node, error.code), self.diagnostics.len());
        self.diagnostics.push(Diagnostic {
            code: error.code.as_str(),
            category: error.code.category(),
            node: self.nodes[node].id.clone(),
            count: 1,
            message: clip(error.message.to_string()),
        });
    }
}

pub(crate) fn sha256(data: &[u8]) -> String {
    hex(&Sha256::digest(data))
}

/// How to walk an image.
#[derive(Debug)]
pub struct Options {
    pub limits: Limits,
    /// How to interpret the input itself.
    pub mode: Mode,
    /// Versions of the embedded data that influences the result.
    pub databases: BTreeMap<String, String>,
    /// Where to write payloads, if anywhere.
    pub extractor: Option<Extractor>,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            limits: Limits::default(),
            mode: Mode::Search,
            databases: BTreeMap::new(),
            extractor: None,
        }
    }
}

/// Walks `data` and describes everything in it. The walk is single-threaded,
/// so that the report depends on nothing but its inputs.
pub fn scan(name: &str, data: Bytes, registry: Registry, options: Options) -> Report {
    std::thread::scope(|scope| {
        let walk = || walk(name, data, Arc::new(registry), options);
        let thread = std::thread::Builder::new()
            .stack_size(STACK)
            .spawn_scoped(scope, walk);
        match thread.expect("the system can start a thread").join() {
            Ok(report) => report,
            Err(panic) => std::panic::resume_unwind(panic),
        }
    })
}

fn walk(name: &str, data: Bytes, registry: Arc<Registry>, options: Options) -> Report {
    let Options {
        limits,
        mode,
        databases,
        extractor,
    } = options;
    let mut patterns = Vec::new();
    let mut magics = Vec::new();
    for (index, parser) in registry.iter().enumerate() {
        for magic in parser.magics().iter().filter(|magic| magic.align > 0) {
            magics.push(magic.bytes);
            patterns.push((index, magic.offset, magic.align));
        }
    }
    let input = Input {
        name: name.to_owned(),
        size: data.len() as u64,
        sha256: sha256(&data),
    };
    let mut state = State {
        registry,
        finder: AhoCorasick::new(magics).expect("magics are few and short"),
        patterns,
        budget: Budget::new(limits),
        nodes: vec![Node {
            id: "0".into(),
            parent: None,
            kind: Kind::Blob,
            format: "unknown".into(),
            name: None,
            offset: None,
            size: input.size,
            sha256: Some(input.sha256.clone()),
            compression: None,
            decoded_size: None,
            decoded_sha256: None,
            carved: None,
            extracted_to: None,
            attributes: BTreeMap::new(),
        }],
        children: vec![0],
        identities: Vec::new(),
        sboms: Vec::new(),
        diagnostics: Vec::new(),
        diagnostic_index: BTreeMap::new(),
        extractor,
    };
    let mut cx = Cx {
        state: &mut state,
        node: 0,
        depth: 0,
        data,
        path: None,
        carved: false,
    };
    if let Err(error) = cx.descend(mode) {
        cx.diag(error);
    }
    if let Some(mut extractor) = state.extractor.take() {
        for (node, error) in extractor.finish() {
            state.nodes[node].extracted_to = None;
            state.diag(node, &error);
        }
    }

    let mut stats = Stats {
        complete: !state
            .diagnostics
            .iter()
            .any(|diag| diag.category == "limit-reached"),
        nodes: state.nodes.len() as u64,
        decoded_bytes: state.budget.decoded,
        entry_bytes: state.budget.entries,
        ..Stats::default()
    };
    for node in &state.nodes {
        *stats.formats.entry(node.format.clone()).or_default() += 1;
    }
    for diag in &state.diagnostics {
        *stats.diagnostics.entry(diag.code).or_default() += diag.count;
    }
    Report {
        schema: SCHEMA,
        romi: Tool {
            version: env!("CARGO_PKG_VERSION"),
            databases,
        },
        input,
        nodes: state.nodes,
        identities: state.identities,
        sboms: state.sboms,
        diagnostics: state.diagnostics,
        stats,
    }
}

/// How to open a child node.
#[derive(Debug, Clone, Default)]
pub struct Child {
    kind: Option<Kind>,
    format: Option<&'static str>,
    name: Option<String>,
    carved: Option<&'static str>,
}

impl Child {
    pub fn new(kind: Kind, format: &'static str) -> Self {
        Self {
            kind: Some(kind),
            format: Some(format),
            ..Self::default()
        }
    }

    pub fn name(mut self, name: impl Into<String>) -> Self {
        self.name = Some(name.into()).filter(|name| !name.is_empty());
        self
    }

    /// Marks a part that its parent does not declare.
    pub fn carved(mut self, confidence: Confidence) -> Self {
        self.carved = Some(match confidence {
            Confidence::Low => "low",
            Confidence::Medium => "medium",
            Confidence::High => "high",
        });
        self
    }
}

/// A node that is being described, together with its data.
///
/// Offsets of children count from the start of [`Cx::data`]. Parsers open
/// children in the order of their offsets, which gives them stable ids.
pub struct Cx<'s> {
    state: &'s mut State,
    node: usize,
    depth: u32,
    data: Bytes,
    path: Option<String>,
    carved: bool,
}

impl Cx<'_> {
    /// The bytes of this node, or the decompressed bytes after
    /// [`Cx::set_decoded`]. Cloning is cheap and does not copy them.
    pub fn data(&self) -> &Bytes {
        &self.data
    }

    /// The id of this node.
    pub fn id(&self) -> &str {
        &self.state.nodes[self.node].id
    }

    pub fn name(&self) -> Option<&str> {
        self.state.nodes[self.node].name.as_deref()
    }

    pub fn set_name(&mut self, name: impl Into<String>) {
        let name = clip(name.into());
        self.state.budget.text(name.len());
        self.state.nodes[self.node].name = Some(name).filter(|name| !name.is_empty());
    }

    pub fn set_kind(&mut self, kind: Kind) {
        self.state.nodes[self.node].kind = kind;
    }

    /// Records a fact about this node. Names are in camel case.
    pub fn attr(&mut self, name: &'static str, value: impl Into<Value>) {
        let value = match value.into() {
            Value::String(text) => Value::String(clip(text)),
            value => value,
        };
        self.state.budget.text(text_size(&value));
        self.state.nodes[self.node].attributes.insert(name, value);
    }

    /// Like [`Cx::attr`], for facts that may be missing.
    pub fn attr_opt(&mut self, name: &'static str, value: Option<impl Into<Value>>) {
        if let Some(value) = value {
            self.attr(name, value);
        }
    }

    /// Records that something about this node could not be read.
    pub fn diag(&mut self, error: Error) {
        self.state.diag(self.node, &error);
    }

    /// Records the error of `result`, unless it ends the walk, and returns the
    /// value if there is one.
    pub fn keep<T>(&mut self, result: Result<T>) -> Result<Option<T>> {
        match result {
            Ok(value) => Ok(Some(value)),
            Err(error) if error.code.ends_walk() => Err(error),
            Err(error) => {
                self.diag(error);
                Ok(None)
            }
        }
    }

    /// Records what this node is or contains.
    pub fn identity(&mut self, mut identity: Identity) {
        identity.node = self.id().to_owned();
        identity.name = clip(identity.name);
        identity.version = identity.version.map(clip);
        let mut size = identity.name.len();
        for evidence in &mut identity.evidence {
            evidence.value = clip(std::mem::take(&mut evidence.value));
            size += evidence.value.len();
        }
        self.state.budget.text(size);
        self.state.identities.push(identity);
    }

    /// Records an SBOM whose bytes are `raw`.
    pub fn sbom(
        &mut self,
        format: &'static str,
        spec_version: Option<String>,
        raw: &[u8],
        document: Option<Value>,
    ) {
        self.state
            .budget
            .text(document.as_ref().map_or(0, text_size));
        self.state.sboms.push(Sbom {
            node: self.id().to_owned(),
            format,
            spec_version,
            size: raw.len() as u64,
            sha256: sha256(raw),
            document,
        });
    }

    /// Most bytes that one payload may decompress to.
    pub fn max_section(&self) -> u64 {
        self.state.budget.limits.max_section
    }

    /// Fails when the walk has run out of time. Call it in loops whose length
    /// depends on the input.
    pub fn tick(&mut self) -> Result<()> {
        self.state.budget.tick()
    }

    /// Decompresses a whole payload.
    pub fn decode(&mut self, algo: Algo, input: &[u8]) -> Result<Decoded> {
        self.state.budget.decode(algo, input, u64::MAX)
    }

    /// Decompresses a payload whose result may not exceed `cap` bytes.
    pub fn decode_up_to(&mut self, algo: Algo, input: &[u8], cap: u64) -> Result<Decoded> {
        self.state.budget.decode(algo, input, cap)
    }

    /// Allocates `size` zero bytes for data that is put together from parts,
    /// and charges them like a decompression. `stored` is the number of bytes
    /// that the parts have in the image.
    pub fn assemble(&mut self, size: u64, stored: u64) -> Result<Vec<u8>> {
        self.state.budget.assemble(size, stored)
    }

    /// Replaces the data of this node with its decompressed form. Children
    /// that are opened afterwards have offsets in the new data.
    pub fn set_decoded(&mut self, algo: Algo, data: impl Into<Bytes>) {
        self.data = data.into();
        let node = &mut self.state.nodes[self.node];
        node.compression = Some(algo.as_str());
        node.decoded_size = Some(self.data.len() as u64);
        node.decoded_sha256 = Some(sha256(&self.data));
    }

    /// Opens a child for `size` bytes at `offset` of this node's data.
    ///
    /// An error from `describe` becomes a diagnostic on the child, and this
    /// method still succeeds, so that a damaged part does not hide the parts
    /// next to it. It fails when the range is not inside the data, or when a
    /// limit stops the walk or this branch of it.
    pub fn child(
        &mut self,
        child: Child,
        offset: impl TryInto<u64>,
        size: impl TryInto<u64>,
        describe: impl FnOnce(&mut Cx<'_>) -> Result<()>,
    ) -> Result<()> {
        let too_large = |_| Error::truncated("a payload extends past the end of its parent");
        let offset: u64 = offset.try_into().map_err(|_| too_large(()))?;
        let size: u64 = size.try_into().map_err(|_| too_large(()))?;
        let data = slice(&self.data, offset, size)?;
        self.open(child, Some(offset), data, describe)
    }

    /// Opens a child for data that is not a range of this node's data, such as
    /// a volume put together from erase blocks.
    pub fn derived(
        &mut self,
        child: Child,
        data: impl Into<Bytes>,
        describe: impl FnOnce(&mut Cx<'_>) -> Result<()>,
    ) -> Result<()> {
        self.open(child, None, data.into(), describe)
    }

    fn open(
        &mut self,
        child: Child,
        offset: Option<u64>,
        data: Bytes,
        describe: impl FnOnce(&mut Cx<'_>) -> Result<()>,
    ) -> Result<()> {
        let hash = sha256(&data);
        let node = self.push(Node {
            id: String::new(),
            parent: None,
            kind: child.kind.unwrap_or(Kind::Blob),
            format: child.format.unwrap_or("unknown").to_owned(),
            name: child.name.map(clip),
            offset,
            size: data.len() as u64,
            sha256: Some(hash),
            compression: None,
            decoded_size: None,
            decoded_sha256: None,
            carved: child.carved,
            extracted_to: None,
            attributes: BTreeMap::new(),
        })?;
        let mut cx = Cx {
            state: &mut *self.state,
            node,
            depth: self.depth + 1,
            data,
            path: None,
            carved: child.carved.is_some(),
        };
        let result = describe(&mut cx);
        cx.keep(result).map(|_| ())
    }

    fn push(&mut self, mut node: Node) -> Result<usize> {
        self.state.budget.check_text()?;
        self.state.budget.tick()?;
        if self.depth >= self.state.budget.limits.max_depth {
            return Err(Error::new(
                Code::DepthLimit,
                "the nodes are nested too deeply",
            ));
        }
        if self.state.nodes.len() >= self.state.budget.limits.max_nodes {
            return Err(Error::new(
                Code::NodeLimit,
                "the report holds too many nodes",
            ));
        }
        let name = node.name.as_ref().map_or(0, String::len);
        let attributes = node.attributes.values().map(text_size).sum::<usize>();
        self.state.budget.text(name + attributes);
        let ordinal = self.state.children[self.node];
        self.state.children[self.node] += 1;
        let parent = self.id().to_owned();
        node.id = format!("{parent}.{ordinal}");
        node.parent = Some(parent);
        self.state.nodes.push(node);
        self.state.children.push(0);
        Ok(self.state.nodes.len() - 1)
    }
}
