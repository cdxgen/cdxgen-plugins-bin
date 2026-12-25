//! The walker.

use crate::codec::{Algo, Budget, Decoded};
use crate::diag::{Code, Error, Result};
use crate::extract::{Extractor, OutFile, Select, components};
use crate::limits::Limits;
use crate::parser::{Confidence, Match, Origin, Registry};
use crate::reader::slice;
use crate::report::{Diagnostic, Identity, Input, Kind, Node, Report, SCHEMA, Sbom, Stats, Tool};
use crate::text::{clip, hex, lossy};
use aho_corasick::AhoCorasick;
use bytes::Bytes;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::ops::Range;
use std::sync::Arc;

/// Most places in one payload that are tried when searching for formats.
const MAX_HITS: usize = 1 << 20;
/// Stack for the walk. Nesting is bounded by `Limits::max_depth`.
const STACK: usize = 64 << 20;

/// How to interpret a payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    /// Recognize a format at the start, or else search the whole payload.
    Search,
    /// Recognize a format at the start only.
    Exact,
    /// Use this format, because the parent says what the payload is.
    As(&'static str),
}

/// Type of a path in a filesystem.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EntryKind {
    File,
    Directory,
    Symlink,
    CharDevice,
    BlockDevice,
    Fifo,
    Socket,
}

impl EntryKind {
    /// The type in the upper bits of a Unix mode.
    pub fn from_mode(mode: u32) -> Option<Self> {
        Some(match mode & 0o170_000 {
            0o100_000 => EntryKind::File,
            0o040_000 => EntryKind::Directory,
            0o120_000 => EntryKind::Symlink,
            0o020_000 => EntryKind::CharDevice,
            0o060_000 => EntryKind::BlockDevice,
            0o010_000 => EntryKind::Fifo,
            0o140_000 => EntryKind::Socket,
            _ => return None,
        })
    }

    pub fn as_str(self) -> &'static str {
        match self {
            EntryKind::File => "file",
            EntryKind::Directory => "directory",
            EntryKind::Symlink => "symlink",
            EntryKind::CharDevice => "char-device",
            EntryKind::BlockDevice => "block-device",
            EntryKind::Fifo => "fifo",
            EntryKind::Socket => "socket",
        }
    }
}

/// A path in a filesystem, as its metadata describes it.
#[derive(Debug, Clone)]
pub struct Entry<'a> {
    pub path: &'a [u8],
    pub kind: EntryKind,
    /// Permission bits. Type bits are ignored.
    pub mode: Option<u32>,
    pub uid: Option<u32>,
    pub gid: Option<u32>,
    /// Size according to the metadata, which is checked against the content.
    pub size: u64,
    /// Target of a symbolic link.
    pub target: Option<&'a [u8]>,
    /// Further attributes.
    pub attributes: Vec<(&'static str, Value)>,
}

impl<'a> Entry<'a> {
    pub fn new(path: &'a [u8], kind: EntryKind) -> Self {
        Self {
            path,
            kind,
            mode: None,
            uid: None,
            gid: None,
            size: 0,
            target: None,
            attributes: Vec::new(),
        }
    }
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

/// A range found by searching, with the parser that recognized it.
type Part = (Range<usize>, Option<(usize, Confidence)>);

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

    /// Recognizes what this node's data is and describes it.
    pub fn descend(&mut self, mode: Mode) -> Result<()> {
        if self.data.is_empty() {
            return Ok(());
        }
        let registry = Arc::clone(&self.state.registry);
        if let Mode::As(id) = mode {
            let parser = registry.iter().position(|parser| parser.format().id == id);
            return match parser {
                Some(parser) => self.run(&registry, parser),
                None => Err(Error::new(
                    Code::FormatUnsupported,
                    format!("no parser for {id}"),
                )),
            };
        }
        let best = self.recognize(&registry, 0);
        if let Some((parser, found)) = best {
            let size = found
                .size
                .map_or(self.data.len(), |size| clamp(size, self.data.len()));
            let tail = &self.data[size..];
            if mode == Mode::Exact || fill(tail).is_some() || tail.is_empty() {
                return self.run(&registry, parser);
            }
        }
        if mode == Mode::Search {
            self.search(&registry)
        } else {
            Ok(())
        }
    }

    fn run(&mut self, registry: &Registry, parser: usize) -> Result<()> {
        let Some(parser) = registry.iter().nth(parser) else {
            return Ok(());
        };
        let format = parser.format();
        let node = &mut self.state.nodes[self.node];
        node.format = format.id.to_owned();
        if node.kind != Kind::Entry {
            node.kind = format.kind;
        }
        parser.parse(self)
    }

    /// The best match of all formats at `start`.
    fn recognize(&self, registry: &Registry, start: usize) -> Option<(usize, Match)> {
        let data = &self.data[start..];
        let origin = Origin {
            path: self.path.as_deref(),
            carved: self.carved || start > 0,
        };
        let mut best: Option<(usize, Match)> = None;
        for (index, parser) in registry.iter().enumerate() {
            let magics = parser.magics();
            let present = |bytes: &[u8], offset: usize| {
                data.get(offset..)
                    .is_some_and(|data| data.starts_with(bytes))
            };
            if !magics.is_empty() && !magics.iter().any(|m| present(m.bytes, m.offset)) {
                continue;
            }
            if let Some(found) = parser.probe(data, origin)
                && best.is_none_or(|(_, best)| found.confidence > best.confidence)
            {
                best = Some((index, found));
            }
        }
        best
    }

    /// Finds formats anywhere in the data, and reports the parts in between.
    fn search(&mut self, registry: &Registry) -> Result<()> {
        let data = self.data.clone();
        let mut starts = Vec::new();
        for hit in self.state.finder.find_overlapping_iter(&data[..]) {
            let (_, offset, align) = self.state.patterns[hit.pattern().as_usize()];
            if let Some(start) = hit.start().checked_sub(offset)
                && start.is_multiple_of(align)
            {
                if starts.len() == MAX_HITS {
                    self.diag(Error::new(Code::ItemLimit, "too many possible parts"));
                    break;
                }
                starts.push(start);
            }
        }
        starts.sort_unstable();
        starts.dedup();

        let mut parts: Vec<Part> = Vec::new();
        // Start of a part whose header does not state a size.
        let mut open: Option<(usize, usize, Confidence)> = None;
        let mut end = 0;
        for start in starts {
            self.tick()?;
            if start < end {
                continue;
            }
            let Some((parser, found)) = self.recognize(registry, start) else {
                continue;
            };
            let left = data.len() - start;
            // A size that does not fit is a chance match, unless a checksum
            // says otherwise. Then the image is cut short.
            if found
                .size
                .is_some_and(|size| size > left as u64 || size == 0)
                && found.confidence != Confidence::High
            {
                continue;
            }
            if let Some((from, parser, confidence)) = open {
                if found.confidence == Confidence::Low {
                    continue;
                }
                parts.push((from..start, Some((parser, confidence))));
                open = None;
            } else if start > end {
                parts.push((end..start, None));
            }
            match found.size {
                Some(size) => {
                    end = start + clamp(size, left);
                    parts.push((start..end, Some((parser, found.confidence))));
                }
                None => {
                    open = Some((start, parser, found.confidence));
                    end = start + 1;
                }
            }
        }
        if let Some((from, parser, confidence)) = open {
            parts.push((from..data.len(), Some((parser, confidence))));
        } else if !parts.is_empty() && end < data.len() {
            parts.push((end..data.len(), None));
        }
        if parts.is_empty() {
            return Ok(());
        }

        let node = &mut self.state.nodes[self.node];
        if node.format == "unknown" {
            node.format = "composite".into();
            if node.kind == Kind::Blob {
                node.kind = Kind::Region;
            }
        }
        for (range, found) in parts {
            let size = range.len();
            let result = match found {
                Some((parser, confidence)) => {
                    let child = Child::default().carved(confidence);
                    self.child(child, range.start as u64, size as u64, |cx| {
                        cx.run(registry, parser)
                    })
                }
                None => self.between(registry, range),
            };
            self.keep(result)?;
        }
        Ok(())
    }

    /// Describes the bytes between two parts. Formats without a magic are only
    /// recognized here, because a search cannot find where they start.
    fn between(&mut self, registry: &Registry, range: Range<usize>) -> Result<()> {
        let part = slice(&self.data, range.start, range.len())?;
        let origin = Origin {
            path: None,
            carved: true,
        };
        let found = registry.iter().enumerate().find_map(|(index, parser)| {
            let found = parser
                .magics()
                .is_empty()
                .then(|| parser.probe(&part, origin))??;
            let fits = found.size.is_none_or(|size| size <= part.len() as u64);
            fits.then_some((index, found.confidence))
        });
        match found {
            Some((parser, confidence)) if fill(&part).is_none() => {
                let child = Child::default().carved(confidence);
                self.child(child, range.start as u64, range.len() as u64, |cx| {
                    cx.run(registry, parser)
                })
            }
            _ => self.gap(range),
        }
    }

    /// Reports bytes that belong to no known part, so that the report accounts
    /// for the whole input.
    pub fn gap(&mut self, range: Range<usize>) -> Result<()> {
        let data = slice(&self.data, range.start, range.len())?;
        if data.is_empty() {
            return Ok(());
        }
        let fill = fill(&data);
        let format = if fill.is_some() { "padding" } else { "unknown" };
        let child = Child::new(Kind::Blob, format);
        self.child(child, range.start as u64, range.len() as u64, |cx| {
            cx.attr_opt("fill", fill.map(|byte| format!("0x{byte:02x}")));
            Ok(())
        })
    }

    /// Adds a path of the filesystem that this node describes. For files,
    /// `content` writes the content in order. An error from it becomes a
    /// diagnostic on the entry.
    pub fn entry(
        &mut self,
        entry: Entry<'_>,
        content: impl FnOnce(&mut EntryWriter<'_>) -> Result<()>,
    ) -> Result<()> {
        let is_file = entry.kind == EntryKind::File;
        let parts = components(entry.path);
        let path = match &parts {
            Ok(parts) => lossy_path(&parts.join(&b'/')),
            Err(_) => lossy_path(entry.path),
        };
        let path = if path.is_empty() {
            "/".to_owned()
        } else {
            path
        };
        let mut attributes: BTreeMap<_, _> = entry.attributes.iter().cloned().collect();
        attributes.insert("type", entry.kind.as_str().into());
        attributes.insert("path", clip(path.clone()).into());
        if let Some(mode) = entry.mode {
            attributes.insert("mode", format!("{:04o}", mode & 0o7777).into());
        }
        if let Some(uid) = entry.uid {
            attributes.insert("uid", uid.into());
        }
        if let Some(gid) = entry.gid {
            attributes.insert("gid", gid.into());
        }
        if let Some(target) = entry.target {
            attributes.insert("target", clip(lossy(target)).into());
        }
        if std::str::from_utf8(entry.path).is_err() {
            attributes.insert("pathHex", clip(hex(entry.path)).into());
        }
        let node = self.push(Node {
            id: String::new(),
            parent: None,
            kind: Kind::Entry,
            format: "entry".into(),
            name: None,
            offset: None,
            size: 0,
            sha256: None,
            compression: None,
            decoded_size: None,
            decoded_sha256: None,
            carved: None,
            extracted_to: None,
            attributes,
        })?;

        let filesystem = self.id().to_owned();
        let base = [Select::Filesystems.as_str(), filesystem.as_str()];
        let mode = entry.mode.unwrap_or(0o644);
        let mut out = None;
        match (&parts, &mut self.state.extractor) {
            (Err(error), _) => self.state.diag(node, error),
            (Ok(parts), Some(extractor)) if extractor.wants(Select::Filesystems) => {
                let made = match entry.kind {
                    _ if parts.is_empty() && entry.kind != EntryKind::Directory => {
                        Err(Error::new(Code::UnsafePath, "the path is empty"))
                    }
                    EntryKind::File => extractor.file(&base, parts, mode).map(|file| {
                        let path = file.path.clone();
                        out = Some(file);
                        (path, false)
                    }),
                    EntryKind::Directory => {
                        extractor.directory(&base, parts).map(|path| (path, false))
                    }
                    EntryKind::Symlink => {
                        extractor.link(node, &base, parts, entry.target.unwrap_or_default())
                    }
                    _ => Err(Error::new(
                        Code::SpecialFile,
                        "devices and pipes are not created",
                    )),
                };
                match made {
                    Ok((path, escaped)) => {
                        self.state.nodes[node].extracted_to = Some(path);
                        if escaped {
                            let message = "the link pointed outside the filesystem";
                            self.state
                                .diag(node, &Error::new(Code::UnsafeLink, message));
                        }
                    }
                    Err(error) => self.state.diag(node, &error),
                }
            }
            _ => {}
        }
        if !is_file {
            return Ok(());
        }

        let mut writer = EntryWriter {
            budget: &mut self.state.budget,
            extractor: self.state.extractor.as_mut(),
            hasher: Sha256::new(),
            size: 0,
            kept: Some(Vec::new()),
            out,
            out_error: None,
        };
        let result = content(&mut writer);
        let EntryWriter {
            hasher,
            size,
            kept,
            out,
            out_error,
            ..
        } = writer;
        self.state.nodes[node].size = size;
        let failed = result.is_err() || out_error.is_some();
        if failed && let Some(out) = out {
            if let Some(extractor) = &mut self.state.extractor {
                extractor.discard(out);
            }
            self.state.nodes[node].extracted_to = None;
        }
        if let Some(error) = out_error {
            self.state.diag(node, &error);
        }
        if let Err(error) = result {
            self.state.diag(node, &error);
            self.state.nodes[node]
                .attributes
                .insert("declaredSize", entry.size.into());
            return if error.code.ends_walk() {
                Err(error)
            } else {
                Ok(())
            };
        }
        self.state.nodes[node].sha256 = Some(hex(&hasher.finalize()));
        if size != entry.size {
            self.state.nodes[node]
                .attributes
                .insert("declaredSize", entry.size.into());
            let message = "the content does not have the size that the metadata states";
            self.state.diag(node, &Error::malformed(message));
        }
        let mut cx = Cx {
            state: &mut *self.state,
            node,
            depth: self.depth + 1,
            data: Bytes::new(),
            path: Some(path),
            carved: false,
        };
        let result = match kept {
            Some(data) => {
                cx.data = data.into();
                cx.descend(Mode::Exact)
            }
            None => Err(Error::new(
                Code::SectionBudget,
                "the file is too large to look inside",
            )),
        };
        cx.keep(result).map(|_| ())
    }

    /// Offers a payload for extraction. `extension` is added to the file name.
    pub fn artifact(&mut self, select: Select, extension: &str, data: &[u8]) {
        let node = &self.state.nodes[self.node];
        let label: String = node
            .name
            .iter()
            .flat_map(|name| name.chars())
            .map(|c| {
                if c.is_ascii_alphanumeric() || "-_.".contains(c) {
                    c
                } else {
                    '_'
                }
            })
            .take(64)
            .collect();
        let name = if label.is_empty() {
            format!("{}.{extension}", node.id)
        } else {
            format!("{}-{label}.{extension}", node.id)
        };
        let Some(extractor) = &mut self.state.extractor else {
            return;
        };
        if !extractor.wants(select) {
            return;
        }
        let written = extractor
            .file(&[select.as_str()], &[name.as_bytes()], 0o644)
            .and_then(|mut out| match extractor.write(&mut out, data) {
                Ok(()) => Ok(out.path),
                Err(error) => {
                    extractor.discard(out);
                    Err(error)
                }
            });
        match written {
            Ok(path) => self.state.nodes[self.node].extracted_to = Some(path),
            Err(error) => self.state.diag(self.node, &error),
        }
    }
}

/// Receives the content of one file from a filesystem.
pub struct EntryWriter<'a> {
    budget: &'a mut Budget,
    extractor: Option<&'a mut Extractor>,
    hasher: Sha256,
    size: u64,
    /// The content so far, until it is too large to be inspected.
    kept: Option<Vec<u8>>,
    out: Option<OutFile>,
    out_error: Option<Error>,
}

impl EntryWriter<'_> {
    pub fn write(&mut self, data: &[u8]) -> Result<()> {
        self.budget.entries = self.budget.entries.saturating_add(data.len() as u64);
        if self.budget.entries > self.budget.limits.max_total {
            return Err(Error::new(
                Code::InputBudget,
                "too much file content was read",
            ));
        }
        self.budget.tick()?;
        self.size += data.len() as u64;
        self.hasher.update(data);
        if self.size > self.budget.limits.max_section {
            self.kept = None;
        } else if let Some(kept) = &mut self.kept {
            kept.extend_from_slice(data);
        }
        if self.out_error.is_none()
            && let (Some(out), Some(extractor)) = (&mut self.out, &mut self.extractor)
        {
            self.out_error = extractor.write(out, data).err();
        }
        Ok(())
    }

    /// Writes a hole in a sparse file.
    pub fn zeros(&mut self, mut count: u64) -> Result<()> {
        static ZEROS: [u8; 64 << 10] = [0; 64 << 10];
        while count > 0 {
            let size = count.min(ZEROS.len() as u64);
            self.write(&ZEROS[..size as usize])?;
            count -= size;
        }
        Ok(())
    }

    /// Bytes written so far.
    pub fn size(&self) -> u64 {
        self.size
    }

    /// Decompresses one block, which may not exceed `cap` bytes.
    pub fn decode(&mut self, algo: Algo, input: &[u8], cap: u64) -> Result<Vec<u8>> {
        self.budget
            .decode(algo, input, cap)
            .map(|decoded| decoded.data)
    }
}

fn clamp(size: u64, max: usize) -> usize {
    usize::try_from(size).unwrap_or(max).min(max)
}

/// The byte that fills all of `data`, if there is one.
fn fill(data: &[u8]) -> Option<u8> {
    let first = *data.first()?;
    data.iter().all(|byte| *byte == first).then_some(first)
}

fn lossy_path(path: &[u8]) -> String {
    String::from_utf8_lossy(path).into_owned()
}
