//! Recognizes formats at the start of data and anywhere inside it.

use super::{Child, Cx, Mode};
use crate::diag::{Code, Error, Result};
use crate::parser::{Confidence, Match, Origin, Registry};
use crate::reader::slice;
use crate::report::Kind;
use std::ops::Range;
use std::sync::Arc;

/// Most places in one payload that are tried when searching for formats.
const MAX_HITS: usize = 1 << 20;

/// A range found by searching, with the parser that recognized it.
type Part = (Range<usize>, Option<(usize, Confidence)>);

impl Cx<'_> {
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
            if fill(tail).is_some() || tail.is_empty() {
                return self.run(&registry, parser);
            }
        }
        // More parts can follow one that ends before the data does.
        if mode == Mode::Search || best.is_some() {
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
            between: false,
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
        if matches!(&*node.format, "unknown" | "entry") {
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
            between: true,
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
}

fn clamp(size: u64, max: usize) -> usize {
    usize::try_from(size).unwrap_or(max).min(max)
}

/// The byte that fills all of `data`, if there is one.
fn fill(data: &[u8]) -> Option<u8> {
    let first = *data.first()?;
    data.iter().all(|byte| *byte == first).then_some(first)
}
