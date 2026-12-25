//! Opening the parts of a flash image in order, with the bytes between them.

use romi_core::{Child, Code, Cx, Error, Kind, Mode, Result};

/// What to do with the bytes that no part covers.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Gaps {
    /// Look for known formats in them.
    Search,
    /// Report them without looking inside.
    Report,
}

type Describe<'a> = Box<dyn FnOnce(&mut Cx<'_>) -> Result<()> + 'a>;

/// A declared range of the node that is being described.
pub(super) struct Part<'a> {
    pub offset: u64,
    pub size: u64,
    pub child: Child,
    pub describe: Describe<'a>,
}

impl<'a> Part<'a> {
    pub fn new(
        offset: u64,
        size: u64,
        child: Child,
        describe: impl FnOnce(&mut Cx<'_>) -> Result<()> + 'a,
    ) -> Self {
        Self {
            offset,
            size,
            child,
            describe: Box::new(describe),
        }
    }
}

/// Opens `parts` in the order of their offsets and accounts for the rest of the
/// data. A part that reaches past the end is cut short, and one that overlaps
/// an earlier part is reported and left out.
pub(super) fn cover(cx: &mut Cx<'_>, mut parts: Vec<Part<'_>>, gaps: Gaps) -> Result<()> {
    let total = cx.data().len() as u64;
    parts.sort_by_key(|part| (part.offset, part.size));
    let mut end = 0;
    for part in parts {
        cx.tick()?;
        let Part {
            offset,
            mut size,
            child,
            describe,
        } = part;
        if offset < end {
            cx.diag(Error::malformed(format!(
                "two parts overlap at offset {offset:#x}"
            )));
            continue;
        }
        if offset >= total {
            cx.diag(Error::new(
                Code::Truncated,
                format!("a part at offset {offset:#x} starts past the end of the data"),
            ));
            continue;
        }
        if size > total - offset {
            cx.diag(Error::truncated(format!(
                "the part at offset {offset:#x} reaches past the end of the data"
            )));
            size = total - offset;
        }
        gap(cx, end, offset, gaps)?;
        cx.child(child, offset, size, describe)?;
        end = offset + size;
    }
    gap(cx, end, total, gaps)
}

fn gap(cx: &mut Cx<'_>, from: u64, to: u64, gaps: Gaps) -> Result<()> {
    if to <= from {
        return Ok(());
    }
    let (Ok(start), Ok(end)) = (usize::try_from(from), usize::try_from(to)) else {
        return Err(Error::truncated("a gap lies past the end of the data"));
    };
    let fill = cx
        .data()
        .get(start..end)
        .is_some_and(|bytes| super::util::erased(bytes).is_some());
    if fill || gaps == Gaps::Report {
        return cx.gap(start..end);
    }
    cx.child(Child::new(Kind::Blob, "unknown"), from, to - from, |cx| {
        cx.descend(Mode::Search)
    })
}
