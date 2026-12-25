//! The "Linux version" line that every kernel prints at boot. Its parts are
//! release, `(user@host)`, `(compiler, linker)` and the build number and date.

use crate::boot::util::{find, line_at};

const PREFIX: &[u8] = b"Linux version ";
const MAX_LINE: usize = 1024;
/// Most distinct banners that are reported for one kernel.
const MAX_BANNERS: usize = 8;

#[derive(Debug, PartialEq, Eq)]
pub(super) struct Banner {
    pub offset: usize,
    pub line: String,
    pub release: String,
    pub builder: Option<String>,
    pub compiler: Option<String>,
    pub linker: Option<String>,
    /// The build number, configuration flags and date, from `#` onwards.
    pub build: String,
}

/// The text of a parenthesized group at the start of `text`, and what follows.
fn group(text: &str) -> Option<(&str, &str)> {
    let inner = text.strip_prefix('(')?;
    let mut depth = 1_u32;
    for (at, c) in inner.char_indices() {
        match c {
            '(' => depth += 1,
            ')' => {
                depth -= 1;
                if depth == 0 {
                    return Some((&inner[..at], inner[at + 1..].trim_start()));
                }
            }
            _ => {}
        }
    }
    None
}

/// True for a release such as `6.12.1-arm64`, which a format string is not.
pub(super) fn is_release(text: &str) -> bool {
    let mut parts = text.split('.');
    let major = parts.next().unwrap_or_default();
    let minor = parts.next().unwrap_or_default();
    !major.is_empty()
        && major.bytes().all(|b| b.is_ascii_digit())
        && minor.bytes().next().is_some_and(|b| b.is_ascii_digit())
        && text.bytes().all(|b| b.is_ascii_graphic())
}

fn banner(data: &[u8], offset: usize) -> Option<Banner> {
    let line = std::str::from_utf8(line_at(data, offset, MAX_LINE)).ok()?;
    let (release, mut rest) = line.get(PREFIX.len()..)?.split_once(' ')?;
    if !is_release(release) {
        return None;
    }
    let mut builder = None;
    let mut tools = None;
    if let Some((first, after)) = group(rest) {
        builder = Some(first.to_owned());
        rest = after;
        if let Some((second, after)) = group(rest) {
            tools = Some(second);
            rest = after;
        }
    }
    let number = rest.strip_prefix('#')?;
    if !number.starts_with(|c: char| c.is_ascii_digit()) {
        return None;
    }
    let (compiler, linker) = match tools {
        Some(tools) => match tools.split_once(", ") {
            Some((compiler, linker)) => (Some(compiler), Some(linker)),
            None => (Some(tools), None),
        },
        None => (None, None),
    };
    Some(Banner {
        offset,
        line: line.to_owned(),
        release: release.to_owned(),
        builder,
        compiler: compiler.map(str::to_owned),
        linker: linker.map(str::to_owned),
        build: rest.to_owned(),
    })
}

/// The different banners in the data, in the order of their first appearance.
pub(super) fn banners(data: &[u8]) -> Vec<Banner> {
    let mut found: Vec<Banner> = Vec::new();
    let mut from = 0;
    while found.len() < MAX_BANNERS
        && let Some(at) = find(data, PREFIX, from)
    {
        from = at + PREFIX.len();
        if let Some(banner) = banner(data, at)
            && !found.iter().any(|other| other.line == banner.line)
        {
            found.push(banner);
        }
    }
    found
}
