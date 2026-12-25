//! The `AGESA!` version string, which names the AGESA package and its version.

use romi_core::*;

const MARKER: &[u8] = b"AGESA!";
/// Most distinct versions reported.
const MAX_VERSIONS: usize = 4;
/// Longest text read after the marker.
const MAX_TEXT: usize = 64;

/// Reads the printable text at the start of `data`, up to a byte that is not
/// printable.
fn printable(data: &[u8]) -> &[u8] {
    let end = data
        .iter()
        .take(MAX_TEXT)
        .position(|byte| !(byte.is_ascii_graphic() || *byte == b' '))
        .unwrap_or_else(|| data.len().min(MAX_TEXT));
    data.get(..end).unwrap_or_default()
}

/// The identifier and version after a marker. In the images that have been
/// seen the identifier, such as `V9`, and the version, such as
/// `ComboAm4v2PI 1.2.0.A`, are separated by NUL bytes.
fn after_marker(data: &[u8]) -> Option<(String, String)> {
    let id = printable(data);
    let mut rest = data.get(id.len()..)?;
    for _ in 0..4 {
        match rest.split_first() {
            Some((0, tail)) => rest = tail,
            _ => break,
        }
    }
    let version = printable(rest);
    if id.is_empty() || version.len() < 4 || !version.contains(&b'.') {
        return None;
    }
    Some((
        String::from_utf8_lossy(id).trim().to_owned(),
        String::from_utf8_lossy(version).trim().to_owned(),
    ))
}

pub(super) fn report(cx: &mut Cx<'_>, data: &[u8]) {
    let mut found: Vec<(String, String, usize)> = Vec::new();
    for (offset, window) in data.windows(MARKER.len()).enumerate() {
        if window != MARKER {
            continue;
        }
        let Some((id, version)) = data.get(offset + MARKER.len()..).and_then(after_marker) else {
            continue;
        };
        if found.iter().any(|(_, known, _)| *known == version) {
            continue;
        }
        found.push((id, version, offset));
        if found.len() == MAX_VERSIONS {
            break;
        }
    }
    if found.is_empty() {
        return;
    }
    cx.attr(
        "agesaVersions",
        found.iter().map(|(_, v, _)| v.clone()).collect::<Vec<_>>(),
    );
    for (id, version, offset) in found {
        let mut identity = Identity::new(Subject::Library, "AGESA", 0.9);
        identity.version = Some(version.clone());
        identity.evidence.push(Evidence {
            source: "version-string",
            technique: "binary-analysis",
            confidence: 0.9,
            value: format!("AGESA!{id} {version}"),
            offset: Some(offset as u64),
        });
        cx.identity(identity);
    }
}
