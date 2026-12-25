//! The build configuration that `CONFIG_IKCONFIG` embeds in a kernel: a gzip
//! stream between the markers `IKCFG_ST` and `IKCFG_ED`.

use crate::boot::util::find;
use romi_core::{Algo, Child, Cx, Kind, Result};

const START: &[u8] = b"IKCFG_ST";
const END: &[u8] = b"IKCFG_ED";

/// Where the compressed configuration is.
fn locate(data: &[u8]) -> Option<(usize, usize)> {
    let mut from = 0;
    while let Some(marker) = find(data, START, from) {
        let start = marker + START.len();
        if data.get(start..)?.starts_with(&[0x1f, 0x8b, 0x08]) {
            let end = find(data, END, start)?;
            return Some((start, end - start));
        }
        from = start;
    }
    None
}

fn count(text: &str, suffix: &str) -> usize {
    text.lines()
        .filter(|line| line.starts_with("CONFIG_") && line.ends_with(suffix))
        .count()
}

/// Opens a child for the embedded configuration, if there is one.
pub(super) fn open(cx: &mut Cx<'_>) -> Result<()> {
    let data = cx.data().clone();
    let Some((offset, size)) = locate(&data) else {
        return Ok(());
    };
    let packed = data.slice(offset..offset + size);
    let child = Child::new(Kind::Blob, "kernel-config").name(".config");
    cx.child(child, offset, size, |cx| {
        let decoded = cx.decode(Algo::Gzip, &packed)?;
        cx.set_decoded(Algo::Gzip, decoded.data);
        let text = String::from_utf8_lossy(cx.data()).into_owned();
        cx.attr("builtIn", count(&text, "=y"));
        cx.attr("modules", count(&text, "=m"));
        Ok(())
    })
}
