//! Small helpers that several boot formats use.

use romi_core::{Cx, Evidence, Identity, Subject};

/// The first place at or after `from` where `needle` starts.
pub(super) fn find(data: &[u8], needle: &[u8], from: usize) -> Option<usize> {
    let first = *needle.first()?;
    let mut at = from;
    loop {
        let rest = data.get(at..)?;
        let found = at + rest.iter().position(|byte| *byte == first)?;
        if data.get(found..)?.starts_with(needle) {
            return Some(found);
        }
        at = found + 1;
    }
}

/// True for a path inside a filesystem whose file may be part of the boot
/// process. Filesystems hold thousands of compressed manual pages, fonts and
/// kernel modules, which are not worth opening.
pub(super) fn is_boot_material(path: &str) -> bool {
    let path = path.trim_start_matches('/');
    let under_boot = path.starts_with("boot/") || path.contains("/boot/");
    let firmware = path.starts_with("lib/firmware/") || path.contains("/lib/firmware/");
    let name = path.rsplit('/').next().unwrap_or(path);
    let lower = name.to_ascii_lowercase();
    under_boot
        || firmware
        || ["initrd", "initramfs", "vmlinu", "ucode"]
            .iter()
            .any(|part| lower.contains(part))
        || ["Image", "uImage"].iter().any(|part| name.contains(part))
        || lower
            .split(|c: char| !c.is_ascii_alphanumeric())
            .any(|word| word == "fit" || word == "itb")
}

/// Records an identity whose evidence is a string in the node's data.
pub(super) fn string_identity(
    cx: &mut Cx<'_>,
    subject: Subject,
    name: &str,
    version: Option<String>,
    confidence: f64,
    value: &str,
    offset: usize,
) {
    let mut identity = Identity::new(subject, name, confidence);
    identity.version = version;
    identity.evidence.push(Evidence {
        source: "version-string",
        technique: "binary-analysis",
        confidence,
        value: value.chars().take(512).collect(),
        offset: Some(offset as u64),
    });
    cx.identity(identity);
}

/// The printable text from `at` up to a NUL, a line break or `limit` bytes.
pub(super) fn line_at(data: &[u8], at: usize, limit: usize) -> &[u8] {
    let rest = data.get(at..).unwrap_or_default();
    let end = rest
        .iter()
        .take(limit)
        .position(|byte| *byte < 0x20 && *byte != b'\t')
        .unwrap_or(rest.len().min(limit));
    rest.get(..end).unwrap_or_default()
}

/// True when the data looks like a disk, flash or filesystem image that holds
/// other images, so that a string in it does not describe the whole of it.
pub(super) fn holds_other_images(data: &[u8]) -> bool {
    let magic_at = |offset: usize, magic: &[u8]| {
        data.get(offset..)
            .is_some_and(|rest| rest.starts_with(magic))
    };
    // A partition table or FAT boot sector, ext, tar and cpio.
    if magic_at(510, &[0x55, 0xaa])
        || magic_at(1080, &[0x53, 0xef])
        || magic_at(257, b"ustar")
        || magic_at(0, b"07070")
        || starts_other_image(data)
    {
        return true;
    }
    // SquashFS, UBI or a uImage header on a 4 KiB boundary.
    (4096..data.len())
        .step_by(4096)
        .any(|offset| starts_other_image(data.get(offset..).unwrap_or_default()))
}

/// True at the start of a SquashFS, UBI or uImage image. The magic of uImage
/// also occurs inside programs, so its header checksum must hold.
pub(super) fn starts_other_image(data: &[u8]) -> bool {
    data.starts_with(b"hsqs") || data.starts_with(b"UBI#") || crate::boot::uimage::is_header(data)
}

/// Parts of a name that mark its value as a secret.
const SECRET_NAMES: [&str; 6] = ["pass", "secret", "token", "key", "psk", "auth"];
/// What a secret is replaced with.
const MASK: &str = "***";

/// Whether the value of `name` should not be reported.
pub(super) fn is_secret_name(name: &str) -> bool {
    let name = name.to_ascii_lowercase();
    SECRET_NAMES.iter().any(|part| name.contains(part))
}

/// Where the value that starts at `from` ends: at the closing quote of a quoted
/// value, or else before the next byte that `stops` accepts outside quotes.
fn value_end(text: &[u8], from: usize, stops: impl Fn(u8) -> bool) -> usize {
    let mut quote = None;
    let mut at = from;
    while let Some(&byte) = text.get(at) {
        match quote {
            Some(open) if byte == open => quote = None,
            Some(_) => {}
            None if byte == b'"' || byte == b'\'' => quote = Some(byte),
            None if stops(byte) => break,
            None => {}
        }
        if byte == b'\\' {
            at += 1;
        }
        at += 1;
    }
    at.min(text.len())
}

/// The ranges of `name=value` whose name marks a secret.
fn assigned_secrets(text: &[u8], found: &mut Vec<(usize, usize)>) {
    let named = |byte: u8| byte.is_ascii_alphanumeric() || b"_.-".contains(&byte);
    let mut name = 0;
    let mut at = 0;
    while let Some(&byte) = text.get(at) {
        at += 1;
        if byte == b'=' {
            let word = String::from_utf8_lossy(text.get(name..at - 1).unwrap_or_default());
            if is_secret_name(&word) {
                // A quoted value may hold spaces. An unquoted one ends at a
                // space or at the end of a command.
                let end = match text.get(at) {
                    Some(&open @ (b'"' | b'\'')) => text
                        .iter()
                        .skip(at + 1)
                        .position(|byte| *byte == open)
                        .map_or(text.len(), |close| at + close + 2),
                    _ => value_end(text, at, |byte| byte.is_ascii_whitespace() || byte == b';'),
                };
                if end > at {
                    found.push((at, end));
                    at = end;
                }
            }
        }
        if !named(byte) {
            name = at;
        }
    }
}

/// The ranges of the values that `setenv name value` and `env set name value`
/// give to secret names. The value is the rest of the command.
fn set_secrets(text: &[u8], found: &mut Vec<(usize, usize)>) {
    let blank = |byte: u8| byte == b' ' || byte == b'\t';
    let word_end = |from: usize| {
        let length = text
            .iter()
            .skip(from)
            .position(|byte| byte.is_ascii_whitespace() || b";\"'".contains(byte));
        length.map_or(text.len(), |length| from + length)
    };
    let next_word = |from: usize| {
        let skipped = text.iter().skip(from).position(|byte| !blank(*byte))?;
        Some((from + skipped, word_end(from + skipped)))
    };
    for command in [&b"setenv"[..], b"env set"] {
        let mut from = 0;
        while let Some(at) = find(text, command, from) {
            from = at + command.len();
            let mut word = next_word(from);
            while let Some((start, end)) = word
                && text.get(start) == Some(&b'-')
            {
                word = next_word(end);
            }
            let Some((start, end)) = word else {
                continue;
            };
            let name = String::from_utf8_lossy(text.get(start..end).unwrap_or_default());
            if !is_secret_name(&name) {
                continue;
            }
            let Some((value, _)) = next_word(end) else {
                continue;
            };
            // A quote that opened before the command closes it.
            let before = text.get(..at).and_then(|before| before.last());
            let closing = before.filter(|byte| matches!(byte, b'"' | b'\''));
            let stop = value_end(text, value, |byte| {
                byte == b';' || byte == b'\n' || byte == b'&' || byte == b'|'
            });
            let stop = closing
                .and_then(|quote| {
                    let rest = text.get(value..stop)?;
                    rest.iter().position(|byte| byte == quote)
                })
                .map_or(stop, |length| value + length);
            if stop > value {
                found.push((value, stop));
                from = stop;
            }
        }
    }
}

/// A command line or a script with the values of its secrets replaced.
pub(super) fn mask_secrets(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut found = Vec::new();
    assigned_secrets(bytes, &mut found);
    set_secrets(bytes, &mut found);
    found.sort_unstable();
    let mut out = Vec::new();
    let mut done = 0;
    for (start, end) in found {
        if start >= done {
            out.extend_from_slice(bytes.get(done..start).unwrap_or_default());
            out.extend_from_slice(MASK.as_bytes());
        }
        done = done.max(end);
    }
    out.extend_from_slice(bytes.get(done..).unwrap_or_default());
    String::from_utf8_lossy(&out).into_owned()
}

#[cfg(test)]
mod tests {
    use super::mask_secrets;

    #[test]
    fn values_of_secret_names_are_masked() {
        for (text, expected) in [
            ("console=ttyS0 root=/dev/sda", "console=ttyS0 root=/dev/sda"),
            ("a=1 Password=hunter2 b=2", "a=1 Password=*** b=2"),
            ("wifi.psk=\"two words\" x", "wifi.psk=*** x"),
            (
                "rootflags=user=a,passwd=b ro",
                "rootflags=user=a,passwd=*** ro",
            ),
            ("authkey=abc; boot", "authkey=***; boot"),
            (
                "setenv serverpass a b; run x",
                "setenv serverpass ***; run x",
            ),
            (
                "env set -f API_TOKEN abc&&boot",
                "env set -f API_TOKEN ***&&boot",
            ),
            (
                "setenv x \"setenv secret s\"; run y",
                "setenv x \"setenv secret ***\"; run y",
            ),
            (
                "setenv bootargs password=p quiet",
                "setenv bootargs password=*** quiet",
            ),
            ("setenv ipaddr 10.0.0.1", "setenv ipaddr 10.0.0.1"),
            ("token=", "token="),
        ] {
            assert_eq!(mask_secrets(text), expected, "{text}");
        }
    }
}
