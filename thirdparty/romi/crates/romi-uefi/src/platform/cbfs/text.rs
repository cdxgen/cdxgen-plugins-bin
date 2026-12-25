//! The version that coreboot records in its `build_info` and `revision`
//! files, which the build writes as text.

use super::header::{Compression, File};
use romi_core::*;

/// Longest value kept from a text file.
const MAX_VALUE: usize = 128;

#[derive(Default)]
pub(super) struct Build {
    version: Option<(String, &'static str)>,
    vendor: Option<String>,
    part: Option<String>,
    revision: Option<String>,
}

fn clean(value: &str) -> Option<String> {
    let value = value.trim().trim_matches('"');
    (!value.is_empty() && value.len() <= MAX_VALUE).then(|| value.to_owned())
}

/// The value of a line such as `NAME: value` or `#define NAME "value"`.
fn value_of(text: &str, name: &str) -> Option<String> {
    text.lines().find_map(|line| {
        let line = line.trim();
        let rest = match line.strip_prefix("#define ") {
            Some(rest) => rest.strip_prefix(name)?.strip_prefix(' ')?,
            None => line.strip_prefix(name)?.strip_prefix(':')?,
        };
        clean(rest)
    })
}

impl Build {
    pub fn read(&mut self, cx: &mut Cx<'_>, file: &File<'_>, data: &[u8]) -> Result<()> {
        if !matches!(file.name.as_str(), "build_info" | "revision") {
            return Ok(());
        }
        // Errors in reading the file are reported on its own node.
        if file.attributes.compression != Compression::None {
            return Ok(());
        }
        cx.tick()?;
        let text = String::from_utf8_lossy(data);
        if file.name == "build_info" {
            if let Some(version) = value_of(&text, "COREBOOT_VERSION") {
                self.version = Some((version, "build_info"));
            }
            self.vendor = value_of(&text, "MAINBOARD_VENDOR");
            self.part = value_of(&text, "MAINBOARD_PART_NUMBER");
        } else {
            if self.version.is_none()
                && let Some(version) = value_of(&text, "COREBOOT_VERSION")
            {
                self.version = Some((version, "revision"));
            }
            self.revision = value_of(&text, "COREBOOT_ORIGIN_GIT_REVISION");
        }
        Ok(())
    }

    pub fn finish(self, cx: &mut Cx<'_>) {
        cx.attr_opt("mainboardVendor", self.vendor);
        cx.attr_opt("mainboardPartNumber", self.part);
        cx.attr_opt("gitRevision", self.revision);
        let Some((version, source)) = self.version else {
            return;
        };
        cx.attr("corebootVersion", version.clone());
        let mut identity = Identity::new(Subject::Firmware, "coreboot", 0.95);
        identity.version = Some(version.clone());
        identity.evidence.push(Evidence {
            source: "version-string",
            technique: "manifest-analysis",
            confidence: 0.95,
            value: format!("{source} COREBOOT_VERSION {version}"),
            offset: None,
        });
        cx.identity(identity);
    }
}
