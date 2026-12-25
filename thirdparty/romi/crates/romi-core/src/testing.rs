//! Helpers for tests. Only built with the `testing` feature.

use crate::{Bytes, Extractor, Limits, Options, Registry, Select, engine};
use serde_json::Value;
use std::path::Path;

/// A report as a consumer sees it.
#[derive(Debug, Clone, PartialEq)]
pub struct Scanned(pub Value);

/// Scans `data` with the parsers that `register` adds.
pub fn scan(register: impl FnOnce(&mut Registry), data: impl Into<Vec<u8>>) -> Scanned {
    scan_with(register, data, &Limits::default())
}

pub fn scan_with(
    register: impl FnOnce(&mut Registry),
    data: impl Into<Vec<u8>>,
    limits: &Limits,
) -> Scanned {
    run(register, data, limits, None)
}

/// Extracts everything to `dest`, which must not exist.
pub fn extract(
    register: impl FnOnce(&mut Registry),
    data: impl Into<Vec<u8>>,
    limits: &Limits,
    dest: &Path,
) -> Scanned {
    let extractor =
        Extractor::create(dest, &Select::ALL, limits.max_extract).expect("the destination is new");
    run(register, data, limits, Some(extractor))
}

fn run(
    register: impl FnOnce(&mut Registry),
    data: impl Into<Vec<u8>>,
    limits: &Limits,
    extractor: Option<Extractor>,
) -> Scanned {
    let mut registry = Registry::default();
    register(&mut registry);
    let options = Options {
        limits: limits.clone(),
        extractor,
        ..Options::default()
    };
    let report = engine::scan("test.bin", Bytes::from(data.into()), registry, options);
    Scanned(serde_json::to_value(report).expect("a report is valid JSON"))
}

impl Scanned {
    pub fn nodes(&self) -> &[Value] {
        self.0["nodes"].as_array().expect("nodes")
    }

    pub fn root(&self) -> &Value {
        &self.nodes()[0]
    }

    pub fn format(&self, format: &str) -> Vec<&Value> {
        self.nodes()
            .iter()
            .filter(|node| node["format"] == format)
            .collect()
    }

    /// The node with this name. Panics when there is none.
    pub fn named(&self, name: &str) -> &Value {
        let found = self.nodes().iter().find(|node| node["name"] == name);
        found.unwrap_or_else(|| panic!("no node named {name}"))
    }

    /// The filesystem entry with this path. Panics when there is none.
    pub fn path(&self, path: &str) -> &Value {
        let found = self
            .nodes()
            .iter()
            .find(|node| node["attributes"]["path"] == path);
        found.unwrap_or_else(|| panic!("no entry with path {path}"))
    }

    /// All entry paths in report order.
    pub fn paths(&self) -> Vec<&str> {
        self.nodes()
            .iter()
            .filter_map(|node| node["attributes"]["path"].as_str())
            .collect()
    }

    pub fn identities(&self) -> &[Value] {
        self.0["identities"].as_array().expect("identities")
    }

    pub fn sboms(&self) -> &[Value] {
        self.0["sboms"].as_array().expect("sboms")
    }

    /// Codes of all diagnostics, in report order.
    pub fn codes(&self) -> Vec<&str> {
        let diagnostics = self.0["diagnostics"].as_array().expect("diagnostics");
        diagnostics
            .iter()
            .filter_map(|diag| diag["code"].as_str())
            .collect()
    }
}

/// Runs `parser` on damaged forms of `image`: cut short at every length, and
/// with bytes changed. The scans must end without a panic, within small limits.
#[track_caller]
pub fn torture(register: impl Fn(&mut Registry), image: &[u8]) {
    seed(std::panic::Location::caller().file(), image);
    let limits = Limits {
        max_section: 8 << 20,
        max_total: 32 << 20,
        max_nodes: 20_000,
        max_time: std::time::Duration::from_secs(5),
        ..Limits::default()
    };
    let step = (image.len() / 300).max(1);
    for end in (0..image.len()).step_by(step) {
        scan_with(&register, &image[..end], &limits);
    }
    // A fixed sequence, so that a failure can be repeated.
    let mut seed = 0x9e37_79b9_7f4a_7c15_u64;
    let mut next = move || {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed as usize
    };
    if image.is_empty() {
        return;
    }
    for _ in 0..1500 {
        let mut damaged = image.to_vec();
        for _ in 0..=next() % 4 {
            // Headers are near the start, so change them more often.
            let area = if next().is_multiple_of(2) {
                image.len().min(512)
            } else {
                image.len()
            };
            let at = next() % area;
            damaged[at] = match next() % 5 {
                0 => 0,
                1 => 0xff,
                2 => damaged[at].wrapping_add(1),
                3 => 0x80,
                _ => next() as u8,
            };
        }
        scan_with(&register, damaged, &limits);
    }
}

/// Saves `image` as a seed for the fuzz targets when `ROMI_SEEDS` names their
/// corpus directory. The directory of the test tells the target.
fn seed(test: &str, image: &[u8]) {
    let Some(corpus) = std::env::var_os("ROMI_SEEDS") else {
        return;
    };
    let parts: Vec<_> = test.split(['/', '\\']).collect();
    let family = match parts.iter().position(|part| *part == "src") {
        Some(_) if parts.contains(&"romi-sbom") => "sbom",
        Some(src) if parts.len() > src + 2 => parts[src + 1],
        _ => return,
    };
    let save = |target: &str, bytes: &[u8]| {
        let dir = Path::new(&corpus).join(target);
        std::fs::create_dir_all(&dir).expect("the corpus directory can be created");
        let name = engine::sha256(bytes);
        std::fs::write(dir.join(name), bytes).expect("the seed can be written");
    };
    save("scan", image);
    // A first byte that selects no single format, see `fuzz/src/lib.rs`.
    save(family, &[&[0xff], image].concat());
}
