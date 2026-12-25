//! Which module a file is. Every signal that the image offers is recorded with
//! its source, strongest first.

use super::database;
use super::debug_path::{self, Module};
use super::guid::Guid;
use super::image::{Image, machine_name, subsystem_name};
use romi_core::{Code, Cx, Error, Evidence, Identity, Subject};

/// Most database entries of one GUID that become evidence.
const MAX_CANDIDATES: usize = 4;

/// Endings of names that only tell the architecture or the phase apart.
const VARIANTS: [&str; 14] = [
    "standalonemm",
    "runtimedxe",
    "aarch64",
    "riscv64",
    "loongarch64",
    "ia32",
    "x64",
    "arm",
    "peim",
    "pei",
    "dxe",
    "smm",
    "driver",
    "app",
];

/// What the sections of a file say.
#[derive(Debug)]
pub struct Facts {
    pub guid: Guid,
    pub ui_name: Option<String>,
    pub version: Option<(u16, String)>,
    debug_path: Option<String>,
    /// Machine and subsystem of the first image.
    header: Option<(u16, u16)>,
}

impl Facts {
    pub fn new(guid: Guid) -> Self {
        Self {
            guid,
            ui_name: None,
            version: None,
            debug_path: None,
            header: None,
        }
    }

    pub fn image(&mut self, image: &Image) {
        self.header.get_or_insert((image.machine, image.subsystem));
        if self.debug_path.is_none() {
            self.debug_path.clone_from(&image.debug_path);
        }
    }

    pub fn guid_name(&self) -> Option<String> {
        file_name(self.guid).map(str::to_owned)
    }
}

/// The name the database gives a file GUID.
pub fn file_name(guid: Guid) -> Option<&'static str> {
    database::lookup(&guid.to_string()).first().map(|m| m.name)
}

fn normalized(name: &str) -> String {
    let mut name: String = name
        .chars()
        .filter(char::is_ascii_alphanumeric)
        .map(|c| c.to_ascii_lowercase())
        .collect();
    while let Some(shorter) = VARIANTS
        .iter()
        .find_map(|end| name.strip_suffix(end).filter(|rest| !rest.is_empty()))
    {
        name.truncate(shorter.len());
    }
    name
}

fn evidence(
    source: &'static str,
    technique: &'static str,
    confidence: f64,
    value: impl Into<String>,
) -> Evidence {
    Evidence {
        source,
        technique,
        confidence,
        value: value.into(),
        offset: None,
    }
}

/// The evidence of a debug path and the identity fields that it gives.
fn from_debug_path(identity: &mut Identity, path: &str, module: &Module) {
    identity.version.clone_from(&module.release);
    identity.group.clone_from(&module.package);
    // A path without the layout of an EDK II build is only a file name.
    let confidence = if module.directory.is_some() {
        0.9
    } else {
        0.55
    };
    identity
        .evidence
        .push(evidence("debug-path", "binary-analysis", confidence, path));
}

/// Records the identity of the file that `cx` describes, and names its node.
pub fn record(cx: &mut Cx<'_>, facts: &Facts) {
    let candidates = database::lookup(&facts.guid.to_string());
    let guid_name = candidates.first().map(|m| m.name);
    if let Some(name) = facts.ui_name.as_deref().or(guid_name) {
        cx.set_name(name);
    }

    // Only files with an executable image are modules.
    if facts.header.is_none() {
        return;
    }
    let module = facts.debug_path.as_deref().and_then(debug_path::parse);
    let built = module.as_ref().filter(|m| m.directory.is_some());
    let name = built
        .map(|m| m.name.as_str())
        .or(facts.ui_name.as_deref())
        .or(module.as_ref().map(|m| m.name.as_str()))
        .or(guid_name);
    let Some(name) = name.filter(|name| !name.is_empty()) else {
        return;
    };
    let mut identity = Identity::new(Subject::Module, name, 0.0);
    if let (Some(path), Some(module)) = (&facts.debug_path, &module) {
        from_debug_path(&mut identity, path, module);
    }
    if let Some((build, version)) = &facts.version {
        let value = format!("{version} build {build}");
        identity
            .evidence
            .push(evidence("version-section", "manifest-analysis", 0.7, value));
        if identity.version.is_none() && !version.is_empty() {
            identity.version = Some(version.clone());
        }
    }
    if let Some(ui) = &facts.ui_name {
        identity.evidence.push(evidence(
            "ui-section",
            "manifest-analysis",
            0.6,
            ui.as_str(),
        ));
    }
    for candidate in candidates.iter().take(MAX_CANDIDATES) {
        let releases = database::releases(candidate)
            .map(|(first, last)| format!(" in {first} to {last}"))
            .unwrap_or_default();
        let value = format!(
            "{} is {} ({}, {}){releases}",
            facts.guid, candidate.name, candidate.kind, candidate.inf_path
        );
        identity
            .evidence
            .push(evidence("guid-database", "hash-comparison", 0.5, value));
    }
    if identity.group.is_none() {
        identity.group = candidates
            .iter()
            .find(|c| normalized(c.name) == normalized(name))
            .and_then(|c| c.inf_path.split('/').find(|part| part.ends_with("Pkg")))
            .map(str::to_owned);
    }
    if let Some((machine, subsystem)) = facts.header {
        let value = format!("{} {}", machine_name(machine), subsystem_name(subsystem));
        identity
            .evidence
            .push(evidence("pe-header", "binary-analysis", 0.1, value));
    }
    identity.confidence = identity
        .evidence
        .iter()
        .map(|e| e.confidence)
        .fold(0.0, f64::max);

    if let Some(ui) = &facts.ui_name
        && !candidates.is_empty()
        && !candidates
            .iter()
            .any(|c| normalized(c.name) == normalized(ui))
    {
        let message = format!(
            "the GUID database names this file {}, its UI section {ui}",
            guid_name.unwrap_or_default()
        );
        cx.diag(Error::new(Code::IdentityConflict, message));
    }
    cx.identity(identity);
}

/// Records what a debug path says about an image outside a firmware volume.
pub fn record_standalone(cx: &mut Cx<'_>, path: &str, module: &Module) {
    // A path without the layout of an EDK II build is only a file name.
    if module.directory.is_none() {
        return;
    }
    let mut identity = Identity::new(Subject::Module, module.name.as_str(), 0.9);
    from_debug_path(&mut identity, path, module);
    cx.identity(identity);
}
