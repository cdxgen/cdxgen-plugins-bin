//! The embedded list of EDK II module GUIDs, which
//! `tools/edk2_guid_db.py` generates from the .inf files of the stable tags.

use std::collections::BTreeMap;
use std::sync::OnceLock;

const DATA: &str = include_str!("edk2_guids.tsv");

/// One module that used a GUID.
#[derive(Debug, Clone, Copy)]
pub struct Module {
    pub name: &'static str,
    pub kind: &'static str,
    pub inf_path: &'static str,
    /// The tags that contain it, as indexes into the list of tags.
    pub tags: &'static str,
}

#[derive(Debug, Default)]
struct Database {
    version: &'static str,
    tags: Vec<&'static str>,
    modules: BTreeMap<&'static str, Vec<Module>>,
}

fn parse(data: &'static str) -> Database {
    let mut database = Database::default();
    for line in data.lines().filter(|line| !line.starts_with('#')) {
        let mut fields = line.split('\t');
        match (fields.next(), fields.next(), fields.next(), fields.next()) {
            (Some("version"), Some(version), ..) => database.version = version,
            (Some("tags"), Some(tags), ..) => database.tags = tags.split(' ').collect(),
            (Some(guid), Some(name), Some(kind), Some(inf_path)) => {
                let tags = fields.next().unwrap_or_default();
                database.modules.entry(guid).or_default().push(Module {
                    name,
                    kind,
                    inf_path,
                    tags,
                });
            }
            _ => {}
        }
    }
    database
}

fn database() -> &'static Database {
    static DATABASE: OnceLock<Database> = OnceLock::new();
    DATABASE.get_or_init(|| parse(DATA))
}

/// The version of the embedded database, for the report.
pub fn database_version() -> &'static str {
    database().version
}

/// The modules that used `guid`, written in upper case with hyphens. Those of
/// the latest releases come first.
pub fn lookup(guid: &str) -> Vec<Module> {
    let mut found = database().modules.get(guid).cloned().unwrap_or_default();
    found.sort_by_key(|module| std::cmp::Reverse(last_tag(module)));
    found
}

fn last_tag(module: &Module) -> usize {
    let last = module.tags.rsplit([',', '-']).next();
    last.and_then(|number| number.parse().ok()).unwrap_or(0)
}

/// The first and last release that had the module.
pub fn releases(module: &Module) -> Option<(&'static str, &'static str)> {
    let first = module
        .tags
        .split([',', '-'])
        .next()?
        .parse::<usize>()
        .ok()?;
    let tags = &database().tags;
    Some((tags.get(first)?, tags.get(last_tag(module))?))
}
