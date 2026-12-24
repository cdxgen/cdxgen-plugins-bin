//! The memory-safety finding model, shared by rusi's two backends.
//!
//! A finding follows the contract in `scripts/memsafe/README.md` of the
//! plugins repository: one rule id, one CWE, a kind, severity and
//! confidence, a message that names the API and the function, the site, an
//! evidence flow, and a fingerprint that survives unrelated edits. The rule
//! registry and the unsafe API inventory are data, compiled in from the JSON
//! files next to this module, so a rule or an API entry changes without a
//! code change.

use std::path::Path;

use indexmap::IndexMap;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// One step of a finding's evidence flow.
#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct MemorySafetyFlowStep {
    pub file: String,
    pub line: usize,
    pub column: usize,
    /// What the step contributed: `breaks-invariant`, `may-unwind-call`,
    /// `unwind-drop`, `untrusted-call`, `guard-missing`, `index`, `alloc`,
    /// `free`, `escape`, `use-after-free`.
    pub role: String,
    /// The API or fact the step names. Never source text.
    pub note: String,
}

/// One memory-safety finding. The field list is the shared contract; the
/// schema that validates it lives at `scripts/memsafe/finding.schema.json`,
/// and the JSON keys are that schema's camelCase.
#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct MemorySafetyFinding {
    pub rule_id: String,
    pub cwe: u32,
    pub kind: String,
    pub severity: String,
    pub confidence: String,
    pub message: String,
    pub file: String,
    pub line: usize,
    pub column: usize,
    pub function: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub purl: Option<String>,
    pub flow: Vec<MemorySafetyFlowStep>,
    pub fingerprint: String,
}

impl MemorySafetyFinding {
    /// The finding fingerprint: 16 lowercase hex characters, the first 16 of
    /// the SHA-256 of the rule id, the canonical function, the relative file
    /// and the sorted, lowercased API names of the flow. No line numbers go
    /// in, so a finding survives unrelated edits and can be baselined.
    pub fn fingerprint(
        rule_id: &str,
        function: &str,
        file: &str,
        flow: &[MemorySafetyFlowStep],
    ) -> String {
        let mut apis: Vec<String> = flow.iter().map(|step| step.note.to_lowercase()).collect();
        apis.sort();
        apis.dedup();
        let basis = format!("{rule_id}\0{function}\0{file}\0{}", apis.join(","));
        let digest = Sha256::digest(basis.as_bytes());
        let hex: String = digest
            .iter()
            .take(8)
            .map(|byte| format!("{byte:02x}"))
            .collect();
        hex
    }

    /// The stable identity two findings deduplicate on: the rule, the site,
    /// the impl's self type and trait. The site alone is not the identity of
    /// a finding a macro expansion produced: every impl the expansion
    /// generates reports at the invocation, so the self type (which the
    /// SEND rule carries in `function`) and the trait tell the findings
    /// apart. Rules that name an enclosing function keep one finding per
    /// site, because one site belongs to one function.
    pub fn dedup_key(&self) -> String {
        format!(
            "{}#{}:{}#{}#{}#{}",
            self.rule_id,
            self.file,
            self.line,
            self.column,
            self.function,
            impl_trait_of(&self.flow).unwrap_or("-"),
        )
    }
}

/// The trait one `unsafe impl` flow step names: the last segment of the
/// trait path in the step's note, so the compiler arm's
/// `core::marker::Send` spelling and the stable arm's plain `Send` name the
/// same trait. `None` for a finding whose flow carries no `unsafe-impl`
/// step.
pub fn impl_trait_of(flow: &[MemorySafetyFlowStep]) -> Option<&str> {
    let note = &flow.iter().find(|step| step.role == "unsafe-impl")?.note;
    let path = note.strip_prefix("unsafe impl ")?.split(" for ").next()?;
    path.rsplit("::").next()
}

/// The JSON keys the report uses (`memory_safety_findings` and friends) stay
/// snake_case like every other report field.
pub const MEMORY_SAFETY_FINDINGS_KEY: &str = "memory_safety_findings";

// ---------------------------------------------------------------------------
// Rule registry
// ---------------------------------------------------------------------------

/// The severity/confidence vocabulary the contract allows.
pub const SEVERITIES: [&str; 4] = ["critical", "high", "medium", "low"];
pub const CONFIDENCES: [&str; 3] = ["high", "medium", "low"];

/// Map a severity to the SARIF level the contract defines: critical and high
/// to `error`, medium to `warning`, the rest to `note`.
pub fn sarif_level(severity: &str) -> &'static str {
    match severity {
        "critical" | "high" => "error",
        "medium" => "warning",
        _ => "note",
    }
}

/// One registry entry. The registry file is the filtered copy of the shared
/// `scripts/memsafe/rules.json`; the driver's tests hold the two together.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct MemorySafetyRule {
    pub id: String,
    pub tool: String,
    pub class: String,
    pub cwes: Vec<u32>,
    pub kind: String,
    pub severity: String,
    pub confidence: String,
    #[serde(default)]
    pub capabilities: Vec<String>,
    #[serde(default)]
    pub confidence_by_cwe: IndexMap<String, String>,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MemorySafetyRuleRegistry {
    pub version: u32,
    #[serde(default)]
    pub comment: Vec<String>,
    pub rules: Vec<MemorySafetyRule>,
}

impl MemorySafetyRuleRegistry {
    /// The registry compiled into this binary.
    pub fn builtin() -> Self {
        serde_json::from_str(include_str!("memsafe-rules.json"))
            .expect("the compiled-in rule registry must parse")
    }

    pub fn rule(&self, id: &str) -> Option<&MemorySafetyRule> {
        self.rules.iter().find(|rule| rule.id == id)
    }

    /// The confidence a rule's finding on `cwe` carries by default: the
    /// per-CWE override when the registry names one, else the rule's own.
    pub fn confidence_for(&self, rule: &MemorySafetyRule, cwe: u32) -> String {
        rule.confidence_by_cwe
            .get(&cwe.to_string())
            .cloned()
            .unwrap_or_else(|| rule.confidence.clone())
    }

    /// Fill a finding's metadata from its rule: kind, severity, the message
    /// template with `{api}` and `{function}` filled, and the fingerprint.
    /// The caller supplies the confidence, because evidence may raise or
    /// lower it.
    #[allow(clippy::too_many_arguments)]
    pub fn build_finding(
        &self,
        rule_id: &str,
        cwe: u32,
        confidence: String,
        message_api: &str,
        function: &str,
        file: &str,
        line: usize,
        column: usize,
        flow: Vec<MemorySafetyFlowStep>,
        purl: Option<String>,
    ) -> Option<MemorySafetyFinding> {
        let rule = self.rule(rule_id)?;
        let message = rule
            .message
            .replace("{api}", message_api)
            .replace("{function}", function);
        Some(MemorySafetyFinding {
            rule_id: rule.id.clone(),
            cwe,
            kind: rule.kind.clone(),
            severity: rule.severity.clone(),
            confidence,
            message,
            file: file.to_string(),
            line,
            column,
            function: function.to_string(),
            purl,
            fingerprint: MemorySafetyFinding::fingerprint(rule_id, function, file, &flow),
            flow,
        })
    }
}

// ---------------------------------------------------------------------------
// Unsafe API inventory
// ---------------------------------------------------------------------------

/// An API path as entries and callees are compared. The compiler prints the
/// facade path a call can be written with (`std::slice::from_raw_parts`,
/// `std::mem::ManuallyDrop::<T>::new`) where an entry names the definition
/// (`core::slice::raw::from_raw_parts`), so a leading `std` or `alloc` reads
/// as `core`, the private `raw` module is left out of those paths, and
/// generic argument segments are left out of every path.
fn canonical_api_path(path: &str) -> String {
    let mut segments = Vec::new();
    let mut depth = 0usize;
    let mut start = 0;
    let path = path.trim_start_matches(':');
    for (index, byte) in path.bytes().enumerate() {
        match byte {
            b'<' => depth += 1,
            // The `>` of a `->` in a function type closes nothing.
            b'>' if !path[..index].ends_with('-') => depth = depth.saturating_sub(1),
            b':' if depth == 0 => {
                segments.push(&path[start..index]);
                start = index + 1;
            }
            _ => {}
        }
    }
    segments.push(&path[start..]);
    segments.retain(|segment| !segment.is_empty() && !segment.starts_with('<'));
    if matches!(segments.first(), Some(&("core" | "std" | "alloc"))) {
        segments[0] = "core";
        segments.retain(|segment| *segment != "raw");
    }
    segments.join("::")
}

/// One unsafe API: what each argument means and what a call breaks.
#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct MemoryApiEntry {
    /// The inventory key. A `--memory-api-config` entry with the same name
    /// replaces this one.
    pub name: String,
    /// The callee path the call matches as a suffix (`core::ptr::read`), or
    /// a bare method name (`set_len`) matched on the callee's last segment.
    pub path: String,
    /// When set, the receiver type the compiler prints must contain this
    /// text (`Vec`, `MaybeUninit`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub receiver_contains: Option<String>,
    /// Argument roles, 1-based, receiver included.
    #[serde(default)]
    pub roles: IndexMap<String, u32>,
    /// The invariant a call breaks: `len`, `init`, `ownership-dup`, `utf8`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub breaks: Option<String>,
    /// What a call restores instead of breaking: `ownership` for the calls
    /// that disarm a drop.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub restores: Option<String>,
    /// The process-wide state a call writes (`environ`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub writes_global: Option<String>,
    /// Whether a call runs the exit handlers (`libc::exit`,
    /// `std::process::exit`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub runs_exit_handlers: Option<bool>,
    /// The kind of process resource a call releases (`mapping`,
    /// `signal-stack`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub releases_process_resource: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MemoryApiInventory {
    pub version: u32,
    #[serde(default)]
    pub comment: Vec<String>,
    pub apis: Vec<MemoryApiEntry>,
}

impl MemoryApiInventory {
    /// The inventory compiled into this binary.
    pub fn builtin() -> Self {
        serde_json::from_str(include_str!("memory-apis.json"))
            .expect("the compiled-in API inventory must parse")
    }

    /// The builtin inventory with a `--memory-api-config` file applied:
    /// entries replace the builtins by name and add the ones that are new.
    pub fn with_config_file(path: &Path) -> Result<Self, String> {
        let content = std::fs::read_to_string(path)
            .map_err(|error| format!("{}: {error}", path.display()))?;
        Self::with_config(&content)
    }

    /// Apply a config document given as text.
    pub fn with_config(content: &str) -> Result<Self, String> {
        let mut merged = Self::builtin();
        let overrides: MemoryApiInventory =
            serde_json::from_str(content).map_err(|error| format!("memory API config: {error}"))?;
        for entry in overrides.apis {
            if let Some(existing) = merged.apis.iter_mut().find(|api| api.name == entry.name) {
                *existing = entry;
            } else {
                merged.apis.push(entry);
            }
        }
        Ok(merged)
    }

    /// The entry a call matches. `callee` is the callee path the backend
    /// resolved (`alloc::vec::Vec::set_len`, `core::ptr::read`); a bare
    /// method entry (`set_len`) matches the callee's last segment only when
    /// no entry with a longer path matched, so `core::ptr::read` wins over
    /// a hypothetical `read` entry. `receiver` is the receiver type the
    /// backend printed, for the entries that need it.
    pub fn match_call<'a>(
        &'a self,
        callee: &str,
        receiver: Option<&str>,
    ) -> Option<&'a MemoryApiEntry> {
        let callee_trimmed = canonical_api_path(callee);
        let callee_trimmed = callee_trimmed.as_str();
        let last_segment = callee_trimmed.rsplit("::").next().unwrap_or(callee_trimmed);
        let mut best: Option<&MemoryApiEntry> = None;
        for entry in &self.apis {
            let matched = if entry.path.contains("::") {
                callee_trimmed.ends_with(canonical_api_path(&entry.path).as_str())
            } else {
                // A bare name matches the callee's last segment, the way a
                // method call or a short function import spells it.
                last_segment == entry.path || callee_trimmed.ends_with(&format!("::{}", entry.path))
            };
            if !matched {
                continue;
            }
            // A receiver constraint only ever narrows: when the backend
            // could not print a receiver type, the path match stands.
            if let (Some(contains), Some(receiver)) = (&entry.receiver_contains, receiver)
                && !receiver.contains(contains.as_str())
            {
                continue;
            }
            // Prefer the longest matching path: `core::ptr::read` over a
            // bare `read`, `String::from_utf8_unchecked` over
            // `core::str::from_utf8_unchecked` when both match.
            let better = match best {
                None => true,
                Some(current) => entry.path.len() > current.path.len(),
            };
            if better {
                best = Some(entry);
            }
        }
        best
    }
}

// ---------------------------------------------------------------------------
// SARIF
// ---------------------------------------------------------------------------

/// The SARIF 2.1.0 document for findings, the layout
/// `scripts/memsafe/golden-sarif.json` pins: one run, fired rules only in
/// `tool.driver.rules` sorted by id, one result per finding with its flow as
/// a code flow and its fingerprint in `partialFingerprints`.
pub fn sarif_document(
    findings: &[MemorySafetyFinding],
    rules: &MemorySafetyRuleRegistry,
    tool_name: &str,
    tool_version: &str,
    tool_information_uri: &str,
    source_root_uri: &str,
    min_confidence: Option<&str>,
) -> serde_json::Value {
    let rank = |confidence: &str| match confidence {
        "high" => 3,
        "medium" => 2,
        _ => 1,
    };
    let floor = min_confidence.map_or(0, rank);
    let findings: Vec<&MemorySafetyFinding> = findings
        .iter()
        .filter(|finding| rank(&finding.confidence) >= floor)
        .collect();

    let mut used_ids: Vec<&str> = findings
        .iter()
        .map(|finding| finding.rule_id.as_str())
        .collect();
    used_ids.sort_unstable();
    used_ids.dedup();
    let rules_json: Vec<serde_json::Value> = used_ids
        .iter()
        .filter_map(|id| rules.rule(id))
        .map(|rule| {
            let primary_cwe = rule.cwes.first().copied().unwrap_or(0);
            serde_json::json!({
                "id": rule.id,
                "name": rule.kind,
                "shortDescription": {"text": format!("CWE-{primary_cwe} {}", rule.kind)},
                "helpUri": format!("https://cwe.mitre.org/data/definitions/{primary_cwe}.html"),
                "defaultConfiguration": {"level": sarif_level(&rule.severity)},
                "properties": {
                    "tags": ["memory-safety", format!("CWE-{primary_cwe}"), rule.kind],
                    "confidence": rule.confidence,
                },
            })
        })
        .collect();
    let rule_index: IndexMap<&str, usize> = used_ids
        .iter()
        .enumerate()
        .map(|(index, id)| (*id, index))
        .collect();

    let results: Vec<serde_json::Value> = findings
        .iter()
        .map(|finding| {
            let steps: Vec<serde_json::Value> = finding
                .flow
                .iter()
                .map(|step| {
                    serde_json::json!({
                        "location": {
                            "physicalLocation": {
                                "artifactLocation": {
                                    "uri": step.file,
                                    "uriBaseId": "%SRCROOT%",
                                },
                                "region": {
                                    "startLine": step.line,
                                    "startColumn": step.column,
                                },
                            },
                            "message": {"text": format!("{}: {}", step.role, step.note)},
                        }
                    })
                })
                .collect();
            serde_json::json!({
                "ruleId": finding.rule_id,
                "ruleIndex": rule_index.get(finding.rule_id.as_str()).copied().unwrap_or(0),
                "level": sarif_level(&finding.severity),
                "message": {"text": finding.message},
                "locations": [{
                    "physicalLocation": {
                        "artifactLocation": {
                            "uri": finding.file,
                            "uriBaseId": "%SRCROOT%",
                        },
                        "region": {
                            "startLine": finding.line,
                            "startColumn": finding.column,
                        },
                    },
                }],
                "partialFingerprints": {
                    "memorySafetyFinding/v1": finding.fingerprint,
                },
                "codeFlows": [{
                    "threadFlows": [{"locations": steps}],
                }],
            })
        })
        .collect();

    serde_json::json!({
        "$schema": "https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {
                "name": tool_name,
                "informationUri": tool_information_uri,
                "version": tool_version,
                "rules": rules_json,
            }},
            "originalUriBaseIds": {"%SRCROOT%": {"uri": source_root_uri}},
            "results": results,
        }],
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registry_holds_the_ten_rusi_rules() {
        let registry = MemorySafetyRuleRegistry::builtin();
        assert_eq!(registry.rules.len(), 10);
        assert!(registry.rule("RUSI-MS-SEND-001").is_some());
        assert!(registry.rule("RUSI-MS-PANIC-003").is_some());
        assert!(registry.rule("RUSI-MS-SYS-003").is_some());
    }

    #[test]
    fn inventory_loads_and_matches_by_path_and_receiver() {
        let inventory = MemoryApiInventory::builtin();
        assert!(inventory.apis.len() >= 30);
        let set_len = inventory
            .match_call("alloc::vec::Vec::set_len", Some("alloc::vec::Vec<u8>"))
            .expect("set_len matches");
        assert_eq!(set_len.name, "vec-set-len");
        assert_eq!(set_len.breaks.as_deref(), Some("len"));
        let ptr_read = inventory
            .match_call("core::ptr::read", None)
            .expect("ptr::read matches");
        assert_eq!(ptr_read.name, "ptr-read");
        let exit = inventory
            .match_call("std::process::exit", None)
            .expect("process::exit matches");
        assert_eq!(exit.runs_exit_handlers, Some(true));
        // A bare method name matches on the callee's last segment, with or
        // without a receiver type to narrow it.
        assert!(inventory.match_call("set_len", Some("Vec<u8>")).is_some());
        let bare = inventory
            .match_call("set_len", None)
            .expect("bare names match");
        assert_eq!(bare.name, "vec-set-len");
        // A receiver constraint narrows when the receiver is known.
        assert!(
            inventory
                .match_call("assume_init", Some("core::mem::MaybeUninit<u8>"))
                .is_some()
        );
        assert!(
            inventory
                .match_call("assume_init", Some("alloc::vec::Vec<u8>"))
                .is_none()
        );
        // The longer path wins over a shorter one.
        let forget = inventory.match_call("core::mem::forget", None).unwrap();
        assert_eq!(forget.name, "mem-forget");
    }

    #[test]
    fn inventory_matches_the_paths_the_compiler_prints() {
        let inventory = MemoryApiInventory::builtin();
        let name = |callee: &str, receiver: Option<&str>| {
            inventory
                .match_call(callee, receiver)
                .map(|entry| entry.name.as_str())
        };
        for (callee, entry) in [
            ("std::slice::from_raw_parts", "slice-from_raw_parts"),
            ("core::slice::from_raw_parts", "slice-from_raw_parts"),
            ("std::slice::from_raw_parts_mut", "slice-from_raw_parts_mut"),
            ("std::ptr::read", "ptr-read"),
            ("std::mem::forget", "mem-forget"),
            ("std::str::from_utf8_unchecked", "str-from_utf8_unchecked"),
            ("std::mem::ManuallyDrop::<T>::new", "manuallydrop-new"),
            (
                "std::mem::ManuallyDrop::<std::vec::Vec<u8>>::new",
                "manuallydrop-new",
            ),
        ] {
            assert_eq!(name(callee, None), Some(entry), "{callee}");
        }
        assert_eq!(
            name(
                "std::ptr::const_ptr::<impl *const T>::cast_slice",
                Some("*const u8")
            ),
            Some("ptr-cast-slice")
        );
        assert_eq!(
            name(
                "std::ptr::NonNull::<T>::cast_slice",
                Some("std::ptr::NonNull<u8>")
            ),
            Some("nonnull-cast-slice")
        );
        // Only the standard library's `raw` modules are private detail.
        assert_eq!(
            super::canonical_api_path("my_lib::raw::free"),
            "my_lib::raw::free"
        );
        // A checked cast is not in the inventory.
        assert_eq!(
            name(
                "std::ptr::const_ptr::<impl *const T>::try_cast_aligned",
                Some("*const u8")
            ),
            None
        );
    }

    #[test]
    fn config_replaces_entries_by_name() {
        let merged = MemoryApiInventory::with_config(
            r#"{"version":1,"apis":[{"name":"vec-set-len","path":"set_len","receiverContains":"Vec","roles":{"len":2},"restores":"len"}]}"#,
        )
        .expect("config parses");
        let entry = merged
            .apis
            .iter()
            .find(|api| api.name == "vec-set-len")
            .unwrap();
        assert_eq!(entry.breaks, None);
        assert_eq!(entry.restores.as_deref(), Some("len"));
        let error = MemoryApiInventory::with_config("not json").unwrap_err();
        assert!(error.contains("memory API config"));
    }

    #[test]
    fn fingerprint_matches_the_shared_golden() {
        // scripts/memsafe/golden-finding.json carries this fingerprint; the
        // Node tests hold it against the same computation.
        let flow = vec![
            MemorySafetyFlowStep {
                file: "src/find.rs".into(),
                line: 41,
                column: 12,
                role: "untrusted-call".into(),
                note: "Borrow::borrow".into(),
            },
            MemorySafetyFlowStep {
                file: "src/find.rs".into(),
                line: 42,
                column: 9,
                role: "index".into(),
                note: "get_unchecked".into(),
            },
        ];
        let fingerprint = MemorySafetyFinding::fingerprint(
            "RUSI-MS-TRUST-001",
            "find_byte",
            "src/find.rs",
            &flow,
        );
        assert_eq!(fingerprint, "476f38d3ab67ca38");
    }

    /// The vendored rule table must equal the shared registry's rusi
    /// entries, so the two stay one contract. The shared file only exists
    /// in the plugins repository checkout; elsewhere the test steps aside.
    #[test]
    fn vendored_rules_match_the_shared_registry() {
        let shared = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../../../scripts/memsafe/rules.json");
        let Ok(text) = std::fs::read_to_string(&shared) else {
            return;
        };
        let shared: serde_json::Value = serde_json::from_str(&text).expect("shared rules parse");
        let ours = MemorySafetyRuleRegistry::builtin();
        let mut expected: Vec<&serde_json::Value> = shared["rules"]
            .as_array()
            .expect("rules array")
            .iter()
            .filter(|rule| rule["tool"] == "rusi")
            .collect();
        let mut actual: Vec<&MemorySafetyRule> = ours.rules.iter().collect();
        // The expected side is a Vec<&Value>, so the key closure reads
        // through two references.
        let key = |rule: &&serde_json::Value| rule["id"].as_str().unwrap_or("").to_string();
        expected.sort_by_key(key);
        actual.sort_by(|a, b| a.id.cmp(&b.id));
        assert_eq!(actual.len(), expected.len(), "rule count drift");
        for (ours, theirs) in actual.iter().zip(expected.iter()) {
            assert_eq!(ours.id, theirs["id"], "rule order drift");
            assert_eq!(
                serde_json::json!(ours.cwes),
                theirs["cwes"],
                "cwe drift for {}",
                ours.id
            );
            assert_eq!(ours.kind, theirs["kind"], "kind drift for {}", ours.id);
            assert_eq!(
                ours.severity, theirs["severity"],
                "severity drift for {}",
                ours.id
            );
            assert_eq!(
                ours.confidence, theirs["confidence"],
                "confidence drift for {}",
                ours.id
            );
            assert_eq!(
                ours.message, theirs["message"],
                "message drift for {}",
                ours.id
            );
        }
    }

    #[test]
    fn sarif_document_matches_the_shared_layout() {
        let registry = MemorySafetyRuleRegistry::builtin();
        let finding = registry
            .build_finding(
                "RUSI-MS-TRUST-001",
                125,
                "medium".into(),
                "Borrow::borrow",
                "find_byte",
                "src/find.rs",
                42,
                9,
                vec![
                    MemorySafetyFlowStep {
                        file: "src/find.rs".into(),
                        line: 41,
                        column: 12,
                        role: "untrusted-call".into(),
                        note: "Borrow::borrow".into(),
                    },
                    MemorySafetyFlowStep {
                        file: "src/find.rs".into(),
                        line: 42,
                        column: 9,
                        role: "index".into(),
                        note: "get_unchecked".into(),
                    },
                ],
                None,
            )
            .expect("rule exists");
        let document = sarif_document(
            std::slice::from_ref(&finding),
            &registry,
            "rusi",
            "test",
            "https://example.test",
            "file:///project/",
            None,
        );
        let result = &document["runs"][0]["results"][0];
        assert_eq!(result["ruleId"], "RUSI-MS-TRUST-001");
        assert_eq!(result["level"], "error");
        assert_eq!(
            result["partialFingerprints"]["memorySafetyFinding/v1"],
            "476f38d3ab67ca38"
        );
        assert_eq!(
            result["codeFlows"][0]["threadFlows"][0]["locations"]
                .as_array()
                .unwrap()
                .len(),
            2
        );
        let rule = &document["runs"][0]["tool"]["driver"]["rules"][0];
        assert_eq!(rule["defaultConfiguration"]["level"], "error");
        // The message names the API and the function and nothing else.
        assert_eq!(
            result["message"]["text"],
            "find_byte sizes or indexes memory with the result of the untrusted method Borrow::borrow"
        );
        // A confidence floor filters findings.
        let filtered = sarif_document(
            &[finding],
            &registry,
            "rusi",
            "test",
            "https://example.test",
            "file:///project/",
            Some("high"),
        );
        assert_eq!(filtered["runs"][0]["results"].as_array().unwrap().len(), 0);
    }
}
