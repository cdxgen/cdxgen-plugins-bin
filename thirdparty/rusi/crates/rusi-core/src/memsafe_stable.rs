//! The stable backend's memory-safety additions.
//!
//! The plan for the memory-safety mode gives the stable backend two jobs
//! beside its coarse `unsafe-code` signals: recording the `unsafe impl` facts
//! the SEND rule reads, the way the compiler backend's item pass records them
//! from HIR, and recording the calls the unsafe API inventory matches, as
//! low-confidence signals. Both come from the syntax tree alone, so they
//! carry the lowest confidence the shared contract allows; the compiler
//! backend's MIR stays the arm that decides.
//!
//! The facts and the signals are collected on every run, whether or not that
//! run asks for memory safety, because the dependency cache stores a file's
//! analyzed result and one run must not key another run's evidence away. The
//! report only keeps them when the analysis runs in memory-safety mode.

use quote::ToTokens;
use rusi_schema::memsafe::{
    MemoryApiEntry, MemoryApiInventory, MemorySafetyFinding, MemorySafetyFlowStep,
    MemorySafetyRuleRegistry,
};
use rusi_schema::{ImportUsage, Position};

use crate::path_to_string;

/// One `unsafe impl` the stable backend saw, with the parts RUSI-MS-SEND-001
/// reads. The shape mirrors the compiler backend's `UnsafeImplFact`, from
/// the syntax tree instead of HIR.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub(crate) struct UnsafeImplFact {
    pub(crate) file: String,
    pub(crate) line: usize,
    pub(crate) column: usize,
    /// The self type as written (`SharedUnbounded<T>`).
    pub(crate) self_type: String,
    /// The trait path as written (`Send`), or `None` for an inherent unsafe
    /// impl, which the SEND rule passes over.
    pub(crate) trait_path: Option<String>,
    /// The impl's own type parameters.
    pub(crate) type_params: Vec<String>,
    /// The type parameters no `Send` or `Sync` clause bounds, from the
    /// parameters' own bounds and the impl's `where` clause.
    pub(crate) unbounded_params: Vec<String>,
}

impl UnsafeImplFact {
    /// The fact one impl block carries, or `None` for a safe impl. Only an
    /// impl written with the `unsafe` keyword is a promise about the type
    /// that the rule reads; a safe impl makes no such promise. `position` is
    /// where the finding points: the `unsafe` keyword, which is the line the
    /// compiler backend reports, not the block's first attribute or doc
    /// comment, and the invocation site for an impl a macro generated.
    pub(crate) fn from_item_impl(
        file_path: &str,
        node: &syn::ItemImpl,
        position: Position,
    ) -> Option<Self> {
        node.unsafety.as_ref()?;
        let self_type = node.self_ty.to_token_stream().to_string().replace(' ', "");
        let trait_path = node.trait_.as_ref().map(|(path, _)| path_to_string(path));
        let type_params: Vec<String> = node
            .generics
            .params
            .iter()
            .filter_map(|param| match param {
                syn::GenericParam::Type(param) => Some(param.ident.to_string()),
                _ => None,
            })
            .collect();
        let bound_send_or_sync =
            |bounds: &syn::punctuated::Punctuated<syn::TypeParamBound, syn::Token![+]>| {
                bounds.iter().any(|bound| match bound {
                    syn::TypeParamBound::Trait(trait_bound) => {
                        let path = path_to_string(&trait_bound.path);
                        names_send_or_sync(&path)
                    }
                    _ => false,
                })
            };
        let mut unbounded_params = type_params.clone();
        for param in &node.generics.params {
            if let syn::GenericParam::Type(param) = param
                && bound_send_or_sync(&param.bounds)
            {
                let name = param.ident.to_string();
                unbounded_params.retain(|unbounded| *unbounded != name);
            }
        }
        if let Some(where_clause) = &node.generics.where_clause {
            for predicate in &where_clause.predicates {
                let syn::WherePredicate::Type(predicate) = predicate else {
                    continue;
                };
                if !bound_send_or_sync(&predicate.bounds) {
                    continue;
                }
                // A clause bounds the parameters its type spells:
                // `SharedUnbounded<T>: Send` bounds `T`, the way the compiler
                // backend reads the impl's trait clauses.
                let bounded = predicate
                    .bounded_ty
                    .to_token_stream()
                    .to_string()
                    .replace(' ', "");
                unbounded_params.retain(|param| !mentions_type_param(&bounded, param));
            }
        }
        Some(Self {
            file: file_path.to_string(),
            line: position.line,
            column: position.column,
            self_type,
            trait_path,
            type_params,
            unbounded_params,
        })
    }
}

/// Whether a trait path names `Send` or `Sync`: its last segment is one of
/// them, so `std::marker::Send` and `Send` do and `MaybeSend` does not.
pub(crate) fn names_send_or_sync(path: &str) -> bool {
    matches!(path.rsplit("::").next(), Some("Send" | "Sync"))
}

/// Whether a written type spells the type parameter: as the whole type, a
/// path segment or a generic argument, but never as part of a longer
/// identifier. `SharedUnbounded<T>` and `Vec<T, u8>` mention `T`; `XType`
/// does not.
fn mentions_type_param(text: &str, param: &str) -> bool {
    if param.is_empty() {
        return false;
    }
    // A hit is the parameter when neither side continues an identifier.
    let boundary = |c: Option<char>| c.is_none_or(|c| !c.is_alphanumeric() && c != '_');
    let mut rest = text;
    while let Some(at) = rest.find(param) {
        let before = boundary(rest[..at].chars().next_back());
        let after = boundary(rest[at + param.len()..].chars().next());
        if before && after {
            return true;
        }
        rest = &rest[at + param.len()..];
    }
    false
}

/// The RUSI-MS-SEND-001 findings the facts carry, at the low confidence a
/// syntax-level verdict stands for. The rule fires on an `unsafe impl Send`
/// or `Sync` for a type with a type parameter that appears in the type and
/// that no `Send` or `Sync` clause bounds, which is the case the shared
/// rule registry describes.
pub(crate) fn send_findings(
    facts: &[UnsafeImplFact],
    registry: &MemorySafetyRuleRegistry,
) -> Vec<MemorySafetyFinding> {
    let mut findings = Vec::new();
    for fact in facts {
        let Some(trait_path) = &fact.trait_path else {
            continue;
        };
        if !names_send_or_sync(trait_path) {
            continue;
        }
        let Some(param) = fact.type_params.iter().find(|param| {
            mentions_type_param(&fact.self_type, param)
                && fact
                    .unbounded_params
                    .iter()
                    .any(|unbounded| unbounded == *param)
        }) else {
            continue;
        };
        let flow = vec![MemorySafetyFlowStep {
            file: fact.file.clone(),
            line: fact.line,
            column: fact.column,
            role: "unsafe-impl".into(),
            note: format!(
                "unsafe impl {trait_path} for {} ({param} unbounded)",
                fact.self_type
            ),
        }];
        if let Some(finding) = registry.build_finding(
            "RUSI-MS-SEND-001",
            362,
            "low".into(),
            &format!("Send for {}", fact.self_type),
            &fact.self_type,
            &fact.file,
            fact.line,
            fact.column,
            flow,
            None,
        ) {
            findings.push(finding);
        }
    }
    findings.sort_by(|left, right| {
        (&left.file, left.line, left.column, &left.rule_id).cmp(&(
            &right.file,
            right.line,
            right.column,
            &right.rule_id,
        ))
    });
    findings
}

/// The trait of the `unsafe-impl` step of a SEND finding, last path segment
/// only (`Send` for both `Send` and `std::marker::Send`).
fn impl_trait(finding: &MemorySafetyFinding) -> Option<&str> {
    let note = &finding
        .flow
        .iter()
        .find(|step| step.role == "unsafe-impl")?
        .note;
    let path = note.strip_prefix("unsafe impl ")?.split(" for ").next()?;
    path.rsplit("::").next()
}

/// Add the stable findings to the ones the compiler backend reported. A
/// stable finding is dropped when a compiler finding of the same rule, file,
/// line, type and trait exists, whatever its column: that is the compiler's
/// report of the same impl. The stable findings are compared with the
/// compiler's only, never with each other, so two impls on one line stay two
/// findings. An impl a macro generates reports at the invocation, so several
/// generated impls share one site in both arms and the type and trait tell
/// them apart.
pub(crate) fn merge_send_findings(
    findings: &mut Vec<MemorySafetyFinding>,
    stable: Vec<MemorySafetyFinding>,
) {
    let compiler = findings.clone();
    let before = findings.len();
    for finding in stable {
        let reported = compiler.iter().any(|existing| {
            existing.rule_id == finding.rule_id
                && existing.file == finding.file
                && existing.line == finding.line
                && existing.function == finding.function
                && impl_trait(existing) == impl_trait(&finding)
        });
        if !reported {
            findings.push(finding);
        }
    }
    if findings.len() != before {
        findings.sort_by(|left, right| {
            (&left.file, left.line, left.column, &left.rule_id).cmp(&(
                &right.file,
                right.line,
                right.column,
                &right.rule_id,
            ))
        });
    }
}

/// The inventory entry one call at the stable backend matches.
///
/// The compiler backend matches resolved definition paths
/// (`core::ptr::read`); the source spells the same call many ways
/// (`ptr::read`, `std::ptr::read`, `read` after a `use`). A free call is
/// resolved through the file's `use` declarations, `std` and `alloc` read as
/// `core`, and the entry's `raw` module segment is dropped, since no caller
/// writes it. The written path then matches an entry when one is a suffix of
/// the other on a whole-segment boundary, so `my_core::ptr::read` and a
/// user type's `exit` method stay silent. A bare entry (`setenv`) names a C
/// function, which a caller writes bare or behind `libc::`.
///
/// A method call carries only the method name. The entries that need a
/// receiver type (`Vec`, `MaybeUninit`, a raw pointer) match only with a
/// receiver type known to satisfy them, because the bare method name alone
/// would flag every same-named method in the crate, and the entries that
/// name a C function never match a method.
pub(crate) fn inventory_match<'a>(
    inventory: &'a MemoryApiInventory,
    callee: &str,
    receiver_type: Option<&str>,
    is_method: bool,
    imports: &[ImportUsage],
) -> Option<&'a MemoryApiEntry> {
    if is_method {
        let entry = inventory.match_call(callee, receiver_type)?;
        if entry.receiver_contains.is_some() && receiver_type.is_none() {
            return None;
        }
        if names_c_function(entry) {
            return None;
        }
        return Some(entry);
    }
    let mut best: Option<&MemoryApiEntry> = None;
    for candidate in written_candidates(callee, imports) {
        for entry in &inventory.apis {
            if !free_call_matches(entry, &candidate) {
                continue;
            }
            if let (Some(contains), Some(receiver)) = (&entry.receiver_contains, receiver_type)
                && !receiver.contains(contains.as_str())
            {
                continue;
            }
            if best.is_none_or(|current| entry.path.len() > current.path.len()) {
                best = Some(entry);
            }
        }
        if best.is_some() {
            break;
        }
    }
    best
}

/// A written callee path, with the leading segments a `use` declaration
/// supplied filled in.
struct WrittenPath {
    segments: Vec<String>,
}

/// Whether a free call spelled `written` is a call of `entry`. A bare entry
/// that is not a C function (`add`, `get_unchecked`) is a method name and
/// never matches a free call. A C function (`setenv`, `exit`) matches only
/// where the path says libc: `libc::exit`, or a name a `use` of libc
/// brought in; a bare `exit(0)` is as likely a function of the crate.
fn free_call_matches(entry: &MemoryApiEntry, written: &WrittenPath) -> bool {
    let segments = &written.segments;
    if names_c_function(entry) {
        return segments.len() == 2 && segments[0] == "libc" && segments[1] == entry.path;
    }
    if !entry.path.contains("::") {
        return false;
    }
    path_matches(segments, &entry_segments(&entry.path))
}

/// Whether an entry is a free C function (`setenv`, `exit`): the entries
/// that record a process-wide effect.
fn names_c_function(entry: &MemoryApiEntry) -> bool {
    !entry.path.contains("::")
        && entry.receiver_contains.is_none()
        && (entry.writes_global.is_some()
            || entry.runs_exit_handlers.is_some()
            || entry.releases_process_resource.is_some())
}

/// The segments of an inventory entry path, with `std` and `alloc` read as
/// `core` and the `raw` module left out.
fn entry_segments(path: &str) -> Vec<String> {
    path.split("::")
        .filter(|segment| *segment != "raw")
        .map(normalize_root)
        .collect()
}

fn normalize_root(segment: &str) -> String {
    match segment {
        "std" | "alloc" => "core".to_string(),
        other => other.to_string(),
    }
}

/// The paths a written callee can stand for. The first segment is replaced
/// by what a `use` declaration of the file binds it to; with no such
/// declaration, each glob import (`use std::mem::*`) offers its prefix as a
/// candidate. Empty for a path that starts in the crate's own modules, or
/// that is not a plain path. `use` declarations are read for the whole file,
/// not for the enclosing module.
fn written_candidates(callee: &str, imports: &[ImportUsage]) -> Vec<WrittenPath> {
    let trimmed = callee.trim_start_matches(':').replace(' ', "");
    if trimmed.is_empty() || trimmed.contains(['<', '(', '.']) {
        return Vec::new();
    }
    let segments: Vec<String> = trimmed.split("::").map(str::to_string).collect();
    if segments.iter().any(String::is_empty)
        || matches!(segments[0].as_str(), "crate" | "self" | "super")
    {
        return Vec::new();
    }
    let finish = |prefix: Vec<String>, rest: &[String]| {
        let own = |root: &String| matches!(root.as_str(), "crate" | "self" | "super");
        if prefix.first().is_some_and(own) {
            return None;
        }
        let segments = prefix
            .iter()
            .chain(rest)
            .map(|segment| normalize_root(segment))
            .collect();
        Some(WrittenPath { segments })
    };
    let first = &segments[0];
    let bound = imports.iter().rev().find(|import| {
        import.alias.as_deref().unwrap_or_else(|| {
            import
                .path
                .rsplit("::")
                .next()
                .unwrap_or(import.path.as_str())
        }) == first.as_str()
    });
    if let Some(import) = bound {
        let prefix = import.path.split("::").map(str::to_string).collect();
        return finish(prefix, &segments[1..]).into_iter().collect();
    }
    let mut candidates: Vec<WrittenPath> = imports
        .iter()
        .rev()
        .filter_map(|import| import.path.strip_suffix("::*"))
        .filter_map(|prefix| finish(prefix.split("::").map(str::to_string).collect(), &segments))
        .collect();
    candidates.extend(finish(Vec::new(), &segments));
    candidates
}

/// Whether a written path and an entry path name the same function: equal,
/// the written one a suffix of the entry (`ptr::read` for `core::ptr::read`,
/// at least two segments), or the entry a suffix of a path rooted in the
/// standard library (`std::string::String::from_utf8_unchecked`).
fn path_matches(written: &[String], entry: &[String]) -> bool {
    if written == entry {
        return true;
    }
    if written.len() >= 2 && written.len() < entry.len() && entry.ends_with(written) {
        return true;
    }
    written.len() > entry.len()
        && written.first().map(String::as_str) == Some("core")
        && written.ends_with(entry)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unsafe_position(node: &syn::ItemImpl) -> Position {
        let keyword = node.unsafety.as_ref().expect("unsafe impl");
        crate::position_from_span("src/lib.rs", keyword.span)
    }

    fn fact(source: &str) -> UnsafeImplFact {
        let node: syn::ItemImpl = syn::parse_str(source).expect("impl block parses");
        let position = unsafe_position(&node);
        UnsafeImplFact::from_item_impl("src/lib.rs", &node, position)
            .expect("unsafe impl is a fact")
    }

    #[test]
    fn an_unsafe_impl_send_for_a_type_parameter_is_a_fact() {
        let parsed = fact("unsafe impl<T> Send for SharedUnbounded<T> {}");
        assert_eq!(parsed.trait_path.as_deref(), Some("Send"));
        assert_eq!(parsed.self_type, "SharedUnbounded<T>");
        assert_eq!(parsed.type_params, vec!["T"]);
        assert_eq!(parsed.unbounded_params, vec!["T"]);
        assert_eq!(
            (parsed.file.as_str(), parsed.line, parsed.column),
            ("src/lib.rs", 1, 1)
        );
    }

    #[test]
    fn a_sync_impl_is_a_fact_the_same_way() {
        let parsed = fact("unsafe impl<T> Sync for Wrapper<T> {}");
        assert_eq!(parsed.trait_path.as_deref(), Some("Sync"));
        assert_eq!(parsed.unbounded_params, vec!["T"]);
    }

    #[test]
    fn a_send_bound_parameter_is_not_unbounded() {
        let on_the_parameter = fact("unsafe impl<T: Send> Send for SharedBounded<T> {}");
        assert!(on_the_parameter.unbounded_params.is_empty());
        let in_the_where_clause = fact("unsafe impl<T> Send for WhereBounded<T> where T: Sync {}");
        assert!(in_the_where_clause.unbounded_params.is_empty());
        // A clause on the spelled-out type bounds the parameter through it.
        let on_the_type =
            fact("unsafe impl<T> Send for TypeBounded<T> where TypeBounded<T>: Send {}");
        assert!(on_the_type.unbounded_params.is_empty());
        // A clause whose trait is neither Send nor Sync bounds nothing here.
        let other_trait = fact("unsafe impl<T> Send for CloneBounded<T> where T: Clone {}");
        assert_eq!(other_trait.unbounded_params, vec!["T"]);
    }

    #[test]
    fn a_safe_impl_is_no_fact() {
        let node: syn::ItemImpl =
            syn::parse_str("impl<T> Clone for SharedUnbounded<T> {}").expect("impl block parses");
        let position = Position::default();
        assert!(UnsafeImplFact::from_item_impl("src/lib.rs", &node, position).is_none());
    }

    #[test]
    fn a_send_finding_names_the_unbounded_parameter() {
        let registry = MemorySafetyRuleRegistry::builtin();
        let findings = send_findings(
            &[fact("unsafe impl<T> Send for SharedUnbounded<T> {}")],
            &registry,
        );
        assert_eq!(findings.len(), 1);
        let finding = &findings[0];
        assert_eq!(finding.rule_id, "RUSI-MS-SEND-001");
        assert_eq!(finding.confidence, "low");
        assert_eq!(finding.cwe, 362);
        assert_eq!(finding.file, "src/lib.rs");
        assert!(finding.flow.iter().any(|step| step.role == "unsafe-impl"
            && step.note == "unsafe impl Send for SharedUnbounded<T> (T unbounded)"));
    }

    #[test]
    fn findings_skip_traits_the_rule_does_not_read() {
        let registry = MemorySafetyRuleRegistry::builtin();
        let inherent = fact("unsafe impl Owned {}");
        let other_trait = fact("unsafe impl<T> Iterator for Step<T> {}");
        let bounded = fact("unsafe impl<T: Sync> Sync for SharedBounded<T> {}");
        let findings = send_findings(&[inherent, other_trait, bounded], &registry);
        assert!(findings.is_empty());
    }

    #[test]
    fn the_inventory_matches_by_path_and_needs_a_known_receiver() {
        let inventory = MemoryApiInventory::builtin();
        // A receiver type that satisfies the entry's constraint matches.
        let set_len = inventory_match(&inventory, "set_len", Some("Vec<u8>"), true, &[])
            .expect("a Vec receiver matches set_len");
        assert_eq!(set_len.name, "vec-set-len");
        // The same method on a receiver of another type, and on a receiver
        // the source never typed, stays silent: the bare name alone would
        // flag every same-named method in the crate.
        assert!(inventory_match(&inventory, "set_len", Some("i32"), true, &[]).is_none());
        assert!(inventory_match(&inventory, "set_len", None, true, &[]).is_none());
        assert!(inventory_match(&inventory, "wrapping_add", Some("i32"), true, &[]).is_none());
        // Entries without a receiver constraint match by path alone.
        let exit = inventory_match(&inventory, "std::process::exit", None, false, &[])
            .expect("process::exit matches");
        assert_eq!(exit.name, "process-exit");
        let read = inventory_match(&inventory, "core::ptr::read", None, false, &[])
            .expect("ptr::read matches");
        assert_eq!(read.name, "ptr-read");
    }

    fn name_of(callee: &str, imports: &[ImportUsage]) -> Option<String> {
        let inventory = MemoryApiInventory::builtin();
        inventory_match(&inventory, callee, None, false, imports).map(|entry| entry.name.clone())
    }

    fn import(path: &str, alias: Option<&str>) -> ImportUsage {
        ImportUsage {
            path: path.to_string(),
            alias: alias.map(str::to_string),
            ..ImportUsage::default()
        }
    }

    #[test]
    fn written_paths_match_on_whole_segments() {
        for (written, expected) in [
            ("ptr::read", "ptr-read"),
            ("std::ptr::read", "ptr-read"),
            ("::core::ptr::read", "ptr-read"),
            ("mem::forget", "mem-forget"),
            ("std::mem::forget", "mem-forget"),
            ("slice::from_raw_parts", "slice-from_raw_parts"),
            ("std::slice::from_raw_parts_mut", "slice-from_raw_parts_mut"),
            ("String::from_utf8_unchecked", "string-from_utf8_unchecked"),
            (
                "std::string::String::from_utf8_unchecked",
                "string-from_utf8_unchecked",
            ),
            ("libc::setenv", "libc-setenv"),
            ("libc::exit", "libc-exit"),
            ("process::exit", "process-exit"),
        ] {
            assert_eq!(
                name_of(written, &[]).as_deref(),
                Some(expected),
                "{written}"
            );
        }
        for written in [
            "my_core::ptr::read",
            "read",
            "crate::ptr::read",
            "self::ptr::read",
            "other::exit",
            "exit",
            "setenv",
            "add",
            "offset",
            "get_unchecked",
            "app.exit",
        ] {
            assert_eq!(name_of(written, &[]), None, "{written}");
        }
    }

    #[test]
    fn a_use_declaration_resolves_the_first_segment() {
        let read = [import("std::ptr::read", None)];
        assert_eq!(name_of("read", &read).as_deref(), Some("ptr-read"));
        let module = [import("std::ptr", None)];
        assert_eq!(name_of("ptr::read", &module).as_deref(), Some("ptr-read"));
        let renamed = [import("std::ptr", Some("p"))];
        assert_eq!(name_of("p::read", &renamed).as_deref(), Some("ptr-read"));
        let exit = [import("std::process::exit", None)];
        assert_eq!(name_of("exit", &exit).as_deref(), Some("process-exit"));
        let libc_exit = [import("libc::exit", None)];
        assert_eq!(name_of("exit", &libc_exit).as_deref(), Some("libc-exit"));
        let glob = [import("std::mem::*", None)];
        assert_eq!(name_of("forget", &glob).as_deref(), Some("mem-forget"));
        assert_eq!(name_of("swap", &glob), None);
        let process_glob = [import("std::process::*", None)];
        assert_eq!(
            name_of("exit", &process_glob).as_deref(),
            Some("process-exit")
        );
        let local = [import("crate::util::read", None)];
        assert_eq!(name_of("read", &local), None);
    }

    #[test]
    fn a_c_function_entry_never_matches_a_method() {
        let inventory = MemoryApiInventory::builtin();
        assert!(inventory_match(&inventory, "exit", Some("App"), true, &[]).is_none());
        assert!(inventory_match(&inventory, "setenv", None, true, &[]).is_none());
        assert!(inventory_match(&inventory, "get_unchecked", None, true, &[]).is_some());
    }

    #[test]
    fn two_impls_on_one_line_are_two_findings_and_the_compiler_wins_a_shared_one() {
        let registry = MemorySafetyRuleRegistry::builtin();
        let stable = send_findings(
            &[
                fact("unsafe impl<T> Send for A<T> {}"),
                fact("unsafe impl<T> Send for B<T> {}"),
                fact("unsafe impl<T> Sync for A<T> {}"),
            ],
            &registry,
        );
        assert_eq!(stable.len(), 3);
        let mut merged = Vec::new();
        merge_send_findings(&mut merged, stable.clone());
        assert_eq!(merged.len(), 3, "stable findings do not hide each other");

        // The compiler reported the Send impl for A on the same line at
        // another column and with the resolved trait path.
        let mut compiler = stable[0].clone();
        compiler.column += 4;
        for step in &mut compiler.flow {
            step.note = step.note.replace("impl Send", "impl std::marker::Send");
        }
        let mut merged = vec![compiler];
        merge_send_findings(&mut merged, stable);
        let notes: Vec<_> = merged
            .iter()
            .map(|finding| (finding.function.as_str(), impl_trait(finding)))
            .collect();
        assert_eq!(merged.len(), 3, "{notes:?}");
        assert!(notes.contains(&("B<T>", Some("Send"))));
        assert!(notes.contains(&("A<T>", Some("Sync"))));
    }

    #[test]
    fn only_the_last_path_segment_names_send_or_sync() {
        assert!(names_send_or_sync("Send"));
        assert!(names_send_or_sync("std::marker::Sync"));
        assert!(!names_send_or_sync("MaybeSend"));
        assert!(!names_send_or_sync("probe::NotSync"));
    }
}
