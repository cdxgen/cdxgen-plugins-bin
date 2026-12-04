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
use syn::spanned::Spanned;

use crate::{path_to_string, position_from_span};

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
    /// that the rule reads; a safe impl makes no such promise.
    pub(crate) fn from_item_impl(file_path: &str, node: &syn::ItemImpl) -> Option<Self> {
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
                        path.ends_with("Send") || path.ends_with("Sync")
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
        let position = position_from_span(file_path, node.span());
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
        if !trait_path.ends_with("Send") && !trait_path.ends_with("Sync") {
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

/// The inventory entry one call at the stable backend matches. The path
/// matching is the shared matcher's; the difference is what an unknown
/// receiver type means. The compiler prints every receiver's type, so its
/// matcher lets the path match stand when the receiver is missing. The
/// stable backend knows a receiver's type only where the source wrote it,
/// and for the entries that require one (`Vec`, `MaybeUninit`, a raw
/// pointer) the bare method name alone would flag every same-named method
/// in the crate. Such an entry matches only with a receiver type known to
/// satisfy it.
pub(crate) fn inventory_match<'a>(
    inventory: &'a MemoryApiInventory,
    callee: &str,
    receiver_type: Option<&str>,
) -> Option<&'a MemoryApiEntry> {
    let entry = inventory.match_call(callee, receiver_type)?;
    if entry.receiver_contains.is_some() && receiver_type.is_none() {
        return None;
    }
    Some(entry)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fact(source: &str) -> UnsafeImplFact {
        let node: syn::ItemImpl = syn::parse_str(source).expect("impl block parses");
        UnsafeImplFact::from_item_impl("src/lib.rs", &node).expect("unsafe impl is a fact")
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
        assert!(UnsafeImplFact::from_item_impl("src/lib.rs", &node).is_none());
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
        let set_len = inventory_match(&inventory, "set_len", Some("Vec<u8>"))
            .expect("a Vec receiver matches set_len");
        assert_eq!(set_len.name, "vec-set-len");
        // The same method on a receiver of another type, and on a receiver
        // the source never typed, stays silent: the bare name alone would
        // flag every same-named method in the crate.
        assert!(inventory_match(&inventory, "set_len", Some("i32")).is_none());
        assert!(inventory_match(&inventory, "set_len", None).is_none());
        assert!(inventory_match(&inventory, "wrapping_add", Some("i32")).is_none());
        // Entries without a receiver constraint match by path alone.
        let exit =
            inventory_match(&inventory, "std::process::exit", None).expect("process::exit matches");
        assert_eq!(exit.name, "process-exit");
        let read = inventory_match(&inventory, "core::ptr::read", None).expect("ptr::read matches");
        assert_eq!(read.name, "ptr-read");
    }
}
