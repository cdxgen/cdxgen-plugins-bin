use crate::HashSet;

use pretty_assertions::assert_eq;

use super::{KNOWN_PASSTHROUGH_NAMES, built_in_dataflow_patterns, is_sanitizer_call, last_segment};

fn built_in_passthrough_names() -> HashSet<String> {
    built_in_dataflow_patterns()
        .passthroughs
        .into_iter()
        .map(|pattern| pattern.pattern)
        .collect()
}

#[test]
fn the_auto_discovery_allowlist_has_no_duplicates() {
    let unique: HashSet<&&str> = KNOWN_PASSTHROUGH_NAMES.iter().collect();
    assert_eq!(
        unique.len(),
        KNOWN_PASSTHROUGH_NAMES.len(),
        "duplicate entries in KNOWN_PASSTHROUGH_NAMES"
    );
}

#[test]
fn the_auto_discovery_allowlist_holds_bare_method_names() {
    // Matching is on the final path segment, so a qualified path here
    // would never match anything.
    for name in KNOWN_PASSTHROUGH_NAMES {
        assert!(!name.is_empty(), "empty entry");
        assert!(
            !name.contains("::"),
            "{name} is a path, but matching uses the final segment only"
        );
        assert_eq!(last_segment(name), *name);
    }
}

#[test]
fn the_auto_discovery_allowlist_excludes_index_returning_methods() {
    // `substr_range` and `subslice_range` return offsets into the
    // receiver, not the receiver's data. An offset derived from tainted
    // text is not itself the tainted text, so treating these as
    // passthroughs would widen taint to plain integers.
    for name in ["substr_range", "subslice_range", "len", "capacity"] {
        assert!(
            !KNOWN_PASSTHROUGH_NAMES.contains(&name),
            "{name} returns an index or count, not receiver data"
        );
    }
}

#[test]
fn no_name_is_both_a_sanitizer_and_a_passthrough() {
    // A method that both clears and propagates taint is self
    // contradictory, and historically laundered taint past the sanitize
    // step. `discover_auto_passthroughs` filters these out at use time;
    // this asserts the catalogs do not disagree in the first place.
    for name in KNOWN_PASSTHROUGH_NAMES {
        assert!(
            !is_sanitizer_call(name),
            "{name} is listed as both a sanitizer and a passthrough"
        );
    }
}

#[test]
fn the_built_in_pack_models_directional_and_ascii_trimming() {
    // `trim` was modelled but its variants were not, so `input.trim_end()`
    // used to drop taint entirely.
    let names = built_in_passthrough_names();
    for name in [
        "trim",
        "trim_start",
        "trim_end",
        "trim_matches",
        "trim_start_matches",
        "trim_end_matches",
        "trim_ascii",
        "trim_ascii_start",
        "trim_ascii_end",
    ] {
        assert!(names.contains(name), "missing passthrough: {name}");
    }
}

#[test]
fn the_built_in_pack_models_splitting_and_prefix_removal() {
    let names = built_in_passthrough_names();
    for name in [
        "split",
        "split_once",
        "rsplit_once",
        "splitn",
        "split_whitespace",
        "lines",
        "strip_prefix",
        "strip_suffix",
        // Stabilized in Rust 1.98; replaces a strip_prefix/strip_suffix pair.
        "strip_circumfix",
    ] {
        assert!(names.contains(name), "missing passthrough: {name}");
    }
}

#[test]
fn the_built_in_pack_models_owned_and_borrowed_conversions() {
    let names = built_in_passthrough_names();
    for name in [
        "to_str",
        "into_string",
        "into_bytes",
        "to_vec",
        "as_slice",
        "as_deref",
        "as_encoded_bytes",
        "leak",
    ] {
        assert!(names.contains(name), "missing passthrough: {name}");
    }
}

#[test]
fn the_built_in_pack_excludes_index_returning_methods() {
    let names = built_in_passthrough_names();
    for name in ["substr_range", "subslice_range", "len"] {
        assert!(
            !names.contains(name),
            "{name} returns an index or count, not receiver data"
        );
    }
}

#[test]
fn built_in_passthroughs_are_well_formed() {
    for pattern in built_in_dataflow_patterns().passthroughs {
        assert_eq!(pattern.target, "passthrough", "{}", pattern.pattern);
        assert!(!pattern.pattern.is_empty());
        assert!(
            !pattern.category.is_empty(),
            "{} has no category",
            pattern.pattern
        );
        assert!(
            !pattern.relevant_arguments.is_empty(),
            "{} names no argument to propagate",
            pattern.pattern
        );
    }
}

#[test]
fn built_in_passthroughs_are_not_duplicated() {
    let patterns = built_in_dataflow_patterns().passthroughs;
    let mut seen: HashSet<(String, String)> = HashSet::with_hasher(Default::default());
    for pattern in &patterns {
        assert!(
            seen.insert((pattern.pattern.clone(), pattern.category.clone())),
            "duplicate passthrough pattern: {} ({})",
            pattern.pattern,
            pattern.category
        );
    }
}

#[test]
fn no_built_in_passthrough_is_also_a_built_in_sanitizer() {
    for pattern in built_in_dataflow_patterns().passthroughs {
        assert!(
            !is_sanitizer_call(&pattern.pattern),
            "{} is both a sanitizer and a passthrough",
            pattern.pattern
        );
    }
}

#[test]
fn the_built_in_pack_models_the_rust_1_101_apis() {
    let names = built_in_passthrough_names();
    for name in [
        "into_chars",
        "try_remove",
        "display",
        "split_once",
        "rsplit_once",
        "SyncView::new",
        "SyncView::from",
        "SyncView::from_mut",
        "as_mut",
        "NonZero::new",
    ] {
        assert!(names.contains(name), "missing passthrough: {name}");
    }
    // Constructors are matched with their type, so that a user's own `new`
    // or `from` stays unaffected.
    for name in ["new", "from", "from_mut"] {
        assert!(!names.contains(name), "{name} is too broad a passthrough");
    }
}
