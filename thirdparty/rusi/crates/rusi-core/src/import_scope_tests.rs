use syn::visit::Visit;

use super::{CfgEvaluator, FileContext, SourceCollector};
use crate::macro_expand;

/// The functions a call matched an inventory entry in, sorted.
fn matched_in(source: &str) -> Vec<String> {
    let syntax = syn::parse_str::<syn::File>(source).expect("snippet parses");
    let file_ctx = FileContext {
        package_name: "probe".to_string(),
        package_path: "probe".to_string(),
        crate_path: "probe".to_string(),
        relative_file_path: "src/lib.rs".to_string(),
        module_path: Vec::new(),
    };
    let mut collector = SourceCollector::new(
        file_ctx,
        std::sync::Arc::new(CfgEvaluator::permissive()),
        true,
        std::sync::Arc::new(macro_expand::MacroScopeTable::default()),
        macro_expand::ExpansionScope::Workspace,
        std::sync::Arc::new(rusi_schema::memsafe::MemoryApiInventory::builtin()),
    );
    collector.visit_file(&syntax);
    let mut names: Vec<String> = collector
        .memory_api_signals
        .iter()
        .filter_map(|signal| signal.properties.get("function").cloned())
        .collect();
    names.sort();
    names
}

#[test]
fn a_parent_modules_use_does_not_bind_in_a_child() {
    let found = matched_in(
        "use std::ptr::read;
             fn top(p: *const u8) -> u8 { unsafe { read(p) } }
             mod child {
                 fn read(_p: *const u8) -> u8 { 0 }
                 fn own(p: *const u8) { read(p); }
             }",
    );
    assert_eq!(found, vec!["probe::top".to_string()]);
}

#[test]
fn a_use_in_a_function_body_binds_in_that_block_only() {
    let found = matched_in(
        "fn a(v: Vec<u8>) { use std::mem::forget; forget(v) }
             fn forget<T>(_: T) {}
             fn b(v: Vec<u8>) { forget(v) }",
    );
    assert_eq!(found, vec!["probe::a".to_string()]);
}

#[test]
fn a_use_below_the_call_still_binds() {
    let found = matched_in(
        "pub fn early(v: Vec<u8>) { forget(v) }
             use std::mem::forget;",
    );
    assert_eq!(found, vec!["probe::early".to_string()]);
}

#[test]
fn a_glob_of_the_parent_brings_the_parents_imports_into_the_child() {
    let found = matched_in(
        "use std::ptr::read;
             mod child {
                 use super::*;
                 fn via_glob(p: *const u8) -> u8 { unsafe { read(p) } }
             }
             mod other {
                 fn without(p: *const u8) -> u8 { unsafe { read(p) } }
             }",
    );
    assert_eq!(found, vec!["probe::child::via_glob".to_string()]);
}

#[test]
fn a_named_use_through_super_takes_the_parents_binding() {
    let found = matched_in(
        "use std::ptr::read;
             mod child {
                 use super::read as rd;
                 fn named(p: *const u8) -> u8 { unsafe { rd(p) } }
             }",
    );
    assert_eq!(found, vec!["probe::child::named".to_string()]);
}

#[test]
fn a_crate_path_glob_reaches_a_public_import_of_a_sibling() {
    let found = matched_in(
        "mod prelude { pub use std::ptr::read; use std::mem::forget; }
             mod user {
                 use crate::prelude::*;
                 fn uses(p: *const u8, v: Vec<u8>) { unsafe { read(p) }; forget(v); }
             }",
    );
    assert_eq!(found, vec!["probe::user::uses".to_string()]);
}
