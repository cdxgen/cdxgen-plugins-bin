//! Rust 1.101 implements the `Fn` traits for safe functions of any ABI, so an
//! `extern` function can be passed by name wherever a closure is accepted.
//!
//! Each shape exists three times, with the suffixes `_c`, `_system` and
//! `_rust`. The three must produce the same call edges and the same flows.

// These functions are never called from C, so passing Rust types through them
// is sound here.
#![allow(improper_ctypes_definitions)]

use crate::{input, run};

extern "C" fn id_c(value: String) -> String {
    value
}

extern "system" fn id_system(value: String) -> String {
    value
}

fn id_rust(value: String) -> String {
    value
}

extern "C" fn constant_c(_value: String) -> String {
    String::from("fixed")
}

extern "system" fn constant_system(_value: String) -> String {
    String::from("fixed")
}

fn constant_rust(_value: String) -> String {
    String::from("fixed")
}

extern "C" fn sink_c(value: String) {
    run(value);
}

extern "system" fn sink_system(value: String) {
    run(value);
}

fn sink_rust(value: String) {
    run(value);
}

extern "C" fn some_c(value: String) -> Option<String> {
    Some(value)
}

extern "system" fn some_system(value: String) -> Option<String> {
    Some(value)
}

fn some_rust(value: String) -> Option<String> {
    Some(value)
}

fn apply_impl(callee: impl Fn(String), value: String) {
    callee(value);
}

fn apply_generic<F: Fn(String)>(callee: F, value: String) {
    callee(value);
}

fn apply_dyn(callee: &dyn Fn(String), value: String) {
    callee(value);
}

fn direct_c() {
    sink_c(input());
}

fn returned_c() {
    run(id_c(input()));
}

fn clean_returned_c() {
    run(constant_c(input()));
}

fn mapped_c() {
    run(Some(input()).map(id_c).unwrap_or_default());
}

fn for_each_c() {
    vec![input()].into_iter().for_each(sink_c);
}

fn and_then_c() {
    run(Some(input()).and_then(some_c).unwrap_or_default());
}

fn by_impl_c() {
    apply_impl(sink_c, input());
}

fn by_generic_c() {
    apply_generic(sink_c, input());
}

fn by_dyn_c() {
    apply_dyn(&sink_c, input());
}

fn direct_system() {
    sink_system(input());
}

fn returned_system() {
    run(id_system(input()));
}

fn clean_returned_system() {
    run(constant_system(input()));
}

fn mapped_system() {
    run(Some(input()).map(id_system).unwrap_or_default());
}

fn for_each_system() {
    vec![input()].into_iter().for_each(sink_system);
}

fn and_then_system() {
    run(Some(input()).and_then(some_system).unwrap_or_default());
}

fn by_impl_system() {
    apply_impl(sink_system, input());
}

fn by_generic_system() {
    apply_generic(sink_system, input());
}

fn by_dyn_system() {
    apply_dyn(&sink_system, input());
}

fn direct_rust() {
    sink_rust(input());
}

fn returned_rust() {
    run(id_rust(input()));
}

fn clean_returned_rust() {
    run(constant_rust(input()));
}

fn mapped_rust() {
    run(Some(input()).map(id_rust).unwrap_or_default());
}

fn for_each_rust() {
    vec![input()].into_iter().for_each(sink_rust);
}

fn and_then_rust() {
    run(Some(input()).and_then(some_rust).unwrap_or_default());
}

fn by_impl_rust() {
    apply_impl(sink_rust, input());
}

fn by_generic_rust() {
    apply_generic(sink_rust, input());
}

fn by_dyn_rust() {
    apply_dyn(&sink_rust, input());
}

pub fn run_all() {
    direct_c();
    returned_c();
    clean_returned_c();
    mapped_c();
    for_each_c();
    and_then_c();
    by_impl_c();
    by_generic_c();
    by_dyn_c();
    direct_system();
    returned_system();
    clean_returned_system();
    mapped_system();
    for_each_system();
    and_then_system();
    by_impl_system();
    by_generic_system();
    by_dyn_system();
    direct_rust();
    returned_rust();
    clean_returned_rust();
    mapped_rust();
    for_each_rust();
    and_then_rust();
    by_impl_rust();
    by_generic_rust();
    by_dyn_rust();
}
