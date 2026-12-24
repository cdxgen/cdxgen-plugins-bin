//! `DropGuard`, and the `let _ = guard` form that the new
//! `let_underscore_drop_guard` lint of Rust 1.101 reports.

use std::mem::DropGuard;

use crate::{input, run};

#[allow(let_underscore_drop_guard)]
fn clean_discarded_guard() {
    let _unused = input();
    let guard = DropGuard::new(String::from("fixed"), |value| run(value));
    let _ = guard;
}

fn after_guard() {
    let _guard = DropGuard::new((), |()| {});
    run(input());
}

pub fn run_all() {
    clean_discarded_guard();
    after_guard();
}
