//! Fixture for the Rust 1.101 language features and library APIs that the
//! stable backend reads from syntax alone.
//!
//! Every flow starts at `input`, which reads an environment variable, and ends
//! in a `Command` argument. A function whose name starts with `clean_` reads
//! the same variable but sends an unrelated, sanitized or counted value to the
//! sink, so it must not be reported.

mod abi;
mod attributes;
mod collections;
mod const_ctx;
mod debug;
mod guard;
mod sync_view;

use std::process::Command;

/// The taint source of the whole fixture.
fn input() -> String {
    std::env::var("INPUT").unwrap_or_default()
}

/// Runs a command with `arg`, the sink of the whole fixture.
fn run(arg: String) {
    let _ = Command::new("echo").arg(arg).status();
}

fn main() {
    abi::run_all();
    attributes::run_all();
    collections::run_all();
    const_ctx::run_all();
    debug::run_all();
    guard::run_all();
    sync_view::run_all();
}
