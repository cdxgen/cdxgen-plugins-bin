//! Fixture for `profile.trim-paths`, stable since Rust 1.101. The test adds
//! `trim-paths` to a copy of this manifest, because an older cargo rejects a
//! manifest that names it, and expects the same evidence as without it:
//! workspace-relative files, the same ids, and `helper` still a workspace
//! crate whose macro is not a dependency's.

use std::process::Command;

fn run_local(program: String) {
    Command::new(program).status().ok();
}

fn main() {
    helper::exec(std::env::var("THROUGH_HELPER").unwrap_or_default());
    run_local(std::env::var("LOCAL").unwrap_or_default());
    let value = 1u8;
    let _ = helper::peek!(&value as *const u8);
}
