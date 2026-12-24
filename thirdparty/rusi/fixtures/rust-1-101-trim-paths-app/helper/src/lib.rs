//! The workspace dependency of the trim-paths fixture. The application reads
//! this crate's macro and source positions from its metadata, which is where
//! remapped paths would show.

use std::process::Command;

/// Reads through a raw pointer. A signal on an expansion belongs to the
/// application, at the line of the transcriber below.
#[macro_export]
macro_rules! peek {
    ($pointer:expr) => {
        unsafe { *$pointer }
    };
}

pub fn exec(program: String) {
    Command::new(program).status().ok();
}
