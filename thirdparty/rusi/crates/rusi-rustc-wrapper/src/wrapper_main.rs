//! The crate entry point, split from the engine so the crate compiles on a
//! toolchain that cannot build the engine at all.
//!
//! The build script probes `rustc_private` before it sets any cfg, and it
//! sets `rusi_wrapper_unsupported` when its baseline probe fails: the
//! compiler internals are not available to this toolchain, so the engine's
//! `rustc_middle` and friends cannot compile. The binary is then built from
//! the stub below, which says what is missing and exits; the driver checks
//! the toolchain's components before it builds or runs the wrapper, so the
//! stub only ever answers a direct workspace build or lint. When the probe
//! succeeds, the engine is included at the crate root, which keeps every
//! `crate::` path in `main.rs` and `memory_safety.rs` meaning what it meant
//! when `main.rs` was the entry point.

#![cfg_attr(not(rusi_wrapper_unsupported), feature(rustc_private))]

#[cfg(not(rusi_wrapper_unsupported))]
include!("main.rs");

// The stub uses none of the engine's dependencies; naming them keeps the
// build from reporting them as unused.
#[cfg(rusi_wrapper_unsupported)]
use {anyhow as _, indexmap as _, rusi_schema as _, serde as _, serde_json as _};

#[cfg(rusi_wrapper_unsupported)]
fn main() {
    eprintln!(
        "rusi-rustc-wrapper: rustc_private is unavailable on this toolchain; \
         install the rustc-dev and rust-src components, and set RUSTC_BOOTSTRAP=1 \
         on a stable or beta compiler"
    );
    std::process::exit(70);
}
