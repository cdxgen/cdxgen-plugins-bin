//! cdxrs — Rust-native CycloneDX BOM tooling.
//!
//! Library/binary split: all logic lives here; `main.rs` is argument parsing
//! and dispatch only.

pub mod bom;
pub mod cli;
pub mod cmd;
pub mod error;
pub mod fetch;
pub mod io;
pub mod log;
pub mod validate;

/// Semantic version of the cdxrs binary, embedded at compile time from
/// `env!("CARGO_PKG_VERSION")`.
pub const CDXRS_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Spec versions supported by this build of cdxrs.
pub const SUPPORTED_SPEC_VERSIONS: &[&str] = &["1.6", "1.7"];

/// Optional behaviours a caller can detect before relying on them, printed by
/// `cdxrs schema-version`. `fetch-deps-dev`: the rate table has a row for
/// api.deps.dev. `fetch-github-token`: a `fetch` request may carry
/// `githubToken`, sent as a bearer token with that request alone when it goes
/// over https to github.com or api.github.com. `fetch-internal-policy`: a
/// `fetch` batch may carry `policy`, and requests it rules out are answered
/// `refused-internal` without being sent.
pub const CAPABILITIES: &[&str] = &[
    "fetch-deps-dev",
    "fetch-github-token",
    "fetch-internal-policy",
];
