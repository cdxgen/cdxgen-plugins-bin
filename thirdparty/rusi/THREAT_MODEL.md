# Rusi threat model

This document describes the operational security assumptions for `rusi`, with emphasis on the difference between the default stable backend and the opt-in compiler backend.

## Scope

`rusi` analyzes Rust source trees and produces review-oriented JSON evidence:

- package/module/file structure
- imports, declarations, and resolved library usage clues
- security-sensitive API signals
- cryptographic evidence for CBOM-oriented review
- optional call graph and data-flow evidence

It is not a sandbox, exploit detector, or formal verifier.

## Assets worth protecting

When running `rusi`, the main assets are:

1. the host running the analysis
2. the confidentiality of local source code and path metadata
3. CI/CD credentials and network-accessible secrets in the environment
4. the integrity of the generated report
5. analyst trust in the absence or presence of findings

## Trust boundaries

### Stable backend

The default `stable` backend:

- runs `cargo metadata`
- reads `Cargo.toml` and workspace metadata
- reads and parses local Rust source files with `syn`
- reads and parses, also without `--deps`, the library sources of the dependencies that the code of the workspace names, and of the crates that their types lead to, such as `serde_core` for `serde`; files over 4 MiB and files that are nested too deeply are left out, with a diagnostic, and a planted source can at most give a call or a derive the wrong crate or none
- skips symlinked source directories/files during Rust file discovery and only analyzes canonicalized files that remain under the package root
- does **not** intentionally execute the analyzed crate's Rust code, tests, examples, or binaries
- does **not** intentionally run `build.rs`, procedural macros, or `cargo check`

For untrusted repositories, this is the lower-risk mode and should be preferred when source-evidence, structural review, and heuristic CBOM extraction are sufficient.

### Compiler backend

The `compiler` backend is different.

It ultimately runs:

- `cargo check` (`--all-targets` when `--tests` is passed)
- with a custom `RUSTC_WRAPPER`
- against the selected toolchain with `rustc-dev`/`rust-src`; the repository pins a stable channel and sets `RUSTC_BOOTSTRAP=1` to build the wrapper, while `--toolchain auto` prefers an installed nightly

That means the compiler backend inherits the execution model of Cargo and `rustc`, including repository-controlled behavior such as:

- `build.rs`
- procedural macros
- dependency resolution and target-specific build logic
- environment-sensitive compilation behavior

For that reason, the compiler backend should be treated as **trusted-input or isolated-environment only**. Use a disposable worker, container, or VM if the repository is not already trusted.

### Network access

The crate and registry names of an analysed project can be private, and resolving a missing crate sends its name to the registry. By default cargo, rustc and rustup use the analyst's settings. From Cargo 1.101, fetching a git dependency runs the `git` program when it is installed, in the stable backend too, with a URL taken from the analysed project's manifests or lockfile. The analyst's global and system git configuration applies, including credential helpers, and a URL with an unfamiliar scheme makes git run the matching `git-remote-<scheme>` program on `PATH`. With `--offline`, `CARGO_NET_OFFLINE` or `net.offline`, each cargo command runs with `--offline`, rustup is kept from installing toolchains or components, and a missing toolchain, or a missing crate that the host needs, fails with its name.

This is a setting of the tools, not a sandbox. It does not restrain build scripts and procedural macros run by the compiler backend's `cargo check`, programs that Cargo configuration in the analysed tree names (`build.rustc`, `build.rustc-wrapper`, linkers), or a `cargo` on `PATH` that is not Cargo. The stable backend runs none of the project's code. The evidence for these claims is the network egress test in [.github/workflows/egress-test.yml](../../.github/workflows/egress-test.yml), which runs rusi under safer-exec with the network disabled.

### Dependency package cache

With `--deps`, rusi stores per-package analysis results under the per-user
cache directory (`RUSI_CACHE_DIR`, else `$XDG_CACHE_HOME/rusi`, else
`~/.cache/rusi`, else `%LOCALAPPDATA%\rusi`) and loads them again on later
runs. This moves the trust boundary: **anyone who can write to the cache
directory can change what rusi reports about any project analyzed on this
account**, which is the same trust `~/.cargo` already requires, since a
planted dependency source or registry cache reaches a build the same way.
The store refuses a `packages/` directory that is a symlink or owned by
another account, entries are written by rename onto their final names, and
every entry carries a SHA-256 checksum, but the checksum guards against
corruption, not against that person: someone who can write the entry can
recompute the checksum too. Entries are data that the analysis reads; they
are never executed, and nothing in the cache is built or run (that is the
compiler wrapper's tree, a separate directory the same account trusts).

A report produced from a cached run is byte for byte identical to one
produced from source; the comparisons that hold this are part of the test
suite and of the corpus evaluation. `--no-cache`, or a non-empty
`RUSI_NO_CACHE`, turns the cache off for a run and is the switch to reach
for when the directory's contents are in doubt; `rusi cache prune --all`
empties it.

### Metadata cache

`cargo metadata` output is cached under `<cache base>/metadata/` in the same
per-user cache directory, keyed by the cargo version, the metadata mode, the
workspace root, every manifest and lockfile under it, and the cargo config
files that can change cargo's answer. The directory follows the package
store's rules: it is created owner-only, refused when it is a symlink or owned
by another account, and an entry that is a symlink or fails its length and
SHA-256 checks is a miss. Someone who can write the cache directory can make
rusi analyze from a forged metadata answer for a project they can also
change; `--no-cache` and `RUSI_NO_CACHE` turn the metadata cache off along
with the package cache.

### File content hash cache

The dependency key cache keeps a per-package record of relative file paths,
sizes, modification times and SHA-256 digests under `<cache base>/file-hashes/`
with the same owner-only and no-symlink directory rules. Registry and git
sources, which are read-only once checked out, reuse a recorded digest when a
file's size and modification time match; path dependencies always hash their
files in full, and `RUSI_FULL_FILE_HASH=1` forces full hashing. A forged
record can make a key reuse a stored package for changed files on a source
whose tree the attacker can already write; `--no-cache` and `RUSI_NO_CACHE`
turn the whole cache off. `rusi cache prune --all` removes the package entries and these
auxiliary caches, refusing symlinks and directories owned by another account.

### Compiler payload cache and the embedded build directory

The embedded backend keeps two new things between runs. The first is the
build directory, `target/rusi-embedded-build` under the analyzed project,
which a second run reuses when its analysis settings and wrapper hash
match what the directory records. The project's `target/` is writable by anything that
can write the project, so **the freshness decisions cargo makes in that
directory are trusted exactly as far as cargo itself trusts them**: a
modified crate source whose fingerprint was forged looks fresh, the
wrapper never runs for it, and the run reports that crate from the stored
payload of the old source. The payload key covers the unit's identity,
the wrapper hash, the analysis settings and the project path, not the
crate's sources, because
cargo's fingerprint is what stands in for source freshness there. A
checkout you do not trust should be analyzed with `--no-cache` or from a
clean tree, which clears the directory and rebuilds through the wrapper.

When the analyzed tree cannot be written, the build directory is under
`CARGO_TARGET_DIR` or under `builds/` in the rusi cache directory, and the
same trust applies to whoever can write there. The lock file such a run
needs is written to a new owner-only directory below the system temp
directory and removed when the run ends; nothing in it is executed.

The second is the payload store, in the same user cache directory and
under the same rules as the dependency package cache: refused when the
directory is a symlink or another account's, written by rename, checksummed
per entry, and never executed. A served payload is written into the run's
artifact directory under the file name it carries, which the driver accepts
only as a plain `.json` file name with no directory part, and is then
merged as analysis evidence. A planted payload can fabricate or suppress
compiler-backed evidence for a project and unit it was keyed under, which
is the same boundary the package cache documents above.

## Untrusted input assumptions

Rusi assumes the analyzed repository may be malicious, malformed, or intentionally expensive to analyze.

Possible attacker goals include:

- causing analysis failure or extreme slowdown
- abusing compiler-backend execution surfaces
- generating confusing identifiers, paths, or symbols in reports
- exhausting disk, memory, or process limits via huge workspaces or generated code
- inducing false negatives through dynamic behavior, reflection-like macro expansion, or unsupported language patterns
- a `macro_rules!` definition or invocation built to crash or stall the stable backend's macro expander

The stable backend expands the workspace's `macro_rules!` macros itself, so each expansion is bounded: 128 levels of nesting (more where the crate sets `#![recursion_limit]`, up to 256), 50,000 transcribed tokens per hand-written invocation, 16,384 iterations of one repetition, and 250,000 matcher steps, with ceilings of 500,000 units of expansion work per file, 2,000,000 for the analyzed project's own files, 4,000,000 per dependency package and 256,000,000 over the dependency packages together, so that many copies of a hostile macro cannot add up. Reaching a bound, or an invocation rustc would reject as ambiguous, is reported as a `macro` diagnostic naming the macro, and the analysis goes on. The expander is written to avoid panicking constructs on input that comes from the analyzed source.

`syn` parses code recursively, so rusi estimates from the tokens of a file, and of an expansion, how deep its parts are inside each other before it parses them. A file that needs more than the stack of an analysis thread is not read and has a `parse` diagnostic. The search for the type of an expression is bounded as well: in the size of a type, in the number of aliases, `Deref` steps and trait bounds it follows, and in the steps for one call. Where a bound is reached, the type is unknown and the call gets no crate.

A dependency can place its library outside of its own package, with `[lib] path = "../shared/lib.rs"`. Rusi then reads that file and the files that its `mod` items name, as rustc does, but it does not search the directory around them. A dependency on the local disk can therefore make rusi read Rust files elsewhere on the host. The report shows no text of them, only the names of functions and types that a call of the workspace leads to.

## Main risks

### 1. Host compromise through compiler-backend execution

This is the highest-impact risk.

If you run `--backend compiler` on an untrusted project, Cargo may execute project-controlled build-time logic. Treat that as code execution risk.

### 2. Resource exhaustion

Large or adversarial repositories may cause:

- long parse times
- large call graphs
- many data-flow candidates
- high memory usage
- large intermediate build directories in compiler mode

Mitigations:

- prefer `--backend stable` first
- use `--callgraph none` or `--dataflow none` when structure is enough
- isolate compiler runs
- enforce external CPU, wall-clock, and memory limits in CI
- the dependency package cache is bounded by retention limits
  (`RUSI_CACHE_MAX_SIZE`, `RUSI_CACHE_MAX_AGE`, `RUSI_CACHE_MAX_ENTRY`),
  with `rusi cache prune` and `rusi cache stats` to inspect and shrink it

Current hardening:

- stable and native source discovery skip symlinked directories/files and reject canonicalized files that escape the package root
- compiler artifact directories are validated to stay under the canonical analysis root (or, for a tree that cannot be written, under the external build directory) and reject symlinked path components such as a symlinked `target/`

### 3. Sensitive metadata exposure in reports

Rusi reports include:

- file paths relative to the analysis root
- package names and package paths
- symbol names and signatures
- package URLs when available

Graph exports (GraphML/GEXF) additionally sanitize XML metacharacters and replace invalid XML control characters so hostile filenames or symbol text do not produce malformed export files.

Even when raw secret values are avoided, this metadata may still be sensitive.

Mitigations:

- treat reports as internal artifacts unless intentionally published
- scrub or post-process if repository structure is sensitive
- store outputs in controlled locations

### 4. False confidence from static analysis limits

Rusi is intentionally practical, not complete.

Possible failure modes include:

- missed flows through macros, generated code, or unsupported patterns
- over-approximate call edges
- heuristic crypto classification without semantic validation
- inability to prove runtime reachability or exploitability

Mitigations:

- read diagnostics before interpreting absence of evidence
- combine `stable` and `compiler` backend results when appropriate
- treat findings as review candidates, not exploit proof

## Data handling expectations

Rusi aims to keep output reviewable and compact.

Current design goals:

- do not copy raw file contents into reports
- do not intentionally emit environment variable values
- do not intentionally emit raw secret literals as findings
- report secret-like material by identifier name and source location, not by secret value
- keep GraphML/GEXF exports well-formed even when input text contains hostile XML characters or invalid control bytes

Still, analysts should assume the following can appear in reports:

- secret-looking identifier names such as `app_secret` or `api_token`
- relative file paths
- crate/module names
- function names and signatures

## Supply-chain considerations

The stable backend depends on Cargo metadata resolution and local manifests.
With the dependency package cache enabled, the store under the cache
directory is part of that supply chain: restoring it from a CI cache or
sharing it between machines must be treated like restoring a registry, and
its integrity is the account's own to protect.
The compiler backend additionally depends on:

- the selected toolchain
- the `rustc-dev`/`rust-src` components that provide `rustc_private`
- the embedded wrapper build
- dependency graph build behavior

Operationally, that means compiler-backend output can vary with:

- toolchain version
- target platform
- enabled features and targets
- workspace layout
- dependency graph state

## Rust edition vs toolchain

Rusi's workspace currently sets:

```toml
[workspace.package]
edition = "2024"
```

That setting controls the Rust _language edition_ used to compile Rusi itself. It does **not** mean Rusi is pinned to an old compiler and it does **not** select the Rust toolchain used for compiler-backed analysis.

In practice:

- `edition = "2024"` enables the Rust 2024 language edition for this codebase
- the actual compiler version comes from the installed Rust toolchain (`rustc`, `cargo`, or `rustup`-selected toolchain)
- compiler-backed analysis is additionally governed by `--toolchain` and the locally installed toolchain components required for `rustc_private` (`rustc-dev` and `rust-src`; the pinned channel is stable, and `--toolchain auto` prefers an installed nightly)

So using the "latest Rust" generally means updating the toolchain in the environment or in `rust-toolchain.toml`, not changing `edition = "2024"`.

For reproducible review workflows, record the tool/runtime fields from the JSON report.

## Recommended operating modes

### For untrusted repositories

Use:

```bash
cargo run -p rusi-cli -- analyze \
  --dir /path/to/repo \
  --backend stable \
  --callgraph static \
  --dataflow security \
  --out rusi.json
```

If you only need structural evidence or CBOM-oriented crypto evidence, reduce scope further:

```bash
cargo run -p rusi-cli -- analyze \
  --dir /path/to/repo \
  --backend stable \
  --callgraph none \
  --dataflow none \
  --out rusi-structure.json
```

### For trusted or isolated repositories

Use compiler mode only when you want type-resolved and MIR-informed evidence and you accept Cargo build-time execution semantics:

```bash
cargo run -p rusi-cli -- analyze \
  --dir /path/to/repo \
  --backend compiler \
  --toolchain auto \
  --callgraph static \
  --dataflow security \
  --out rusi-compiler.json
```

## Non-goals

Rusi does not currently try to:

- sandbox Cargo or rustc
- verify cryptographic protocol correctness
- prove exploitability
- guarantee complete call-graph or data-flow precision
- determine whether all weak primitives are security-relevant in context

## Practical summary

- Prefer `stable` for first-pass and untrusted-repo analysis.
- Treat `compiler` as higher-fidelity but higher-risk.
- Consider reports sensitive metadata.
- Use diagnostics and runtime metadata when interpreting completeness.
