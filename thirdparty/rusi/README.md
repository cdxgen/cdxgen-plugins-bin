# Rusi (Rust Source Inspector)

Rusi is a Rust code analysis engine for evidence collection. It is designed to help downstream tooling and reviewers answer questions such as:

- What packages, files, symbols, and imports exist in this Rust repository?
- Which APIs look security-sensitive?
- Which cryptographic libraries and components appear relevant for CBOM-style review?
- What does an approximate call graph look like?
- Which practical source-to-sink flows are present for common security categories?

## Quick start

Build or run Rusi from this directory:

```bash
cargo run -p rusi-cli -- analyze --dir /path/to/rust/project --out rusi.json
```

Useful variants:

```bash
cargo run -p rusi-cli -- analyze --dir . --backend stable --callgraph static --dataflow security --out rusi-stable.json
cargo run -p rusi-cli -- analyze --dir . --backend compiler --toolchain nightly --callgraph static --dataflow security --out rusi-compiler.json
cargo run -p rusi-cli -- analyze --dir . --dataflow security --patterns ./rusi-patterns.json --out rusi-custom.json
cargo run -p rusi-cli -- analyze --dir . --callgraph static --callgraph-out callgraph.graphml --callgraph-export-format graphml --out rusi.json
cargo run -p rusi-cli -- analyze --dir . --dataflow security --dataflow-out dataflow.gexf --dataflow-export-format gexf --out rusi.json
cargo run -p rusi-cli -- cryptos --dir . --callgraph static --dataflow security --out rusi-cryptos.json
cargo run -p rusi-cli -- analyze --dir . --callgraph none --dataflow none --out rusi-structure.json
cargo run -p rusi-cli -- analyze --dir . --pretty --out rusi-pretty.json   # indented JSON (default is minified)
cargo run -p rusi-cli -- analyze --dir crates-a --dir crates-b --out rusi.json   # several crates, one report; paths relative to their common parent
cargo run -p rusi-cli -- analyze --dir /path/to/repo --discover --exclude 'test/**' --exclude 'docs/**' --out rusi.json   # every crate or workspace below the root
cargo run -p rusi-cli -- analyze --dir . --max-call-candidates 0 --out rusi-full-callgraph.json   # no fan-out cap
cargo run -p rusi-cli -- analyze --dir . --deps --out rusi-deps.json                              # also analyze dependency crates
cargo run -p rusi-cli -- analyze --dir . --deps --dataflow security-deps --out rusi-deps-taint.json  # + dependency bodies, for taint through a dependency
cargo run -p rusi-cli -- cache stats --json   # what the dependency package cache holds, as JSON
cargo run -p rusi-cli -- cache prune --all    # remove every cached package entry
```

## Network access

Rusi makes no requests of its own, but it runs `cargo`, `rustc` and `rustup`, which can download crates, registry indexes, git repositories and toolchains. By default they use their own settings, and the report's `runtime.network_mode` is `default`. From Cargo 1.101, git dependencies are fetched by running the `git` program when it is installed, so git's global and system configuration, including its credential helpers, applies to those fetches. Setting `CARGO_NET_GIT_FETCH_WITH_CLI=false` or `net.git-fetch-with-cli = false` keeps Cargo's built-in client.

A run is offline with `--offline`, which every analysing command accepts, or when Cargo itself would be offline: `CARGO_NET_OFFLINE=true`, or `net.offline = true` in a `.cargo/config.toml` above the analysed directory or in the cargo home. In an offline run:

- `cargo metadata`, and in compiler mode `cargo check`, `cargo clean` and the wrapper build, run with `--offline`.
- rustup installs nothing (`RUSTUP_AUTO_INSTALL=0`; its download servers are also pointed at a closed local port for rustup older than 1.28). A toolchain that `rust-toolchain.toml`, `RUSTUP_TOOLCHAIN` or `--toolchain` names and that is not installed fails the run, naming it.
- Crates come from the cargo home or a vendor directory. A crate in neither fails the run with its name and exit status 3, unless no part of the build for the host needs it, such as a crate for Windows only on another system. The report then has the dependencies of the host only, with `host` as `options.platforms`. A `missing-source` diagnostic names the crates without sources, and `stats.missing_source_count` counts them. Calls into them can be without a purl. In compiler mode the wrapper's own dependencies must be in the cargo home too; when they are not, a `backend-error` diagnostic names the missing crate and the report carries the syntax evidence only.
- `runtime.network_mode` is `offline`. A report merged from several directories says `offline` only when every directory's run was.

Offline mode does not sandbox anything. The compiler backend's `cargo check` runs the project's build scripts and procedural macros, which can open connections themselves, and Cargo settings in the analysed tree can name other programs to run. Use `--backend stable`, a sandbox or a host without a network where that matters.

A caller can tell whether a build of rusi has the flag from `rusi analyze --help`, which lists `--offline`; an older build exits 2 when given it.

## Read-only source trees

Rusi can analyze a tree it cannot write, and gives the report it would give for a writable copy at the same path. It still reads the manifests and sources where they are.

Where the workspace has no `Cargo.lock`, or one that Cargo would have to update, `cargo metadata` fails to write it. Rusi then runs it again with `resolver.lockfile-path` pointing at a lock file in a private temporary directory, which starts as a copy of the workspace's own lock file where there is one and is removed afterwards. This needs Cargo 1.97 or newer. With an older Cargo, which a `rust-toolchain.toml` can select, the run fails and says so; `RUSTUP_TOOLCHAIN` selects a newer one, and an up-to-date `Cargo.lock` needs none. Offline behaves as it does on a writable tree: a crate that the host needs and that is not in the cargo home or a vendor directory fails the run with its name.

The compiler backend builds in `target/` below the analyzed directory. When it cannot, it builds in `$CARGO_TARGET_DIR/rusi/<hash of the directory>` if that variable names a writable place, and otherwise in `builds/<hash of the directory>` under the rusi cache directory. The directory is kept for the next run, and `rusi cache prune --all` removes the ones under the cache directory. A build script that writes into its own source directory still fails there, as it does under `cargo build`.

## What Rusi reads

Rusi always starts from Cargo workspace/package discovery via `cargo metadata`.

### Stable backend

The default `stable` backend:

- discovers Rust files by following `mod` declarations out from each Cargo target's crate root, honouring `#[path = "..."]` and inline modules
- evaluates `#[cfg(...)]` against the active target, the features Cargo resolved and the `--cfg` flags of `RUSTFLAGS` and `.cargo/config.toml` (a custom cfg that nothing sets, such as `loom`, is false), so code that is not part of this build is not reported (and code that is conditional carries its gate in `cfg_gate`)
- parses source with `syn`
- records imports, declarations, library/API usage clues, and security signals
- resolves imports across the package, including glob imports and `pub use` re-export chains
- resolves method receivers through `self`, struct fields, smart pointers, `let` annotations, function return types (including through `Result`/`Option`), and method chains, so a call resolves instead of fanning out across every same-named method
- treats a call on a known receiver type with no matching local impl as external, rather than guessing at every same-named local method
- matches sinks on the receiver's type where the method name alone would be ambiguous, so `Command::new(..).arg(tainted)` is a process-exec sink while another builder's `arg` is not
- recovers the Rust inside macro invocations, so calls in `write!`/`println!`/`assert!`/`vec![]`/`lazy_static!` arguments are visible
- gives the code outside of functions (initializers of `static` and `const`, array lengths, discriminants, and what item macros such as `fuzz_target!` are given) a node as the caller, which says when that code runs
- constructs a deterministic source-level call graph, capping the edge fan-out of ambiguous call sites (see `--max-call-candidates`)
- gives each call into a dependency the package URL of the crate the calling package resolved, with its exact name and version, also for a renamed dependency and for two versions side by side
- gives the receivers of method calls in the workspace the types that the sources declare, through chains of calls, `?`, `await`, loops, patterns, closures, fields and `Deref`, and names the crate of the method; for this it reads the sources of the dependencies that the code names, and of the crates that their types lead to
- marks the calls, usages and flows of files that a `#[cfg]` leaves out of the build on every target, such as a `#[cfg(test)] mod tests;` file, and of files that belong to no crate, with `cfgDisabled`; a file for another platform is not marked
- reports the derives and attribute macros of dependencies as usages, with the purl of the crate that provides them, also when the name comes in through a glob import or another file
- emits a call graph whose edges are normalized against its nodes: an endpoint's name, purl, and file live on the node the edge references, not on every edge
- performs a lightweight interprocedural data-flow analysis
- emits heuristic crypto/CBOM evidence from imports, syntax-level API usage, and secret-looking identifiers

This mode is the safest and fastest option for most first-pass analysis.

### Dependency crates

`--deps` extends analysis beyond the workspace to the resolved dependency
crates, so a call into a dependency resolves to that dependency's function
instead of being reported as merely external.

Dependencies are analyzed at a lighter tier: their library target only (a
dependency's binaries, tests, and examples are not part of your build), and
declarations, imports, trait impls, and usage evidence without function bodies.
Bodies, which taint needs to flow _through_ a dependency, are analyzed only when
`--dataflow security-deps` is also given, and then only for the dependency
functions the workspace can reach. A dependency closure is typically far larger
than the workspace (283 packages and 5,913 files against 28 and 375, on
wasm-tools 1.247.0) and most of its functions are never called. The analysis
starts from the workspace's calls, lowers the bodies of the dependency functions
they name, follows the calls those bodies make, and stops when no new function
is named. A call site inside a dependency body that could mean several
functions is cut to `--max-dep-call-candidates` edges (default 4, `0` for no
cap), which keeps the reached set from growing through every same-named method.
`docs/ANALYSIS_ARCHITECTURE.md` describes the stages and what they do not follow.

Data flow ignores body-less records entirely. An empty body is indistinguishable
from a function that does nothing, so summarizing one would conclude that taint
stops there; skipping them keeps workspace findings identical to a
workspace-only scan.

Files that no crate root reaches are still analyzed, with a module path derived
from the file path and a `module-resolution` diagnostic, so nothing is silently
dropped. Module files are only followed inside the package directory: a
`#[path]` attribute or symlink pointing outside it is skipped and reported.

By default a `--deps` run plans only the packages the host build uses: cargo
resolves one dependency graph per platform, and a lockfile usually carries
packages this host never compiles (windows-sys, wasi, and their kin on a macOS
or Linux host), which would be read and expanded for nothing. The run asks
`cargo metadata` for the host's graph with `--filter-platform`, using the host
triple `rustc -vV` reports, so platform selection stays cargo's own logic.
`--all-platforms` on `analyze` and `cryptos` keeps every locked platform, the
behaviour of releases before host-only planning; the report's `options`
section names the choice in its `platforms` field, `host` or `all`. A cargo
too old to read `--filter-platform` falls back to the unfiltered graph, with
a note in the `--debug` log. The compiler backend always builds for the host,
so the flag does not change what it compiles.

### Compiler backend

The optional `compiler` backend uses an embedded `rustc` wrapper and MIR/HIR-derived evidence. It can add:

- type-resolved call evidence
- dispatch metadata for traits, dyn dispatch, closures, and specialization-like patterns
- native interop evidence
- richer crypto evidence when calls resolve cleanly through the compiler
- MIR-informed data-flow evidence

This backend is higher fidelity, but it runs Cargo/rustc for the target repository and therefore inherits Cargo build-time execution semantics. Read [`THREAT_MODEL.md`](./THREAT_MODEL.md) before using it on untrusted repositories.

#### `--toolchain` in compiler mode

`--toolchain` selects the Rust toolchain used for compiler-backed analysis. It is only meaningful with `--backend compiler`.

- `--toolchain auto` is the default. Rusi asks `rustup` for installed toolchains and prefers the rolling nightly when it is installed, else the newest dated nightly, named in full (`nightly-2026-08-21-x86_64-unknown-linux-gnu`) because `cargo +nightly` reaches only the rolling one; otherwise it falls back to stable capability checks.
- `--toolchain nightly` runs the compiler backend through `cargo +nightly ...`.
- A fully named toolchain such as `--toolchain nightly-2026-06-01` or `--toolchain stable` is passed through to Cargo/rustup in the same way.

A named toolchain also reads the project's metadata, so a manifest that needs a newer Cargo than the default one can be analyzed by naming it. With `auto`, the default `cargo` reads the metadata, which follows the project's `rust-toolchain.toml`.

The embedded MIR/HIR collector requires the `rustc-dev` and `rust-src` components, and `rustc` 1.98 or newer. It does **not** require a nightly channel: a stable toolchain carrying those components works, because Rusi builds the wrapper with `RUSTC_BOOTSTRAP=1` to unlock `#![feature(rustc_private)]`. Either of these is a working setup:

```bash
# Stable, matching rust-toolchain.toml.
rustup component add rustc-dev rust-src --toolchain stable

# Or nightly.
rustup toolchain install nightly --component rustc-dev --component rust-src
```

Because the `rustc_private` APIs carry no stability guarantee, the wrapper compiles against one narrow window of compiler versions: currently 1.98 through stable 1.101 and the 1.102 and 1.103 nightlies. API differences inside that window are bridged by small shims at the top of `crates/rusi-rustc-wrapper/src/main.rs` wherever the change is in types. Changes to item names or variant arity cannot be bridged that way, so each hangs off its own cfg, which the wrapper's `build.rs` sets by compiling a small probe against the toolchain building it:

| cfg                                      | Change                                                                                               | First nightly      |
| ---------------------------------------- | ---------------------------------------------------------------------------------------------------- | ------------------ |
| `rusi_rustc_clauses_of`                  | `predicates_of` renamed to `clauses_of`                                                              | 1.99               |
| `rusi_rustc_mir_phantom_deref`           | `ProjectionElem::PhantomDeref` added                                                                 | 2026-08-29 (1.100) |
| `rusi_rustc_hir_use_tree`                | `ItemKind::Use` carries one `UseTree` per `use`, `ListStem` replaced by `Nested`                     | 2026-09-26 (1.100) |
| `rusi_rustc_compiler_entrypoint`         | `rustc_driver_impl::run_compiler` renamed to `compiler_entrypoint`                                   | 2026-10-03 (1.101) |
| `rusi_rustc_generic_args_handle`         | `ty::GenericArgs` is a `Copy` handle and `ty::GenericArgsRef` is removed                             | 2026-11-01 (1.101) |
| `rusi_rustc_mir_terminator_required`     | `BasicBlockData::terminator` is a `Terminator`, no longer an `Option`, and `terminator()` is removed | 2026-11-28 (1.102) |
| `rusi_rustc_mir_view_projection`         | `ProjectionElem::View` added for the `view_types` feature                                            | 2026-12-19 (1.103) |
| `rusi_rustc_typing_env_no_rigid_aliases` | `TypingEnv::fully_monomorphized` renamed to `fully_monomorphized_no_rigid_aliases`                   | 2027-01-01 (1.103) |

The probes look at the API itself rather than the release number on purpose: nightlies carry the version of the release they lead to, so some of these changes reached toolchains that still report 1.100 and later ones reached toolchains that already reported 1.101. Nothing needs to be passed by hand: a standalone `cargo +nightly test -p rusi-rustc-wrapper` selects the right shape, and a stable or beta compiler needs only `RUSTC_BOOTSTRAP=1`. If the probes cannot use `rustc_private` at all, the build prints a warning saying why and builds a stub entry point instead of the engine, so a workspace build or lint on such a toolchain still succeeds; the binary prints the same message and exits, and the driver checks the toolchain's components before it builds or runs the wrapper, so the stub never stands in for a real run. A build that must produce the engine, such as a CI job that lints and tests the wrapper, sets `RUSI_WRAPPER_REQUIRE_ENGINE=1`, which turns the stub into a build failure carrying the same reason. The probes rerun when the sysroot's `rustlib` libraries change, so installing `rustc-dev` replaces a stub that an earlier build left behind.

On macOS, nightlies that ship `libLLVM.dylib` only under `$(rustc --print sysroot)/lib` (and not next to `librustc_driver.dylib` in the rustlib dir) also need that directory on the link path: add `-L$(rustc +nightly --print sysroot)/lib` to `RUSTFLAGS`, or to `build.rustflags` in a cargo config. The driver passes the environment and cargo configuration through to the wrapper build unchanged. When the resolved toolchain is too old, is missing a component, or is not installed, the report carries a `backend-unsupported` diagnostic naming the specific reason instead of silently degrading to a stable-only analysis.

Because that build happens on the analyzing machine with the resolved toolchain — as old as the 1.98 floor — the wrapper's own manifest pins `rust-version = "1.98"` as a literal rather than inheriting the workspace's 1.99, and `rusi-schema` (the one crate embedded alongside it) does the same: a 1.99 requirement would make cargo reject exactly the toolchains the window promises to support. The same self-containment is why the materialized workspace manifest the driver writes for the embedded build carries only `version`, `edition`, and `license` under `[workspace.package]` — the embedded crates must resolve without inheriting anything that manifest does not define, so a new inheritable field added to the real workspace belongs to the materialized copy only if both crates can set it themselves.

When embedded compiler collection is available, Rusi builds its local `rusi-rustc-wrapper` with the resolved toolchain and then runs the target repository with:

```bash
cargo +<resolved-toolchain> check --profile dev
```

The wrapper is built with the `rusi-wrapper` cargo profile (optimized, without the size-first settings and LTO of the release profile), since it runs the MIR data-flow passes; the build happens once per toolchain and is reused. The wrapper sources are embedded in the `rusi` binary, so a released binary does not need a rusi checkout. On first use they are written to `$RUSI_CACHE_DIR` (default `$XDG_CACHE_HOME/rusi`, `~/.cache/rusi`, or `%LOCALAPPDATA%\rusi` on Windows) and the wrapper is built there. Each of those must be an absolute path: a relative `RUSI_CACHE_DIR` is an error, and a relative `XDG_CACHE_HOME`, `HOME` or `LOCALAPPDATA` is ignored as the XDG specification requires, because a relative path would put a tree that is compiled and run inside whatever directory rusi happens to be analyzing. There is no fallback to the system temp directory, for the same reason; with none of those variables set the compiler backend reports a `backend-error` and the stable analysis is used. Set `RUSI_WRAPPER_SOURCE` to a rusi workspace to build from a different source tree instead.

under a Rusi `RUSTC_WRAPPER`. This is where most compiler-mode time is spent on real repositories. Test targets are skipped by default. Add `--tests` to opt into test/example/bench target analysis, which makes compiler mode run:

```bash
cargo +<resolved-toolchain> check --profile dev --all-targets
```

The profile is always `dev`, so a `build.profile` setting in Cargo configuration does not change which code is analyzed. Path remapping, which `profile.trim-paths` turns on, is left out of these compilations, so file paths in the report stay relative to the analyzed directory.

Use `--debug` to print progress to stderr without changing the JSON report. In compiler mode this includes the driver passes, wrapper build, Cargo check invocation, and rustc-wrapper file/function progress where available:

```bash
cargo run -p rusi-cli -- analyze \
  --dir /path/to/rust/project \
  --backend compiler \
  --toolchain nightly \
  --callgraph static \
  --dataflow security \
  --debug \
  --out rusi-compiler.json
```

If output appears to pause around `pass=embedded-compiler-backend`, Rusi is usually building the wrapper or waiting for Cargo to finish `cargo check` for the analyzed repository. With `--tests`, it may spend additional time on test targets such as `<crate>(test)`.

By default, compiler mode collects HIR/MIR bodies only for crates whose source files live under `--dir`. Calls into dependencies are still represented as resolved or modeled external calls where rustc provides the target information, but Rusi does not fully traverse Cargo registry/git dependency bodies. This keeps normal application analysis focused on the repository under review and avoids large debug logs from generated or table-heavy dependency files.

Use `--dataflow security-deps` to opt into full dependency/external crate body collection. In that mode Rusi also emits evidence for crates compiled from Cargo's registry/git/path dependency cache, which can improve whole-program dependency-body review but is substantially slower and can produce much larger JSON/GraphML reports. (The stable backend with `--deps` lowers only the dependency bodies the workspace reaches; see "Dependency crates" above.)

```bash
target/debug/rusi analyze \
  --dir /path/to/rust/project \
  --backend compiler \
  --toolchain nightly \
  --callgraph static \
  --dataflow security-deps \
  --debug \
  --out rusi-compiler-with-deps.json
```

Pre-building the repository with ordinary `cargo build` usually does **not** make compiler-mode Rusi much faster. Rusi uses an isolated target directory (under the analyzed repository, or outside it for a [read-only tree](#read-only-source-trees)) and runs `cargo check`, not `cargo build`, so normal `target/debug` build artifacts are not reused. It can still help to run `cargo fetch` or a normal build/check once if dependencies have not been downloaded yet, because Cargo's registry and git caches are shared globally.

For example, to analyze `mini-redis`:

```bash
git clone https://github.com/tokio-rs/mini-redis.git /tmp/mini-redis
cd /tmp/mini-redis
cargo +nightly fetch

cd /path/to/rusi
cargo build -p rusi-cli
mkdir -p /tmp/mini-redis-rusi
target/debug/rusi analyze \
  --dir /tmp/mini-redis \
  --backend compiler \
  --toolchain nightly \
  --callgraph static \
  --dataflow security \
  --debug \
  --out /tmp/mini-redis-rusi/rusi-report.json \
  --callgraph-out /tmp/mini-redis-rusi/callgraph.graphml \
  --callgraph-export-format graphml \
  --dataflow-out /tmp/mini-redis-rusi/dataflow.graphml \
  --dataflow-export-format graphml
```

## Output model

The main report format is JSON. At a high level, a report contains:

- tool/runtime/options metadata
- workspace modules and packages
- file-level evidence (`path`/`package`/`purl`/`crypto`)
- flattened imports, declarations, usages, and security signals
- optional aggregated crypto evidence
- optional call graph
- optional data-flow evidence
- diagnostics and summary counts

Import/declaration/usage/security-signal evidence is emitted **once**, in the
canonical top-level arrays. Each item carries `position.filename`/`file_path`,
so a per-file view is recovered by grouping on that path — the matching arrays
inside each `FileEvidence` are omitted to avoid duplicating the same data.

JSON output is **minified by default**; pass `--pretty` for indented output.
The report is **deterministic** — re-running on unchanged input produces
byte-identical output.

The complete field reference is in [`JSON_ATTRIBUTE_REFERENCE.md`](./JSON_ATTRIBUTE_REFERENCE.md).

## Call graphs

Rusi currently exposes a practical call-graph model rather than a theorem of runtime reachability.

- `stable` builds a source-level graph from parsed functions and observed call text.
- `compiler` can add more precise edges and metadata for trait calls, dyn dispatch, closures, async boundaries, and candidate targets.

Call graphs can be exported as GraphML or GEXF:

```bash
cargo run -p rusi-cli -- analyze \
  --dir . \
  --callgraph static \
  --callgraph-out callgraph.graphml \
  --callgraph-export-format graphml \
  --out rusi.json
```

## Data-flow analysis

Rusi's data-flow engine is intentionally pragmatic.

The stable engine uses:

- syntax-level source/sink/passthrough pattern packs
- per-function summaries computed via fixpoint interprocedural analysis, evaluated callees first and run to convergence with no round limit (see `docs/ANALYSIS_ARCHITECTURE.md`, section 5)
- loop bodies iterated to a fixpoint, so a value assigned late in a loop reaches earlier uses on the next trip
- simple interprocedural replay
- concrete slice materialization for reviewable source-to-sink traces
- **automatic passthrough discovery** from workspace methods with accessor-like signatures (e.g. `fn get(&self) -> &T`)
- **struct field-level taint tracking** through struct construction, field assignment, and field access
- **trait method resolution** for `impl Trait for Type` blocks, enabling call-graph edges to concrete trait implementations
- **missing-passthrough diagnostics** that flag method calls where taint was lost, suggesting patterns to add

Current built-in security modeling includes, among other areas:

- environment, CLI, file, and HTTP sources
- process execution, filesystem write/delete, network request/connect, SQL, and HTML-response sinks
- sanitizer handling for HTML escaping and parameterized SQL APIs
- broad HTTP framework/source heuristics
- broad SQL sink coverage across popular Rust DB ecosystems

Example:

```bash
cargo run -p rusi-cli -- analyze \
  --dir . \
  --backend stable \
  --callgraph static \
  --dataflow security \
  --dataflow-out dataflow.graphml \
  --dataflow-export-format graphml \
  --out rusi-security.json
```

### Custom JSON sources and sinks

Rusi can merge custom JSON modeling with the built-in stable data-flow pack:

```bash
cargo run -p rusi-cli -- analyze \
  --dir . \
  --dataflow security \
  --patterns ./rusi-patterns.json \
  --out rusi-custom.json
```

The file is a JSON object with optional `sources`, `sinks`, and `passthroughs` arrays. Each entry maps directly to `DataFlowPattern` and supports:

- `pattern` — symbol/callee text to match
- `category` — category emitted in nodes, slices, and summaries
- `relevant_arguments` — argument indexes used by a sink or passthrough rule
- `receiver_type` — optional; restricts the rule to a method call whose receiver resolves to this type
- `target` — optional; if omitted, Rusi infers it from the containing array

`receiver_type` is what makes a rule named after a common method safe. `arg` on
its own would match every builder in the workspace; `arg` with
`"receiver_type": "Command"` matches `Command::new("sh").arg(tainted)` and
nothing else. A rule with a `receiver_type` never fires when the receiver's type
could not be resolved, since a sink that fires on an unknown receiver is exactly
the false positive the restriction exists to prevent. For a method call argument
0 is the receiver, so the first real argument is index 1.

Minimal example:

```json
{
  "sources": [
    {
      "pattern": "mycrate::config::read_key",
      "category": "custom-source"
    }
  ],
  "sinks": [
    {
      "pattern": "mycrate::shell::run",
      "category": "custom-command",
      "relevant_arguments": [0]
    },
    {
      "pattern": "run_query",
      "category": "custom-sql",
      "receiver_type": "MyConnection",
      "relevant_arguments": [1]
    }
  ]
}
```

Custom patterns are merged with built-in modeling instead of replacing it. In compiler mode, Rusi still keeps compiler-backed call/data-flow evidence, then merges the stable pattern-driven slices into the final report so custom JSON remains visible.

### `cryptos` command

`cryptos` runs the normal analysis pipeline but narrows the reported data-flow and callgraph output to cryptography-related slices and graph paths.

- data-flow output keeps crypto-oriented sources/sinks such as secret material, digests, key initialization, KDFs, JWT signing keys, and TLS builders
- callgraph output keeps crypto-relevant nodes plus caller paths leading into those nodes
- the top-level `crypto` evidence section is still preserved for CBOM-style review

Example:

```bash
cargo run -p rusi-cli -- cryptos \
  --dir . \
  --backend stable \
  --callgraph static \
  --dataflow security \
  --out rusi-cryptos.json \
  --callgraph-out rusi-cryptos.graphml \
  --dataflow-out rusi-cryptos-dataflow.graphml \
  --callgraph-export-format graphml \
  --dataflow-export-format graphml
```

The report records this narrowed mode under `options.analysis_scope = "cryptos"`.

## Memory-safety analysis

The `memory-safety` command reports where `unsafe` code trusts something it
does not control. The compiler backend is the default: its MIR is what the
fact passes read, so the command runs the same embedded rustc wrapper the
analysis uses and needs a toolchain with the `rustc-dev` and `rust-src` components (stable works; see "Compiler backend"). A run emits findings
that follow the shared memory-safety contract of the plugins repository
(`scripts/memsafe/README.md` there): each finding carries the rule id, the
CWE, a kind, a severity, a confidence, the message, the position, the
function, an optional flow and a fingerprint that stays stable across runs.

The rules are the ten `RUSI-MS-*` entries of the shared registry. SEND-001
flags an `unsafe impl Send` or `Sync` for a type parameter with no such
bound. TRUST-001 to TRUST-003 flag values from trait calls the code does not
control used as a length or an index, called twice on one value so the
second result bounds the first, and passed to an API that requires UTF-8.
PANIC-001 to PANIC-003 flag an invariant broken across a call that may
unwind, including the drop of a type that reads `MaybeUninit` fields, with
the allocator-only shape reported at low confidence. SYS-001 to SYS-003 flag
a process-wide write under a read lock, an `exit` reachable from a drop
path, and a process-wide release on a path a spawned thread can reach.
Suppression is evidence-based: a guard that dominates the risky use, a drop
guard such as the standard library's `SetLenOnDrop`, a restore of the broken
value, or a wrap in `mem::forget` or `ManuallyDrop` silences the finding.

`--backend stable` runs the syntax backend instead of the wrapper, so it
works on any toolchain and on sources rustc cannot load, and `--toolchain`
does not apply to it. The syntax tree says nothing about unwinding or value
flow, so the command prints only SEND-001 findings from that arm, at low
confidence. Findings from the two arms share one site (the `unsafe` keyword
of the impl, or the macro invocation for a generated impl, told apart by type
and trait), so a run that has both reports the compiler's and keeps no
duplicate.

The stable backend also matches calls against the unsafe API inventory and
records each match as a low-confidence `unsafe-code` signal with `api`,
`path`, `function`, `breaks` and `restores` properties. Those signals belong
to the library report (`AnalyzeOptionsInput::memory_safety`); the shared
findings contract has no record for an inventory call, so they reach no CLI
output by default. `rusi memory-safety --api-inventory <file>` writes them
as a JSON array of low-confidence records, each with the file (relative to
the analysed directory, forward slashes), line, column, enclosing function,
the inventory entry name, the callee path as the source spells it, and a
`confidence` of `low`. A call in a file outside the analysed directory is
left out, and `function` and `path` are cut at 1000 characters. The records are not findings: they join neither the findings array
nor the SARIF output, and they validate against the `api-inventory.schema.json`
schema the plugins repository ships next to the finding schema. The
`analyze` command takes no such flag, because its runs keep the
memory-safety pass off and the signals out of the report.

A free call matches by its written path after the `use` declarations in
scope resolve its first segment, with `std` and `alloc` read as
`core`, so `ptr::read`, `std::ptr::read` and `read` after
`use std::ptr::read` are one entry while `my_core::ptr::read` is none. The
`use` declarations in scope are those of the exact enclosing module and of
the blocks around the call, collected before any call is matched, so a `use`
written below its first use still binds. A `use` does not carry from a
parent module into its children, as in Rust itself: a `use std::ptr::read;`
at the crate root does not make a call to a child module's own `fn read`
match. A `use` inside a function body or block binds in that block only,
and an inner `use` shadows an outer one. A few forms reach into another
module written in the same file: `use super::*` and `use self::m::*` or
`use crate::m::*` bring in that module's imports (private ones when the
module is the current one or an ancestor, only `pub use` ones otherwise),
and `use super::name` or `use crate::m::name` take the binding `name` has
there. A module in another file is not known, so a glob or path into one
resolves nothing, and a name another module re-exports through its own
`pub use` is followed only through those forms, not through a bare
`use other_module::name`. A method call matches by its name, and an entry that needs a
receiver type
(`Vec`, `MaybeUninit`, a raw pointer) matches only where the source wrote it:
a parameter or `let` type for a bare local, or a chain of pointer-preserving
calls on one. An entry that is a bare method name (`add`, `get_unchecked`)
never matches a free call, and the entries that name a C function (`setenv`,
`exit`) never match a method and match a free call only when the path says
libc (`libc::exit`, or a name `use libc::exit` brought in), so a crate's own
`exit(0)` is not one. A glob import such as `use std::mem::*` resolves the
bare names it brings in, inside the module or block that wrote it.

The unsafe API inventory lives in `rusi-schema`, compiled into the binary.
A configuration file adds or replaces entries by name, which covers project
APIs the built-in inventory does not know:

```sh
rusi memory-safety --dir crates/my-crate --format json --out findings.json
rusi memory-safety --dir crates/my-crate --format sarif --out findings.sarif
rusi memory-safety --dir . --min-confidence medium
rusi memory-safety --dir . --memory-api-config apis.json
rusi memory-safety --dir . --api-inventory inventory.json
rusi memory-safety --dir crates/my-crate --backend stable --format json --out findings.json
```

The JSON output is an array of findings; `--format sarif` produces a SARIF
2.1.0 document with the fingerprint in `partialFingerprints` and one rule
per finding the run raised. Both validate against the schemas the plugins
repository ships, as does the `--api-inventory` file. `--tests` includes
test targets in the scan.

The same findings also appear on the library's analysis report as the
`memory_safety_findings` field when the analysis runs with memory safety
enabled: the compiler backend's rules with that backend, and the stable
backend's low-confidence SEND-001 records with the stable one. The `analyze`
command does not enable it.

## Crypto evidence and CBOM use

Rusi emits crypto evidence in the `crypto` section of the JSON report.

The current model is intended for CBOM-oriented review, not protocol verification.

It records four kinds of evidence:

1. `libraries` — crypto-relevant providers or namespaces such as `sha2`, `aes_gcm`, `argon2`, `rustls`, or `jsonwebtoken`
2. `components` — concrete crypto API uses classified into algorithm, provider, kind, and operation
3. `materials` — secret-like identifiers such as keys, tokens, salts, and nonces without copying raw secret values
4. `findings`: review findings such as weak primitive usage (`MD5`, `SHA-1`, DES) and RSA keys below 2048 bits

### What the stable backend recognizes

The rules are data tables in `crates/rusi-core/src/crypto_rules.rs`. Each names an item by the path its crate exports, and a path in the analyzed source matches only after its first segment has been resolved through the `use` declarations in scope. A user's own `Aes128Gcm` or a local module called `kx_group` therefore matches nothing, and neither does text in comments and strings.

- ring and aws-lc-rs: the `agreement`, `aead`, `digest`, `hmac`, `hkdf`, `pbkdf2` and `signature` constants, and for aws-lc-rs `kem::ML_KEM_*`, the ML-DSA constants (stable and `unstable::signature`), `cipher`, RSA OAEP and `rsa::KeySize`
- rustls: the key exchange groups of the `aws_lc_rs` and `ring` providers, `version::TLS12` and `version::TLS13`, and the `ClientConfig` and `ServerConfig` builders, including through `tokio_rustls::rustls`
- RustCrypto: the SHA-1, SHA-2 and SHA-3 digests, MD5, BLAKE3, the AES-GCM, AES-GCM-SIV, AES-SIV and ChaCha20-Poly1305 types, `AesGcm`, `Ccm`, `Eax`, `Ocb3` and CBC over an `aes` cipher, HMAC, HKDF, PBKDF2, Argon2, scrypt, RSA, Ed25519, X25519, the P-256, P-384, P-521 and secp256k1 crates, and the `ml-kem`, `ml-dsa` and `slh-dsa` crates
- `jsonwebtoken::EncodingKey::from_secret`, and library evidence for further crates such as `openssl`, `native_tls` and `x509_parser`

Each component names its algorithm and carries its object identifier in `properties.oid` where one is registered. A generic type argument names the variant (`Hmac<Sha384>`, `AesGcm<Aes192, _>`), and without one the component states no size.

The bit size of `RsaPrivateKey::new` and `new_with_exp` is reported as `properties.keyBits` when it is an integer literal or a `const` of the same crate, and a size below 2048 adds a `weak-crypto` finding. A variable, a parameter or an expression states no size.

Components and findings of the stable backend say how the algorithm was chosen, in `algorithmArgumentKind` (`literal`, `constant`, `configuration`, `parameter` or `conditional`) and, for an environment variable, `algorithmArgumentKey`. Both are absent when the source does not show it. See [JSON_ATTRIBUTE_REFERENCE.md](JSON_ATTRIBUTE_REFERENCE.md#how-the-algorithm-was-chosen).

A group or version carries `tlsRole` and `tlsConfig` (the line and column of the builder call) when it is written inside that builder chain, or is held by a `let` binding of the same function that is passed to it. Groups and versions named elsewhere, or passed to two configurations, carry neither.

### Current CBOM-oriented limitations

Rusi is not yet a full cryptographic protocol analyzer. In particular:

- a glob import is followed only to names the rules know, and a re-export written in another file of the workspace is not followed
- a dependency renamed in `Cargo.toml` (`package = "..."`) is read by the name the source uses
- TLS values are followed only through the `let` bindings described above, not through fields, function returns or later mutation, and `DEFAULT_KX_GROUPS`, `ALL_KX_GROUPS` and cipher suites are not expanded
- it does not validate TLS configuration correctness end to end
- it does not distinguish security uses of weak hashes from checksum uses

The stable engine also tracks crypto source-to-sink flows through common method chains (`.as_bytes()`, `.trim()`, `.to_lowercase()`, etc.) via built-in and auto-discovered passthrough patterns. Crypto data-flow slices are emitted in `cryptos` scope when an environment or file source flows into a classified crypto sink.

### Reproducible CBOM sample evaluation

Curated real-crate sample apps live under `fixtures/cbom-real-*` and can be evaluated with:

```bash
cargo build -p rusi-cli
python3 scripts/evaluate-cbom-samples.py
python3 scripts/evaluate-cbom-samples.py --backend compiler --timeout-seconds 90 fixtures/cbom-real-asymmetric-app
```

The timeout option is especially useful for compiler-backed real-crate probes because it bounds the run and cleans up spawned Cargo/wrapper subprocesses if the timeout is reached.

That harness currently exercises real crate manifests and source examples covering:

- `sha2`, `md5`, `blake3`
- `aes-gcm`, `chacha20poly1305`
- `argon2`, `pbkdf2`, `hmac`
- `jsonwebtoken`, `rustls`
- `ring` digest/AEAD coverage
- `rsa` and `ed25519-dalek`

## SQL and HTTP modeling

The built-in stable security pack intentionally covers common Rust web and data stacks.

### SQL

Modeled SQL/raw-query ecosystems currently include:

- `sqlx`
- `diesel`
- `postgres` / `tokio-postgres`
- `rusqlite`
- `mysql` / `mysql_async`
- `tiberius`
- `sea-orm` / `sea-query`

Parameterized-query helpers such as `bind`, `push_bind`, `push_values`, `params`, and `params_from_iter` are treated as sanitizing boundaries.

The remaining generic-method false-positive risk has been reduced by requiring SQL context for ambiguous method names such as `query`, `execute`, `load`, and `prepare` before they are treated as SQL sinks.

### HTTP

Modeled request/response ecosystems include:

- `actix-web`
- `axum`
- `warp`
- `rocket`
- `hyper`
- `poem`
- `tide`
- `salvo`
- `iron`
- `gotham`
- `rouille`
- `ntex`
- `dropshot`
- `thruster`
- `nickel`
- common outbound client stacks such as `reqwest`, `surf`, `ureq`, and `isahc`

### Forwarded headers

Most reverse proxies pass the client-supplied `Forwarded` and `X-Forwarded-*`
headers through unchanged, and the frameworks above read them when they
decide the client IP, host and scheme. Two categories make the visible parts
of that explicit:

- `proxy-derived` sources, with the taint kind (`client-ip`, `host`, `scheme`
  or `forwarded-header`) on the source node's `properties.taint-kind`: the
  axum `Host` extractor, the header-derived `axum_client_ip` extractors, the
  actix `ConnectionInfo` accessors reached through `connection_info()`, and
  `headers().get("x-forwarded-for")`-style reads where a literal names one of
  the forwarded headers (`properties.header`). The actix accessors and the
  header read key on the receiving chain, so the same method name on an
  unrelated receiver stays untagged. The socket view (`peer_addr()`,
  `axum::extract::ConnectInfo`) is deliberately not a source: no middleware
  rewrites it from a header.
- the `trusted-proxy-config` signal, with `framework` and `headers`
  properties, for axum-client-ip's `ClientIpSource` layer configuration. The
  `ConnectInfo` variant is the socket address rather than a header and emits
  nothing. No tower-http or actix-web middleware that rewrites the peer from
  a forwarded header exists to model.

Neither category claims a deployment is vulnerable; the values are spoofable
only behind a proxy that passes the headers through, which a source scan
cannot see.

## Strengths

- Works on stable Rust by default.
- Produces deterministic, review-friendly JSON.
- Keeps structural, graph, flow, and crypto evidence in one schema.
- Includes package URLs where derivable.
- Offers both safe/faster (`stable`) and richer/higher-risk (`compiler`) backends.
- Ships with fixtures, regression tests, and evaluation scripts.
- Trait method resolution for `impl Trait for Type` blocks in the stable backend.
- Auto-discovered passthrough patterns reduce manual pattern curation.
- Struct field-level taint tracking for projection and builder patterns.
- Missing-passthrough diagnostics guide pattern refinement.

## Weaknesses and assumptions

- Static analysis is approximate; absence of evidence is not proof of absence.
- Stable call resolution is text/syntax driven; trait dispatch is limited to known `impl` blocks.
- Compiler mode depends on the `rustc-dev`/`rust-src` components, the `rustc` version, and Cargo build behavior.
- Crypto evidence is classification-oriented, not a proof of secure protocol design.
- Data flow is practical and bounded rather than path-perfect.

## Documentation map

- [`THREAT_MODEL.md`](./THREAT_MODEL.md): trust boundaries and operational security guidance
- [`JSON_ATTRIBUTE_REFERENCE.md`](./JSON_ATTRIBUTE_REFERENCE.md): field-by-field JSON schema guide

## Build and test

Run the workspace tests:

```bash
cargo test --all-targets
```

Build the CLI:

```bash
cargo build -p rusi-cli
cargo build --release -p rusi-cli
```

## Benchmarking

The stable analysis path parallelizes file analysis, summary inference, and per-function materialization. Set `RUSI_THREADS=<n>` to override automatic worker selection during benchmarking.

Analysis threads run with a 16 MiB stack, the size rustc uses for its own compiler threads, so deeply nested expressions that rustc accepts (generated tables and parsers) do not overflow rusi. A file that is nested deeper than this stack allows is left out with a `parse` diagnostic. Set `RUST_MIN_STACK=<bytes>` to change the size, and with it the depth that is read.

## Debugging aids

Set `RUSI_DEBUG_ROUNDTRIP=1` on a `--deps` run to push every dependency package's analysis results through the encoding the dependency cache stores them in: each package's module tree, macro pre-pass output and per-file results are encoded at the point they are complete, decoded, and the run continues with the decoded values. A report produced this way must be byte for byte identical to the same run without the variable, which makes the variable a direct check that the encoding is lossless. The run fails with an error when a package's values do not survive the round trip, and the debug log (`--debug`) counts the packages and files that went through it.

Set `RUSI_DEBUG_PACKAGE_KEYS=1` on a `--deps` run to compute the dependency cache key of every dependency package: the SHA-256 over the cache-key format version, the rusi version, the package identity and source, the resolved cfg set (host atoms, features, rustflags cfgs, build-script cfgs), the crate names of the resolved graph, the package's discovered files hashed by content in package-relative path order, its build script, and the keys of the packages it depends on. With `--debug`, each dependency's key is logged as `package=<name>@<version> key=<hex>`, so two runs of the same tree from different checkout directories (or two machines, same host cfg) can be checked to key the same before any store exists. The computation runs only when the variable is set; wiring the keys into a store is a later deliverable.

## Dependency package cache

With `--deps`, rusi can store what it computes for each resolved dependency
package and load it again on the next run, so the parsing passes for
unchanged dependencies are skipped. Workspace packages are never cached.
The store lives under the per-user cache directory in a `packages/`
subdirectory: `RUSI_CACHE_DIR` if set (it must be absolute; a relative one
turns the cache off for the run with a warning), else `$XDG_CACHE_HOME/rusi`
if `XDG_CACHE_HOME` is absolute, else `~/.cache/rusi` (`%LOCALAPPDATA%\rusi`
on Windows). A report from a cached run is byte for byte identical to a
report from a run without the cache; every problem with an entry (truncated
file, wrong version, bad checksum, symlink) is a miss logged under
`--debug`, and the package is analyzed from source.

Two commands maintain the store:

```bash
cargo run -p rusi-cli -- cache stats            # directory, entries, size, last-use times
cargo run -p rusi-cli -- cache stats --json     # the same, as a sorted JSON object
cargo run -p rusi-cli -- cache prune            # remove entries by age and total size
cargo run -p rusi-cli -- cache prune --all      # remove every entry and auxiliary caches
cargo run -p rusi-cli -- cache prune --max-size 1G --max-age 604800
```

`--no-cache` on `analyze` and `cryptos`, or a non-empty `RUSI_NO_CACHE`,
turns the cache off for that run: nothing is read, nothing is written, and
no sweep runs.

Retention removes entries not read for 30 days, then the least recently
used entries until the directory is under 2 GB, at the end of a run that
wrote entries and at most once a day. The limits come from the
environment:

- `RUSI_CACHE_MAX_SIZE`, a byte count (`K`, `M`, `G`, `T` suffixes allowed),
  default `2G`;
- `RUSI_CACHE_MAX_AGE`, seconds, default `2592000` (30 days);
- `RUSI_CACHE_MAX_ENTRY`, the uncompressed size one entry may have,
  default `512M`. A stored value over this cap is a miss.

A CI run can restore the store with the usual cache action, keyed by the
lockfile so a changed dependency set starts cold:

```yaml
- uses: actions/cache@v4
  with:
    path: ~/.cache/rusi
    key: rusi-${{ runner.os }}-${{ hashFiles('**/Cargo.lock') }}
```

The key of a package covers its sources, its resolved cfg and feature set,
its Cargo targets, the crate names of the resolved graph, the keys of the
packages it depends on, and the rusi version. Two projects with different
dependency sets therefore share no entries: a cache keyed by `Cargo.lock`
hits across runs of one project, not across different projects.

Anyone who can write to the cache directory can change what rusi reports;
see the threat model for the trust that implies. The checksum over an entry
guards against corruption, not against that person.

Example benchmark commands:

```bash
cargo build --release -p rusi-cli
python3 scripts/benchmark-real-world.py --rusi-bin ./target/release/rusi --include-auto --threads 1 /absolute/path/to/repo
python3 scripts/benchmark-real-world.py --rusi-bin ./target/release/rusi --suite popular --suite large --include-auto --threads 1
```

## Packaging and release builds

The local `Makefile` produces packaged binaries such as:

- `rusi-linux-amd64`
- `rusi-linuxmusl-arm64`
- `rusi-windows-amd64.exe`
- `rusi-darwin-arm64`

It also emits `*.sha256` sidecars and a post-build CycloneDX SBOM.

Common packaging commands:

```bash
make bootstrap-linux
make linux linuxmusl windows sbom

make bootstrap-darwin
make darwin sbom
```

`make all` builds the targets supported by the current host.

## crates.io sweep and macro property tests

The crates.io sweep script uses the most-downloaded crates pinned in
`scripts/corpus/crates-io-top.toml` (name, version and SHA-256 digest),
downloads any missing archive into the rusi cache directory, verifies its
digest, unpacks it, and runs `rusi analyze` in structure mode and in default
mode on each one with a timeout. A timeout kills the whole process tree, not
only the direct child. It records panics, timeouts, errors, wall time, peak
RSS (from `/usr/bin/time` on Unix), file counts and a summary sorted by time
per line. Crates are never stored in the repository. Python 3.11 or newer is
required; on Windows the default binary is `rusi.exe` and the cache lives
under `%LOCALAPPDATA%`.

```bash
python3 scripts/corpus/crates_sweep.py --fetch-manifest --count 1000
python3 scripts/corpus/crates_sweep.py --rusi-bin target/release/rusi
```

The macro matcher and transcriber have proptest property tests in
`crates/rusi-core/src/macro_expand/proptest_tests.rs`; run them with
`cargo test -p rusi-core proptest_tests`. A cargo fuzz target lives under
`fuzz/` with seed inputs and a dictionary, and builds with
`cargo fuzz build macro_expand` when cargo-fuzz is installed, or checks with
`cargo check --manifest-path fuzz/Cargo.toml`.
