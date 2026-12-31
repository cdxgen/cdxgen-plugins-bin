# Rusi JSON attribute reference

This document describes the report emitted by `rusi`. Field names map directly to the schema in `crates/rusi-schema/src/lib.rs`.

## Output format

- **Minified by default.** The report (`--out`) and the graph exports
  (`--callgraph-out`/`--dataflow-out` with `--callgraph-export-format json` /
  `--dataflow-export-format json`) are written as compact, single-line JSON.
  Pass `--pretty` to get indented, human-readable output instead.
- **Deterministic.** Collections are emitted in a stable, sorted order, so
  re-running the analyzer on unchanged input produces byte-identical output.
- **No duplicated evidence.** Import/declaration/usage/security-signal evidence
  is emitted once, in the canonical top-level arrays; the matching per-file
  arrays inside `FileEvidence` are omitted (see [`FileEvidence`](#fileevidence)).

## Top-level report

The report carries no schema version. Its shape is not final, so a consumer reads the fields that are present and treats a missing field as absent; `tool.version` names the rusi build that wrote it.

| Field              | Type                       | Meaning                                                                                                          |
| ------------------ | -------------------------- | ---------------------------------------------------------------------------------------------------------------- |
| `tool`             | object                     | Information about the analyzer binary that produced the report.                                                  |
| `runtime`          | object                     | Toolchain/runtime metadata for the analysis environment.                                                         |
| `options`          | object                     | Effective analysis options used for the run.                                                                     |
| `modules`          | array of `ModuleRef`       | Workspace/module inventory derived from Cargo metadata.                                                          |
| `packages`         | array of `PackageEvidence` | Package-level summary records.                                                                                   |
| `files`            | array of `FileEvidence`    | Per-file evidence (path/package/purl/crypto). See the note below on the per-file collection fields.              |
| `imports`          | array of `ImportUsage`     | **Canonical** flattened import list across all files.                                                            |
| `declarations`     | array of `Declaration`     | **Canonical** flattened declarations across all files.                                                           |
| `usages`           | array of `LibraryUsage`    | **Canonical** flattened API/library usage evidence across all files.                                             |
| `security_signals` | array of `SecuritySignal`  | **Canonical** flattened non-flow security-relevant signals across all files.                                     |
| `crypto`           | `CryptoEvidence \| null`   | Aggregated cryptographic evidence used for CBOM-oriented review.                                                 |
| `call_graph`       | `CallGraph \| null`        | Call graph output when enabled.                                                                                  |
| `data_flow`        | `DataFlowEvidence \| null` | Data-flow output when enabled.                                                                                   |
| `api_endpoints`    | array of `ApiEndpoint`     | HTTP endpoints discovered in the source code. Empty when the workspace doesn't import a supported web framework. |
| `diagnostics`      | array of `Diagnostic`      | Analysis warnings, backend notes, and completeness clues.                                                        |
| `stats`            | object                     | Precomputed counters for high-level report contents.                                                             |

## Common utility objects

### `Position`

| Field      | Type     | Meaning                                           |
| ---------- | -------- | ------------------------------------------------- |
| `filename` | `string` | Report-relative file path or diagnostic filename. |
| `line`     | `number` | 1-based line number.                              |
| `column`   | `number` | 1-based column number.                            |

### `ToolInfo`

| Field         | Type     | Meaning                          |
| ------------- | -------- | -------------------------------- |
| `name`        | `string` | Tool name, currently `rusi`.     |
| `version`     | `string` | Analyzer version.                |
| `description` | `string` | Human-readable tool description. |

### `RuntimeInfo`

| Field               | Type     | Meaning                                                                                                                                                       |
| ------------------- | -------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `rustc_version`     | `string` | `rustc --version` of the toolchain the compiler backend resolved (`--toolchain`, or the one `auto` picked). The stable backend reports the `rustc` on `PATH`. |
| `cargo_version`     | `string` | `cargo --version` of that same toolchain, or of the `cargo` on `PATH` for the stable backend.                                                                 |
| `host`              | `string` | Host triple or host approximation.                                                                                                                            |
| `network_mode`      | `string` | `offline` when the run made cargo, rustc and rustup work without network access, `default` otherwise. Absent in reports from builds without `--offline`.      |
| `working_directory` | `string` | Canonical analysis root directory.                                                                                                                            |

### `AnalysisOptions`

| Field                 | Type      | Meaning                                                                                      |
| --------------------- | --------- | -------------------------------------------------------------------------------------------- |
| `directory`           | `string`  | Analyzed root directory.                                                                     |
| `backend`             | `string`  | `stable` or `compiler`.                                                                      |
| `analysis_scope`      | `string`  | Report scope, currently `default` or `cryptos`.                                              |
| `call_graph_mode`     | `string`  | Requested call-graph mode.                                                                   |
| `data_flow_mode`      | `string`  | Requested data-flow mode.                                                                    |
| `include_tests`       | `boolean` | Whether tests were included in file discovery / compiler runs.                               |
| `max_call_candidates` | `number`  | Ceiling on call-graph edges emitted per ambiguous call site (`0` means no cap). Default `8`. |
| `max_dep_call_candidates` | `number` | The same ceiling for call sites inside dependency function bodies (`0` means no cap). Default `4`. Present only with `--deps --dataflow security-deps`. |

> When dependency analysis is on (`--deps`), `packages` and `modules` include the
> resolved dependency crates, each with `module.workspace_member: false`. Their
> declarations, imports, impls, and usage evidence are present. Function bodies
> are analyzed only under the `security-deps` data-flow mode, and then only for
> the dependency functions the workspace reaches through the call graph, so
> dependency-side data-flow summaries and call-graph edges out of a dependency
> function appear only for those. Every dependency function is still a call-graph
> node.

### `ModuleRef`

| Field              | Type      | Meaning                                    |
| ------------------ | --------- | ------------------------------------------ |
| `name`             | `string`  | Cargo package/module name.                 |
| `version`          | `string`  | Cargo package version.                     |
| `manifest_path`    | `string`  | Path to the package manifest.              |
| `workspace_member` | `boolean` | Whether the package is a workspace member. |

## Package and file evidence

### `PackageEvidence`

| Field           | Type        | Meaning                                         |
| --------------- | ----------- | ----------------------------------------------- |
| `id`            | `string`    | Stable identifier for the package record.       |
| `name`          | `string`    | Cargo package name.                             |
| `package_path`  | `string`    | Rust crate/package path used inside the report. |
| `purl`          | `string`    | Package URL when derivable.                     |
| `manifest_path` | `string`    | Manifest path for the package.                  |
| `module`        | `ModuleRef` | Module metadata associated with the package.    |
| `files`         | `string[]`  | Files discovered for that package.              |

### `FileEvidence`

| Field              | Type                     | Meaning                                         |
| ------------------ | ------------------------ | ----------------------------------------------- |
| `path`             | `string`                 | Relative file path.                             |
| `package_name`     | `string`                 | Cargo package name.                             |
| `package_path`     | `string`                 | Rust crate/package path.                        |
| `purl`             | `string`                 | Package URL associated with the file's package. |
| `imports`          | `ImportUsage[]`          | Omitted in the report (see note below).         |
| `declarations`     | `Declaration[]`          | Omitted in the report (see note below).         |
| `usages`           | `LibraryUsage[]`         | Omitted in the report (see note below).         |
| `security_signals` | `SecuritySignal[]`       | Omitted in the report (see note below).         |
| `crypto`           | `CryptoEvidence \| null` | File-scoped crypto evidence, if any.            |
| `targetKind`       | `string?`                | The kind of the Cargo target that holds the file, on any platform. See below. |

`targetKind` tells the code of the program from the code that checks it. It is
the Cargo kind of the first target whose crate root reaches the file (`lib`,
`bin`, `proc-macro`, `test`, `bench`, `example`, ..), where the targets of the
program come before the tests, benches and examples. It is also `test` when only
a build with `cfg(test)` holds the file, as with `#[cfg(test)] mod tests;`. It is
omitted when no crate root reaches the file through `mod` items. Integration
tests, benches and examples are in the report only with `--tests`. The value does
not depend on the platform of the scan. A test function inside a file of the
program (`#[cfg(test)] mod tests { .. }`) is not in the report without `--tests`,
and with it the file keeps the kind of the program.

> **Per-file collections are not serialized.** Earlier report versions repeated
> each file's `imports`/`declarations`/`usages`/`security_signals` both inside
> `FileEvidence` and in the canonical top-level `imports`/`declarations`/
> `usages`/`security_signals` arrays — duplicating the same data (tens of MB on
> large workspaces). These four fields are now cleared before serialization and
> omitted from the JSON (`skip_serializing_if`), so a `FileEvidence` object
> typically contains only `path`, `package_name`, `package_path`, `purl`, and
> `crypto`.
>
> **Consume the top-level arrays instead.** To reconstruct a per-file view,
> read the canonical top-level collections and group by each item's
> `position.filename` (and `file_path` on `Declaration`), which match
> `FileEvidence.path`. The fields remain in the schema type so they may carry
> data in intermediate, pre-finalized artifacts (e.g. the compiler backend's
> per-crate evidence), but the finalized report always omits them.

## Structural evidence

### `ImportUsage`

| Field          | Type             | Meaning                                                    |
| -------------- | ---------------- | ---------------------------------------------------------- |
| `path`         | `string`         | Imported path as written after flattening grouped imports. |
| `alias`        | `string \| null` | Import alias if present.                                   |
| `package_path` | `string`         | Package path for the analyzed crate.                       |
| `purl`         | `string`         | PURL for the referenced package when derivable.            |
| `position`     | `Position`       | Import location.                                           |

### `Declaration`

| Field            | Type             | Meaning                                                                                                                                                                                                                                    |
| ---------------- | ---------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `id`             | `string`         | Stable declaration ID.                                                                                                                                                                                                                     |
| `name`           | `string`         | Short declaration name.                                                                                                                                                                                                                    |
| `qualified_name` | `string`         | Fully qualified symbol name.                                                                                                                                                                                                               |
| `canonical_name` | `string`         | Normalized, generic-free, hash-free join key (`crate::module::Type::method`).                                                                                                                                                              |
| `kind`           | `string`         | Declaration kind such as `function`, `method`, `module`, `struct`, `trait`, `static`, `const`, `type-alias`, `impl` and `macro-item` (these five only for an item whose code calls something, see [Code outside of functions](#callgraphnode)), or `macro` (a `macro_rules!` definition, whose `qualified_name` is the crate root path for a `#[macro_export]` macro and the defining module plus the name otherwise).                                                                                                                                                             |
| `package_path`   | `string`         | Owning package path.                                                                                                                                                                                                                       |
| `purl`           | `string`         | Package URL of the owning package.                                                                                                                                                                                                         |
| `file_path`      | `string`         | Relative file containing the declaration.                                                                                                                                                                                                  |
| `signature`      | `string`         | Captured signature or declaration text.                                                                                                                                                                                                    |
| `receiver`       | `string \| null` | Receiver type for methods when known.                                                                                                                                                                                                      |
| `position`       | `Position`       | Declaration location.                                                                                                                                                                                                                      |
| `cfg_gate`       | `string \| null` | `#[cfg(...)]` predicate this declaration sits behind, as written (for example `feature = "tls"`). Omitted when the declaration is unconditional. Declarations whose gate is inactive in the analyzed configuration are not emitted at all. |

> `qualified_name` is rooted at the **Cargo target's** crate, not the package:
> each `bin`, `example`, and `test` target is its own crate, so `src/bin/a.rs`
> and `src/bin/b.rs` yield `a::main` and `b::main`. `package_path` remains the
> owning package, so grouping and purl resolution are unaffected. A declaration
> `id` additionally covers the signature and the implemented trait, because one
> type can carry several same-named, same-shaped trait methods
> (`impl Section for T` and `impl ComponentSection for T` both defining
> `fn id(&self) -> u8`).
>
> A trait impl's method is named after the impl block, rustc's spelling:
> `app::<impl ToJson<ApiCtx> for uuid::Uuid>::to_json`, with the module the
> impl sits in, the trait's generic arguments as written, and the self type
> qualified to the crate and module that own it. The generic arguments are part of the name, so two impls of one
> trait for one type under different context arguments get distinct ids and
> distinct nodes. `canonical_name` reduces both this spelling and the
> `<impl Trait for Type>` one the compiler backend prints to the
> implementing type, so the two backends join on it (`uuid::Uuid::to_json`).

### `LibraryUsage`

| Field                   | Type                    | Meaning                                                                                                           |
| ----------------------- | ----------------------- | ----------------------------------------------------------------------------------------------------------------- |
| `id`                    | `string`                | Stable usage ID.                                                                                                  |
| `kind`                  | `string`                | Usage category such as `call`, `method-call`, `derive`, `attribute-macro` (see below for the last two), or `macro-call` (a dependency macro invocation, whose `name` is the resolved path with a trailing `!`; both backends record it, once per call site; when more than one `#[macro_use] extern crate` could supply the name, `properties.candidates` lists them and the usage carries no purl). |
| `name`                  | `string`                | Captured callee or symbol name.                                                                                   |
| `package_path`          | `string`                | Owning package path.                                                                                              |
| `purl`                  | `string`                | PURL associated with the usage package when derivable.                                                            |
| `enclosing_declaration` | `string \| null`        | Declaration ID containing the usage.                                                                              |
| `position`              | `Position`              | Usage location.                                                                                                   |
| `properties`            | `object<string,string>` | Extra metadata such as receiver text, dispatch confidence, resolved symbol, specialization key, or semantic tags. The compiler backend adds `viaMacro` to a call whose code comes from a dependency bang macro's expansion: the macro the invoking line wrote (`log::info!`), while `name` stays the helper the expansion actually calls. A call written by hand, or written by a workspace macro's transcriber, carries no `viaMacro`. |
| `expanded_from`         | `object \| null`        | Present when the usage was produced by a macro expansion. See [`ExpandedFrom`](#expandedfrom). |
| `cfgDisabled`           | `boolean?`              | `true` when the usage is in a file that a `#[cfg]` leaves out of the build on every target, or that nothing names. Omitted otherwise. See [Files a cfg turns off](#files-a-cfg-turns-off). |
| `targetPurl`            | `string?`               | The purl of the crate that provides the macro, for the kinds `derive`, `attribute-macro` and `macro-call`. Omitted when it is not known, and for every other kind. |

**Derives and attribute macros.** `#[derive(serde::Serialize)]` gives a usage of
kind `derive`, and `#[tokio::main]` one of kind `attribute-macro`. The `name` is
the path of the macro as the imports show it (`serde::Serialize` also for
`use serde::Serialize as Ser; #[derive(Ser)]`), `properties.item` is the item it
is on, and `targetPurl` names the crate the path starts with. `purl` is, as for
every usage, the package whose code has the usage. The macro runs in the
compiler, so there is no call graph edge for it. These usages are read from the
source with either backend, for the workspace only. A name that comes in through
a glob import, `#[macro_use]` or a `pub use` of another file is looked up in the
sources, those of the dependencies included. Nothing is recorded for the derives
of the standard library, for an attribute that a derive reads (`#[serde(..)]`),
and for a name that two glob imports bring in from different crates.

### `SecuritySignal`

| Field          | Type             | Meaning                                                                                                              |
| -------------- | ---------------- | -------------------------------------------------------------------------------------------------------------------- |
| `id`           | `string`         | Stable signal ID.                                                                                                    |
| `category`     | `string`         | Signal family, for example `unsafe-code`, `async-model`, or `native-interop`.                                        |
| `severity`     | `string`         | Coarse severity label.                                                                                               |
| `confidence`   | `string`         | Coarse confidence label.                                                                                             |
| `description`  | `string`         | Human-readable explanation.                                                                                          |
| `package_path` | `string`         | Owning package path.                                                                                                 |
| `purl`         | `string`         | PURL associated with the signal package when derivable.                                                              |
| `file_path`    | `string`         | Relative file path.                                                                                                  |
| `position`     | `Position`       | Signal location.                                                                                                     |
| `cfg_gate`     | `string \| null` | `#[cfg(...)]` predicate this signal sits behind, as written. Omitted when unconditional. See `Declaration.cfg_gate`. |
| `properties`   | `map`            | Structured attributes a signal family attaches. The `trusted-proxy-config` signal carries `framework` and, where the code names it, `headers` (`forwarded`, `x-forwarded` or `all`). Omitted when empty. |
| `expanded_from` | `object \| null` | Present when the signal was produced by a macro expansion. See [`ExpandedFrom`](#expandedfrom). In compiler mode a signal whose span comes only from expansions of macros defined outside the workspace (std, core, alloc, or a dependency) is not emitted at all: the code it names is the dependency's, not the analyzed code's. A signal inside a workspace macro's expansion is kept and carries `expanded_from`. |

## Forwarded-header vocabulary

`proxy-derived` is a source category for request values a client can choose
through the `Forwarded` and `X-Forwarded-*` headers behind a reverse proxy
that passes them through unchanged. The kind rides on the source node's
`properties.taint-kind`: `client-ip`, `host`, `scheme`, or `forwarded-header`
for a direct literal read, whose lower-cased header name is in
`properties.header`.

The sources are the axum `axum::extract::Host` extractor (previously filed
under `http-request`), the header-derived client-IP extractors of
`axum_client_ip` (`ClientIp`, `InsecureClientIp`, `SecureClientIp`,
`RightmostXForwardedFor`, `RightmostForwarded`, `XRealIp`), the actix
`ConnectionInfo` accessors reached through `connection_info()`
(`realip_remote_addr()`, `host()`, `scheme()`, which actix resolves from
Forwarded and X-Forwarded-*), and `headers().get("x-forwarded-for")`-style
reads whose argument literal names one of `forwarded`, `x-forwarded-for`,
`x-forwarded-host`, `x-forwarded-proto`, `x-forwarded-port`, `x-real-ip` or
`client-ip`. The actix accessors and the header read key on the receiving
chain (`connection_info()` / `headers()`), so the same method name on an
unrelated receiver stays untagged, and a non-literal header name is not a
forwarded-header read. `HttpRequest::peer_addr()` and
`axum::extract::ConnectInfo` are the socket view, which no middleware
rewrites, and are deliberately not sources.

`trusted-proxy-config` is a security signal for the code that turns
header-derived client IPs on: axum-client-ip's `ClientIpSource`, with
`framework` and `headers` properties naming the variant's header family. The
`ConnectInfo` variant is the socket address rather than a header, so it emits
nothing. No tower-http or actix-web middleware that rewrites the peer from a
forwarded header was found to model.

Neither category means a deployment is vulnerable: static analysis sees where
the application trusts headers, not whether the proxy in front strips the
ones a client sends. The values are spoofable only behind a proxy that passes
the headers through.

### `ExpandedFrom`

Present on a declaration, usage, security signal, call-graph edge, or data-flow node
that was produced by a macro expansion; absent means the evidence was written by hand.
`position` (and an edge's `line`/`column`) stay at the invocation site, so existing
consumers and evidence ids do not change.

| Field       | Type     | Meaning                                                                                                                 |
| ----------- | -------- | ----------------------------------------------------------------------------------------------------------------------- |
| `macro`     | `string` | The macro's canonical path: the crate root for `#[macro_export]` macros, otherwise the defining module plus the name. Matches the `kind: "macro"` declaration's `qualified_name`. |
| `file_path` | `string` | File of the `macro_rules!` definition, or of the transcriber token when the backend knows it. The stable backend names the definition. The compiler backend names the transcriber token when it sits in the definition's file, and the definition for a token pasted from the invocation arguments. |
| `line`      | `number` | 1-based line within `file_path`.                                                                                        |

The compiler backend fills `expanded_from` from the span's expansion data. The macro
named is the outermost workspace macro of the span's macro backtrace, so evidence
nested inside a dependency macro that a workspace macro invoked still names the
workspace macro. A workspace macro is one defined by the analyzed crate or by
another crate under the analysis root; std, core, alloc and registry dependencies
are outside it.

## Crypto / CBOM evidence

### `CryptoEvidence`

| Field        | Type                    | Meaning                                                              |
| ------------ | ----------------------- | -------------------------------------------------------------------- |
| `libraries`  | `CryptoLibrary[]`       | Crypto-relevant libraries or namespaces observed.                    |
| `components` | `CryptoComponent[]`     | Individual crypto components or API uses.                            |
| `materials`  | `CryptoMaterial[]`      | Secret- or material-like identifiers such as keys, salts, or nonces. |
| `findings`   | `CryptoFinding[]`       | Crypto review findings such as weak primitive usage.                 |
| `properties` | `object<string,string>` | Reserved for aggregate crypto metadata.                              |

### `CryptoLibrary`

| Field          | Type                    | Meaning                                                                |
| -------------- | ----------------------- | ---------------------------------------------------------------------- |
| `id`           | `string`                | Stable crypto-library ID.                                              |
| `path`         | `string`                | Library/provider path, such as `sha2` or `rustls`.                     |
| `family`       | `string`                | High-level crypto family such as `hash`, `aead`, `kdf`, or `protocol`. |
| `package_path` | `string`                | Owning package path.                                                   |
| `file_path`    | `string`                | Relative file path.                                                    |
| `position`     | `Position`              | Evidence location.                                                     |
| `properties`   | `object<string,string>` | Extra metadata such as detection source or confidence.                 |

### `CryptoComponent`

| Field                   | Type                    | Meaning                                                                                                                                                                                                |
| ----------------------- | ----------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `id`                    | `string`                | Stable crypto-component ID.                                                                                                                                                                            |
| `kind`                  | `string`                | CycloneDX primitive such as `hash`, `ae`, `mac`, `kdf`, `kem`, `key-agree`, `signature`, `combiner` or `unknown`, or `protocol` for TLS. The compiler backend also uses `aead`, `asymmetric`, `token`. |
| `algorithm`             | `string`                | Algorithm name such as `SHA-256`, `AES-256-GCM`, `ML-KEM-768`, a TLS group's IANA name, or `TLS`.                                                                                                      |
| `provider`              | `string`                | Library/provider name.                                                                                                                                                                                 |
| `operation`             | `string`                | Operation such as `digest`, `derive`, `key-init`, `config-builder`, `tls-key-exchange-group` or `tls-protocol-version`.                                                                                |
| `symbol`                | `string`                | Canonical path of the API, such as `aws_lc_rs::agreement::X25519`.                                                                                                                                     |
| `package_path`          | `string`                | Owning package path.                                                                                                                                                                                   |
| `file_path`             | `string`                | Relative file path.                                                                                                                                                                                    |
| `position`              | `Position`              | Evidence location.                                                                                                                                                                                     |
| `properties`            | `object<string,string>` | Detection provenance, and the attributes listed below.                                                                                                                                                 |
| `algorithmArgumentKind` | `string`                | How the algorithm was chosen, when known.                                                                                                                                                              |
| `algorithmArgumentKey`  | `string`                | Environment variable read, if `configuration`.                                                                                                                                                         |

Component properties of the stable backend, each present only when known:

| Property         | Meaning                                                    |
| ---------------- | ---------------------------------------------------------- |
| `oid`            | Object identifier of the algorithm.                        |
| `keyBits`        | RSA modulus size.                                          |
| `curve`          | Curve of an ECDH, ECDSA or X25519 use.                     |
| `hash`           | Hash of a PBKDF2, HMAC, HKDF or RSA use.                   |
| `group`          | IANA name of a rustls key exchange group.                  |
| `cryptoProvider` | rustls provider of the group, `aws_lc_rs` or `ring`.       |
| `tlsVersion`     | `1.2` or `1.3`.                                            |
| `tlsRole`        | `client` or `server`, when the TLS configuration is known. |
| `tlsConfig`      | Line and column of the builder call of that configuration. |

### How the algorithm was chosen

A crypto component, and a finding of one, records one use of an algorithm. The
stable backend adds `algorithmArgumentKind` to it when the source shows how the
algorithm was chosen. Both fields are left out when it does not. For RSA key
generation and ECDSA key pairs the kind describes the argument that selects the
parameter set (the modulus size, or the signing algorithm), not the name RSA or
ECDSA.

| Kind            | Meaning                                                                                                                                                                                                                                       |
| --------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `literal`       | Written at the use: the type or function names it (`Sha256::digest`, also under a `use .. as` rename), the constant is passed directly (`&digest::SHA256`), or the size is an integer literal. A type alias is reported where it is declared. |
| `constant`      | Held by a `const`, an immutable `static`, or a `let` without `mut` that has this one value.                                                                                                                                                   |
| `configuration` | Selected or read by `std::env::var` or `var_os`, with a constant default at most. `algorithmArgumentKey` is the variable's name. The value is never read.                                                                                     |
| `parameter`     | A parameter of the enclosing function, unchanged, or a type parameter such as the `D` of `Hmac<D>`.                                                                                                                                           |
| `conditional`   | One of several constants that an `if` or a `match` picks at run time.                                                                                                                                                                         |

The fields are absent for a `mut` binding, a value returned by another function,
a name bound by a macro or a `#[cfg]`-gated `let`, a constant of another crate,
a constant listed in an array outside a call, and `JWT`. The compiler backend's
own records never carry them, because it picks a record from the callee alone.
The syntax analysis runs in the same scan and its records at the same calls do.

### `CryptoMaterial`

| Field          | Type                    | Meaning                                                  |
| -------------- | ----------------------- | -------------------------------------------------------- |
| `id`           | `string`                | Stable crypto-material ID.                               |
| `kind`         | `string`                | Material category such as `key` or `nonce`.              |
| `name`         | `string`                | Identifier name; the secret value itself is not emitted. |
| `package_path` | `string`                | Owning package path.                                     |
| `file_path`    | `string`                | Relative file path.                                      |
| `function`     | `string`                | Enclosing function, when known.                          |
| `confidence`   | `string`                | Confidence label for the heuristic match.                |
| `position`     | `Position`              | Evidence location.                                       |
| `properties`   | `object<string,string>` | Reserved extension metadata.                             |

### `CryptoFinding`

| Field                   | Type                    | Meaning                                        |
| ----------------------- | ----------------------- | ---------------------------------------------- |
| `id`                    | `string`                | Stable crypto-finding ID.                      |
| `category`              | `string`                | Finding category, such as `weak-crypto`.       |
| `severity`              | `string`                | Severity label.                                |
| `confidence`            | `string`                | Confidence label.                              |
| `summary`               | `string`                | Short human-readable finding summary.          |
| `package_path`          | `string`                | Owning package path.                           |
| `file_path`             | `string`                | Relative file path.                            |
| `position`              | `Position`              | Finding location.                              |
| `properties`            | `object<string,string>` | Reserved extension metadata.                   |
| `algorithmArgumentKind` | `string`                | How the algorithm was chosen, when known.      |
| `algorithmArgumentKey`  | `string`                | Environment variable read, if `configuration`. |

## Call graph

### `CallGraph`

| Field         | Type              | Meaning                           |
| ------------- | ----------------- | --------------------------------- |
| `mode`        | `string`          | Call-graph mode used for the run. |
| `nodes`       | `CallGraphNode[]` | Call-graph nodes.                 |
| `edges`       | `CallGraphEdge[]` | Call-graph edges.                 |
| `diagnostics` | `Diagnostic[]`    | Call-graph-specific diagnostics.  |
| `stats`       | `GraphStats`      | Node/edge counts.                 |

#### Files a cfg turns off

A workspace file that the build leaves out is still analyzed. `"cfgDisabled":
true` is on every call graph edge, usage and data flow of a file whose gate is
false whatever the target is: `test`, a feature that is off, `any()`, a custom
cfg that nothing sets, or a combination such as `all(windows, feature = "off")`.
The gate can be on the `mod` item that names the file, on an inline module
around that item, or in the file itself (`#![cfg(..)]`), and it also counts for
the files that the `mod` items of such a file name.

The mark does not depend on the machine that scans, nor on a configured build
target. A file for another platform, behind `#[cfg(windows)]` or
`#[cfg(target_os = "linux")]`, never has it, whichever platform the scan runs
on, because a build for that platform has the file. The same holds for
`#[cfg(not(debug_assertions))]`, which a release build has. Facts that exclude
each other, as in `all(unix, windows)` or two values of `target_os`, hold on no
target, so such a file has the mark. The gates of one `mod` item count together;
two gates that exclude each other in two different files on the way to a third
one are not compared.

A file that belongs to no crate has the mark too: no crate root reaches it, and
no other code of the workspace mentions the name of the module anywhere in its
text. If some code does mention it, the file can still be part of a build through
`include!` or a macro that writes the `mod` item, and it has no mark. The
`module-resolution` diagnostics say which of the reasons applies to a file: a
`#[cfg]` on every target, a `#[cfg]` on this target, or not reachable from any
crate root.

A file that an ungated `mod` item also names has no mark. A file the compiler
backend analyzed has none either, because it was compiled.

### `CallGraphNode`

| Field            | Type             | Meaning                                                         |
| ---------------- | ---------------- | --------------------------------------------------------------- |
| `id`             | `string`         | Stable node ID.                                                 |
| `name`           | `string`         | Short function/method name.                                     |
| `qualified_name` | `string`         | Fully qualified symbol name.                                    |
| `canonical_name` | `string`         | Normalized, generic-free, hash-free join key.                   |
| `kind`           | `string`         | Node kind.                                                      |
| `package_path`   | `string`         | Package path associated with the node.                          |
| `purl`           | `string`         | PURL of the package that declares the function. See below.      |
| `file_path`      | `string`         | Relative file path.                                             |
| `local`          | `boolean`        | Whether the node belongs to the analyzed workspace/package set. |
| `external`       | `boolean`        | Whether the node is synthetic/external.                         |
| `receiver`       | `string \| null` | Receiver type when known.                                       |
| `position`       | `Position`       | Node position.                                                  |
| `runs`           | `string?`        | When the code of an item outside of functions runs: `compile-time`, `first-use` or `macro` (see below). Omitted for functions and closures. |

**Code outside of functions** has a node of its own as the caller. The stable
backend gives one to each item of the workspace whose code calls something:

| `kind`                              | The code                                                                  | `qualified_name`                                    | `runs`                                                                                     |
| ----------------------------------- | ------------------------------------------------------------------------- | --------------------------------------------------- | ------------------------------------------------------------------------------------------ |
| `static`                            | The initializer                                                           | `app::CONFIG`                                       | `compile-time`, or `first-use` for `Lazy::new`, `LazyLock::new`, `LazyCell::new`, `thread_local!` and `lazy_static!` |
| `const`                             | The value, also of an associated constant and of its default in a trait   | `app::LIMIT`, `app::Type::LIMIT`, `app::<impl Trait for app::Type>::LIMIT`, `app::_` | `compile-time`                                       |
| `struct`, `union`, `enum`, `trait`, `type-alias` | Array lengths and constant arguments in types, and discriminants | The name of the type                                | `compile-time`                                                                             |
| `impl`                              | Array lengths and constant arguments in the header                        | `app::<impl Trait for app::Type>`, `app::<impl Type<{size()}>>` | `compile-time`                                                                 |
| `macro-item`                        | What a macro of a dependency or of the standard library is given in the place of an item | `app::fuzz_target!`                  | `macro`                                                                                    |

- `runs: "macro"` says that the macro decides when the code runs, and whether it
  does. The code may be an entry point of its own (`fuzz_target!`,
  `criterion_group!`), or run before `main` (`inventory::submit!`). A `static` or
  a `const` that such a macro is given has `macro` as well, except for the lazy
  values above.
- No edge leads to such a node, so nothing in the report says that `main` runs
  it. A consumer that follows the calls from entry points has to start at these
  nodes too.
- Several items can have one `qualified_name` (`const _`, or two invocations of
  one macro). The `id` and the `position` tell them apart.
- An item inside of a function has no node. Its calls belong to the function, as
  do the array lengths in the function's signature.
- An invocation of a macro of the workspace is expanded, and the items that it
  writes have the nodes.
- The body that a trait provides for a method is a `method` node
  (`app::Trait::name`) without `runs`. A call has an edge to it when the types
  show that the type does not have a method of its own, also for a type of
  another crate or of the standard library. A call on a trait object, an
  `impl Trait` or a type parameter has an edge to it next to those to the `impl`
  blocks, unless each `impl` block of the workspace writes the method. The edge
  is there as well when a procedural macro on a type may implement the trait: a
  macro of the workspace that has the trait's name or quotes an `impl` block of
  it, or a macro that is given the trait's name (`#[delegate(Trait)]`). Data flow
  follows a call into the body wherever it has such an edge.

**The purl of an external node** names the crate the calling package means. The
first segment of the name is looked up in the resolve graph of `cargo metadata`
for that package, so the purl has the exact name and version also when the
manifest renames the dependency (`rx = { package = "regex" }`) or the library
has another name than its package (`webpki` of `rustls-webpki`). When two
packages use one name for different crates or versions, each crate has a node of
its own, with the same `qualified_name` and another `id` and `purl`.

- A name that is no dependency of the package has an empty purl. It is usually
  a local type whose path lost its root, or the standard library.
- A dependency that is declared but not resolved (optional and turned off) has a
  purl without a version, as has a name that stands for several versions of one
  package.
- Without a resolve graph the purl is made from the name alone, without a
  version.

A method call names the type of its receiver (`toodee::TooDee::insert_row`). The
type comes from what the sources declare, those of the workspace and of its
dependencies: the types of parameters, fields, constants and statics, and what a
function returns. So it is known for the result of another call
(`Table::open(path)?.rows()`, also with `await`), for a field of a struct of any
module or crate of the workspace, and for the names that a loop, a pattern or the
parameter list of a closure binds. A method reached through `Deref` belongs to
the type that has it. A type keeps the crate it comes from when a library of the
workspace passes it on: `romi_core::Bytes::slice` has the purl of `bytes`, also in
a package that does not depend on `bytes`. The name starts with the path that the
calling code uses, so a node of another package can have another name for the
same purl.

A call of a method that a dependency's trait declares names the trait by the path
of its import (`unicode_segmentation::UnicodeSegmentation::graphemes`). For a
trait and a type of one crate it names the type. On a trait object and in
generic code the `impl` blocks of the workspace are the targets, when there are
any. If the type of the receiver is not known, the trait is named only when no
other trait in scope, no type of the workspace and no other direct dependency has
a method of the same name, and the standard library has none either.
`Args::parse()` on a type of the workspace names `clap::Parser::parse` in the
same way, when the type has no such function itself.

In every other case the node has only the method's name and no purl. This is so
when the type depends on code that a macro of a dependency writes, such as the
fields of a type that `syn` declares with a macro of its own, or
`jsonschema::Uri`, which a macro of `fluent_uri` declares. The method of such a
type has a crate only when nothing else can have it. A type that depends on the
output of a build script is not known either, and neither is one that two
branches give a different type. A call also has no crate when several crates may
declare the function that it means, for example when a macro may give the type a
method that a trait of another crate has too, or when `impl` blocks of several
crates fit the arguments. The same holds for a method that takes `&self` when an
import of the file is not found and may be a trait: the trait could have a method of
that name that takes the value, which the compiler prefers. An import that the file uses
as a type is not a trait.

### `CallGraphEdge`

Edges are **normalized against `CallGraphNode`**: an endpoint's name, purl, and
file are read from the referenced node instead of being repeated on every edge.
Those repeated fields were the single largest part of a report — 61 MB of 132 MB
of edge bytes on wasm-tools 1.247.0 — and each was byte-identical to a field
already present on the node.

| Field                     | Type      | Meaning                                                                                                                                               |
| ------------------------- | --------- | ----------------------------------------------------------------------------------------------------------------------------------------------------- |
| `id`                      | `string`  | Stable edge ID, unique within a report.                                                                                                               |
| `source_id`               | `string`  | Source node ID.                                                                                                                                       |
| `target_id`               | `string`  | Target node ID.                                                                                                                                       |
| `call_type`               | `string`  | How the target was resolved (see below). `confidence` is a function of this and is not stored per edge.                                               |
| `line`                    | `number`  | Call-site line, 1-based, within the **source** node's `file_path`.                                                                                    |
| `column`                  | `number`  | Call-site column, 1-based.                                                                                                                            |
| `callee_text`             | `string?` | Callee path as written at the call site, after import resolution. Omitted when unknown.                                                               |
| `receiver`                | `string?` | Receiver expression text, for method calls. Of a chain of more than 256 calls it has the first 256.                                                   |
| `method`                  | `string?` | Bare method name, for method calls.                                                                                                                   |
| `candidate_count`         | `number?` | Total local candidates the call site resolved to, when more than one. Always the true count, even when capped.                                        |
| `emitted_candidate_count` | `number?` | Edges actually emitted for this site. **Present only when the site was capped**, so its presence means these edges are a sample of `candidate_count`. |
| `dispatch_trait`          | `string?` | Trait whose vtable dispatched this call, when the receiver is a trait object and the target resolved through that trait's impls. A trait object carries exactly one vtable — the principal trait's — so this names the closed set of impls the call can reach. Omitted for every other resolution shape, including blanket-impl dispatch, where the receiver selects no single trait. Both backends emit it, and both emit the bare trait name so the field joins across them: the stable backend reduces the written receiver type, the compiler backend takes the trait owning the called method from `TyCtxt`. One asymmetry remains. The compiler backend tests the receiver for `ty::Dynamic` after peeling references only, so a `Box<dyn T>` or `Arc<dyn T>` receiver is classified `trait-static` rather than `dyn-dispatch` and carries no trait, while the stable backend names it. A bare `&dyn T` receiver is named by both. |
| `targetPurl`              | `string?` | Purl of the macro's crate, present only on `macro` call-type edges so a consumer can attribute a dependency macro call without joining to the target node. Omitted everywhere else. |
| `expanded_from`           | `object?` | Present when the call site was produced by a macro expansion; `line`/`column` stay at the invocation site. See [`ExpandedFrom`](#expandedfrom). |
| `properties`              | `object?` | Backend-specific extras (compiler-backend dispatch metadata, and `viaMacro` on an edge whose call was made from inside a dependency macro's expansion). Omitted when empty. |
| `matchedByName`           | `boolean?` | `true` when nothing but the name connects the call with the target: the type of the receiver is not known, and the function has the name of the call. The call may run this function, the target of another edge of the same call, or a function of a dependency or of the standard library that the report does not name. Omitted otherwise. |
| `cfgDisabled`             | `boolean?` | `true` when the calling code is in a file that a `#[cfg]` leaves out of the build on every target. Omitted otherwise. See [Files a cfg turns off](#files-a-cfg-turns-off). |

**Reading an edge.** Index `call_graph.nodes` by `source_id` / `target_id`:

| You want           | Read                                                            |
| ------------------ | --------------------------------------------------------------- |
| source symbol name | source node's `qualified_name`                                  |
| target symbol name | target node's `qualified_name`                                  |
| source/target purl | the nodes' `purl`                                               |
| call-site file     | **source** node's `file_path` (with the edge's `line`/`column`) |

`static` is one target, named by a path or by a bare free-function name. A method call
whose receiver type is unknown matches by name alone and is `static-overapprox` (or
`trait-overapprox` when only trait impls carry the name), even when a single method
has that name. Such an edge has `matchedByName: true`. A call does not match by name
when its receiver is known to have a type of a dependency or of the standard library
and no trait of the workspace can add the method: it is `external`, without a purl when
the crate is not certain. When the types name one function of the workspace, the edge
to it is the only one of the call. With `--deps`, a match by name gives an edge into a dependency crate only
when the reached code can hold a value of a type of that crate; the other matches are
left out of the edges and of `candidate_count`. `receiver-typed` edges are filtered by the receiver's type and may still
carry several targets (`candidateCount`), for example the impls of several traits for
the same type.

A function that is given as a value (`items.map(dep::parse)`,
`criterion_group!(benches, bench_a)`, `[check_a, check_b]`) has a `higher-order`
edge from the code that names it, at the place of the path. The edge says that the
function is handed on, and most often something calls it later. It is there when
the sources show that the path means a function. In the expansion of a macro of
the workspace the edge has the place of the invocation and `expanded_from`. It is
left out when the expansion has the same path for something else than a function,
or when the expansion could not be read in full. The edge to a function of a dependency is
`higher-order` as well, and its target is an external node.

`call_type` values: `static`, `receiver-typed`, `trait-impl`, `static-overapprox`,
`trait-overapprox`, `higher-order`, `external`, `macro` (a dependency macro invocation,
whose edge carries the crate's `targetPurl`; both backends emit it, once per call
site), plus compiler-backend dispatch
labels (`dyn-dispatch-exact`, `trait-static-bounded`, `async-logical`, ...)
and `trait-callback` (compiler backend only). A `trait-callback` edge is the
call a generic function (usually a dependency's) makes through a trait bound
on its own signature, whether it is called as a method or as a path:
`Client::<ApiCtx>::enc::<Uuid>` calls `t.to_json()` under
`T: ToJson<X>`, and the call site knows the bound's arguments, so the edge
goes to the local impl of that trait for that self type and those arguments
(`context_impl_app::<impl ToJson<ApiCtx> for fakeuuid::Uuid>::to_json`), while
the edge to the called function itself keeps its own call type. The
fan-out is capped the way `--max-call-candidates` caps an over-approximated
call site: the call's own targets are kept, the callback targets fill the
rest of the limit, and a cut edge carries `candidateCount` and
`candidatesTruncated`.
Confidence follows from it. For the stable backend: `high` for `static`,
`trait-impl`, and `higher-order`; `medium` for `receiver-typed`; `low`
otherwise. A compiler-backend label carries the resolved target count as a
suffix, and that suffix decides: `-exact` is `high`, `-bounded` is `medium`,
`-unknown` is `low`.

> **A trait-object receiver dispatches on its principal trait.** `Box<dyn Error
> + Send + Sync>` carries one vtable, `Error`'s — the bounds after `+` are auto
> traits and lifetimes and add no vtable entries — so it resolves exactly like
> `dyn Error`, and the edges record `dispatch_trait: "Error"`. Collections of
> trait objects dispatch on their element: iterating or indexing a
> `Vec<Box<dyn Handler>>` types the receiver as `Handler`, while the
> container's own methods stay container-typed (`push` is `Vec::push`).

> **Ambiguous call sites are capped by default.** An unresolved bare method name
> matches every same-named candidate in the workspace, and emitting the full
> cross product dominates report size and peak memory (on wasm-tools 1.247.0:
> 97% of 1.15M edges) without adding information a candidate count does not
> already carry. Only the over-approximating call types (`static-overapprox`,
> `trait-overapprox`) are capped; `static`, `receiver-typed`, `trait-impl`,
> `higher-order`, and `external` edges are always emitted in full. Surviving
> candidates are ordered targets-in-the-caller's-crate first, then by
> qualified name, so the sample is deterministic. The body that a trait
> provides is kept in addition to them. Pass
> `--max-call-candidates 0` for the full candidate set, and see the aggregate
> `resolution` diagnostic in `call_graph.diagnostics` for how many sites were
> truncated.

### `GraphStats`

| Field        | Type     | Meaning                       |
| ------------ | -------- | ----------------------------- |
| `node_count` | `number` | Number of nodes in the graph. |
| `edge_count` | `number` | Number of edges in the graph. |

## Data flow

### `DataFlowPattern`

| Field                | Type       | Meaning                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                            |
| -------------------- | ---------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `target`             | `string`   | Pattern role: `source`, `sink`, or `passthrough`. When reading custom JSON it may be omitted and inferred from the containing array.                                                                                                                                                                                                                                                                                                                                                                                                                                                               |
| `pattern`            | `string`   | Pattern text used for matching.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                    |
| `category`           | `string`   | Category assigned when the pattern matches. Common categories for sources: `env`, `cli`, `file`, `http-request`, `proxy-derived`, `fuzz-input` (the parameter of the closure in `libfuzzer_sys::fuzz_target!`), `secret`, `crypto-material`. For sinks: `process-exec`, `filesystem-write`, `filesystem-read`, `filesystem-open`, `filesystem-delete`, `filesystem-permission`, `network-connect`, `network-request`, `sql-query`, `html-response`. For passthroughs: `value-wrapper`, `smart-pointer`, `lock-accessor`, `iterator-adapter`, `channel-io`, `linker-accessor`, `string-format`, `ffi-wrapper`, `sql-builder`, `pointer-arithmetic`, `auto-discovered-passthrough`. Crypto-specific: `crypto-digest`, `crypto-key`, `crypto-keygen`, `tls`, `jwt`. |
| `relevant_arguments` | `number[]` | Argument indexes used by the rule. Defaults to `[]` for custom JSON. For a method call, index 0 is the receiver, so the first real argument is 1.                                                                                                                                                                                                                                                                                                                                                                                                                                                  |
| `receiver_type`      | `string?`  | Restricts the rule to a method call whose receiver resolves to this type, so a rule named after a common method (`arg`, `write_all`) does not fire on every type that has one. Omitted when the rule matches on the callee alone; a rule that has it never fires on an unresolved receiver.                                                                                                                                                                                                                                                                                                        |

### `DataFlowPatternSet`

| Field          | Type                | Meaning                                                                                                                                                                                                                   |
| -------------- | ------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `sources`      | `DataFlowPattern[]` | Source patterns. Defaults to `[]` when omitted in custom JSON.                                                                                                                                                            |
| `sinks`        | `DataFlowPattern[]` | Sink patterns. Defaults to `[]` when omitted in custom JSON.                                                                                                                                                              |
| `passthroughs` | `DataFlowPattern[]` | Passthrough patterns. Defaults to `[]` when omitted in custom JSON. Patterns with category `auto-discovered-passthrough` were inferred from workspace methods with accessor-like signatures rather than being hard-coded. |

### `DataFlowNode`

| Field             | Type                    | Meaning                                               |
| ----------------- | ----------------------- | ----------------------------------------------------- |
| `id`              | `string`                | Stable node ID.                                       |
| `kind`            | `string`                | Node role, typically `source` or `sink`.              |
| `name`            | `string`                | Captured symbol or parameter name.                    |
| `package_path`    | `string`                | Package path.                                         |
| `purl`            | `string`                | PURL for the node package when derivable.             |
| `function`        | `string`                | Enclosing function qualified name.                    |
| `position`        | `Position`              | Node position.                                        |
| `source`          | `boolean`               | Whether the node is a source.                         |
| `sink`            | `boolean`               | Whether the node is a sink.                           |
| `category`        | `string`                | Data-flow category.                                   |
| `parameter_index` | `number \| null`        | Parameter index when the node represents a parameter. |
| `type_name`       | `string \| null`        | Type name when known.                                 |
| `properties`      | `object<string,string>` | Extra node metadata.                                  |
| `expanded_from`   | `object \| null`        | Present when the node's function was produced by a macro expansion. The compiler backend takes it from the function; `position` stays where the function was declared. See [`ExpandedFrom`](#expandedfrom). |

### `DataFlowEdge`

| Field        | Type                    | Meaning                                                |
| ------------ | ----------------------- | ------------------------------------------------------ |
| `id`         | `string`                | Stable edge ID.                                        |
| `source_id`  | `string`                | Source node ID.                                        |
| `target_id`  | `string`                | Target node ID.                                        |
| `kind`       | `string`                | Edge kind, currently used for internal trace modeling. |
| `properties` | `object<string,string>` | Extra edge metadata.                                   |

### `DataFlowSlice`

| Field                    | Type                    | Meaning                                           |
| ------------------------ | ----------------------- | ------------------------------------------------- |
| `id`                     | `string`                | Stable slice ID.                                  |
| `source_id`              | `string`                | Source node ID.                                   |
| `sink_id`                | `string`                | Sink node ID.                                     |
| `source_name`            | `string`                | Source name.                                      |
| `sink_name`              | `string`                | Sink name.                                        |
| `source_function`        | `string`                | Source function qualified name.                   |
| `sink_function`          | `string`                | Sink function qualified name.                     |
| `source_package_path`    | `string`                | Source package path.                              |
| `sink_package_path`      | `string`                | Sink package path.                                |
| `sourcePurl`             | `string`                | Source package PURL.                              |
| `targetPurl`             | `string`                | Sink package PURL.                                |
| `purls`                  | `string[]`              | Deduplicated union of slice endpoint PURLs.       |
| `source_category`        | `string`                | Source category.                                  |
| `sink_category`          | `string`                | Sink category.                                    |
| `node_ids`               | `string[]`              | Trace node IDs used in the slice.                 |
| `edge_ids`               | `string[]`              | Trace edge IDs used in the slice.                 |
| `path_length`            | `number`                | Count of trace nodes/steps retained in the slice. |
| `source_parameter_index` | `number \| null`        | Source parameter index when applicable.           |
| `sink_parameter_index`   | `number \| null`        | Sink parameter index when applicable.             |
| `source_type_name`       | `string \| null`        | Source type name when known.                      |
| `sink_type_name`         | `string \| null`        | Sink type name when known.                        |
| `rule_name`              | `string`                | Human-readable rule name.                         |
| `description`            | `string`                | Short slice description.                          |
| `properties`             | `object<string,string>` | Extra slice metadata.                             |
| `cfgDisabled`            | `boolean?`              | `true` when a step of the flow is in a file that a `#[cfg]` leaves out of the build on every target. Omitted otherwise. See [Files a cfg turns off](#files-a-cfg-turns-off). |

> **Witness paths are bounded.** A slice records one representative
> source-to-sink witness (`node_ids`/`edge_ids`), not every possible route.
> Interprocedural taint propagation can otherwise produce a combinatorial number
> of paths; to keep memory bounded the analyzer caps the witness set per value
> (default 32), deduplicates witnesses sharing an origin and node sequence, and
> drops pathologically long chains (default >64 steps). A slice still proves the
> flow exists — `source_id`/`sink_id` and the categories are exact — but
> `node_ids`/`edge_ids`/`path_length` reflect the retained witness rather than an
> exhaustive enumeration.

### `DataFlowMethodSummary`

| Field             | Type                      | Meaning                                                                 |
| ----------------- | ------------------------- | ----------------------------------------------------------------------- |
| `function_id`     | `string`                  | Declaration ID for the summarized function.                             |
| `function`        | `string`                  | Qualified function name.                                                |
| `package_path`    | `string`                  | Package path.                                                           |
| `purl`            | `string`                  | PURL for the package when derivable.                                    |
| `parameter_names` | `string[]`                | Parameter names in order.                                               |
| `parameter_types` | `string[]`                | Parameter types in order.                                               |
| `return_type`     | `string`                  | Return type text.                                                       |
| `param_to_return` | `number[]`                | Parameter indexes that may flow to the return value.                    |
| `param_to_sink`   | `object<string,number[]>` | Map from sink category to parameter indexes that may flow to that sink. |
| `source_returns`  | `string[]`                | Source categories returned by the function.                             |
| `properties`      | `object<string,string>`   | Extra summary metadata.                                                 |

### `DataFlowStats`

| Field           | Type     | Meaning                        |
| --------------- | -------- | ------------------------------ |
| `source_count`  | `number` | Number of source nodes.        |
| `sink_count`    | `number` | Number of sink nodes.          |
| `slice_count`   | `number` | Number of materialized slices. |
| `node_count`    | `number` | Number of data-flow nodes.     |
| `edge_count`    | `number` | Number of data-flow edges.     |
| `summary_count` | `number` | Number of method summaries.    |

### `DataFlowEvidence`

| Field         | Type                      | Meaning                             |
| ------------- | ------------------------- | ----------------------------------- |
| `mode`        | `string`                  | Data-flow mode used for the run.    |
| `patterns`    | `DataFlowPatternSet`      | Pattern pack actually used.         |
| `nodes`       | `DataFlowNode[]`          | Data-flow nodes.                    |
| `edges`       | `DataFlowEdge[]`          | Data-flow edges.                    |
| `slices`      | `DataFlowSlice[]`         | Materialized source-to-sink slices. |
| `summaries`   | `DataFlowMethodSummary[]` | Per-function summaries.             |
| `diagnostics` | `Diagnostic[]`            | Data-flow-specific diagnostics.     |
| `stats`       | `DataFlowStats`           | Data-flow counters.                 |

> The `patterns` sets and `diagnostics` are emitted in a stable, sorted order so
> the field is byte-reproducible across runs (see _Output format_ below).

## API endpoints

The `api_endpoints` array carries one entry per HTTP endpoint that the
api-discovery pass was able to resolve. The pass runs automatically when
the workspace imports a supported framework crate; supported frameworks
today are **axum**, **actix-web**, and **rocket**. Warp is planned but
not yet implemented. Workspaces with no HTTP framework imports get an
empty array and zero overhead.

Path prefixes from `Router::nest("/api/v1", …)` (axum),
`web::scope("/api/v1").service(…)` (actix-web), and
`.mount("/api", routes![…])` (rocket) are composed into the final path
before emission, so each entry contains the fully-qualified URL a client
would call.

### `ApiEndpoint`

| Field               | Type                  | Meaning                                                                                                                                                                      |
| ------------------- | --------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `id`                | `string`              | Stable deterministic identifier.                                                                                                                                             |
| `method`            | `string`              | HTTP method in uppercase: `GET`, `POST`, `PUT`, `PATCH`, `DELETE`, `HEAD`, `OPTIONS`, `TRACE`.                                                                               |
| `path`              | `string`              | Fully-resolved URL path including any prefixes from nested routers/scopes/mounts. Placeholders use the framework's native syntax (axum `:id`, actix `{id}`, rocket `<id>`).  |
| `framework`         | `string`              | The framework that owns this endpoint: `axum`, `actix-web`, or `rocket`.                                                                                                     |
| `handler`           | `string`              | Fully-qualified path to the handler function.                                                                                                                                |
| `package_path`      | `string`              | Crate (package) path.                                                                                                                                                        |
| `purl`              | `string`              | Package URL when derivable; empty otherwise.                                                                                                                                 |
| `file_path`         | `string`              | Source file the registration call lives in (not necessarily the handler's file).                                                                                             |
| `position`          | `Position`            | Source position of the registration call.                                                                                                                                    |
| `parameters`        | `EndpointParameter[]` | Path and query parameters parsed from the handler's signature. Path parameters synthesize one entry per placeholder in the route; query parameters carry the extractor type. |
| `request_body_type` | `string \| null`      | Type of the deserialized request body when the handler uses a body extractor (axum `Json<T>`, actix `web::Json<T>` / `web::Form<T>`, rocket `Json<T>` / `Form<T>`).          |
| `response_type`     | `string \| null`      | The application-level response type. Wrappers like `Result<…, _>` and `Json<…>` are unwrapped so the type names the data the handler returns.                                |
| `properties`        | `Map<string,string>`  | Extension map for future enrichments; empty today.                                                                                                                           |

### `EndpointParameter`

| Field       | Type     | Meaning                                                                                                                              |
| ----------- | -------- | ------------------------------------------------------------------------------------------------------------------------------------ |
| `name`      | `string` | Parameter name as it appears in the route path or in the handler's parameter pattern.                                                |
| `location`  | `string` | Either `path` or `query`.                                                                                                            |
| `type_name` | `string` | Rust type spelled as written, e.g. `i32`, `String`, `Option<bool>`. For path parameters, this is the type inside the path extractor. |

## Diagnostics and stats

### `Diagnostic`

| Field          | Type               | Meaning                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                               |
| -------------- | ------------------ | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `kind`         | `string`           | Diagnostic class. Common values: `parse`, `resolution`, `backend`, `missing-passthrough`, `module-resolution`, `import-resolution`. `missing-passthrough` diagnostics indicate method calls where taint tracking was lost; the message suggests adding the method as a passthrough pattern. `module-resolution` reports a `mod` declaration that could not be resolved, or a file no crate root reaches (analyzed with a module path derived from its file path). `missing-source` says, once for a report, how many dependencies have no sources in the cargo home or a vendor directory, and names at most 20 of them, those that the workspace itself depends on first. A call on a type of such a dependency can be without a purl. When cargo cannot list the dependencies of every platform offline because of them, the message also names the platform that the report is limited to. `import-resolution` reports a glob import whose target module is outside the workspace, so names imported through it stay unresolved. `macro` reports a macro whose body could not be recovered as Rust, naming the files it appears in so the blind spot is visible, or one invocation that was not expanded, naming the macro and its site: no rule matched, the invocation is locally ambiguous (more than one way to match it, which rustc rejects), the step budget, the repetition iteration limit, the depth limit or the token budget was reached, the definition or the invocation could not be read, or the expansion did not parse as items, statements or an expression. A `macro_rules!` definition is not reported: it is emitted as a `kind: "macro"` declaration. `object-safety` (in `call_graph.diagnostics`) reports a `dyn` receiver naming a local trait that reads as not object safe — a `-> Self` return, a generic method, or by-value `self`, none excused by `where Self: Sized`. Such a trait cannot back a vtable, so **no dispatch edges were emitted for that call**; the message names the trait and every reason. The reader is a syntactic approximation of rustc's dyn-compatibility rules and is biased to under-report, since a false reading deletes real edges: an associated-item return (`-> Option<Self::Item>`, the `Iterator` shape) and a type merely *named* like `Self` are both dyn compatible and are not gated. |
| `message`      | `string`           | Human-readable diagnostic text.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                       |
| `package_path` | `string \| null`   | Package path if the diagnostic is package-scoped.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                     |
| `file_path`    | `string \| null`   | File path if file-scoped.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                             |
| `position`     | `Position \| null` | Position when available.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                              |

A `parse` diagnostic names a file that rusi does not read, with the reason: the
code is not valid, or it is nested too deeply for the stack of an analysis thread
(about 1,000 groups inside each other, or 4,000 operators or calls in one chain).
The records of such a file are missing from the report. For a source file of a
dependency, `file_path` is relative to the package of the dependency, and the
file may also be too large (over 4 MiB). Its types are then not known, and a call
that may mean a function in the file has no other crate.

### `Stats`

| Field                    | Type     | Meaning                                     |
| ------------------------ | -------- | ------------------------------------------- |
| `package_count`          | `number` | Number of package records.                  |
| `file_count`             | `number` | Number of file records.                     |
| `import_count`           | `number` | Total imports in the flattened report.      |
| `declaration_count`      | `number` | Total declarations in the flattened report. |
| `usage_count`            | `number` | Total library-usage records.                |
| `security_signal_count`  | `number` | Total security signals.                     |
| `crypto_library_count`   | `number` | Total crypto-library records.               |
| `crypto_component_count` | `number` | Total crypto-component records.             |
| `crypto_material_count`  | `number` | Total crypto-material records.              |
| `crypto_finding_count`   | `number` | Total crypto findings.                      |
| `missing_source_count`   | `number` | Dependencies without sources, see `missing-source`. |
| `call_graph_node_count`  | `number` | Call-graph node count.                      |
| `call_graph_edge_count`  | `number` | Call-graph edge count.                      |
| `data_flow_node_count`   | `number` | Data-flow node count.                       |
| `data_flow_edge_count`   | `number` | Data-flow edge count.                       |
| `data_flow_slice_count`  | `number` | Data-flow slice count.                      |
| `api_endpoint_count`     | `number` | Number of `ApiEndpoint` records emitted.    |
| `memory_safety_finding_count` | `number` | Memory-safety findings when the pass ran; absent otherwise. |

## Memory-safety findings

When the analysis runs with the compiler backend and memory safety enabled,
or when the `memory-safety` command runs, findings appear as
`memory_safety_findings`. The field is omitted when empty, so consumers
written before the field keep reading older reports unchanged. The
`memory_safety_finding_count` stat carries the same number for the summary
tables.

Each finding follows the shared memory-safety contract of the plugins
repository. The keys are camelCase:

| Field        | Type     | Meaning                                                            |
| ------------ | -------- | ------------------------------------------------------------------ |
| `ruleId`     | `string` | Shared registry id (`RUSI-MS-*`).                                  |
| `cwe`        | `number` | CWE id the rule reports.                                            |
| `kind`       | `string` | Rule kind, for example `unwind-through-broken-invariant`.           |
| `severity`   | `string` | `critical`, `high`, `medium` or `low`.                              |
| `confidence` | `string` | `high`, `medium` or `low`; the rule's default unless evidence adjusts it. |
| `message`    | `string` | The rule's template with the function and API filled in.            |
| `file`       | `string` | Path relative to the analysis root.                                 |
| `line`       | `number` | 1-based line of the risky use.                                      |
| `column`     | `number` | 1-based column.                                                     |
| `function`   | `string` | Qualified name of the enclosing function.                           |
| `purl`       | `string` | Package URL when the crate has one; may be empty.                   |
| `flow`       | `array`  | Steps from the untrusted source to the risky use, each with `file`, `line`, `column`, `role` and `note`. |
| `fingerprint`| `string` | 16 hex chars derived from the rule, function, file and flow notes; stable across runs. |

Findings sort by file, line, column and rule id, and the fingerprint
deduplicates repeated reports of one site. The `memory-safety` command with
`--format sarif` wraps the same findings in a SARIF 2.1.0 document: one
`tool.driver.rules` entry per fired rule, the flow as `codeFlows`, the
fingerprint as `partialFingerprints["memorySafetyFinding/v1"]`, and the
severity mapped to `error`, `warning` or `note` levels.

## Notes

- `purl`, and the `sourcePurl`/`targetPurl` on `DataFlowSlice`, may be empty when a package URL cannot be derived. Call-graph **edges** carry no purls except `targetPurl` on `macro` edges: read the rest from the nodes the edge references (see `CallGraphEdge`).
- `crypto`, `call_graph`, and `data_flow` are optional and may be `null` when disabled or when no evidence was produced.
- Backend-specific metadata is commonly stored in `properties` maps rather than top-level schema changes.
- For semantics and operational caveats, also read `README.md` and `THREAT_MODEL.md`.
