# Golem (Go Library Evidence Mapper)

Golem is a static analyzer for Go source trees. It loads a module or workspace with the Go toolchain, resolves types, builds SSA when needed, and writes a compact JSON report about code structure, dependencies, call relationships, cryptographic use, and selected data flows.

The analyzer is designed for evidence collection rather than exploit proof. It keeps output small and reviewable: symbols, source locations, package context, module metadata, graph edges, classifications, and summary counts are emitted. Raw secrets, embedded file contents, command output, and generated command execution are not emitted.

## Requirements

Go 1.27 or later to build. Golem analyzes modules declaring any `go` directive
up to that, which `TestFlowFoundAcrossGoDirectiveRange` holds it to: the same
flow must be reported at go1.16, 1.18, 1.21, 1.23, 1.25 and 1.27.

The version that builds Golem is also the newest language version Golem can
type-check — `go/types` applies the rules of the release it was compiled from,
whatever `go` command is on PATH. A module declaring a newer directive than that
is not analyzed correctly, so the report carries the ceiling as
`runtime.languageVersion` and a `go-version` diagnostic names any module that
exceeds it. Without that the failure is silent in the worst way: a cascade of
type errors that read like defects in the code under analysis, and an empty call
graph and data flow with no explanation.

## Quick Start

Build or run Golem from this directory:

```bash
go run ./cmd/golem analyze --dir /path/to/go/project --format json --out golem.json
```

Useful analysis variants:

```bash
go run ./cmd/golem analyze --dir . --callgraph static --format graphml --out callgraph.graphml
go run ./cmd/golem analyze --dir . --callgraph rta --format gexf --out callgraph.gexf
go run ./cmd/golem analyze --dir . --dataflow security --dataflow-graph-out dataflows.graphml --out golem-dataflow.json
go run ./cmd/golem analyze --dir . --tags prod,linux --tests --out golem-tests.json
```

The default package pattern is `./...`. Use `--patterns` to narrow the load set and `--tags` or `--tests` to match the build shape you want to inspect.

### Analysing the program as it is built

A project whose release is built with vendored modules, an overlay or a `GOEXPERIMENT` can contain other modules than a plain load of its source shows. Create the vendor directory and the overlay the way the project does, then pass the settings of its `go build` command:

```bash
golem analyze --dir . --patterns . --no-recurse --goexperiment jsonv2 --mod vendor --overlay .overlay/overlay.json --out golem.json
```

`--mod` takes `vendor`, `readonly` or `mod`. `mod` lets the go command download modules and rewrite `go.mod`, so it is a usage error together with `--offline`. `--overlay` takes the file that `go build -overlay` takes. The file is found from the working directory, and relative paths inside it start at `--dir`, which should be the directory the project is built in. An overlay that cannot be read, has another form, or names a replacement that is missing or not a regular file is a usage error.

Golem does not run make or any code of the project, and does not read these settings from a Makefile. It reads the replaced content wherever it reads a source file, `go.mod`, `go.work` or `vendor/modules.txt`. The report names an overlaid file by the path that was replaced, as the go command does, so its line numbers are those of the replacement and may differ from the file on disk. A file that the overlay removes is listed in `buildShapeDeltas` with the reason `removed-by-overlay`, unless it is below `vendor`, which that check does not visit.

When a run loads several modules, each of them is loaded with the same settings. With `--mod vendor` a module without a vendor directory fails to load if it has dependencies, and the diagnostics say so.

`runtime.modulesComplete` is true when every load was answered without an error, a missing module or a package that could not be loaded. A module that is absent from `modules` is then not in the analysed build. The statement holds for the target in `runtime.targetGoos` and `runtime.targetGoarch`, the build tags, the test setting, the patterns and the cgo mode in `cgo.mode` of that report, and for nothing else. When it is false, the absence of a module says nothing. A load without cgo (`runtime.cgoEnabled` is false) lists in `runtime.cgoOnlyImports` the packages that the same build contains in addition when cgo is on, their dependencies included. That includes a package that a `...` pattern skips because all its files need cgo. Type errors do not make it false, because the modules are known before the types are checked.

### Workspaces and multiple modules

The `./...` pattern of the go command matches one module only. With that default pattern, Golem therefore analyses the module at `--dir` if there is one, every module that the `go.work` at `--dir` uses below `--dir`, and every other module below `--dir`, one at a time, and merges the reports. A module that the `go.work` in effect does not use is loaded with `GOWORK=off`; so are the modules of a `go.work` that cannot be loaded (unparsable, a `use` of a directory without `go.mod`, or one module path twice), and a `workspace` diagnostic says so. If `GOWORK` is already set, including to `off`, Golem leaves it alone. Modules outside `--dir` are not analysed.

Discovery skips `vendor`, `node_modules` and dot directories, and like the go command it ignores `testdata` directories and directories whose names start with `_`, unless `--dir` itself is one or `go.work` names a module there. Symlinked directories are not followed.

The merged report keeps both versions when two modules select different versions of a dependency. A call graph or data-flow function id is the SSA name of the function; where that name stands for different versions in different modules, the later ones carry the version (or the directory of a local module) in brackets.

Explicit `--patterns` load `--dir` once when it has a `go.mod` or `go.work`, and run in each module below it otherwise. `--no-recurse` always loads `--dir` once.

### Exit codes

`analyze` exits 0 on success, 2 on a usage error and 3 on a runtime error. When the load failed and no package of any requested module loaded, it writes the report with its diagnostics, prints the first cause to standard error and exits 3. A module without Go files, a module whose files are all excluded by build tags or platform, and a package that loads with type errors (for example because a dependency is not available offline) are not failures. In a run over several modules, one module loading is enough to exit 0, and the failures of the others stay in the diagnostics.

## Network access

Golem makes no requests of its own, but it loads packages with the `go` command, and `go env` and `go list` can download modules, checksums and toolchains.

By default the `go` command runs with the analyst's settings. `GOPROXY`, `GOPRIVATE`, `GONOPROXY`, `GONOSUMDB`, `GOSUMDB`, `GOFLAGS` and the file named by `GOENV` reach it unchanged, and `runtime.networkMode` is `default`. `GOPRIVATE` keeps matching module paths away from both the public proxy and the checksum database; `GONOPROXY` alone still sends them to the checksum database.

`--offline`, accepted by `analyze`, `bench`, `golden` and `vet-compare`, sets the following for each `go` command and go/packages load, without changing golem's own environment:

| Setting | Effect |
| --- | --- |
| `GOPROXY=off` | Nothing is downloaded from a module proxy. |
| `GONOPROXY=none`, `GOVCS=*:off` | Modules matching `GOPRIVATE` are not fetched from their repositories either. |
| `GOSUMDB=off` | The checksum database is not asked. `go.sum` is still checked. |
| `GOTOOLCHAIN=local` | No newer toolchain is downloaded; a module that needs one fails to load with the go command's message. |
| `GOPACKAGESDRIVER=off` | go/packages does not hand the load to an external program. |
| `GOFLAGS` without `-mod=mod` | A vendor directory is still used, and the analysed `go.mod` is not rewritten. |

Modules come from the module cache or a vendor directory. A module that is in neither is reported by a `missing-module` diagnostic naming `path@version`, its importers load with type errors, and the run completes with exit status 0. When the go command cannot build the module graph without it (a module declaring `go` 1.16 or older), no package loads: the report still names the module, and golem exits 3 as for any failed load. `runtime.networkMode` is `offline`. `bench` and `golden` also skip upstream fixtures that are not in the fixture cache instead of cloning them.

Offline mode covers what the `go` command does for golem. It does not sandbox anything: a `-toolexec` program in `GOFLAGS`, a `go` or C compiler wrapper on `PATH` when `CGO_ENABLED=1`, or Go telemetry upload switched on with `go telemetry on` can still open connections. Use a sandbox or a host without a network where that matters.

A caller can tell whether a build of golem has the flag from `golem help`, which lists `--offline`; an older build exits 2 when given it.

## What Golem Reads

Golem uses `golang.org/x/tools/go/packages` with syntax, imports, dependencies, types, type information, file lists, module metadata, and type sizes enabled. Package loading is therefore close to what `go list` and the compiler see for the requested patterns, build tags, and test setting.

The first analysis pass walks package ASTs and type information. It records imports, declarations, type-resolved library usages, build directives, native sidecar files, service and endpoint clues, security-sensitive API signals, and cryptographic evidence. SSA is built only when a call graph or data-flow mode is requested.

The JSON model is defined in `internal/model/model.go`. The main report contains package-level and file-level evidence, global rollups, diagnostics, optional call graph data, and optional data-flow data.

For a field-by-field JSON reference, see [JSON_ATTRIBUTE_REFERENCE.md](JSON_ATTRIBUTE_REFERENCE.md).

## Output Formats

`json` is the complete report format. `graphml` and `gexf` export the call graph only and require `--callgraph static`, `cha`, `rta`, or `vta`. `sarif` renders the memory-safety findings as SARIF 2.1.0 and requires the memory-safety mode. Data-flow graph sidecars are written with `--dataflow-graph-out` and use `--dataflow-graph-format graphml` or `gexf`.

## Call Graphs

Call graphs are built from Go SSA using the implementations in `golang.org/x/tools/go/callgraph`:

| Mode   | Implementation   | Practical behavior                                                                                                                                                                                                   |
| ------ | ---------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| none   | No graph         | Fastest mode. Reports source evidence only.                                                                                                                                                                          |
| static | static.CallGraph | Fast and deterministic. Direct calls are reliable, dynamic dispatch is limited.                                                                                                                                      |
| cha    | cha.CallGraph    | More conservative for interface dispatch. Usually more edges.                                                                                                                                                        |
| rta    | rta.Analyze      | Starts from the resolved root set (see `--roots`). Useful for executable reachability.                                                                                                                               |
| vta    | vta.CallGraph    | Uses variable type analysis over functions reachable in the static graph. Often more precise, but depends on the shapes supported by x/tools.                                                                        |
| auto   | CHA → RTA → VTA  | Seeds RTA from the resolved roots, then iterates VTA twice over that result, falling back down the chain on timeout (`--callgraph-timeout`). The algorithm that actually ran is recorded in `callGraph.diagnostics`. |

Golem converts the raw graph into stable node and edge records. A node represents an SSA function with package path, package name, module, package URL when available, receiver, signature, local or external classification, standard library classification, synthetic flag, and source position. An edge records caller, callee, call site location, package URLs for both ends, and whether the call site has a static callee.

Graph filtering is explicit and is applied as a _view_, after reachability has been computed on the complete graph, so filtering never changes what golem concluded.

Standard-library functions are excluded unless `--include-stdlib` is set, and local module functions can be excluded with `--include-local=false`. Excluding a scope does not sever the graph: a path that runs through omitted nodes is preserved as a single edge marked `collapsed`, carrying the hop count and the packages traversed, so a handler invoked through `net/http` still has an edge from the code that registered it. Bridges are only walked through statically resolved calls — following speculative interface dispatch inside omitted code multiplies guesses, and on a mid-sized service that turns a few thousand real edges into tens of thousands of invented ones. The final hop into a visible node may be a dispatch, since that is the callback shape worth keeping.

`--dependency-detail` controls how much of a dependency's interior is shown: `collapse` (default) replaces interior chains with one annotated edge, `drop` removes them, and `full` keeps everything. In every case the boundary edge from local code into a dependency is retained, because that edge is the evidence a reachability consumer wants. `--include-all-flows` is an alias for `full`.

`--roots` selects entry points: `main` (default, with `init` and type-resolved framework registrations), `init`, `exported`, `tests`, `handlers`, `all`, or `symbol:<regex>`, repeatable. Root selection is limited to the module under analysis. `exported` is what makes a library analyzable — with `main`/`init` roots a module without a `main` yields almost nothing, since nothing is reachable.

`callGraph.reachability` reports, per node, whether any root reaches it, the shortest distance, and which roots. Pass `--reachable-symbols <file>` to also emit shortest witness paths for named symbols (`--max-paths-per-symbol`, default 3).

Call graphs are also used by data-flow analysis when `--dataflow-callgraph` is not `none`. In that case Golem indexes dynamic callees by call site and replays method summaries through those edges.

## Cryptographic Evidence

Cryptographic evidence is collected during the AST and type-information pass. It is not a full cryptographic protocol verifier. Its purpose is to make crypto-relevant code easy to find and classify.

The implementation has four main inputs:

1. **Imports are mapped to crypto families.** For example, `crypto/aes` is classified as symmetric crypto, `crypto/tls` as protocol use, `crypto/x509` as certificate handling, and `golang.org/x/crypto/*` as external crypto support.

2. **Selector expressions are resolved through `packages.Package.TypesInfo`.** Known symbols such as `crypto/md5.Sum`, `crypto/aes.NewCipher`, `crypto/rsa.GenerateKey`, `crypto/ed25519.Sign`, `crypto/hmac.New`, `crypto/rand.Read`, `crypto/x509.ParseCertificate`, `crypto/tls.LoadX509KeyPair`, `pbkdf2.Key`, and `curve25519.X25519` are classified into assets, operations, material types, protocols, strengths, standards, OIDs, and findings. Of `crypto/x509`, only functions and methods that work on a certificate, a certificate request, a revocation list or a key give a record; a type, field, constant or error of that package gives none. The same holds for `crypto/tls`: calls that make, accept or drive a connection, key pairs, and configurations that are built, changed or given to a library are uses of TLS.

3. **TLS configurations are inspected for trust customisation.** `InsecureSkipVerify` set to true produces a critical finding (`GOLEM-CRYPTO-TLS-INSECURE-SKIP-VERIFY`), whether in a literal or assigned later (`cfg.InsecureSkipVerify = true`); the value is judged by its constant value, so a `const` counts and a shadowed `true` does not. Configurations of type `crypto/tls.Config` or `crypto/x509.VerifyOptions` (resolved through `TypesInfo`, aliases included), in literals or through field assignments after construction, additionally produce: `GOLEM-CRYPTO-TLS-CUSTOM-ROOTS` (low) when `RootCAs`/`Roots` is set, `GOLEM-CRYPTO-TLS-CUSTOM-VERIFY` (medium) when `VerifyPeerCertificate` or `VerifyConnection` is set, and `GOLEM-CRYPTO-TLS-VERIFY-REPLACED` (high) when, within one function, the same configuration gets a custom verify callback and `InsecureSkipVerify` — the callback is then the only verification left, which matters because rebuilt Go toolchains apply their own SPKI distrust decisions the callback may not replicate. Setting a field to `nil`, or copying it from another configuration (`RootCAs: base.RootCAs`), is not reported.

4. **Certificate pools compiled into the binary are flagged.** A `(*crypto/x509.CertPool).AppendCertsFromPEM` call whose argument is a package-level variable declared with `//go:embed` (a `[]byte`, or a `string` passed as `[]byte(s)`; in a grouped `var` block or in another package of the module) produces `GOLEM-CRYPTO-X509-EMBEDDED-POOL` (low): an embedded trust pool ignores later CA updates and distrust decisions.

5. **Assignments and value declarations are checked for string literals bound to names that look like key material or secrets**, such as private keys, public keys, secrets, passwords, tokens, credentials, IVs, nonces, salts, and generic keys. The literal value is not copied into the report.

The crypto section emits `libraries`, `assets`, `operations`, `materials`, `protocols`, and `findings`. IDs are stable, records are deduplicated, and evidence is attached both to files and to the aggregate report. Findings distinguish type-resolved evidence from name-and-literal indicators through the `confidence` field.

This approach is strong at finding direct, type-resolved use of known Go crypto APIs and weak primitives such as MD5, SHA-1, and DES. It is intentionally weaker for custom wrappers, reflection-heavy code, generated bindings, protocol state validation, key lifetime analysis, and determining whether a weak primitive is used in a security context or only as a checksum.

## Data-Flow Analysis

Data-flow analysis is enabled with `--dataflow security`, `--dataflow crypto`, or `--dataflow all`. It is implemented as an SSA-based taint slicer in `internal/analyzer/dataflow.go`. Pattern packs select the source and sink categories. The `all` mode also lets the candidate function set include non-local third-party functions; the other enabled modes focus materialized analysis on local code unless standard library inclusion is requested.

The analyzer starts by loading source, sink, passthrough, and sanitizer patterns. Built-in packs cover base CLI and environment input, HTTP input and response APIs, common web frameworks, process execution, filesystem operations, data APIs, cryptographic APIs, native interop, configuration libraries, and cloud SDK boundaries. Custom JSON can extend these patterns through `--dataflow-patterns`.

A data-flow run has two phases. First, Golem infers per-function summaries for parameter-to-return flows, parameter-to-sink flows, and calls that return source values. This summary pass iterates up to four times so simple interprocedural relationships can stabilize. Second, Golem analyzes selected functions and materializes concrete source-to-sink slices.

Within a function, taint is tracked through SSA values, stores, loads, map updates, field and index addresses, channel sends and receives, select, phi nodes, conversions, interface wrapping, type assertions, slices, binary operations, and closure bindings. Re-slices alias their base slice for writes, so a store through `out[1:]` is visible when `out` is read; like index writes, this is not range-sensitive, so disjoint sub-slices of one buffer (`hdr, body := buf[:8], buf[8:]`) share taint. The `append`, `copy`, `min` and `max` builtins are modelled directly — `append` and the ordering functions return the union of their arguments' taint, and `copy` writes the source's taint into its destination, including a struct field's slice (`copy(b.buf, in)`) and a helper's parameter, which the helper's summary records (`func fill(dst, src []byte) { copy(dst, src) }`) — which closes a class of flows that previously died at every builtin call. Calls are handled by matching patterns, replaying summaries for static callees, replaying dynamic summaries from the selected call graph, and using compatibility checks for interface method summaries. Known passthrough calls propagate taint from arguments or receivers to returns.

The default SEAM engine also follows calls through function values: a converted function (`Handler(f)(x)`), an explicitly or inferred instantiated generic function, and a function taken from a slice, array, map, channel or package variable. The candidates are only the functions that are stored or returned along that value's definitions, at most sixteen per call. A range loop over a function iterator, and any callback a function calls, carry taint into the callback's parameters, and what the callback writes into captured variables or returns out of the loop is visible afterwards. The standard library's iterator functions in `slices`, `maps` and `iter` are described by the model database. Not followed: map keys, containers held in struct fields, containers filled by another function, and a function that is itself a modelled sink when it is called through a value. In `--callgraph static` output a range-over-func body has no incoming edge, because the iterator calls it through a function value; `rta` links the two.

Sanitizers can either stop a trace completely or remove selected taint kinds. They can also mark categories as sanitized, which suppresses later sinks in those categories while allowing unrelated taint to continue. This lets a path sanitizer reduce filesystem findings without hiding a secret flowing to a log sink.

A slice contains source and sink IDs, node and edge IDs, categories, taint kinds, package paths, package URLs, sink argument information, rule metadata, severity, risk score, confidence, path length, sanitizer nodes, duplicate grouping, and a stable `flowKey`. Data-flow graph sidecars include the nodes and edges used by the slices.

By default, Golem drops call graph edges and data-flow slices that are entirely rooted in external Go module cache paths (for example `/go/pkg/mod/...`) to reduce third-party-only noise in downstream evidence. Use `--include-all-flows` to keep those flows.

Keeping dependency-internal flows raises the question a consumer actually asks: is this flow something the application can drive, or library code analyzing itself? Every slice answers it with `reachableFromRoots`, true when any function the slice traverses is reachable from the entry roots. The verdict is always computed on an RTA call graph, whatever `--callgraph` selected, because static and VTA graphs miss interface, func-value and registration dispatch (a blank-imported `database/sql` driver is used even though main never names it), and CHA marks every implementation of a used interface reachable. It is function-level: a reached function does not prove a caller passes tainted data. A module without a main function is judged from its exported API instead: its exported functions and methods, and the methods and function values it hands to its caller, outside `internal` packages. `rootKinds` then lists `exported`, and the call graph keeps its own roots. When several modules are analyzed together, the packages of a library that an application in the tree loads are judged by what that application calls, unless the application lies below the library's directory, as examples do. The field is absent when that API cannot be established (part of the module was not loaded, or it exports nothing that runs), when an explicit `--roots` selects initializers only, or when no graph could be built, and never as a synonym for "unreachable". `dataFlow.sliceReachability` records the status, algorithm, root kinds and rooted/unrooted counts.

### Forwarded-header tracking

Most reverse proxies pass the client-supplied `Forwarded` and `X-Forwarded-*`
headers through unchanged, and several frameworks read them when deciding the
client IP, host and scheme the application sees. Golem tags the parts of that
problem visible in code, in both taint engines:

- The `proxy-derived` source category, with the taint kind `client-ip`, `host`,
  `scheme` or `forwarded-header` next to `user-input`, marks the accessors that
  return proxy-resolved values: `(*http.Request).RemoteAddr` and `.Host` (both
  rewritten by middleware such as chi `middleware.RealIP` and gorilla
  `handlers.ProxyHeaders`), gin `(*Context).ClientIP`, echo `Context.RealIP`
  and `Context.Scheme`, fiber `(*Ctx).IP`, `IPs`, `Hostname` and `Protocol`, and a literal
  `Header.Get`/gin `GetHeader` read of a forwarded header, whose lower-cased
  name rides on the source node's `properties.header`. The socket view
  (`(*http.Request).TLS`, gin `(*Context).RemoteIP`) is deliberately not
  tagged: no middleware rewrites it from a header.
- The `trusted-proxy-config` security signal, with `framework` and, where a
  literal names it, `headers` properties, marks the code that turns
  forwarded-header handling on. The rules key on the framework's own resolved
  symbol, never an option name, and an explicitly empty value
  (`SetTrustedProxies(nil)`, `ForwardedByClientIP: false`, an empty
  `ProxyHeader`) emits nothing.

Neither category claims a deployment is vulnerable. What static analysis sees
is where the application trusts headers and where it reads proxy-derived
values; whether the proxy in front strips client-supplied ones is invisible to
a source scan, so the values are spoofable only behind a proxy that passes the
headers through.

### Resource Limits

Large repositories can be controlled with these limits:

| Option                                 | Default | Purpose                                                                                                  |
| -------------------------------------- | ------- | -------------------------------------------------------------------------------------------------------- |
| `--dataflow-max-slices`                | 1000    | Stop materializing slices after this count and emit truncation diagnostics.                              |
| `--dataflow-workers`                   | 0       | Number of per-function workers. 0 uses available scheduler parallelism.                                  |
| `--dataflow-large-repo-functions`      | 1000    | Function count where large-repo materialization safeguards start.                                        |
| `--dataflow-max-function-instructions` | 200     | Skip slice materialization for very large functions in large repositories. Summaries are still inferred. |
| `--dataflow-max-trace-nodes`           | 64      | Maximum node IDs retained in an in-memory trace.                                                         |
| `--dataflow-max-trace-edges`           | 128     | Maximum edge IDs retained in an in-memory trace.                                                         |
| `--dataflow-skip-generated`            | false   | Skip generated files during slice materialization.                                                       |
| `--dataflow-skip-tests`                | false   | Skip tests, examples, and benchmarks during slice materialization.                                       |

Use `--max-procs` to cap Go scheduler parallelism, `--memory-limit` to set Go's soft memory limit, and `--progress` to print coarse package loading, SSA, call graph, and data-flow progress logs.

## Memory-Safety Findings

Go is memory-safe until code opts out of it: `unsafe`, cgo, `syscall` memory mappings, `reflect`'s pointer methods. The memory-safety mode, enabled with `--memory-safety`, reports whether that opt-out code follows the rules, as findings in the report's `memorySafetyFindings` section. The finding shape, the rule registry and the SARIF layout are shared with the rusi and kosi analyzers of the same repository (`scripts/memsafe/` holds the contract, the JSON Schema, the golden SARIF file and the rule registry).

The rules are:

| Rule | CWE | What fires it |
| --- | --- | --- |
| `GOLEM-MS-PTR-001` | 119 | A `uintptr` made from an `unsafe.Pointer` is stored, passed or returned, then converted back. Conversions passed straight to the raw `syscall` wrappers stay allowed. |
| `GOLEM-MS-PTR-002` | 823 | `unsafe.Add` or `uintptr` arithmetic with an offset no guard bounds by the object extent. A constant, a `len` or `cap` of the base, `unsafe.Sizeof`, or an early-exit guard against that extent all bound the offset; a bound against a bare number does not. |
| `GOLEM-MS-HDR-001` | 119 | A `reflect.SliceHeader` or `reflect.StringHeader` value is built or declared by hand instead of being reached through a pointer to a real slice or string. |
| `GOLEM-MS-SLICE-001` | 125 | `unsafe.Slice` or `unsafe.String` with a length no guard bounds by the extent of its base. |
| `GOLEM-MS-STR-001` | 664 | A string made from a byte slice with `unsafe.String` is still live when the slice is written again. |
| `GOLEM-MS-CGO-001` | 401 | Memory `C.CString`, `C.CBytes` or `C.malloc` allocated is not freed on some path. A `defer C.free` counts on every exit, and a value the function returns or stores into a field belongs to the caller. |
| `GOLEM-MS-CGO-002` | 415, 416 | C memory freed twice (CWE 415) or read after `C.free` (CWE 416). |
| `GOLEM-MS-CGO-003` | 119 | A view into Go memory holding Go pointers is passed to a C function, or a `//export` function returns one: pointers to pointers, strings, slices of strings, and structs or arrays containing any of those. Byte memory and C memory itself are allowed. |
| `GOLEM-MS-MMAP-001` | 416 | A slice from `syscall.Mmap`, `unix.Mmap` or `windows.Mmap` is used, passed on or stored after `Munmap`. |
| `GOLEM-MS-KEEP-001` | 416 | A field a `runtime.SetFinalizer` finalizer releases is used through `uintptr`, an `unsafe.Pointer` conversion, a cgo call or a syscall after the object's last use, with no `runtime.KeepAlive`. |
| `GOLEM-MS-REFL-001` | 119 | The result of `reflect.Value.UnsafePointer`, `UnsafeAddr` or `reflect.NewAt` feeds pointer arithmetic or `unsafe.Slice`. |

Each finding carries the rule id, one CWE, a kind, severity and confidence, a message that names the API and the function, the site, an evidence flow with one step per contributing site, and a fingerprint that survives unrelated edits. A finding in a `_test.go` file keeps its rule and drops one confidence level, and its `usageScopes` property in the SARIF output names the file's role, so consumers can prefer runtime code.

Every rule has a negative control in `testdata/corpus/mem-*`, one corpus case per rule with the defect and a good look-alike beside it, and the `golem:want finding` annotation kind pins the expectations the same way the flow annotations do:

```
// golem:want finding rule=GOLEM-MS-CGO-002 cwe=415
// golem:want-not finding rule=GOLEM-MS-CGO-002
```

A finding expectation sits on the line it talks about and matches that line unless `line=` names another. `rule=` must be one of golem's own registry entries, so a negative expectation can never be satisfied by a rule another analyzer owns.

The inventory reads the analysed module's own code. Hand-written files that import "C" are parsed and type-checked separately, because what the loader parses of a cgo package is generated cache files with cgo on and nothing at all with cgo off; the findings are the same in both modes, and the corpus checks them under both.

SARIF comes from `--format sarif` or `--sarif-out <file>` (which implies `--memory-safety`). The document is SARIF 2.1.0 with only the rules that fired in `tool.driver.rules`, critical and high findings at `error`, medium at `warning`, low at `note`, the flow as `codeFlows`, and the fingerprint in `partialFingerprints["memorySafetyFinding/v1"]`. It equals the shared golden file once the tool identity is normalised, and `scripts/memsafe/validate.js sarif` checks it against the official schema.

## Strengths

Golem benefits from Go's parser, type checker, package loader, and SSA representation rather than text-only matching. That gives it accurate package paths, symbols, signatures, receivers, build tags, test variants, and source positions for compiled code.

The report is deterministic enough for review workflows: evidence is sorted, IDs are stable, repeated findings are deduplicated, and graph exports can be compared between runs. The analyzer also avoids copying secret-bearing content into output and records diagnostics when package loading, graph construction, or data-flow budgets affect completeness.

Data-flow analysis is intentionally practical. It combines local SSA propagation, memory and channel modeling, summaries, optional call graph replay, sanitizer semantics, and review-focused metadata. This catches common flows such as request input to response, CLI input to process execution, environment or configuration data to logs, paths to filesystem APIs, and secret-looking material to crypto APIs.

## Weaknesses and Assumptions

Golem is static analysis. It does not execute the program, evaluate runtime configuration, or prove reachability under real deployment conditions. A reported flow is a review candidate, not an exploit claim. Missing a flow is also possible, especially when behavior depends on reflection, code generation, build-time side effects, plugins, dynamic loading, complex aliasing, or values constructed outside the loaded package set.

The data-flow engine is path-insensitive and mostly field-insensitive. It uses compact traces and bounded materialization, so long or highly branched flows may be truncated. Summaries are approximate and intentionally small. Interface and function-value calls improve when a call graph is enabled, but dynamic dispatch remains conservative.

Call-graph construction was reworked in phase 1: nodes are classified by visibility rather than dropped, paths through omitted nodes are preserved as annotated collapsed edges, `--roots` selects entry points (`exported` makes library-only modules analyzable — `gorilla/mux` goes from one node and no edges to 90 nodes and 122 edges), `--callgraph auto` seeds VTA from RTA, edges carry a dispatch kind, and `callGraph.reachability` reports per-node reachability with witness paths.

Two taint engines ship. `--taint-engine seam` (Summary Evaluation Across
Modules) is the default; `--taint-engine legacy` is the older engine, kept as an
escape hatch. SEAM replaces the legacy per-function walker with an SSA fixpoint
over basic blocks, summaries computed bottom-up over the call graph's SCC
condensation, an implements-index for interface dispatch, a structured model
database with prefix matching for the cgo boundary, and argument-write effects
for the standard-library carriers (`io.Copy`, `json.Unmarshal`,
`strings.Builder`, `context.Value`, error wrapping). A `known-fail` marker can
name an engine (`known-fail=seam:9`), because a defect closed in one engine and
open in the other is the normal state of the project and the corpus has to be
able to say so.

On the quick tier (110 paired results) SEAM reaches recall 1.000 against legacy's
0.836 at the same precision, 0.994, with no open defects against 19 and 0.96x the
median wall clock. It finds flows legacy cannot — through package-level
variables, eight-deep call chains, a slice of pointers, into `html/template`,
across the cgo boundary, through deferred closures and through goroutine worker
pools. Promotion is gated by `golem bench --taint-engine seam --compare
<legacy.json> --fail-unless-promotable`, which also compares per-fixture flow
counts on the real repositories in `--tier full` and refuses to return a verdict
from criteria it had no data for.

Recall is also measured on real code, not only on the corpus. Two deliberate
vulnerability benchmarks carry ground truth, in
`testdata/bench/annotations/`: on `go-test-bench` SEAM finds all nine declared
routes to legacy's one, and on `shiftleft-go-demo` four of five to legacy's
two. The fifth is a zip slip through a cgo archive library whose package
produces no SSA; it is marked `known-fail=33`.

Annotating a real repository is also where the limits of the model get written
down. shiftleft-go-demo declares seven exploits and only five are taint flows:
its two IDOR routes reach a compile-time-constant parameterized statement and
are authorization failures, and its CSA route is a client-side check. A taint
engine that reported those would be wrong, and the annotation file says so. Closing that gap needed five fixes that no corpus fixture would have
prompted, the largest being dispatch through a func-typed struct field
(`internal/seam/funcfield.go`) and reading taint out of a variadic slice when
applying a passthrough — without which `fmt.Sprintf`, the commonest taint
carrier in Go, returned clean.

The following limitations are measured by the corpus rather than estimated, and each is tracked by a `known-fail` marker:

- **Dependencies are not summarized outside `--dataflow all`.** In the default modes no summary is computed for any function in a third-party module, so a flow contained within a dependency is invisible (`testdata/corpus/dep-only-flow`). Where taint does appear to cross a dependency in those modes, it is usually the blanket "assume an unresolved call returns its arguments" rule rather than an understanding of the callee — which also invents flows through functions that discard their input (`dep-drops-taint-negative`).
- **Standard-library coverage is a model list, not a general mechanism.** The common carriers are modelled — `io.Copy`, `io.ReadAll`, `bufio.Scanner`, `strings.Builder`, `bytes.Buffer`, `encoding/json.Unmarshal`, `context.WithValue`/`Value`, error wrapping — including the calls that fill memory reached through an argument rather than returning it, and the `append`/`copy`/`min`/`max` builtins are handled in the engine itself. Anything not on that list still terminates taint, and `dataFlow.unmodeledSinks` is not yet emitted, so absence is silent. Every builtin other than those four keeps a clean-result behaviour: a flow through `delete`, `close`, `complex`, `print` or `recover` is not tracked.
- **Only one route to a value is kept.** When taint reaches a value by two routes the shorter one is reported and the other is dropped, because a trace is a path and merging two of them leaves a slice whose nodes and edges disagree about how the taint travelled. Every reported slice is a connected source-to-sink path, enforced on every corpus case; the route shown is not necessarily the only one.
- **Symbols are matched as substrings of the SSA symbol text.** Patterns written in source notation are normalised into the notation the SSA printer uses, which is what makes `database/sql` and the framework patterns match at all; but the matcher is still textual, so a pattern can match a symbol it was not meant to. Structural matching on resolved types is the durable fix.
- **Loops, deep chains and recursion.** The intra-procedural pass runs once per function with no fixpoint and treats a value cycle as untainted; the summary pass iterates a fixed four times (`loop-carried-taint`, `deep-chain-8-levels`, `recursion`, `mutual-recursion`).
- **Globals and generics.** Package-level variables carry no taint between functions, and summaries do not follow generic instantiations back to their origin (`global-var-carrier`, `generic-container`, `generic-constraint-method`).
- **The native boundary is recognised but not yet traversed by every analysis.** cgo crossings are reported in `nativeBoundary[]` in both directions, the conversion functions are modelled as taint operations, and `//go:linkname` produces real call-graph edges. What does not yet work: taint does not cross a pull linkname, because the local declaration has no body to walk into (`linkname`); there is no C-side call graph, so a flow that enters C and returns through a different function is two findings rather than one; and `--build-matrix` is not implemented, so a single build configuration is analysed and `buildShapeDeltas[]` reports what that configuration left out rather than analysing it.

### Go SIMD (GOEXPERIMENT=simd)

Go 1.27 ships the `simd` and `simd/archsimd` packages behind `GOEXPERIMENT=simd`. Golem treats them as value-propagating intrinsics, keyed on the callee's package path: a call result carries the union of the receiver's and the arguments' taint, `Store*` methods write the receiver's taint into their destination argument, and `Len` and the CPU feature checks (`archsimd.X86.AVX512()`, …) do not propagate. `ToArch`, the `*FromArch` generics and `String` propagate like any other call. The integer lane count returned by `Load*Part` is clean, like `Len`. A `Store*` into a helper's parameter is recorded in the helper's summary. Only the standard library's packages get the rule — a module named `simd/…` is analysed as ordinary code. Two call shapes are not covered: method values (`store := v.Store; store(out)`) and calls through an interface (`var s fmt.Stringer = v; s.String()`); both lose the taint.

- **Default build shape.** Without the experiment the simd packages are excluded by build constraints, so simd-using code either fails to load or is absent from the analysis; `buildShapeDeltas[]` reports the exclusion as `constraint: "goexperiment.simd"`. Because every simd function is a bodiless stub on amd64, arm64 and wasm and a real emulated body elsewhere, the rule is keyed on the package path rather than on body presence, so the same code analysed under `GOARCH=amd64`, `arm64` and `riscv64` emits identical `flowKey`s.
- **`--goexperiment simd`** sets `GOEXPERIMENT` for the package load. It wins over the same variable already present in the process environment. `Options.Env` carries `KEY=VALUE` overrides for API consumers, allowlisted to the build shape (`GOEXPERIMENT`, `GOOS`, `GOARCH`, `GOAMD64`, `GOARM64`) and the module download settings (`GOPROXY`, `GOPRIVATE`, `GONOPROXY`, `GONOSUMDB`, `GOSUMDB`); anything else is rejected, because keys like `GOFLAGS` can turn an analysis option into command execution (see [THREAT_MODEL.md](THREAT_MODEL.md)).
- **Report fields.** `runtime.goExperiment`, `runtime.targetGoos` and `runtime.targetGoarch` record the build shape the packages were actually loaded for, resolved with one `go env -json` call under the load environment, in the analysed directory. An override the toolchain rejects — `--goexperiment smd` — fails the analysis with the toolchain's message instead of producing an empty report. The pre-existing `runtime.goos`/`runtime.goarch` keep their meaning — golem's own platform — so consumers reading them are unaffected.
- **For consumers.** A compiled simd-using binary contains per-width clones named `pkg.fn@simd0`, `@simd128`, `@simd256` or `@simd512` (`go tool nm`), dispatched at program start. Golem's findings use source-level names, which have no such suffix; anything joining golem output against binary symbols or stack traces should strip `@simd\d+`.

Crypto evidence classifies API use and obvious material indicators. It does not validate protocol handshakes, key sizes derived at runtime, entropy quality beyond recognized APIs, certificate validation logic beyond simple patterns, or whether a weak primitive is acceptable for a non-security checksum.


Package loading follows the local Go environment. Missing modules, unsupported build tags, platform differences, or incomplete workspaces can change what Golem sees. Always inspect diagnostics before treating absence of evidence as meaningful.

Loading runs with `CGO_ENABLED=0` unless the environment states a choice, because compiling a cgo preamble would run the host C compiler with flags the analysed packages choose (see THREAT_MODEL.md). Export `CGO_ENABLED=1` to load cgo packages through the toolchain as before; the `cgo` object in the report then names the toolchain and whether it carries the go1.26.11/go1.27.4 cgo flag fixes, and packages that import "C" appear with their `#cgo` variables, flag names and risk categories in every mode, collected by reading the source rather than compiling it.

The cgo pointer check is classified per call site in every mode, with three finding families: arguments cgo checks with no type information (`cgo-pointer-check-untyped`), structures C can walk past what the check covers (`cgo-unpinned-reachable`, compiled mode only), and places where the runtime check itself is turned off (`cgocheck-disabled`). The textual mode classifies the way `cmd/cgo/gcc.go` does, without the C prototype; compiled mode confirms the findings against the literal `_cgoCheckPointer` calls in the generated files and adds type-based severity. Per-argument records live on `cgo.callSites[]`. See docs/GOLEM.md, "The cgo pointer check", for what each confidence and property means.

## Threat Model

Threat model notes live in [THREAT_MODEL.md](THREAT_MODEL.md). In short, Golem treats the analyzed repository as untrusted input, does not run `go:generate`, and avoids copying raw secret values into the report. Source paths, package names, module paths, and symbols can still be sensitive metadata.

## Measured Behaviour

Golem's accuracy is measured rather than asserted. Two artifacts do the work:

- **The annotated corpus** (`testdata/corpus/`). Each case is a self-contained
  module carrying inline expectations, checked by `TestCorpus`:

  ```go
  // golem:want     flow source=http-input sink=command-execution [count=N] [mode=security|all] [connected] [known-fail=<defect>]
  // golem:want-not flow source=http-input sink=filesystem
  // golem:want     edge from=pkg.Handler to=pkg.exec calltype=static
  // golem:want     reachable symbol=vulnpkg.Bad from=main.main maxdepth=4
  ```

  Values match exactly; prefix one with `~` for a substring match. Every case is
  evaluated in both `security` and `all` data-flow mode, because an expectation
  that only holds under `--dataflow all` is a gap rather than a feature — mark
  those with `mode=all`. Unknown category names are rejected at parse time, so a
  negative expectation cannot be vacuously satisfied by naming a category golem
  never emits.

  `known-fail=<n>` records a defect the expectation currently trips over. The
  suite is a ratchet in both directions: an unmarked failure fails the build, and
  a marked expectation that starts passing also fails, asking for the marker to be
  removed. Known limitations cannot accumulate silently and cannot outlive their
  fix.

- **The benchmark** (`golem bench`), which runs the corpus plus pinned upstream
  repositories and compares the measurements to `testdata/bench/baseline.json`:

  ```bash
  golem bench --tier quick --baseline testdata/bench/baseline.json --fail-on-regression
  golem bench --tier full --only go-test-bench --sarif /tmp/sarif
  golem golden --tier full --only gorilla-mux            # verify report digests
  ```

  Upstream fixtures are pinned to full commit SHAs and fetched by SHA, so a
  baseline describes one exact tree. Metrics: precision, recall and F1 from
  per-expectation outcomes with every unsanctioned flow counted as a false
  positive; `edgeConnectivity`, the fraction of reported flows whose node and edge
  lists form a real path from source to sink; `integrityViolations`, references to
  identifiers absent from the report; and `dependencyCrossingSlices`, flows that
  leave the module under analysis. Regressions block; improvements are reported
  so the baseline gets refreshed.

  Golden artifacts are report _digests_ (counts, category distributions, content
  hashes over sorted identifiers, and a bounded sample of spelled-out flows)
  rather than whole reports, which for a medium repository run to tens of
  megabytes of mostly machine-specific detail.

- **The vet arm** (`golem vet-compare`), which runs golem's memory-safety
  analysis and `go vet -json -unsafeptr -cgocall` over the same corpus cases
  and writes the comparison to `testdata/arms/`: per-case agreement,
  golem-only and vet-only findings, and the cases the pinned `CGO_ENABLED=0`
  keeps go vet from loading (the `import "C"` ones) recorded as unavailable
  with the reason. A golem finding and a vet diagnostic agree when both sit
  in the same function declaration of the same file; the declaration is
  resolved from the case's own source for both, so methods that share a name,
  several `init` functions and subpackages stay apart. Both arms run with
  `CGO_ENABLED=0`, `GOPROXY=off`, `GOTOOLCHAIN=local`, `GOFLAGS` empty and
  `GOWORK` and `GOENV` off, and the corpus path is resolved through symbolic
  links first, so the record names only case-relative files. A vet run whose
  output cannot be read, or in which an analyzer failed, is recorded as
  `error` with the reason. The committed JSON and markdown are regenerated
  with `golem vet-compare`, and the suite compares them with a fresh run
  byte for byte, with only the three tool versions taken from the committed
  file. The record is a unix record: on Windows `mem-mmap-unmap` does not
  build (`syscall.Mmap`), so the vet arm records an error for it and the
  comparison test skips there. The labelled vet-analyzer testdata of golang.org/x/tools can be
  fetched for manual triage with `scripts/fetch-x-tools-arm.sh`, which checks
  the archive against a pinned SHA-256; no test or gate runs it.

Current quick-tier measurement, for reference: 97 expectations across 63 corpus
cases, 18 of them marked against a known defect — every one still open in
legacy and closed in SEAM. On the labeled upstream
fixtures `edgeConnectivity` is 0.43 to 0.84 — a quarter to a half of reported
flows carry a path that does not connect, which the small corpus cases never
trigger. `golem bench --tier full` reproduces this.

## Build and Test

```bash
go test ./... -short   # ~15s: everything except the corpus suites
go test ./...          # ~3.5min: adds the corpus and engine-parity suites
# ~10min, past go test's default 10min per-package limit, hence -timeout:
GOLEM_FULL=1 go test -timeout 40m ./...   # the above over every data-flow mode
go build -trimpath -ldflags "-s -w" -o build/golem ./cmd/golem
```

The corpus suites are slow for a structural reason worth knowing: every `Analyze`
call loads and builds SSA for the whole standard-library closure, about 1.3
seconds even for a twelve-line fixture, and the suites make a few hundred such
calls. The work is parallel and the fixed cost dominates, so the useful levers
are how many configurations run rather than how fast the analysis is.

Cross-platform release builds are handled by the Makefile:

```bash
make all
```

An opt-in real repository smoke test is available. It may clone public repositories and download Go modules:

```bash
go build -trimpath -ldflags "-s -w" -o build/golem ./cmd/golem
python3 scripts/real-e2e.py --golem ./build/golem
```
