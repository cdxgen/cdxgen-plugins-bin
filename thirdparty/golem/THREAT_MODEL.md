# Golem threat model

This document describes the security assumptions for running Golem against a Go repository. It is intentionally separate from the main README so implementation details and operational risk can evolve independently.

## Scope

Golem analyzes source code, package metadata, type information, and optional SSA graphs for a target Go module or workspace. It emits evidence about packages, files, imports, declarations, usages, build directives, native artifacts, endpoints, cryptographic APIs, call graphs, and data flows.

The primary trust boundary is between the Golem process and the target repository. The repository must be treated as untrusted input.

## What Golem should not do

Golem must not run `go:generate` commands. It records `//go:generate` directives as evidence only.

Golem must not copy raw secret-bearing content into the report. This includes environment values, command output, embedded file contents, private keys, tokens, passwords, and literal string values that appear to contain cryptographic material. It may report names, categories, counts, symbols, file paths, source ranges, and material types.

Golem must not access the network from its own logic. Package loading runs the local `go` command, which can download modules, checksums and toolchains; see "Network access" below.

## Network access

The module paths of an analysed project can be private names, and a module download sends them to whoever is asked. By default the `go` command runs with the analyst's `GOPROXY`, `GOPRIVATE`, `GONOPROXY`, `GONOSUMDB` and `GOSUMDB`, so keeping private paths away from public services is the analyst's (or the calling tool's) configuration.

With `--offline` each `go` command runs with `GOPROXY=off`, `GONOPROXY=none`, `GOVCS=*:off`, `GOSUMDB=off`, `GOTOOLCHAIN=local`, `GOPACKAGESDRIVER=off` and without `-mod=mod`. These are set in the child environment, so they win over the process environment and the `GOENV` file. A missing module is reported, not downloaded.

Offline mode is a setting of the go command, not a sandbox. It does not restrain a `-toolexec` program or compiler wrapper the analyst configured, a `go` on `PATH` that is not the Go command, or telemetry upload that `go telemetry on` enabled. The evidence for the claims above is the network egress test in [.github/workflows/egress-test.yml](../../.github/workflows/egress-test.yml), which runs golem under safer-exec with the network disabled.

## Build-shape environment overrides

Golem accepts overrides for the package load (the `--goexperiment` flag, `Options.Env` for API consumers, and `// golem:env` corpus annotations) and applies them to the environment the `go` command runs under. An annotation may set `GOEXPERIMENT`, `GOOS`, `GOARCH`, `GOAMD64` and `GOARM64`. `Options.Env` may also set `GOPROXY`, `GOPRIVATE`, `GONOPROXY`, `GONOSUMDB` and `GOSUMDB`, which a file in the analysed tree may not, because it would choose where modules are fetched from. Anything else is rejected with an error, and `--offline` wins over all of them.

The allowlist is a command-execution boundary, not a convenience. Keys that change how the toolchain invokes other programs must never be settable this way: `GOFLAGS` accepts `-toolexec`, which substitutes the compiler and linker with attacker-chosen commands, and `GOENV` would redirect the toolchain's whole configuration file. Because corpus annotations are untrusted input carried inside analyzed repositories, a key that can execute code in the analyst's environment is exactly as dangerous arriving through a `golem:env` line as through any other path. `CGO_ENABLED` and every other `CGO_*` key are rejected for the same reason and can never arrive through an annotation or an option.

## Module mode and overlay

`--mod` and `--overlay` set two flags of the `go` command, and only these two. Golem has no option for `GOFLAGS` or for other flags, for the reason given above. `--mod` accepts `vendor`, `readonly` and `mod`, and nothing else. `mod` can use the network and rewrite `go.mod` in the analysed tree, so it is refused with `--offline`.

The overlay file is untrusted input. It must be a regular file of at most 16 MiB that holds a `Replace` object of strings, and each replacement must be a regular file of at most 64 MiB, 512 MiB together, so that a FIFO, a device or an endless file cannot stall the run. An overlay may name any file the analyst can read as the content of a Go file, as it can for `go build`. Golem parses that content as Go source and reports what it reports about any source, so an overlay from someone else deserves a look before it is used. The go command gets a copy of the overlay with absolute paths in a temporary file, which is removed after the load. The report holds the path of the overlay relative to the analysis directory, or its base name when it lies elsewhere, and never the paths of the replacements.

Golem does not create the overlay or the vendor directory: that would run code of the analysed project.

## cgo and the host C compiler

Loading a package that imports "C" makes the `go` command run the host C compiler and linker with flags the package itself chooses through its `#cgo` directives, `.syso` files and `#cgo pkg-config:` lines. On a Go toolchain older than go1.26.11 or go1.27.4 (CVE-2026-97033 through CVE-2026-97043), several of those inputs are command execution on the machine that loads the package.

Unless the process environment states `CGO_ENABLED`, Golem loads every package with `CGO_ENABLED=0`, so no `#cgo` input reaches the host compiler. The analyst opts in by exporting `CGO_ENABLED=1`; Golem then records the toolchain version, whether it carries the cgo flag fixes, and prints one warning on stderr when it does not. Files that import "C" are still read textually in every mode, so the report keeps the Go/C boundary, the `#cgo` variables and flag names, and the risk categories, without compiling anything.

Two loopholes remain by Go's design and widening them is the analyst's responsibility: `CGO_CFLAGS_ALLOW`, `CGO_LDFLAGS_ALLOW` and their CPPFLAGS, CXXFLAGS and FFLAGS variants re-allow refused flags for every package in the build, and flags placed directly in `CGO_CFLAGS` and friends are never checked at all. Golem records the names of the `CGO_*_ALLOW` and `CGO_*FLAGS` variables present in the load environment, never their values.

## Sensitive metadata

Even when raw secrets are omitted, reports can contain sensitive metadata. Examples include absolute source paths, package and module paths, private repository names, internal service names, endpoint paths, function names, dependency names, and source line numbers.

The memory-safety findings follow the same property hygiene as every other section: a finding's message names the API and the function and never copies argument values, environment values or source text, and the notes in an evidence flow name APIs and facts, not code. The SARIF rendering carries the same text plus the analysed root URI, so the redaction guidance for reports applies to `--format sarif` and `--sarif-out` output unchanged.

Treat a Golem report as internal analysis output unless it has been reviewed and redacted for the intended audience.

## Analysis limitations

Golem output is evidence for prioritization. A finding is not proof of exploitability, and the absence of a finding is not proof of safety.

Static analysis can miss behavior that depends on runtime configuration, reflection, plugins, dynamic loading, generated code not present in the loaded files, platform-specific files excluded by the selected build tags, or packages that fail to load. Diagnostics should be reviewed before relying on negative results.

Call graphs and data-flow slices are approximations. More conservative graph modes can add false positives. More precise or budget-limited modes can miss edges or truncate slices.

The memory-safety inventory is intraprocedural and reads the analysed module's own code. A uintptr that leaves a function through a parameter and comes back in another, an allocation freed in a helper, and a mapping released on another goroutine are beyond what it sees, and its extents and guards are approximations of the source's control flow. Its findings are review candidates with a rule id and an evidence trail, not verdicts, and the corpus's negative controls in `testdata/corpus/mem-*` record the shapes each rule must stay silent on.

## Operator guidance

Run Golem in a clean working tree or disposable environment when analyzing untrusted code. Pin the Go version and build tags when reproducibility matters. Use `--offline` if the repository is not trusted or its module paths must not leave the machine.

Review diagnostics, package counts, build tags, test settings, and truncation reasons before consuming the output. Keep reports private unless metadata exposure is acceptable.
