# cdxgen-plugins-bin

Binary plugins that extend the capabilities of [cdxgen](https://github.com/cdxgen/cdxgen), the open-source BOM (Bill of Materials) generator. This repository builds, packages, and distributes native helper binaries that cdxgen invokes to perform deep analysis tasks that require language-specific tooling, operating system instrumentation, or cryptographic inspection.

> **Documentation**: the guides and tutorials in this README are expanded in the [documentation site](https://cdxgen.github.io/cdxgen-plugins-bin/), with a dedicated guide for each helper: golem, rusi, kosi, cdxrs, cdxui, trustinspector, romi, trivy-cdxgen, sourcekitten, dosai, and osquery, plus an architecture overview, a build reference, and twelve hands-on lessons. The site source lives in [docs/](./docs/).

## Purpose

cdxgen generates BOMs in CycloneDX format by analyzing project source code, container images, and host environments. However, certain analysis domains require specialized native binaries that go beyond what a pure Node.js application can provide:

- **Container and OS package inventory** requires native access to package managers (APK, DPKG, RPM) and filesystem structures
- **Operating system instrumentation** needs live process, file, and network data from the host
- **Language-specific semantic analysis** requires compilers and type systems (Go SSA, Rust HIR/MIR, Swift SourceKit)
- **Cryptographic evidence collection** depends on native TLS stacks and certificate inspection
- **Code-signing and trust anchor inspection** requires platform-native APIs (macOS codesign, Windows Authenticode)

This repository bundles those native binaries into installable npm packages so that cdxgen can invoke them transparently when the appropriate analysis mode is triggered.

## Bundled Helpers

### trivy-cdxgen

A custom wrapper around [Trivy](https://github.com/aquasecurity/trivy) optimized for cdxgen's SBOM generation workflow. Trivy is originally an open-source vulnerability scanner, but this wrapper is specifically tailored for OS package inventory rather than vulnerability scanning.

**What it does:**

- Generates CycloneDX SBOMs from container images or unpacked root filesystems
- Collects OS package information (APK, DPKG, RPM) with enrichment metadata
- Forces offline mode to avoid network access during SBOM generation
- Limits language package collection to Go modules and Go binaries
- Suppresses noisy output unless debug mode is enabled

**Customizations over stock Trivy:**

- Exposes only the `image`, `rootfs`, and `version` commands
- Defaults to CycloneDX SBOM output format
- Forces offline, no-update, no-progress operation
- Enriches OS package components with capability/provide metadata, installed command names, installed command paths, installed file counts, installed file paths, package trust-state metadata (architecture, origin, source, status, vendor), native CycloneDX supplier population from maintainer metadata, and OS lifecycle metadata (OS family, OS name, end-of-life date, extended support status)

**Environment variable controls:**

- `TRIVY_CDXGEN_INCLUDE_OS_CAPABILITIES` (default: true) - emits Capability properties for supported APK, DPKG, and RPM rootfs scans
- `TRIVY_CDXGEN_INCLUDE_OS_COMMANDS` (default: true) - emits InstalledCommand and InstalledCommandPath properties for OS packages
- `TRIVY_CDXGEN_INCLUDE_OS_FILES` (default: true) - emits one InstalledFile property per file installed by each OS package, and one GhostInstalledFile property per `%ghost` path of an rpm package

**Supported platforms:** linux-amd64, linux-arm64, linuxmusl-amd64, linuxmusl-arm64, linux-riscv64, linux-arm, windows-arm64, darwin-arm64, darwin-amd64, ppc64

### osquery

A wrapper around [osquery](https://github.com/osquery/osquery), the SQL-powered operating system instrumentation platform. osquery exposes the operating system as a high-performance relational database, allowing cdxgen to query live host data for OBOM (Operating System Bill of Materials) collection.

**What it does:**

- Collects live host process information (running processes, process metadata)
- Enumerates installed software packages from the host OS
- Queries file system state and configuration
- Provides network connection and socket information
- Enables real-time OS-level evidence collection for compliance and security auditing

**Supported platforms:** linux-amd64, linux-arm64, darwin-arm64, windows-amd64, windows-arm64

### sourcekitten

A Swift source analysis tool built from [SourceKitten](https://github.com/jpsim/SourceKitten), which is a command-line tool and framework for interacting with Apple's SourceKit service. SourceKit provides Swift language semantics (parsing, indexing, syntax highlighting) via a JSON API.

**What it does:**

- Provides Swift source code parsing and semantic analysis
- Enables cdxgen to discover Swift package dependencies through SourceKit
- Extracts module and framework information from Swift projects
- Ships for macOS only: Linux Swift has no stable ABI, so a prebuilt Linux binary cannot load the SourceKit of another toolchain ([docs/SOURCEKITTEN.md](docs/SOURCEKITTEN.md))

**Supported platforms:** darwin-arm64, darwin-amd64

### dosai

The [Dotnet Source and Assembly Inspector](https://github.com/owasp-dep-scan/dosai) (Dosai) is a tool to list details about the namespaces and methods from sources and assemblies. It provides .NET-specific semantic analysis similar to what SourceKitten does for Swift.

**What it does:**

- Inspects .NET assemblies and source code for namespace and method discovery
- Enables cdxgen to enumerate .NET project dependencies through reflection and source analysis
- Supports both compiled assemblies (.dll, .exe) and source-level analysis

**Supported platforms:** linux-amd64, linux-arm, linux-arm64, linuxmusl-amd64, linuxmusl-arm64, darwin-amd64, darwin-arm64, windows-amd64, windows-arm64

The packaged dosai 5.1.0 binaries are framework-dependent and need the .NET 11 runtime on the host ([docs/DOSAI.md](docs/DOSAI.md)).

### trustinspector-cdxgen

A custom cdxgen-maintained helper that performs trust-oriented OS and root filesystem inspection. It emits stable, merge-friendly JSON rather than full CycloneDX documents, designed for integration with cdxgen's SBOM enrichment pipeline.

**What it does:**

- **rootfs mode**: Inspects trust anchors inside an unpacked root filesystem, including trusted keyring material, certificate stores, and OpenPGP keyrings
- **paths mode**: Inspects code-signing and notarization state for selected application or binary paths
- **host mode**: Inspects host trust posture such as Gatekeeper (macOS) or WDAC active policies (Windows)

Every certificate entry becomes one material, including entries `crypto/x509` refuses: a certificate Go rejects still lands in the report as `lenient` (structurally read, with fixed `parseIssues` codes naming why Go refused it) or `unreadable` rather than vanishing. Post-quantum and stateful signatures are both named and verified: SLH-DSA and HashSLH-DSA through CIRCL, HSS/LMS and XMSS/XMSS^MT through verify-only implementations, and SM2withSM3 through gmsm, so a post-quantum root verifies and its leaves link to it instead of reading as a broken chain. PKCS#12 stores open with `changeit`, the empty password, and any passwords listed in `CDXGEN_KEYSTORE_PASSWORDS`; key bags are paired with their certificates by `localKeyId` without any key material leaving the store. Algorithm names come from a table vendored byte-identically from cdxgen, so both sides call the same key `ML-DSA-65`.

**JSON output structure:**

The tool returns a single JSON object with an envelope (`schema`, `tool`, `toolVersion`, `features`) and five payload keys:

- `materials` - trust material (certificates, keyrings, keystores, public keys) with SHA1, SHA256, algorithm, key strength, fingerprint, and trust domain metadata
- `inspections` - code-signing/notarization state for specific binary paths, with properties like `cdx:darwin:codesign:*`, `cdx:darwin:notarization:*`, `cdx:windows:authenticode:*`
- `hostFindings` - host trust posture findings with properties like `cdx:windows:wdac:activePolicyCount`, `cdx:darwin:gatekeeper:*`
- `options` - the scan options (`embedded`, `extraDirs`)
- `warnings` - bound hits, skipped issuer linking, unreadable stores and certificate entries

**Supported platforms:** linux-amd64, linux-arm64, linuxmusl-amd64, linuxmusl-arm64, darwin-arm64, darwin-amd64, windows-amd64, windows-arm64

### golem

Go Library Evidence Mapper (Golem) is a static analyzer for Go source trees. It loads a module or workspace with the Go toolchain, resolves types, builds SSA when needed, and writes a compact JSON report about code structure, dependencies, call relationships, cryptographic use, and selected data flows.

**What it does:**

- **Source evidence**: Records imports, declarations, type-resolved library usages, build directives, native sidecar files, service and endpoint clues, security-sensitive API signals
- **Call graphs**: Builds call graphs using Go SSA with support for static, CHA (Class Hierarchy Analysis), RTA (Rapid Type Analysis), and VTA (Variable Type Analysis) modes
- **Data-flow analysis**: SSA-based taint slicer that tracks source-to-sink flows for security analysis (CLI input to process execution, request input to response, environment data to logs, secret material to crypto APIs)
- **Cryptographic evidence**: Classifies crypto API use, identifies weak primitives (MD5, SHA-1, DES), detects TLS misconfigurations (InsecureSkipVerify), and discovers key material indicators

**Call graph modes:**

| Mode   | Implementation   | Practical behavior                                                                            |
| ------ | ---------------- | --------------------------------------------------------------------------------------------- |
| none   | No graph         | Fastest mode. Reports source evidence only.                                                   |
| static | static.CallGraph | Fast and deterministic. Direct calls are reliable, dynamic dispatch is limited.               |
| cha    | cha.CallGraph    | More conservative for interface dispatch. Usually more edges.                                 |
| rta    | rta.Analyze      | Starts from discovered init and main roots. Useful for executable reachability.               |
| vta    | vta.CallGraph    | Uses variable type analysis over functions reachable in the static graph. Often more precise. |

**Data-flow modes:**

- `security` - tracks security-relevant flows (input to execution, input to logging, etc.)
- `crypto` - tracks cryptographic data flows
- `all` - includes all taint flows, including third-party module cache paths

**Supported platforms:** linux-amd64, linux-arm64, linuxmusl-amd64, linuxmusl-arm64, darwin-arm64, darwin-amd64, windows-amd64, windows-arm64

### rusi

Rust Source Inspector (Rusi) is a Rust code analysis engine for evidence collection. It is designed to help downstream tooling and reviewers answer questions about what packages, files, symbols, and imports exist in a Rust repository, which APIs look security-sensitive, and what cryptographic libraries appear relevant for CBOM-style review.

**What it does:**

- **Stable backend**: Discovers Rust files from the workspace/package layout, parses source with syn, records imports, declarations, library/API usage clues, and security signals, constructs a deterministic source-level call graph, and performs lightweight interprocedural data-flow analysis
- **Compiler backend**: Uses an embedded nightly rustc wrapper and MIR/HIR-derived evidence for type-resolved call evidence, dispatch metadata for traits and dyn dispatch, native interop evidence, richer crypto evidence, and MIR-informed data-flow evidence
- **Cryptographic evidence**: Recognizes common crypto families (sha2, sha1, md5, blake3, aes-gcm, chacha20poly1305, hmac, pbkdf2, argon2, rsa, ed25519-dalek, rustls, jsonwebtoken)
- **Data-flow analysis**: Tracks source-to-sink flows for environment, CLI, file, and HTTP sources; process execution, filesystem write/delete, network request/connect, SQL, and HTML-response sinks

**Custom pattern support:**

Rusi can merge custom JSON modeling with the built-in stable data-flow pack through `--patterns` flag, allowing users to define custom sources, sinks, and passthroughs:

```json
{
  "sources": [
    { "pattern": "mycrate::config::read_key", "category": "custom-source" }
  ],
  "sinks": [
    {
      "pattern": "mycrate::shell::run",
      "category": "custom-command",
      "relevant_arguments": [0]
    }
  ]
}
```

**Supported platforms:** linux-amd64, linux-arm64, linuxmusl-amd64, linuxmusl-arm64, darwin-arm64, windows-amd64

### kosi

Kotlin Source Inspector (kosi) is a Kotlin/JVM code analysis engine for evidence collection, the Kotlin sibling of golem (Go) and rusi (Rust). It answers, for a Kotlin project, which sources/modules/source sets exist (Gradle, Maven, Android variants, Kotlin Multiplatform, all parsed as text and never executed), which imports, declarations and library calls occur, which functions call which, which untrusted data reaches dangerous calls, which endpoints the application exposes, and what crypto it uses. Two tiers, syntax and resolved, emit one report shape, and the reports carry no schema version field; `tool.version` names the build that wrote the report.

**What it does:**

- **Syntax backend**: PSI-only parsing via kotlin-compiler-embeddable with no classpath and no build execution; emits deterministic, sorted, byte-identical `modules`, `packages`, `files`, `imports`, `declarations`, `usages`, `diagnostics` and `stats`
- **Resolved backend**: Kotlin and Java PSI with type resolution against a classpath, adding the call graph and reachability (`cha`/`sealed`/`rta`/`vta`), field-sensitive interprocedural taint with coroutine and `Flow` propagation, optional taint through dependency bytecode (`--deps`), inbound endpoints for twenty frameworks plus Android manifest components, outbound services/URLs with config-resolved values, and a crypto/CBOM
- **Honest gaps**: source coverage, unsubstantiated endpoints, depth caps, budget trips and stack overflows are each a named diagnostic with a count, never a silent zero
- **Version policy**: the analysable language-version band is read from the bundled compiler at runtime; projects declaring older versions are clamped with a `kotlin-language-version` diagnostic rather than refused
- **Native image**: a GraalVM-built single binary (see `thirdparty/kosi/docs/BUILD.md`)

On platforms without a kosi binary (ppc64le, 32-bit arm) cdxgen falls back to its own JS-side structural Kotlin analysis and, with a JDK 21+ present, to the `kosi-portable.jar`; the gaps are named in `scripts/plugin-platform-support.sh`, never silent.

`kosi-portable.jar` is architecture-independent and is not shipped inside the per-platform npm packages. Each release publishes it as a GitHub release asset alongside the natives and as `ghcr.io/cdxgen/cdxgen-plugins-bin:kosi-portable`; run it with `java -jar kosi-portable.jar` (JDK 21+), or pull it with:

```shell
oras pull ghcr.io/cdxgen/cdxgen-plugins-bin:kosi-portable
```

**Supported platforms:** linux-amd64, linux-arm64, linuxmusl-amd64, linuxmusl-arm64, darwin-arm64 (windows-amd64, windows-arm64 and darwin-amd64 are not yet built)

### cdxui

A Rust-based terminal user interface (TUI) for exploring CycloneDX Bill of Materials (BOM) files interactively. cdxui provides a fast, keyboard-driven environment to navigate complex BOM data, and can even spawn cdxgen to perform live generation while observing its internal reasoning traces.

**What it does:**

- Loads pre-generated CycloneDX JSON BOM files (versions 1.4 through 2.0) for interactive exploration
- Provides tabbed views for Summary, Components, Cryptographic assets, Services, Formulation workflows, and Dependency Trees
- Supports live BOM generation by invoking cdxgen with real-time log streaming, thought panel visualization, and activity tracing
- Allows full-text search, column sorting, and type filtering across all BOM components
- Renders detailed properties, evidence, external references, and hashes

**Supported platforms:** linux-amd64, linux-arm64, linuxmusl-amd64, linuxmusl-arm64, darwin-arm64, darwin-amd64, windows-amd64, windows-arm64

### cdxrs

Rust-native CycloneDX BOM tooling. cdxgen routes its `validate` and `fetch`
stages through cdxrs when the binary is present, and falls back to its own
JavaScript implementation when it is not.

The fallback is what makes cdxrs safe to treat as optional, and it is also the
reason a missing binary is dangerous: cdxgen keeps producing correct output, so
nothing reports that the accelerator never ran. cdxgen's
`contrib/rs-disable-golden-test.js` asserts that `CDXGEN_RS_DISABLE=all`
produces byte-identical output, which is the guarantee that lets the fallback
be silent.

**What it does:**

- Validates a BOM against the vendored CycloneDX 1.6 and 1.7 schemas, plus
  semantic rules the schema cannot express (purl well-formedness, SPDX
  expressions, metadata completeness)
- Covers the CycloneDX 1.7 additions cdxgen emits: root-level `citations`,
  `algorithmFamily`/`ellipticCurve`, and `metadata.distributionConstraints.tlp`
- Performs batched registry metadata fetches with per-host concurrency limits,
  a TTL- and size-bounded on-disk cache, and credential redaction
- Round-trips BOMs byte-identically: the I/O path uses untyped JSON values, so
  unknown fields survive and key order is deterministic

cdxgen pins cdxrs by **major** version. A mismatch is not an error: the bridge
logs once and uses the JavaScript path, so release this package before cdxgen
when that major changes.

See [thirdparty/cdxrs/README.md](thirdparty/cdxrs/README.md) for the command
surface, the protocol and exit codes.

**Supported platforms:** linux-amd64, linux-arm64, linux-arm, linux-riscv64, linuxmusl-amd64, linuxmusl-arm64, darwin-amd64, darwin-arm64, windows-amd64, windows-arm64

### romi

The ROM inspector lists what is inside a firmware image. It opens UEFI volumes, coreboot, Intel and AMD platform images, update capsules, bootloaders, Linux kernels, disk images and the filesystems of embedded Linux, through every layer of compression.

**What it does:**

- Names UEFI modules, bootloaders and kernels, with a version when the image states one, a confidence, and the evidence
- Decodes SBOMs that vendors embed in firmware (uSWID and CoSWID, SPDX, CycloneDX)
- Reports Secure Boot databases, certificates and Authenticode digests
- Names everything that it could not read, so a partial result never looks complete
- Extracts modules, filesystems and SBOMs with `romi extract`, for example for a scan of the filesystem with cdxgen

See [docs/ROMI.md](docs/ROMI.md) for a guide and [thirdparty/romi/THREAT_MODEL.md](thirdparty/romi/THREAT_MODEL.md) for its treatment of hostile images.

**Supported platforms:** linux-amd64, linux-arm64, linux-arm, linux-riscv64, linuxmusl-amd64, linuxmusl-arm64, darwin-amd64, darwin-arm64, windows-amd64, windows-arm64

## The shared memory-safety contract

Go, Rust and Kotlin are memory-safe languages, and each one has a small, enumerable set of places where code opts out of that safety. The three source analyzers report whether that opt-out code follows the rules, and they do it in one voice: golem with `--memory-safety`, rusi through its `memory-safety` subcommand, and kosi on the resolved tier, all writing findings in one JSON shape with one rule registry, one golden SARIF layout, and fingerprints that survive unrelated edits. `scripts/memsafe/` owns the shared half of that contract: the JSON Schemas, the rule registry (`GOLEM-MS-*`, `RUSI-MS-*`, `KOSI-MS-*`), the golden files, the fixture marker grammar, the scorer, and the advisory corpus that checks the rules against real published fixes.

```
                 scripts/memsafe/  (the shared contract)
        ┌──────────────────────────────────────────────────────┐
        │  finding.schema.json   rules.json   golden-sarif.json │
        │  scan-markers.js       score.js      advisory-corpus.js│
        └───────────┬──────────────────┬──────────────────┬─────┘
                    │                  │                  │
             GOLEM-MS-*         RUSI-MS-*          KOSI-MS-*
             unsafe, cgo,       unsafe, Send/Sync, native, FFM,
             reflect, mmap      trait calls, panic  JNA, cinterop
                    │                  │                  │
                 golem --memory-safety  rusi memory-safety  kosi resolved
                    └──────────────────┼──────────────────┘
                                       ▼
                    one finding shape, one SARIF layout, one scorer,
                    fixture markers + advisory corpus as ground truth
```

A finding carries the rule id, one CWE, severity and confidence, the site, an evidence flow, and a fingerprint computed without line numbers so a run can be baselined against another. The measurement discipline matters as much as the rules: every rule has negative controls (look-alikes that must stay silent), a false positive on one fails the run outright, and the advisory arm regenerates vulnerable and fixed checkouts of real advisories so the rules are scored against code that actually shipped a defect. The [golem](docs/GOLEM.md), [rusi](docs/RUSI.md) and [kosi](docs/KOSI.md) pages describe each analyzer's rules, [Lesson 11](docs/LESSON11.md) walks the discipline end to end, and `scripts/memsafe/README.md` is the contract reference.

## Installation

The package is consumed indirectly by cdxgen. Install cdxgen, which installs this plugin as an optional dependency:

```bash
npm install -g @cdxgen/cdxgen
```

cdxgen automatically uses the plugins from the global node_modules path to enrich the SBOM output for certain project types such as Docker containers, Swift projects, Go projects, Rust projects, and host-level scans.

## Plugin Manifest and Provenance Bundle

Each packaged `plugins/` directory includes:

- `sbom-postbuild.cdx.json` - a post-build CycloneDX inventory of the bundled helpers
- `plugins-manifest.json` - a lightweight provenance bundle containing the generated-at timestamp, package identity, and per-plugin component metadata (purl, version, hash, binary path, and merged SBOM reference)

Every helper except osquery also ships its own `sbom-<helper>-postbuild.cdx.json` next to its binary, which the manifest's `sbomFile` names and the post-build inventory merges. The Go helpers' SBOMs keep only the modules their binaries' build info lists, plus the Go standard library they were built with. dosai's is read from the `deps.json` inside its .NET single-file binary. The Rust and Kotlin ones leave out development and test dependencies, and no helper's SBOM includes its test fixtures. osquery has none: its release publishes no SBOM, and which of its bundled libraries a platform's build contains depends on osquery's CMake options.

cdxgen reads `plugins-manifest.json` automatically when present so the generated BOM can record more precise helper-tool identity/version data under `metadata.tools`.

The manifest is **data only**. cdxgen does not execute commands, scripts, or paths from it; the file is parsed as JSON and used only to tighten helper provenance in `metadata.tools`.

## Distribution Channels

Helper binaries are available through multiple channels for automation-friendly retrieval:

### npm packages

Platform-specific npm packages are published to npm under the `@cdxgen/cdxgen-plugins-bin` scope. Each platform package (linux-amd64, darwin-arm64, etc.) contains the platform-appropriate helper binaries.

### GitHub Releases

Raw helper binaries are uploaded alongside their SHA-256 sidecars. For example: `golem-linuxmusl-amd64` and `golem-linuxmusl-amd64.sha256`.

### GHCR / ORAS

Individual helper binaries are published to GitHub Container Registry using ORAS. Each binary has its own tag corresponding to the binary filename. For example:

- `ghcr.io/cdxgen/cdxgen-plugins-bin:golem-linuxmusl-amd64`
- `ghcr.io/cdxgen/cdxgen-plugins-bin:trustinspector-cdxgen-linuxmusl-arm64`

ORAS tags include the binary, its SHA-256 checksum sidecar, and optionally a CycloneDX SBOM of the binary itself.

## Build Process

The build process is orchestrated through GitHub Actions workflows and local build scripts:

1. **Third-party builds**: Each third-party tool has its own build script that compiles the binary for the target platform
2. **Artifact staging**: Binaries are copied into the `plugins/` directory with platform-specific naming
3. **Compression**: UPX compresses osquery and the Rust and Kotlin helpers in the Linux packages
4. **Checksum generation**: SHA-256 checksums are generated for all binaries
5. **Metadata generation**: A Node.js script generates `sbom-postbuild.cdx.json` and `plugins-manifest.json`
6. **Size validation**: Package size limits are enforced to stay within npm constraints
7. **Release**: npm packages are published with provenance, and ORAS tags are created for individual binaries

### UPX Compression

The Linux packages compress osquery and the Rust and Kotlin helpers using UPX (Ultimate Packer for eXecutables) with LZMA compression to reduce package size.

The Go programs (golem, trivy and trustinspector) are not compressed on any platform. UPX hides the module list and the function table that Go embeds in a program, and vulnerability scanners need both to tell whether a Go advisory applies. You can read the module list yourself:

```bash
go version -m plugins/golem/golem-linux-amd64
```

The build fails if a Go program in any package has no readable build info.

## Security Considerations

### Untrusted Input Handling

All helper binaries treat the analyzed repository as untrusted input. Golem and Rusi do not execute `go:generate` or `cargo:generate` commands. They record these directives as evidence only. romi never runs anything from an image, and applies limits to its size, depth, expansion and run time.

Golem loads Go packages with cgo disabled unless `CGO_ENABLED` is set in the environment, because compiling a cgo preamble runs the host C compiler with flags the analysed packages choose; the fixes are go1.26.11 and go1.27.4, and `CGO_CFLAGS_ALLOW`-style variables widen the checks again for every package in a build. cgo evidence (variables, flag names, risk categories) is still collected, by reading the source rather than compiling it.

### Secret Handling

Golem and Rusi do not copy raw secret-bearing content into reports. This includes environment values, command output, embedded file contents, private keys, tokens, passwords, and literal string values that appear to contain cryptographic material. They may report names, categories, counts, symbols, file paths, source ranges, and material types.

### Network Access

Golem avoids network access initiated by its own logic. Package loading uses the local Go toolchain and module environment, so module downloads can still occur depending on the user's Go configuration. Run with a controlled module cache and proxy configuration when analyzing untrusted or sensitive projects.

### Report Sensitivity

Even when raw secrets are omitted, reports can contain sensitive metadata including absolute source paths, package and module paths, private repository names, internal service names, endpoint paths, function names, dependency names, and source line numbers. Treat reports as internal analysis output unless they have been reviewed and redacted for the intended audience.

### Static Analysis Limitations

Golem and Rusi output is evidence for prioritization. A finding is not proof of exploitability, and the absence of a finding is not proof of safety. Static analysis can miss behavior that depends on runtime configuration, reflection, plugins, dynamic loading, generated code not present in the loaded files, platform-specific files excluded by the selected build tags, or packages that fail to load.

## Use Cases

### Software Supply Chain Security

Security analysts use these plugins to build comprehensive SBOMs that capture not just dependency information but also the structural evidence needed for supply chain risk assessment. The combination of container OS packages (trivy), host-level process and package data (osquery), and language-specific source analysis (golem, rusi) provides a multi-layered view of software composition.

### Cryptographic Compliance Auditing

CBOM (Cryptographic Bill of Materials) generation is a primary use case for golem and rusi. Both tools classify cryptographic libraries, identify weak primitives, detect TLS misconfigurations, and discover key material indicators. This enables organizations to audit their cryptographic posture without manual code review.

### Regulatory Compliance (NIST SSDF, EU Cyber Resilience Act)

The trustinspector plugin enables compliance teams to verify code-signing policies, certificate authority trust anchors, and host-level security posture. This is particularly relevant for organizations subject to NIST SP 800-218 (SSDF) or the EU Cyber Resilience Act, which require evidence of secure development practices.

### Host-Level Inventory for Compliance

osquery enables real-time OS-level inventory that goes beyond package managers. For organizations that need to verify that running systems match their declared software inventory, or that need to detect unauthorized processes and configurations, osquery provides the live data needed.

### Container Security Baseline

The trivy-cdxgen wrapper provides a fast, offline-capable way to generate container OS package inventories without triggering vulnerability scans. This is useful for organizations that need to track OS package composition for compliance purposes without the overhead of full vulnerability scanning.

## License

MIT
