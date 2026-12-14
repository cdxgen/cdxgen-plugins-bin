# kosi: Kotlin source inspector

kosi analyses a Kotlin/Java project and emits one deterministic JSON report: module and source inventory, a call graph with reachability, taint slices, inbound endpoints and outbound services, and crypto evidence. It is the Kotlin sibling of [golem](GOLEM.md) (Go) and [rusi](RUSI.md) (Rust), and it is what cdxgen calls to put Kotlin evidence into a BOM.

The deep operator's guide lives with the tool: [thirdparty/kosi/docs/KOSI.md](../thirdparty/kosi/docs/KOSI.md). The README tours the capabilities, the JSON attribute reference pins the report contract, and the build doc records the native-image gate policy.

## Two tiers, one report

Everything kosi reports is produced at one of two tiers, and the tier decides what is knowable:

- **syntax** (the default) parses sources with the embedded Kotlin compiler's PSI. No classpath and no build execution; build files are read as text and never run. It yields modules, packages, files, imports, declarations and name-level usages, and reports rather than hides what it cannot resolve.
- **resolved** runs the Kotlin Analysis API in standalone mode against a real classpath. The call graph, reachability, taint, endpoints, services and crypto evidence come from this tier, and their quality is bounded by the classpath it is given.

Both tiers emit the same report shape, so a consumer can upgrade a run from syntax to resolved without changing how it reads the report. The reports carry no schema version field: a version string only gives a consumer something to refuse a report on, and `tool.version` names the build that wrote it.

## Running it

```bash
kosi analyze --dir /path/to/project --out report.json
kosi analyze --dir . --backend resolved --roots exported --callgraph auto
kosi analyze --dir . --backend resolved --dataflow all --endpoint-sources
kosi --version
```

Classpaths come from Gradle or Maven discovery, or from an explicit pin:

```bash
kosi analyze --dir . --backend resolved --classpath-file classpath.txt
```

## Forwarded headers

kosi recognises the two halves of the forwarded-header problem that source
analysis can see, in the `security-pack-v0` sources and the
`trusted-proxy-config` security-signal code. The `proxy-derived` source
category marks the accessors that return values middleware rewrites from the
`Forwarded` and `X-Forwarded-*` headers: the servlet
`getRemoteAddr`/`getRemoteHost`/`getServerName`/`getServerPort`/`getScheme`/
`isSecure`/`getRequestURL` (Tomcat `RemoteIpValve`, Spring
`ForwardedHeaderFilter`; `getRequestURL` was `untrusted-input` before and is
now reported once, as `proxy-derived`), Spring's `ServletUriComponentsBuilder.fromCurrent*`,
and Vert.x `HttpServerRequest.remoteAddress`/`authority`/`host`. Ktor's
`RequestConnectionPoint` accessors are deliberately absent: `origin` and
`local` share one type FQN, so callee matching cannot separate the
plugin-adjusted view from the socket view without tagging both. The
`trusted-proxy-config` signal marks the switches: Spring's filter (unless
`setRemoveOnly(true)`), Tomcat's valve, Jetty's `ForwardedRequestCustomizer`,
Ktor's `ForwardedHeaders`/`XForwardedHeaders` plugins (an `install` call whose
resolved config type is the plugin's), and
`server.forward-headers-strategy` (`native` or `framework`, not `none`) in
the application config (test resources and build output are skipped). A
literal read such as `getHeader("X-Forwarded-For")` stays `untrusted-input`:
the pack matches callee names and has no argument-literal channel. Neither category means a deployment is vulnerable:
the values are spoofable only behind a proxy that passes the headers through,
which no source scan can see.

## Memory-safety findings and Java bodies

The JVM hands addresses and lengths to code that trusts them in a small, enumerable set of places: Java `native` and Kotlin `external` methods, `sun.misc.Unsafe`, the FFM restricted methods, JNA's `Pointer`, Kotlin/Native's `kotlinx.cinterop` markers, and a direct ByteBuffer's reflected address. The ten `KOSI-MS-*` rules read the lowered KIR's facts at those boundaries and stay silent where a fact is unknown; findings land in `memorySafetyFindings` in the shape golem and rusi also emit, `--sarif-out` renders them beside the taint slices, and boundary sites no rule flagged stay visible as `unsafe-interop` security signals. The rules, the shared schemas and the scorer live in `scripts/memsafe/` at the top of this repository, and [Lesson 11](LESSON11.md) walks the measurement.

The same KIR lowers Java bodies as well as Kotlin ones, which is what lets the rules run over real JVM code: method, constructor and initializer bodies, local, anonymous and nested classes, lambdas that capture locals, `try`/`catch`/`finally` (including the finally on return, break and throw paths), `switch` statements and expressions in both arrow and colon form with fallthrough, labelled `break` and `continue`, the conditional operator, compound assignment, static imports, enum constants and record components. A construct no lowerer handles calls `fail()` and is counted in `stats.loweringFailures{}`, method references being the main one; nothing is silently skipped. The negative-control corpus for this arm runs the openjdk/jdk `test/jdk/java/foreign` suite at a pinned tag, and its vacuity gate checks, per language, that most of the parsed callables actually lowered (`stats.functionsLoweredJava` against `stats.javaFunctionsAttempted`), so a tree whose bodies never lowered fails the row instead of reporting a clean zero.

## Exit codes and output

Exit codes follow the suite convention: `0` success, `1` expectations failed (the bench and golden gates), `2` usage error, `3` runtime error. Unknown flags are usage errors, never silently dropped options. `--out <file>` (alias `--output`) writes the report to a file; `--pretty` indents it.

## Memory and stack

The analysis holds the whole project's PSI, KIR and summaries in memory. A repository of a few thousand source files wants **16 GB of heap or more** (`-Xmx16g`); below that the JVM tends to die at whichever class it needed next, so a `NoClassDefFoundError` naming a kosi class is usually starvation rather than a corrupt build, and kosi recognises that shape and says so. Deeply nested sources are a _stack_ question: the analysis runs on a 512 MB stack and bounds every PSI walk per file (`psi-depth-cap`, `stack-overflow-skipped`), so an overflow that still reaches the CLI names the file that caused it.

## Platforms

kosi ships as a GraalVM native image for linux-amd64, linux-arm64, linuxmusl-amd64 and darwin-arm64. Where a native image cannot exist, which covers 32-bit arm and the architectures no longer packaged here, consumers get cdxgen's own JS-side structural Kotlin analysis and, with a JDK 21+ present, the `kosi-portable.jar` fallback. Windows is a declared exemption until a Windows runner job wires the MSVC-toolchain build; the jar fallback covers Windows consumers in the meantime.
