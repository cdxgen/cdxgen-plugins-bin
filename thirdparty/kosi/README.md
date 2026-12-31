# Kosi (Kotlin Source Inspector)

kosi is a Kotlin/JVM code analysis engine for evidence collection — the Kotlin
sibling of `golem` (Go) and `rusi` (Rust). It answers, for a Kotlin project:

- which Kotlin/Java sources, modules and source sets exist (Gradle, Maven,
  Android variants, Kotlin Multiplatform), and their declared/effective
  language versions
- which imports, declarations and library calls occur (canonical, sorted,
  byte-identical output)
- which functions call which, and what is reachable from `main`, the exported
  API, or framework-registered handlers
- which untrusted data reaches dangerous calls — field-sensitive
  intraprocedural and interprocedural taint with
  sources/sinks/passthroughs/sanitizers/effects as data, including coroutine
  and `Flow` propagation, and optionally through dependency bytecode
- inbound endpoints per framework and outbound `services[]`/`urls[]` with
  config-resolved values
- a crypto/CBOM: transform strings parsed for mode/padding/key size/curve, TLS
  and JWT misconfigurations, Android keystore, secret material by name, and
  crypto-flow slices
- which packages/purls the evidence attaches to

Two analysis tiers share one report contract:

- **syntax** (`--backend syntax`) — PSI-only parsing via
  `kotlin-compiler-embeddable`, with **no classpath and no build execution**.
- **resolved** (`--backend resolved`) — Kotlin *and* Java PSI with type
  resolution against a classpath, carrying the call graph, taint, endpoints and
  crypto evidence.

## Quick start

```bash
# from this directory
./gradlew installDist --no-daemon
./modules/kosi-cli/build/install/kosi-cli/bin/kosi-cli analyze --dir /path/to/project --out report.json
```

Useful variants:

```bash
kosi analyze --dir . --pretty                       # indented output
kosi analyze --dir . --backend syntax               # explicit (default) tier
kosi analyze --dir . --backend resolved --roots exported --callgraph auto   # call graph + reachability
kosi analyze --dir . --backend resolved --deps --dataflow security-deps     # taint through dependency bytecode
kosi analyze --dir . --backend resolved --format graphml --out graph.graphml # GraphML (or gexf) of the call graph
kosi analyze --dir . --backend resolved --reachable-symbols witnesses.json  # shortest witness paths (JSON)
kosi kir dump --dir .                               # KIR dump (resolved tier), round-trip + CFG validated
kosi bench --tier fixtures                          # corpus ratchet, both modes
kosi golden                                         # digest goldens, trace invariants
kosi version                                        # versions, compiler band, capabilities
```

On a large repository the recipe that answers the most is:

```bash
kosi analyze --dir . --backend resolved --dataflow reachable \
    --callgraph auto --roots exported --endpoint-sources \
    --classpath-file classpath.txt
```

### Memory

The analysis holds the whole project's PSI, KIR and summaries in memory. A
repository of a few thousand source files wants **16 GB of heap or more**
(`-Xmx16g`); below that the JVM tends to die at whichever class it needed
next, so a `NoClassDefFoundError` naming a kosi class is usually starvation
rather than a corrupt build. kosi recognises that shape and says so instead of
printing a bare stack trace. Deeply nested sources are a *stack* question, not
a heap one: the analysis runs on a 512 MB stack and bounds every PSI walk
per file (`psi-depth-cap`, `stack-overflow-skipped`), so an overflow that still
reaches the CLI is already outside those bounds and is reported with the file
that caused it.

### Call graph and reachability (resolved tier)

`--callgraph none|static|cha|sealed|rta|vta|auto` builds `callGraph` —
dispatch-resolved edges with call types (`static`, `receiver-typed`,
`interface-cha`, `sealed-exact`, `sealed-bounded`, `lambda-inlined`,
`library-callback`, `framework-registered`, `override`, `collapsed`), per-node reachability from
`--roots` (`main`, `exported` for libraries' public API, `handlers` for
type-resolved framework registrations, `tests`, `android`, `all`,
`symbol:<regex>`), and node/edge breakdowns by
local/stdlib/dependency/synthetic. Reachability is computed on the complete
graph; `--include-stdlib` and `--dependency-detail collapse|drop|full` then
shape the VIEW: a path a filter cuts survives as one `collapsed` edge
carrying the hop count and the packages traversed — it never silently
vanishes. The default, `collapse`, keeps every library function that project
code calls, with the purl of its jar. `auto` runs vta, falling back down the chain (rta, then sealed) on
a deterministic work budget recorded as `callgraph-timeout`. An unreached
function has `possibleCallers`, the reasons why something outside the graph may
still run it; an empty list means that kosi found
none, which is no proof.

### Taint analysis (resolved tier)

`--dataflow none|security|crypto|reachable|security-deps|all` (default
`security`) runs the field-sensitive taint engine over the lowered KIR and
publishes `dataFlow.slices[]` — each slice a connected trace from a source call
to a sink argument, with `severity`/`ruleId`/`flowKey` and an `accessPath`.
Sources, sinks, passthroughs, sanitizers and effects are DATA in the shipped
model pack (`modules/kosi-models/src/main/resources/models/`); user packs
extend or override entries. Taint is tracked on access paths, so sinking one
field of a partly-tainted object does not report its clean siblings — ACROSS
call boundaries as well as within them. Loop-carried flows converge to a
worklist fixpoint; a cap that is hit is the `fixpoint-cap` diagnostic over
`stats.functionsAnalysed`, never a silent truncation. `--dataflow reachable`
keeps only slices whose function is reachable from the declared roots and flags
them.

The engine is interprocedural. Function summaries (parameters to returns, to
other parameters, to the receiver, to sinks) are computed bottom-up over the
call graph's SCC condensation — each component converging by a worklist over
the summaries actually read, so recursion terminates without recomputing what
cannot have changed — and applied at call sites in a fixed order: the model
pack first, then the computed summaries of the dispatch targets (joined per
`--callgraph` mode, narrowed by receiver construction types under rta/vta),
then the `--unknown-call` default. Every slice records `origins[]` — which of
those moved its taint — so computed summaries are distinguishable from blanket
propagation.

Higher-order calls are covered: lambda values lower into their own bodies with
captures bound at the call site, and a function-valued parameter's invocation
is recorded on the value itself. Coroutines are first-class:
`launch`/`async`/`withContext`/`runBlocking`/`LaunchedEffect` and the flow
operators analyse their lambda bodies in the caller's context,
`flow { emit(x) }` carries `x` to whatever `collect` reads, `async{}.await()`
is a passthrough, and `Channel.send`/`receive` move taint through the
channel's element state. `stats.suspendCrossingSlices` reports how many slices
cross a suspend boundary.

With `--deps`, dependency classes from the resolved classpath are lowered to
the same KIR from bytecode, their summaries carry `origin=bytecode`, and
cross-dependency slices are published alongside the application's own.

### Kotlin the language (resolved tier)

Taint analysis is only as good as the desugaring under it, so the lowering
does the language's own work rather than treating syntax as shape:

- **Named and default arguments.** Arguments are evaluated in source order and
  PLACED in parameter order, from the resolver's own argument-to-parameter
  mapping — `run(second = b, third = raw, first = a)` puts `raw` on `third`. A
  parameter that took its default holds its position. This is not cosmetic:
  placing by source order both loses flows and fabricates them, depending on
  which way the positions happen to line up.
- **Data classes.** `copy` carries the body it desugars to — every field either
  takes the argument or keeps `this`'s value — so taint inside a data class
  survives a copy. `componentN` returns its property. `equals`, `hashCode` and
  `toString` call the same function of every property. Java records have the
  same members, with their constructor and accessors.
- **Destructuring**, in `for` loops and in lambda parameters alike
  (`{ (key, value) -> }`), binds its entries through `componentN`.
- **Anonymous objects** are allocations of a class named by its position, so a
  call on a literal dispatches to the member it actually runs.
- **Class delegation** (`by`) synthesises the forwarders the compiler would,
  carrying the `overrides` edge that makes a call on the interface resolve.
- **Extension lambdas** receive their receiver by one convention across every
  invocation channel: an expected type with a receiver means the body takes
  it, whether or not the body mentions `this`.
- **Scope functions** (`apply`/`run`/`with`/`let`/`also`) inline their bodies
  and keep a call edge as evidence.

Each of these was a silent miss before it was a feature, and each has a
fixture whose expectation fails if it regresses — including negatives, because
a mis-bound argument reports a flow that does not exist just as readily as it
hides one.

### Endpoints and services (resolved tier)

`apiEndpoints[]` covers Spring MVC, WebFlux and Actuator, springdoc, Spring
Messaging, Ktor, Micronaut, Quarkus/JAX-RS (sub-resource locators included),
http4k, Javalin, Ratpack, Vert.x, SparkJava, Servlet (`web.xml` and Spring
Boot registration beans), WebSocket/STOMP handshakes (SockJS included),
gRPC, GraphQL (Spring GraphQL and Netflix DGS, with the WebSocket path,
GraphiQL and the schema printer when config enables them), AWS Lambda,
Azure Functions and
Android manifest components (activities, services, receivers, providers,
including `namespace`-based packages and deep links). Each endpoint carries its
path template, HTTP methods, path/query parameters, media types, declared
authentication, the handler it resolves to, and the annotations that route to it.

Paths carry the deployment base path each framework reads from its own config
keys, per module, the way a default Spring Boot run resolves them. Routes that
exist with no handler in the source are published with `foundBy: implicit`:
Spring Data REST repository resources, Actuator endpoints (honouring exposure
include and exclude) and springdoc. A route serving every method carries
`anyMethod`. A path kosi knows is incomplete carries `pathUnresolved`, and a
non-HTTP entry point carries `transport`. With no jars on the classpath,
annotations resolve through their file's imports, and the run says so in an
`annotation-import-resolved` diagnostic.

An endpoint kosi could not read is never passed off as one it did: a manifest
component whose class is not among the analysed declarations stays published —
the manifest is real — but carries `substantiated=false` and is counted in an
`endpoint-unsubstantiated` diagnostic.

Under `--endpoint-sources`, endpoint handler parameters are seeded as taint
sources and endpoint-rooted slices carry the endpoint they enter through.

Outbound calls become `services[]` and `urls[]`, with values resolved from
`application.properties`/`.yaml` where they are provably determined and
published as `unresolved` with the key named where the configuration disagrees.

Exit codes: `0` success, `1` expectations failed (ratchet/golden/bench),
`2` usage error, `3` runtime error.

## What kosi reads

- `settings.gradle(.kts)`, `build.gradle(.kts)`, `gradle.properties` — member
  list (including members included through local helper functions), plugins,
  compiler settings, Android build types/flavors and `namespace`, KMP source
  sets. **Parsed as text, never executed.**
- `pom.xml` — Maven modules, coordinates, kotlin-maven-plugin settings.
- `.kt` and `.java` sources under discovered source roots. `stats.sourceCoverage`
  reports how many of the files present under the analysed root were actually
  discovered, and a large shortfall is a `source-coverage-gap` diagnostic rather
  than a silence.
- `AndroidManifest.xml`, `web.xml`, `application.properties`/`.yaml`.
- `corpus.toml` for the evaluation harness; annotations (`kosi:want`,
  `kosi:want-not`) in fixture sources; SHA-pinned upstream repos fetched into
  `.corpus-cache/` for the small/medium tiers.

### Syntax tier (default)

- Parses without classpath or JDK; unresolved things stay unresolved **and
  are reported** (`syntax-backend-no-resolution`, `parse-error`, ...).
- Emits `modules`, `packages`, `files`, `imports`, `declarations`, `usages`
  (by name, dotted receiver form), `diagnostics`, `stats`.
- Version policy: the analysable band comes from the bundled compiler's
  `LanguageVersion` constants at runtime — on Kotlin 2.4.0 that is 2.0–2.4 with
  `FIRST_NON_DEPRECATED` 2.2. Projects declaring older versions are clamped
  with a `kotlin-language-version` diagnostic; newer declarations get
  `kotlin-version`. Reports carry `runtime.kotlinVersion` and
  `runtime.languageVersionRange`.

### Memory-safety findings (resolved tier)

The native-boundary inventory reports the places where the JVM hands an
address or a length to code that trusts it: Java `native` and Kotlin
`external` methods, `sun.misc.Unsafe`, the FFM restricted methods, JNA's
`Pointer`, Kotlin/Native's `kotlinx.cinterop` markers, and a direct
ByteBuffer's reflected address. The ten `KOSI-MS-*` rules in
`scripts/memsafe/rules.json` read the lowered KIR's facts and stay silent
where a fact is unknown; findings land in `memorySafetyFindings` in the
shape the three analyzers share, `--sarif-out` renders them beside the
slices, and boundary sites no rule flagged stay visible as `unsafe-interop`
security signals. The corpus annotations take
`kosi:want finding rule=<id> [cwe=<n>] [confidence=<level>] [fn=<function>]`.

## What kosi does not do yet

Stated because a silent gap is worse than a named one, and each of these is a
tracked defect with a fixture or a measurement behind it:

- **Dispatch is file-scoped, not receiver-sensitive.** Constructing any
  implementation of an interface anywhere in a file narrows every unknown
  receiver of that interface, in that file, to it. That is a false-NEGATIVE
  machine in real code and it makes dispatch results sensitive to edits
  elsewhere in the file.
- **A function value's body is summarised once**, without its caller's
  argument types, so a lambda that dispatches on its own parameter joins every
  implementation of that parameter's type.
- **A DSL block's write reaches a sink the callee runs later, but not one the
  CALLER runs after the call** — the second needs the write to land on the
  caller's own register, which no channel does today.
- **A delegated member of an object literal** names a class that does not
  exist: the resolver reports the member as `<anonymous>` and gives no
  declaration to position it from.
- **`flowKey` is not stable across kosi versions.** It hashes lowering-internal
  site numbers, so a lowering change re-keys every finding while the findings
  themselves are unchanged. Do not use it to correlate two scans made with
  different kosi builds; correlate on source callee, sink callee and the
  functions in the trace.
- **`urls[]` and `securitySignals[]` are published but not consumed by
  cdxgen's evinse mode** — the outbound occurrence evidence and the
  native-interop seams are in the report and do not reach the BOM.
- **The memory-safety rules see one function's definition chains.** A
  length or offset is untrusted when a security-pack source call sits in the
  same function's chain; a value that travels through a caller's parameter
  before the boundary is invisible to JNI-002 and to the untrusted arms,
  which stay low-confidence until those sinks join the taint engine's pack.
- **The Kotlin/Native rules match `kotlinx.cinterop` names through the
  file's imports**, because the resolved tier analyses against the JVM
  platform. A name that reaches the call through a star import resolves,
  one through a type alias or no import does not.

## Development

```bash
./gradlew build # unit tests, all modules
./gradlew corpusQuick # fixture-tier ratchet, security + all modes
./gradlew corpusFull # fixtures + pinned real-repo tiers (network)
./gradlew golden # digest goldens for every fixture/slot
make native # GraalVM native image (see docs/BUILD.md)
make size # staged binary sizes
```

Before the first `corpusFull`, warm the repo classpaths
(`scripts/warm-corpus-classpath.sh --tier vuln-repo`, or per slug): the
vuln-repo tier's `min_findings` floors are measured against WARMED
classpaths, and an entry whose declared classpath file is missing fails its
bench rows rather than ratcheting a number measured against nothing.

The `jdk` tier is the jdk-foreign negative-control arm and is LOCAL-ONLY:
neither `corpusQuick` nor `corpusFull` names it, because the fetch needs the
network and the tree is real JDK test code. `scripts/fetch-jdk-foreign.sh`
fetches the openjdk/jdk `test/jdk/java/foreign` suite sparse and depth-1 at
a pinned GA tag into `.corpus-cache/jdk-foreign` (the only place the bench
looks), refusing cleanly when the pin cannot be resolved;
`scripts/jdk-foreign-assert.sh` (or `./gradlew jdkForeign`) then runs the arm.

The arm measures real code now. The memory-safety rules read lowered KIR
functions, and the KIR lowers BOTH languages' bodies: the pinned tree's 134
`.java` files lower like Kotlin sources and the rules read their calls. The
gate's vacuity check splits per language, each asked to lower most of its own
parsed callables (`NegativeControlGate.vacuityReason`; the Java figure is
`stats.functionsLoweredJava`, the callables that lowered with no counted
failure, against `stats.javaFunctionsAttempted`), so a tree whose
bodies never lowered, or whose Kotlin half covers for a Java half nobody
read, fails the row with the "negative-control gate" message instead of
reporting a clean zero. A tree of declarations without bodies (interfaces and
abstract classes) fails the same way, because a ceiling over declarations
asserts nothing about behavior.

Java lowering covers method, constructor and initializer bodies, local,
anonymous and nested classes, lambdas that capture locals, `try`/`catch`/
`finally` (including the finally on return, break and throw paths), `switch`
statements and expressions in both arrow and colon form with fallthrough and a
default in any position, labelled `break` and `continue`, `&&`, `||`, the
conditional operator, compound assignment, static imports, enum constants and
record components. Anything else calls `fail()` and is counted in
`stats.loweringFailures{}`; method references are the main such construct, and
annotations are not carried on Java functions. A catch block is reached from
any point in the `try` body that may throw, with no narrowing by exception
type, so every handler is treated as possibly running after every such point.

Two findings are deliberate. TestArrays.testTooBigForArray and
TestByteBuffer.testTooBigForByteBuffer call `reinterpret` with a size past
Integer.MAX_VALUE to assert that the call throws, and FFM-001 is right to
report them. The entry lists them under `known_findings` (rule, file, function
and a required reason, matched without the line number). The gate subtracts
them before the ceiling applies, fails the row if a listed finding stops
firing, and the row JSON carries the number matched as `knownFindingsMatched`.

The entry asserts `max_high_findings = 0` with `min_gated_confidence = "medium"`:
the gate counts every finding at or above the declared confidence, and the
arm's medium pulls both FFM rules inside the ceiling. The gate's default
stays HIGH, which is blind to exactly the rules this arm polices (FFM-001
reports at medium, FFM-002 at low), so the confidence belongs to the arm's
declaration: an entry guarding against a HIGH-confidence rule alone (for
example KOSI-MS-UNSAFE-002) keeps the default, and widening is a reviewed
line in corpus.toml, never a silent global. The ceiling applies to every
slot that runs the resolved backend (default, exported and deps), so a tier
that runs several slots does not fail its syntax slots for findings those
slots cannot produce.

The corpus is a two-way ratchet: a regressed expectation fails the build and
a `known-fail` that starts passing fails the build (XPASS). Scoped markers
(`known-fail=syntax:1`) describe per-backend defects.

See `docs/BUILD.md` for the build and native-image details,
`JSON_ATTRIBUTE_REFERENCE.md` for the report contract, `THREAT_MODEL.md` for
the security model, and `docs/KOSI.md` for the operator guide.
