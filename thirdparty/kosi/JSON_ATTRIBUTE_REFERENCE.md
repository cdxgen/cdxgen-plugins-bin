# Kosi JSON attribute reference

This document describes the JSON emitted by `kosi analyze`. The canonical
schema lives in `modules/kosi-schema`; this file must change in the same PR as
any behaviour it describes. Conventions (03-SCHEMA.md):

1. `camelCase` throughout (golem's convention; cdxgen's own JSON is camelCase).
2. Deterministic, minified, byte-identical across runs on the same input;
   `--pretty` only re-indents.
3. Canonical top-level arrays only — per-file arrays are not serialised;
   group by `position.filename`.
4. Edges carry no field that already exists on the node they reference.
5. Every truncation, cap, fallback and unresolved thing is a `diagnostics[]`
   entry with a machine-readable `code` plus a counter in `stats`.
6. Additive-only after the first cdxgen release. `usages[]`, `callGraph`,
   `dataFlow.slices[]`, `crypto` and `apiEndpoints[]` are consumed by
   cdxgen/evinse and dep-scan; never regress them.

## Report envelope

The report carries no schema version. Its shape is not final, so a consumer reads the fields that are present and treats a missing field as absent; `tool.version` names the kosi build that wrote it.

| JSON path | Type | Purpose | Typical use case |
| --- | --- | --- | --- |
| `tool` | object | name/version/commit | provenance |
| `runtime` | object | compiler and JVM provenance | capability negotiation |
| `options` | object | every effective option | reproduce a run |
| `modules` | ModuleRef[] | projects and source sets | module-scoped consumers |
| `packages` | PackageEvidence[] | per-module rollup + file list | purl joins |
| `files` | FileEvidence[] | path, module, language | inventory |
| `imports` | ImportUsage[] | canonical imports | library usage |
| `declarations` | Declaration[] | canonical declarations | symbol indexes |
| `usages` | LibraryUsage[] | calls/references by name | cdxgen-critical |
| `securitySignals` | SecuritySignal[] | non-flow findings; `native-interop` and `unsafe-interop` populate today | findings UIs |
| `memorySafetyFindings` | MemorySafetyFinding[] | native-boundary memory-safety findings, the shared rusi/golem/kosi contract | memory-safety audit |
| `crypto` | CryptoEvidence | CBOM evidence | CBOM |
| `callGraph` | CallGraph? | null until a call-graph mode runs | reachability |
| `dataFlow` | DataFlowEvidence? | null until taint runs | slices |
| `apiEndpoints` | ApiEndpoint[] | inbound endpoints | SaaSBOM |
| `services` | ServiceRef[] | outbound deps | services[] |
| `urls` | UrlEvidence[] | URL/host/JDBC strings | URL identification |
| `diagnostics` | Diagnostic[] | machine-readable conditions | silence is a bug |
| `stats` | object | counters | scale judgement |

### tool

| Attribute | Type | Value |
| --- | --- | --- |
| `name` | string | `kosi` |
| `version` | string | the cdxgen-plugins-bin release kosi ships in, read from its `package.json` at build time (e.g. `4.3.0`); `unknown` for a build outside that tree |
| `description` | string | human description |
| `commit` | string | git commit injected at build time (`unknown` fallback) |

### runtime

| Attribute | Type | Purpose |
| --- | --- | --- |
| `kotlinVersion` | string | built-with compiler version; **the analysable ceiling** |
| `languageVersionRange` | object | `first`/`firstNonDeprecated`/`latestStable`, read from the bundled compiler's `LanguageVersion` constants at run time, never hard-coded |
| `jvmVersion` | string | JVM the analysis ran on (JVM tier only; `X`-free) |
| `host` | string | `<os>-<arch>` of the analysis host |
| `workingDirectory` | string | absolute analysis root |
| `nativeImage` | boolean | true when running as a GraalVM native image |

### options

Every effective option including defaults. Defaults live in
`AnalyzeOptions` (kosi-schema) — the single source the CLI parser and the
bench harness both consume (a test on each side asserts the equality).
Flags: `backend`, `dataflow`, `callgraph`, `dependencyDetail`, `roots`,
`dataflowMaxSlices`, `dataflowWorkers`, `dataflowMaxFunctionInstructions`,
`dataflowMaxTraceNodes`, `dataflowMaxTraceEdges`, `accessPathDepth`,
`dataflowSkipGenerated`, `dataflowPathWidening`, `callgraphTimeoutSeconds`, `maxPathsPerSymbol`,
`includeStdlib`, `unknownCall`, `languageVersion`, `apiVersion`, `jvmTarget`,
`progressive`, `optIn`, `multiplatformTarget`, `classpath` (repeatable jars),
`classpathFile` (one jar path per line, `#` comments), `classpathRoots`
(the `--classpath-root` directories discovery may also attach jars from,
present only when given), `jdkHome`,
`pretty`, `format`, plus the flags: `deps` (`--deps`: the
dependency-jar tier — implied by `--dataflow security-deps`),
`depsMaxClasses` (the tier's class budget, 500), `maxAnalysisSeconds`
and `maxRssMb` (budgets; `null` = off — an absent key IS off — a
tripped budget degrades the run with a named diagnostic and the partial
report still ships).
An explicit `--classpath`/`--classpath-file` replaces offline resolution
entirely (02-ARCHITECTURE.md §3 acquisition order); otherwise the resolved
backend scans build files as text and locates coordinates in the local
Gradle/Maven caches and `build/libs`. `--jdk-home` names the JDK module; without
it kosi tries the running JVM's `java.home`, then `JAVA_HOME`, then the
`java` launcher on `PATH`, then the conventional install roots, and accepts
a macOS bundle directory in place of the `Contents/Home` inside it. The
chain past `java.home` is what a NATIVE binary depends on — an image has no
`java.home` — and a run that reaches the end of it is tagged
`stats.degraded = "no-jdk"`, because a resolved tier with no JDK resolves
every `java.*` symbol to nothing. Unknown flags are a usage error, never a
silent degrade.

**Which option values travel.** The report records every effective
option verbatim — reproduction needs the real jar paths and JDK home. The
DIGEST goldens are the consumer that cannot: `classpath` entries and
`jdkHome` are absolute by construction when set, and an explicitly absolute
`classpathFile` names one machine just as much, as do the always-absolute
`classpathRoots`. At the digest boundary
(`Digests.compute`) each ABSOLUTE path value among those four members
enters as the fixed marker `<absolute-path>`, so two environments running
the same slot set with their own absolute pins digest equal, while setting
such an option still differs from leaving it unset and a relative value
(a committed pin like `classpath.txt`) stays digested as given. The golden
gate's in-run portability comparison digests `options` RAW on purpose: a
report whose own bytes name their location is not portable, whatever the
digest would tolerate.

## modules — ModuleRef

| Attribute | Type | Purpose |
| --- | --- | --- |
| `name` | string | `app`, or `meta:commonMain` for KMP source sets |
| `modulePath` | string | module directory relative to the analysis root (`.` for root) |
| `platform` | string | `jvm`/`android`/`js`/`native`/`common` |
| `published` | boolean? | true when the build files make the module for other projects to use: a publishing plugin or block, `java-library`, `com.android.library`, or `distributionManagement` in a POM. False for an application (the `application` or `war` plugin, `com.android.application`, `war` packaging, or a POM that skips the deployment) when nothing can publish it all the same: every plugin that the module, the builds around it and the settings apply is known, no script is applied, and no other build file configures the module. Otherwise absent, for example with a convention plugin of `buildSrc` or a parent POM that is not in the workspace, or when a build file that names a publishing plugin also configures other modules, because the plugin may be for them alone. With `false`, the reason `public-api` of [`possibleCallers`](#what-may-run-an-unreached-function) names no real caller |
| `workspaceMember` | string | Gradle path (`:app`) or Maven module path |
| `purl` | string | `pkg:maven/<group>/<name>@<version>` or `pkg:generic/...` |
| `sourceRoots` | string[] | source roots relative to the analysis root |
| `declaredLanguageVersion` | string? | parsed from build files; null when absent |
| `declaredApiVersion` | string? | as declared |
| `effectiveLanguageVersion` | string | clamped into the bundled compiler's band |
| `jvmTarget` | string? | as declared |

Version clamping (08-VERSION-POLICY.md §4): a declared version below
`FIRST_SUPPORTED` is clamped up with a `kotlin-language-version` diagnostic;
a declared version above the ceiling is clamped down with `kotlin-version`;
`apiVersion` above the language version gets `kotlin-api-version`. Analysis
never refuses to run and never pretends the declared version was honoured.

## files — FileEvidence

| Attribute | Type | Purpose |
| --- | --- | --- |
| `path` | string | relative, POSIX separators |
| `modulePath` | string | owning module |
| `purl` | string | owning module purl |
| `language` | string | `kotlin` or `java` (Java is parsed at the resolved tier; evidence-only at the syntax tier, where `java-source-not-parsed` fires) |
| `generated` | boolean | false; build/output trees are excluded outright |

## imports — ImportUsage

| Attribute | Type | Purpose |
| --- | --- | --- |
| `name` | string | imported FQN, backtick-free (`kotlin.io.println`); `star` marks wildcard |
| `alias` | string? | `import ... as x` |
| `star` | boolean | wildcard import |
| `purl` | string? | resolved tier: `pkg:maven/<group>/<artifact>@<version>` of the library whose class files hold the imported class or function, or the package of a wildcard import. The version is left out (`pkg:maven/<group>/<artifact>`) when the build files do not state it (`classpath-version-unknown`) or when several versions of the library hold the name. The group and the artifact are never a guess: the purl is null when no resolved jar holds the name, when jars of different libraries do and nothing decides between them, when the workspace declares the name itself, when the jar's own coordinate is not known, and always at the syntax tier |
| `filePath`, `position` | | occurrence |

## declarations — Declaration

| Attribute | Type | Purpose |
| --- | --- | --- |
| `id` | string | `dec-000001...`, stable for a given tree state |
| `name` | string | simple name |
| `qualifiedName` | string | `<modulePath>:<pkg>.<containers>.<name>` — rooted at the module so `commonMain` and `androidMain` actuals are distinguishable |
| `canonicalName` | string | generic-free, hash-free, backtick-free join key |
| `jvmOwner`, `jvmDescriptor` | string? | resolved tier: internal owner name (`t/Greeter`) and erased descriptor (`(Ljava/lang/String;)Ljava/lang/String;`) computed through the compiler's own JVM type mapping; null when not computable, never guessed |
| `kind` | string | `function`, `method`, `constructor`, `property`, `getter`, `setter`, `class`, `object`, `companion`, `interface`, `enum`, `sealed-class`, `data-class`, `annotation`, `typealias`, `extension-function`, `lambda`, `init` |
| `signature` | string? | normalised source signature |
| `returnType` | string? | declared return type (functions) or declared type (properties, typealias targets) |
| `extensionReceiverType` | string? | extension receiver |
| `visibility` | string | `public` (default), `private`, `internal`, `protected`; the resolved tier adds `package-private` (Java default visibility) and `local` |
| `modifiers` | string[] | `inline`, `suspend`, `operator`, `infix`, `expect`, `actual`, `external`, `abstract`, `open`, `override`, `const`, `tailrec`, plus factual extras (`data`, `sealed`, `value`, `inner`, `lateinit`, `companion`) |
| `annotations` | AnnotationEvidence[] | name + first const string argument |
| `overrides` | string[] | resolved tier: canonical names of every symbol this declaration overrides (empty at the syntax tier) |
| `supertypes` | string[] | resolved tier: canonical names of direct supertypes of class-like declarations, `kotlin.Any` elided (empty otherwise) |
| `position` | Position | 1-based line/column |
| `possibleCreators` | string[]? | only on a class that no code of the workspace creates an instance of and that no class of the workspace extends: what may create one all the same, in the words of [`possibleCallers`](#what-may-run-an-unreached-function). An empty list means that no reason was found, which is no proof. Absent means that the workspace creates one, that the declaration is no such class, or that there is no call graph |
| `generated` | boolean? | null at the syntax tier |

### Canonical names a consumer will meet

A canonical name is a join key, so every kind of declaration must have one
that is unique and stable. Two constructions have no source name of their
own and get a SYNTHESISED segment, which consumers see in `declarations[]`,
in `callGraph` nodes and in `dataFlow` frame functions:

| Shape | Segment | Example |
| --- | --- | --- |
| a lambda extracted into its own body | `<enclosing>$lambda<n>` | `app.Handler.serve$lambda0` |
| an anonymous object (`object : Writer { }`) | `<object@<line>:<column>>` | `app.<object@198:13>.write` |

The object segment carries a POSITION because a file may hold any number of
literals and they all used to be called `<anonymous>` — indistinguishable from
each other and from an anonymous `fun`. Consequently the segment is stable
across runs on unchanged source and CHANGES when the literal moves in its
file. Match these names by prefix or by the declaration they belong to, never
by equality across two versions of a file.

## usages — LibraryUsage (cdxgen-critical)

| Attribute | Type | Purpose |
| --- | --- | --- |
| `id` | string | `use-000001...` |
| `name` | string | dotted callee text with argument lists elided: `stmt.executeQuery`, `a.b.c`, `ProcessBuilder`; operator calls use the Kotlin operator function name (`plus`, `contains`, `compareTo`, ...); callable references render `Receiver::name`. Only identifier segments (optionally `!!`-asserted, `::`-joined, or `this`/`super` with a label) are kept: a receiver that is a literal or another expression is dropped with everything before it, so `"…".toCharArray()` and `(a + b).trim()` render `toCharArray` and `trim`, a reference such as `"…"::length` renders `length`, and a lambda or parenthesised expression called directly renders `invoke`. Source text never reaches this field |
| `simpleName` | string | last segment |
| `usageKind` | string | `call`, `operator`, `reference` for something that is called, `annotation`, `type`, `object`, `property` for another use of a library, see below |
| `modulePath`, `purl`, `filePath`, `position` | | occurrence. `purl` is that of the module with the source, not of the library |
| `libraryPurl` | string? | the purl of the library that holds the function, annotation, type or property. Absent for code of the project, for the Java platform, and when it is not certain which library it is |
| `enclosingFunctionId` | string? | the `id` in `callGraph.nodes[]` of the innermost function, method or lambda around the usage. A lambda inlined into its function has no node, so the function around it is named. Absent when it is not known, see below |

`enclosingFunctionId` is absent when the usage is outside every function, when the
run built no call graph, and when the enclosing function has no node. An
initializer or `init` block counts as a function. The field is
also absent when the function is not reached but may run all the same, because
a caller is invisible to the graph: the constructors and initializers of a
class that nothing in the source creates or that has an annotation a framework
may act on, the accessors of a property that nothing in the source uses,
overrides of library functions, functions with an annotation that a framework
may act on, functions with the name of an unresolved call or operator,
overrides whose supertype is not on the class path, functions with one `View`
as their parameter, which an Android layout may name, and everything that only
these call. When no root was found
(`callgraph-root-not-found`), every usage lacks it. A usage whose enclosing
function is present with `reached: false` is therefore one for which kosi
found no caller from any root.

A usage with the kind `operator` leads to its library through the call graph:
the edge with the line of the usage and with `method` equal to its `simpleName`
ends at the function that the operator calls, whose `purl` is that of the
library. Operators of the standard library have an edge only with
`--include-stdlib`. A `+=` that has no `plusAssign` calls `plus`, and that is its
name. The comparisons `===` and `!==` call nothing and are not usages.

Some functions are called without being written as an operator: `get` and `set`
by an index access, `iterator`, `hasNext` and `next` by a `for` loop,
`component1` and so on by destructuring, `contains` and `equals` by the
conditions of a `when`, and `close` by the try-with-resources of Java. These are
usages of the kind `operator` too, but only with `--backend resolved` and only
when the function belongs to a library or to the project.

The kinds `annotation`, `type`, `object` and `property` show that the source uses a
library without a call that the source writes. They are present only with
`--backend resolved`, and only for a library other than the Kotlin standard
library. `annotation` is an annotation on a declaration, `type` is a class that
is named as a type, a supertype or a class literal, and `property` is the reading or writing of a property, or of a field in
Java. Such a usage does not say that code of the library runs. A getter that
does run has its edge in the call graph. `object` is a Kotlin `object` or
companion object that is used as a value, such as `CIO` in `HttpClient(CIO)`,
also under an alias. In Java that is `CIO.INSTANCE` or `OkHttpClient.Companion`.
The program then needs its instance, and making that runs code of the library:
the call graph has an edge with the `callType` `initializer` to the constructor
of the object. Calling a member, as in `CIO.create()`, has that edge too, and its
usage is the `call`. Neither `CIO::class` nor a constant such as `CIO.NAME` needs
the instance. For Java files, usages of all kinds and the `imports[]` are
present only with `--backend resolved`.

## diagnostics — Diagnostic

| Attribute | Type | Purpose |
| --- | --- | --- |
| `code` | string | machine-readable; stable registry below |
| `severity` | string | `info`, `warning`, `error` |
| `message` | string | human explanation |
| `position` | Position? | when localisable |
| `count` | int? | aggregate counter |

Codes emitted by the syntax tier. The list is closed: `DiagnosticCodes` in
`kosi-schema` is the registry, `Diagnostic` rejects a code that is not in it,
and a corpus annotation naming an unregistered code is an annotation error
rather than a negative expectation that passes vacuously.

| code | severity | meaning |
| --- | --- | --- |
| `parse-error` | error | a file failed to parse; positions included |
| `syntax-backend-no-resolution` | info | states plainly that the tier resolves nothing and `resolvedCallRatio` is 0.0 by construction |
| `kotlin-language-version` | warning | declared language version below the band; clamped |
| `kotlin-version` | warning | declared language version above the ceiling; clamped |
| `kotlin-api-version` | warning | declared apiVersion above the language version; clamped |
| `no-build-files` | info | no Gradle/Maven build files; analysed as a plain source tree |
| `no-sources` | warning | no Kotlin/Java sources under the discovered roots |
| `source-coverage-gap` | warning | discovery collected under half of the ≥20 NON-TEST Kotlin/Java files present under the analysed root (`stats.sourceCoverage{}` carries both ratios) — modules outside the Maven/Gradle source-root convention may be missing from every downstream result |
| `classpath-strategy-conflict` | error | a forced `--classpath-strategy` contradicts the explicit classpath flags (refused before the run) |
| `unreadable-source` | error | file could not be read; also emitted with a `count` when the resolved tier's session would not open collected files that `files[]` still lists. also names a file whose text the platform's file-type layer classified as plain text (a file of several MB), so it cannot be parsed as Kotlin |
| `file-skipped` | error | the analysis of this file failed; the message names the cause. The file stays in `files[]`, what the source of it declares and calls is absent, and the run completes for every other file. For the call graph it counts as a file that was not analysed |
| `psi-depth-cap` | warning | a file's syntax nests deeper than the 2,000-level walk budget, so its recursive walks (declarations, usages, KIR lowering) were NOT run; the file stays in `files[]`, everything derived from walking its syntax is absent, and the message names the file and its measured depth (`count` 1 per file). The budget and the measurements behind it are in the report; the dataflow tier also counts a `stack-overflow` truncation in `stats.truncations{}` if the engine itself ever overflows |
| `stack-overflow-skipped` | error | analysing this file (or, in the dataflow tier, this function) threw `StackOverflowError`; the unit was skipped, the run completed for every other file, and the message names it. Previously, the same error took the whole report down |
| `java-source-not-parsed` | warning | Java sources are in `files[]` but not parsed at the syntax tier; `count` is how many. Never emitted by the resolved tier, which parses Java PSI through the same symbols |
| `classpath-partial` | warning | the resolved tier could not build a complete classpath: offline resolution names every missing `group:artifact:version` coordinate (`count` is how many), and a missing JDK home is reported the same way |
| `classpath-version-unknown` | warning | the build files state no single version for a dependency (a property kosi cannot read, a range, a dynamic or rich version, or none at all). The highest cached version is analysed in its place and its purl carries no version anywhere in the report; the message names each `group:artifact` with the version that was analysed, and `count` is how many |
| `resolution-errors` | warning | frontend resolution reported ERROR-severity diagnostics in a file; `message` summarises per-checker counts, `count` is the total. only ERROR-severity factories count (warning-severity ones like DEPRECATION used to be included, drowning the signal), and the bundled corpus entries ratchet their fixtures' error classes via corpus.toml `tolerated_resolution_errors` — an undeclared class fails the row (a stub that stopped typechecking passed every want) |
| `symbol-resolution-failed` | warning | symbol operations threw during resolution (`count` is how many); the affected declarations carry text-derived evidence only, so a wholesale resolution breakage cannot look like a clean report |
| `version-override` | info | an explicit `--language-version`/`--jvm-target` flag overrides a module's declared value; the message names both |
| `lowering-failed` | warning | the lowering could not perform a construct (`count` is how many functions were affected); the message itemises the failures by construct next to the function count they were computed over, matching `stats.loweringFailures{}` and `stats.functionsLowered` |
| `callgraph-timeout` | warning | an `auto` callgraph fell back down the chain (vta -> rta -> sealed) after exceeding the deterministic work budget derived from `--callgraph-timeout`; the message names both the algorithm that gave up and the one that produced the graph. When the last algorithm exceeds the budget as well, the message says that calls are missing from the graph, so that a function without `reached` may run. A third message says that `possibleCallers` and `possibleCreators` are left out because the wider graph they need exceeds the budget |
| `callgraph-unresolved-calls` | warning | call sites that resolved to no callee and emit no edge (`count` is how many) |
| `callgraph-root-not-found` | warning | a declared root scope matched no function, so reachability starts nowhere for it |
| `fixpoint-cap` | warning | the taint worklist hit its per-function iteration budget before converging (`count` is how many functions, out of `stats.functionsAnalysed`); the affected functions' slices are best-effort and flows a further round would have added are absent |
| `dataflow-truncated` | info | a dataflow limit shortened the analysis (`stats.truncations{}` itemises which: a function skipped for exceeding `--dataflow-max-function-instructions`, generated members skipped under `--dataflow-skip-generated`, or the `--dataflow-max-slices` cap reached) |
| `dataflow-convergence` | info | summary SCCs still changing after four visits per member were made monotone by joining each member's previous summary (`summary-scc-join`, counted in `stats.convergence{}`); nothing was cut, and a flow through them can be an over-approximation |
| `summary-iteration-cap` | warning | the summary fixpoint's SCC hit its iteration budget before its members' summaries converged; the last iterate is what callers applied (labelled `origin=recursive-approx`), and `stats.sccIterationCapHits` names how many out of `stats.sccsProcessed` |
| `dispatch-join-width` | info | a virtual call site joined more dispatch-target summaries than the width budget; the full JOIN was applied and precision may suffer where the targets disagree; the histogram is `dataFlow.stats.dispatchJoins{}` |
| `taint-unnameable-invoke` | info | call sites where what runs is a function VALUE the engine could not name — a `FunctionN.invoke` whose receiver holds no traceable body, or a call on an interface neither the workspace nor the `--deps` tier resolves. Taint STOPS at each one, so an absent flow through them means unexamined, not clean. A site the engine DOES name is never counted, even when it moved nothing: a named callee with no live facts is an ordinary clean result, and a function-valued PARAMETER is named by the caller (its failures are `lambda-unresolved`). `count` and `stats.unnameableInvokes` are the same number, counted once per site |
| `call-import-resolved` | warning | call sites the classpath could not resolve that were read at the callee their file's IMPORTS name — the receiver's declared type (a parameter, property, constructor `val` or local), a constructor call's class, or a class-name qualifier, through an explicit import or a star import — because the security pack has an entry for that callee. `jdbc.queryForList(sql)` with `jdbc: JdbcTemplate` under `import org.springframework.jdbc.core.JdbcTemplate` is the pack's SQL sink even without the Spring jar. The message lists each callee FQN with its site count so the claim can be checked; the flows are real, the run was classpath-degraded. A star import gives one candidate per starred package, and only a pack match makes one a claim |
| `taint-unresolved-call` | info | call sites the classpath could not resolve, and no pack entry names, that carried taint into the unknown-call default: what their classes do with it — a sink, a sanitizer — is unexamined. The message names each class by the FQN its file's imports give it (or the call's own name when none does) with its site count, most frequent first: the blind spot a classpath-less run has, e.g. `org.apache.ibatis.session.SqlSession (3)`. Counted once per site, in the reporting sweep |
| `lambda-unresolved` | info | a lambda value (callable reference, local function) could not be resolved to an extracted body, so no summary was applied through it (`count` is how many) |
| `deps-bodyless` | info | `--deps`: body-less dependency records (abstract, interface, native, stripped) were counted and EXCLUDED from the tier — an empty body is indistinguishable from a no-op, so none was ever summarised as "no flow" |
| `deps-class-not-found` | info | workspace calls name classes absent from every classpath jar; their summaries cannot be computed (`count` is how many calls, first ten named) |
| `deps-class-limit` | warning | the `--deps-max-classes` budget capped the LOWERED dependency set; `count` is the number of selected classes CUT (named, first few in the message), never a silent zero of the tier; the budget bounds the LOWERED set, not the selection |
| `bytecode-unlowered` | warning | constructs the bytecode lowering declined, itemised in the message and merged into `stats.loweringFailures{}` under `bytecode:` keys; every affected method is treated as body-less and excluded, never summarised from a half-body |
| `analysis-time-budget` | warning | the `--max-analysis-seconds` budget tripped; the run degraded WITHOUT discarding computed evidence (`count` is functions skipped after the trip) |
| `rss-budget` | warning | the `--max-rss-mb` budget tripped; same degradation contract |
| `callgraph-failed` | error | the call graph crashed and is ABSENT from the report — named as such while the already-computed evidence still ships; never swallowed into a green result |
| `compile-backend-gap` | warning | `--backend compile` is a declared gap — kosi cannot execute the analysed build offline for generated sources, so the report is the RESOLVED tier's and no generated declaration appears in it |

## stats

`fileCount`, `declarationCount`, `usageCount`, `importCount`,
`resolvedCallRatio` — 0.0 at the syntax tier (explained by
`syntax-backend-no-resolution`); at the resolved tier: explicit Kotlin calls
whose resolution produced symbols divided by all explicit calls, 0.0 when
there are no calls — with `callsTotal` and `callsResolved`, the denominator
and numerator it was computed from, published beside it: a 0.0 over 0 calls
and a 0.0 over 400 calls are the same number and opposite facts, so the ratio
is never published alone (the same rule as `sliceCount` beside
`connectivity`). Java method bodies lower into the same KIR as Kotlin ones, so
the ratio covers both languages' call sites — `callsTotal` says how many there
were — plus `unknownCallPropagations` (resolved tier with `--dataflow` on: the calls
the engine had no pack entry for and propagated anyway per the default
`--unknown-call propagate` — counted per call where taint ACTUALLY moved, so
the conservative default's precision cost is a number; with the engine off it
is the call sites that resolved to no callee),
`loweringFailures{}` — itemised by
construct, published beside `functionsLowered`, the function count it was
computed over (a rate without its denominator is not a result) —
`functionsLoweredJava` and `javaFunctionsAttempted` — the Java callables
(methods, constructors and initializers) whose body lowered with no counted
failure, and the Java callables the lowering tried. `functionsLowered` counts
every function attempted in either language, so the Kotlin figure is
`functionsLowered - javaFunctionsAttempted`; a Java callable that hit an
unmodelled construct is in the attempted count and `loweringFailures{}` but not
in `functionsLoweredJava`, which is what the negative-control gate's vacuity
check reads —
`fixpointCapHits` published beside `functionsAnalysed`, the function count the
taint worklist actually ran over (the same denominator rule) —
`sourceCount`/`sinkCount` are the source/sink SITES the model pack matched in
analysed code (not pack sizes; resolution regressions shrink them) —
`unnameableInvokes` — call sites invoking a function VALUE the engine could
not name, where taint stops; a zero here is what makes a zero `sliceCount`
mean "nothing found" rather than "nothing followed". It counts only sites
nothing named: not a named callee that moved no facts, not a
function-valued parameter the caller resolves, and not a call the `--deps`
tier answered — so the number does not contradict the flows published beside
it. It is environment-sensitive in one direction: JDK attachment changes how
many `java.*` receivers resolve, so treat repo-level totals as +/- environment —
`sliceCount`, `crossDependencySliceCount`, `crossModuleSliceCount`,
`reachableSliceCount`, `sccsProcessed` beside `sccIterationCapHits` (the summary fixpoint's population and its cap count — a cap without its
population is not a result), `suspendCrossingSliceCount` (slices whose
source and sink are separated by a suspend boundary),
`truncations{}`,
`bodylessRecords` (dependency records with no body — excluded from the
tier entirely, the population every dependency denominator excludes),
`dependencyClasses` / `dependencyFunctions` (classes lowered from jars
and methods lowered WITH bodies — the tier's denominators),
`degraded` (`no-jdk` when the resolved tier ran with no JDK attached, so
every `java.*` symbol resolved to nothing; `kotlin-version` when a version
mismatch coincides with heavy resolution fallout — never read such a
report as facts about the code. `no-jdk` is the tag to check on a native
binary in particular: it has no `java.home` of its own and falls back to
`JAVA_HOME`, the `java` launcher on `PATH`, and the conventional install
roots, in that order, before giving up),
`classpath{}` (the acquisition record — `strategy` names the ONE
strategy that produced the attached classpath or `none` when nothing
attached, `entries` counts the attached jars, `missing` the coordinates a
fired strategy could not locate, `versionUnknown` the attached jars whose
version no build file states (`classpath-version-unknown`), and `attempts[]` records every strategy
the chain tried with whether it fired; the vocabulary is
`explicit|file|jars|cache|none`, forced with `--classpath-strategy`. A
classpath-less run and a run that found nothing are the same sparse graph
and opposite facts), and
`sourceCoverage{}` (`discovered` against `present` — files[] against
the same extensions under the analysed root under the collector's own
exclusion policy — plus `testPresent`, how many of those sit under a test
directory, and two ratios. `ratio` is `discovered/present`, what is on
disk; `nonTestRatio` divides by the non-test files only, which is what
DISCOVERY can be judged against, because a source root is a MAIN source
root and test files are present-but-not-sought. A repository with a large
test suite would otherwise be indistinguishable from one whose modules were
dropped, and those are opposite facts. The `source-coverage-gap` diagnostic
reads `nonTestRatio`: less than half of ≥20 present non-test files).

**Deliberate deviation from the v1 sketch, for the PR:** the
`analysisMillis{}` and `peakRssBytes` keys are NOT emitted. Embedding a
process's own timings inside an artifact whose contract is byte-identical
output makes the contract impossible to keep (golem/rusi ship byte-identical
reports and measure themselves out of band). Wall clock and peak RSS are
bench-harness metrics (`kosi bench` output), which is a measurement tool, not
a deterministic artifact.

## Pattern/annotation notation

One normalised form everywhere (02-ARCHITECTURE.md §7): dot-separated,
generic-free, whitespace-free symbol paths; a pattern matches a symbol when
the pattern's segments are a suffix of the symbol's segments
(`executeQuery` matches `stmt.executeQuery`; `Statement.executeQuery` matches
`java.sql.Statement.executeQuery`). Model packs (`models/*.json`) and corpus
annotations both use it; a build-time test fails the build when a shipped
pattern can never match any renderer output.

## callGraph — CallGraph (resolved tier)

Published when `--backend resolved` runs and `--callgraph` is not `none`;
`null` otherwise (including every syntax-tier run, which resolves nothing
and therefore builds no graph). `mode` is the REQUESTED `--callgraph` mode;
`algorithmUsed` is what actually produced the graph (`vta`, `rta`, `sealed`,
`cha`, `static`) — `auto` runs vta and falls back down the chain (rta, then
sealed) on a deterministic work budget, recording every fallback as a
`callgraph-timeout` diagnostic in `callGraph.diagnostics`.

Reachability is computed on the COMPLETE graph; the `--include-stdlib` and
`--dependency-detail` options then shape the VIEW that `nodes[]`/`edges[]`
publish. With the default, `collapse`, every library function that workspace
code calls directly has a node, and every such call has an edge to it, also
when the calling function is not reached from a root. What happens beyond that
function, inside the library, is omitted. `full` also shows the external nodes
that stand for workspace constructors and properties. A path a view filter cuts survives as one `collapsed` edge carrying
`collapsedHops` and `collapsedPackages` — it never silently vanishes
(`dependency-detail drop` is the exception a consumer chooses explicitly:
dependency nodes are dropped and paths through them are severed, by
definition of the option).

### callGraph.nodes[] — CallGraphNode

| Attribute | Type | Purpose |
| --- | --- | --- |
| `id` | string | `node-000001...`, stable for a given tree state |
| `name` | string | simple name |
| `qualifiedName` | string | `<relativePath>:<canonicalName>` |
| `canonicalName` | string | the join key (`pkg.Class.method`, `kotlin.io.println`) |
| `jvmDescriptor` | string? | erased descriptor when the resolved tier computed one; null never guessed |
| `kind` | string | `function`, `method`, `getter`, `setter`, `constructor`, `initializer`. See below for the synthetic nodes of kind `constructor` and `initializer` |
| `modulePath`, `filePath` | string | attribution (empty for external nodes) |
| `purl` | string | the module's purl for a workspace node. For a library node, `pkg:maven/<group>/<artifact>@<version>` of the library that holds the function's class, under the same rule as `imports[].purl`: without a version when that is not stated or not single, and empty when the library is not certain |
| `receiverPurl` | string? | only on a library function that extends a type of another library, such as `readValue` of jackson-module-kotlin on an `ObjectMapper` of jackson-databind: the purl of that other library, under the same rule as `purl`. The caller holds a value of the type, so it uses both libraries |
| `local` | boolean | workspace function (every lowered function is a node, edges or not) |
| `stdlib` | boolean | `kotlin.*` / JDK callee; a `javax.*` class that a library jar holds and the JDK does not is a dependency |
| `external` | boolean | not workspace (stdlib or dependency) |
| `synthetic` | boolean | synthesized member (`copy`, `componentN`), attributed via the lowering, or the initialization of a class or file (see below) |
| `suspend` | boolean | `suspend` function |
| `visibility` | string | `public`, `protected`, `internal`, `private`, `package-private`, `local`; `unknown` for external nodes |
| `ownerVisibility` | string? | enclosing class visibility; null for top-level functions and external nodes — a public member of an internal class is not public API, and `--roots exported` gates on this, so the field is on the node |
| `position` | Position? | declaration site; null for external nodes |

Creating an instance runs its constructors, its property initializers and its
`init` blocks. The first use of an object, a companion object, an enum, a file
with top-level properties or a static member of a Java class initializes it. Each of these pieces of code is a local node: a
property initializer or delegate is named after the property, an `init` block
`<init>` or `<clinit>`, a primary constructor `<init>` when it stores
parameters and `<primary>` otherwise. When a class, object or file runs more
than one of them, a synthetic node stands between the user and the pieces. It
has the name of the class or object and the kind `constructor`, or the kind
`initializer` and the name of the JVM class of the file (`demo.MainKt`) or of
the class with `.<clinit>` after it. The computed default value of a parameter
runs in the function that has it; a function without a body, as in an
interface, has a node `send$default$text` for it.

### callGraph.edges[] — CallGraphEdge

| Attribute | Type | Purpose |
| --- | --- | --- |
| `id` | string | `edge-000001...` |
| `sourceId`, `targetId` | string | caller -> callee; both always present in `nodes[]` |
| `callType` | string | `static` (dispatch-free: constructors, operators, extensions, top-level, private, final, object/companion/enum members), `receiver-typed` (single resolved dispatch target on an open owner, or a library leaf), `interface-cha` (open-hierarchy candidate set), `sealed-exact` / `sealed-bounded` (closed target set of a sealed hierarchy or enum), `lambda-value` (a lambda or a callable reference used as a value, which may be called later), `initializer` (from code that creates an instance or uses an object, a file or a static member to what that initializes, and from there to each constructor and initializer it runs), `lambda-inlined` (the retained evidence edge of a scope-function inlining), `library-callback` (from code that gives an object to a library to a function that the library can call on it, see below), `collapsed` (a path a view filter cut, re-bridged), `framework-registered`, `override`, `higher-order`, `suspend`, `structured-concurrency`, `reflective`, `java-interop`, `external` (the last six are reserved vocabulary; this line is updated as each is populated) |
| `line` | int | the call site's line (0 for synthesized and collapsed edges) |
| `method` | string? | callee simple name, for a `library-callback` that of the function the library calls |
| `candidateCount` | int? | dispatch target count when the site had more than one |
| `collapsedHops` | int? | present on `collapsed` edges: edges traversed through the omitted region |
| `collapsedPackages` | string[]? | distinct packages traversed, sorted |

#### Functions that a library calls

`Thread(task).start()` runs `task.run()`, and no code of the project has that
call. The graph has an edge with the `callType` `library-callback` for it, from the
function that gives `task` to the library to `Task.run`, with the line where it does
so. So the function is reached when the code that gives the object away is.

An object is given to a library as an argument, as the receiver of a library
function, by an assignment to a library property, by a `for` loop or a property
delegate that a library function serves, or as the result of a function or
lambda that a library calls. The types decide what the library can call, and
there is no list of library functions:

- Only functions that override or implement a member of a library type have such
  an edge, and never the other functions of the class.
- When the parameter has a library type, only the library types of the class that
  extend that type count. A class that is both a `Runnable` and a `Comparable` and
  goes to `Thread(Runnable)` has an edge to `run` and none to `compareTo`.
- When the parameter is `Any`, `Object` or a type variable without a bound, all
  library types of the class count.
- A value that the source creates, also through a `val`, a `final` field or a Java
  local variable with one assignment, has exactly the class it is created from.
  Any other value can be of each class that extends its type and, with `rta` and
  `vta`, has an instance in code that is reached.

A call on an object, such as `task.start()`, gives it to the library only when the
class has no function of its own for the call. The `equals`, `hashCode` and `toString`
that the compiler writes have an edge only when they call a function of the source.
A value that is only known as `Any` or `Object` has no edge. Scope functions such as
`let` and `apply`, and `requireNotNull` and its like, only pass the object on. A
function that the source also calls keeps the kind of that call. The `static` graph
has no such edges. The data flow does not follow them, so they add no slice of
their own.

An edge says that the library can call the function. It is no proof that it
does: an object in a list has an edge to its `run` when it is put there, although a
list does not call it.

### callGraph.reachability[] — ReachabilityEntry

| Attribute | Type | Purpose |
| --- | --- | --- |
| `nodeId` | string | one entry per view node |
| `reached` | boolean | reachable from any declared root |
| `distance` | int | BFS distance on the complete graph; -1 when unreached |
| `roots` | string[] | the root SCOPES (`main`, `exported`, `handlers`, `symbol:...`) from which the node is reachable |
| `possibleCallers` | string[]? | only on a function of the workspace that no root reaches: the reasons kosi found why it may run all the same, see below. An empty list means that kosi found none, which is no proof that nothing runs it. Absent means that there is no answer |

Root scopes: `main` (a top-level `main`, a `main` of a Java class that is not
private, which from Java 25 on needs neither `public` nor `static` nor a
parameter, or a `@JvmStatic fun main` in an object or companion object), `exported` (the public API: local,
non-synthetic, visibility public/protected, in a class that is itself
public/protected), `handlers` (RESOLVED framework annotation FQNs on the
function or its class, and overrides of Ratpack's `Handler.handle` —
type-resolved, never name-matched; for a class that a container creates, its
constructor and its static initialization count too), `tests`
(test-source-set files), `android` (Android component supertypes), `all`,
`symbol:<regex>`. A scope that matches nothing emits
`callgraph-root-not-found`.

#### What may run an unreached function

`possibleCallers` explains to a reader why an unreached function may run although
the graph has no path to it. It is a list of the reasons that kosi found. An
empty list means that it found none. That is no proof: no analysis of the source
can be certain that nothing runs a function, so a tool should not lower the
severity of a finding because of this field. A reason applies to the function itself or
to one that leads to it, so it can be passed on through calls. A method is only
at risk when its class can have an instance. The answer does not depend on the
algorithm of the graph: for this question, a call through a supertype can run
every override of the class hierarchy. When `vta` ruled out a call in code that
runs, the function has no `possibleCallers`, because the hierarchy allows the
call. The reasons are:

- `public-api`: code outside the workspace can name the function or create the
  class. This is a caller only when the workspace is a library. For an
  application, a consumer can leave it out.
- `framework`: a library or framework may call it or create its class. It or its
  class has an annotation that is not of Kotlin or Java itself, it overrides a
  function of a library, its class extends a type of one, a `module-info.java`
  names its class as a provider, or it is an accessor of an object that a library
  may read.
- `unresolved-call`: a name that did not resolve is the name of the function or
  class. An argument whose type is not known counts as an unresolved call of
  every function with that name. For a private function only its own file counts,
  because no other file can call it. An unresolved name says nothing about
  functions with other names.
- `reflection`: its name is in the text of a string, the class is passed on as a
  type or class literal, or the workspace looks up functions or classes without
  giving a constant name, or loads native code. The last two apply to every
  unreached function. Running a script or an expression from a string (Groovy,
  Velocity, SpEL and the like) and `XMLDecoder` count as such a lookup. A lookup is a call or reference that returns something of
  `java.lang.reflect`, `java.lang.invoke` or `kotlin.reflect` through which a
  function can be called, that lists the classes of a class, or that belongs to
  a library made for this, such as `java.beans`.
- `unread-file`: a file of the workspace that kosi did not analyse has the name.
  That can be a test, a resource such as a service file or a template, a build
  script, code in another language, or a source file with a syntax error. UTF-16
  text and links that lead out of the workspace are read too. A file or directory
  that cannot be read may have any name, so it applies to every unreached
  function. Documentation (`.md`, `.adoc`, `.rst`), other output of the build and
  binary files are not searched.

A name in a text or in a file that was not analysed can be the one of the source
or the one of the bytecode: `Outer$Inner`, the class of a file (`UtilKt`), the
name an annotation such as `@JvmName` gives, or the property of an accessor.

A class that is loaded runs its static parts, so its companion object, its enum
entries and its static initializers have the reasons of the class, of the classes
that extend it, and of what creates it.

The field is also absent when no root was found, when the graph is `static`, when
the graph or the wider one that this field needs ran into the work budget
(`callgraph-timeout`), for a function without a body, and for synthetic nodes.

No analysis of the source can exclude a name that arrives from outside while the
program runs, for example a class name in a document that a library such as
SnakeYAML or XStream deserializes, or in a configuration file that is not in the
workspace. The reasons do not cover that.

`enclosingFunctionId` of a usage follows a narrower rule of its own, described
there, and is not changed by this field.

### callGraph.stats

The four-way breakdown, a DISJOINT partition (synthetic first, then local,
then stdlib, then dependency; edges classify by target): `localNodes`,
`stdlibNodes`, `dependencyNodes`, `syntheticNodes`, and the same four for
edges. The parts sum to the totals — the promotion gate checks that.

### --sarif-out <file> (sidecar)

SARIF 2.1.0 export of `dataFlow.slices[]`: one RULE per slice rule id, one
RESULT per slice — the sink is the result location, the trace is the
RELATED LOCATIONS in walk order, and the same walk renders as a `codeFlow`.
Slice properties (`flowKey`, `taintKinds`, `origins`, `confidence`,
`riskScore`, `crossesDependency`) ride `result.properties`. Usage error (not
an empty file) when the run produced no data-flow evidence.

### --reachable-symbols <file> (sidecar)

`--reachable-symbols` writes shortest witness paths for every reached symbol
(JSON; `--max-paths-per-symbol` paths per symbol, default 3, one per root
scope that reaches it): `{"maxPathsPerSymbol":3,"symbols":[{"canonicalName":
...,"nodeId":...,"paths":[{"root":<nodeId>,"edges":[<edgeId>...]}]}]}`. Every
edge id exists in the report and the walk is connected — the same invariant
the connectivity gate checks, published for consumers.

## dataFlow — DataFlowEvidence (resolved tier)

Published when `--backend resolved` runs and `--dataflow` is not `none`
(default `security`); `null` at the syntax tier, which has no KIR and no flow
engine (defect 1 in the change tracker). The engine is field-sensitive taint over each
lowered function's CFG, iterated with a worklist to a real fixpoint
(`kosi-flow`, compiler-free), plus the interprocedural summaries: bottom-up
over the call graph's SCC condensation, applied at call sites AFTER the pack
(in pack, then computed summary, then `--unknown-call` default order) and
joined per dispatch target under the run's `--callgraph` mode. The engine routes
coroutine builders through the same machinery: `launch`/`async`/
`withContext`/`runBlocking`/`LaunchedEffect` and the flow operators inline
their lambda bodies at LOWERING time (the body's taint is the caller's),
`emit`/`send` assign into the builder's value register, and
`Deferred.await` / `Channel.receive` are pack passthroughs (receive reads the
channel's ELEMENT state). A suspend boundary is transparent to the analysis —
suspension does not launder taint — and `stats.suspendCrossingSlices` counts
the slices whose trace crosses one. `--dataflow reachable` additionally
intersects the slices with the call graph's reachability from the declared
roots and keeps only the survivors: the function that carries the flow, which
is the caller when the sink is inside a callee, and the sink's function must
both be reached. A detected endpoint handler that no root scope covers still
counts as a reached carrier, and a sink inside a dependency jar, which has no
node in the graph, needs only its carrier to be reached (their `pathKind` is unchanged — the
intersection IS the reachability fact; `stats.reachableSlices` equals
`sliceCount` there); `--dataflow crypto` and `--dataflow all` run the same
pack today; `security-deps` behaves as `security` unless `--deps` is in effect.

Everything that decides a category is DATA: the shipped model pack
(`kosi-models/resources/models/security-pack-v0.json`, merged with user packs
via `--patterns` when that flag lands). The engine hard-codes no rule about
categories. Pack argument-index convention: `0` is the RECEIVER when the
callee has one, otherwise the first argument; `n` is the n-th element of that
`(receiver,) arguments` sequence; `-1` is the call's result. Constructor
callees render as the class FQN with no `<init>` suffix, so a constructor's
first parameter is index 0.

### dataFlow.slices[] — FlowSlice

| Attribute | Type | Purpose |
| --- | --- | --- |
| `id` | string | `slice-000001...`, ordered by source then sink site |
| `sourceId`, `sinkId` | string | both always present in `nodes[]` |
| `sourceName`, `sinkName` | string | callee FQNs matched from the pack. A source is also named `endpoint-params <handler>` for a seeded handler parameter, `literal <name>` for a literal-source store, and `static <owner>.<field> written in <functions>` for a read of a static field another function stored taint into — an `object`'s, a companion's or a top-level property, or a container singleton's field (a Spring stereotype, `@Singleton`, `@ApplicationScoped`) |
| `sourceFunction`, `sinkFunction` | string | the function each END lives in — two different functions (and modules) for an interprocedural slice |
| `sourceCategory`, `sinkCategory` | string | pack categories (independent: `untrusted-input` can reach `log-injection`) |
| (proxy-derived) | string | a source category for request values a client can choose through `Forwarded`/`X-Forwarded-*` headers behind a pass-through proxy: servlet `getRemoteAddr`/`getRemoteHost`/`getServerName`/`getServerPort`/`getScheme`/`isSecure`/`getRequestURL` (rewritten by Tomcat `RemoteIpValve` and Spring `ForwardedHeaderFilter`), Spring `ServletUriComponentsBuilder.fromCurrent*`, and Vert.x `HttpServerRequest.remoteAddress`/`authority`/`host`. Ktor's `RequestConnectionPoint` accessors are deliberately absent: `origin` and `local` share one type FQN, so callee matching cannot separate the plugin-adjusted view from the socket view without tagging both |
| `sourceParameter` | string? | for a slice that entered through an endpoint HANDLER's parameter, the value-parameter it entered through — `#0` is the first non-receiver parameter. `null` for every other birth. Before this field an endpoint-rooted slice could say "this handler is reachable from untrusted input" but never WHICH input |
| `sourceTransport` | string? | the transport that parameter's annotation names — `path`, `query`, `header`, `cookie`, `form`, `body` (the endpoints pack's `parameterAnnotations[].kind`). `null` when the handler (or framework) names no annotation for it |
| `taintKinds` | string[] | the categories travelling on the trace |
| `nodeIds[]`, `edgeIds[]` | string[] | the trace: `edgeIds` form a connected walk from source to sink (asserted on every slice by `kosi golden` and the promotion gate) |
| `pathLength` | int | `edgeIds.size` |
| `elided` | boolean? | true when the walk was cut — the trace cap (`--dataflow-max-trace-nodes`), a summary whose composed path was stabilized (`pathKind` is then `partial`); the endpoints survive and an `elided`-kind edge keeps the walk connected |
| `pathKind` | string | what the slice's trace IS — `complete` (a full source→sink walk), `partial` (the walk was elided; endpoints guaranteed, the middle cut), `symbol-only` (no provable path; the finding stands on the symbol match alone — measured population zero on the whole corpus today, reserved so the vocabulary is closed). Replaces `reachableFromRoots` (false in every shipped slot, true by construction in the one mode that published it — the mode, not the slice, carried the information) and `rootWitness` (null everywhere). The depth report's reachability table reads this field |
| `frames[]` | object[] | the trace as named hops — ordered `(function, file, line, role)`, source first, sink last, one per hop the VALUE took (callee-internal hops splice in at every summary boundary, so a six-frame chain names all six). `role` is from the closed vocabulary `FrameRole`: `source`, `move`, `call`, `return`, `dispatch`, `summary`, `sanitizer-not-applied`, `sink`. `dispatch` frames carry the per-hop evidence `dispatchWidth` (targets considered), `dispatchTargets[]` (applied) and `dispatchNarrowedBy`, the closed narrowing vocabulary: `single-impl` (the interface has one implementation), `vta` (the receiver's construction type), `di-binding` (the survivors are all container-managed and something was dropped — an interface with three implementations and ONE Spring/Hilt/CDI binding is not an interface with one implementation, and the two are different evidence), or absent when nothing narrowed. Empty only where `pathKind` is `symbol-only` (no walk, no hops to name). The corpus reads this list for the deep tier's `frames=N` and `via=fn:...` expectations; cdxgen renders it as `callstack` evidence |
| `framesCutBy` | string? | when the frame list is not the whole walk, the cap that cut it (today `trace-nodes`) — the frame-list form of the PARTIAL contract. `null` on a complete list |
| `kind` (nodes) | string | `source`, `sink`, or the propagation role — now including `suspend` (a coroutine boundary the trace crosses) |
| `sanitizerNodeIds` | string[] | reserved for sanitizer-aware traces |
| `sinkArgumentIndex` | int | which sink argument was tainted (the pack convention above) |
| `accessPath` | string | the tainted register (and path suffix) at the sink, `base::field` form |
| `crossesModule`, `crossesDependency` | boolean | computed from the slice ENDS: the source and sink functions' module paths and purls — true exactly when those differ |
| `origins[]` | string[] | sorted distinct summary origins the trace crossed at interprocedural boundaries: `computed`, `pack`, `default`, `recursive-approx`. `pack` on a source birth is provenance, not a boundary; the default-origin gate counts BOUNDARY origins (`default`/`computed`/`recursive-approx`) only |
| `ruleId`, `ruleName`, `description`, `severity`, `confidence`, `riskScore` | | `severity` comes from the matched SINK PACK ENTRY (severity as data), `confidence` is `high` for pack-matched (resolved) sites, `riskScore` derives from severity |
| `flowKey` | string | SHA-256 over the flow's endpoints and trace — stable across runs for suppression |

Invariants asserted by `kosi golden` and the promotion gate on every slice:
`sourceId ∈ nodeIds`, `sinkId ∈ nodeIds`, `edgeIds` form a connected walk
source -> sink, and `ruleId`/`severity`/`confidence`/`riskScore`/`flowKey` are
non-empty.

### dataFlow.nodes[] / edges[] — FlowNode / FlowEdge

One node per trace program point (deduplicated across slices, ids assigned
after sorting by file/line/kind/name): `kind` is `source`, `sink`, or the
propagation role (`call`, `concat`, `field`, `index`, `assign`, `phi`,
`elvis`, `new`, `propagate`). Edges (`dfe-...`) are deduplicated by
`(sourceId, targetId, kind)`; kind `elided` marks a cap-cut walk.

The endpoints are guaranteed: `sourceId` always names a node of kind
`source` and `sinkId` a node of kind `sink`. When the backward walk cannot
reach the source — the trace cap, a cycle, or a transfer that moved a fact
without recording provenance — the source is prepended and the slice is
marked `elided` rather than published as a shorter complete trace.

### crossesDependency vs crossesModule

The two flags answer different questions and are computed from different
facts. `crossesModule` compares the two slice ENDS' module paths (a
multi-module workspace crossing). `crossesDependency` is set when the
TRACE enters a real external jar — a purl the `--deps` tier was lowered
from — and stays `false` for a slice that only crosses workspace modules,
however many purls differ between its ends. Trace nodes carried in from a
jar keep the jar's purl and a `jar-name!class/path` filePath; they are not
workspace files and are not attributed to any module.

### dataFlow.stats

`sliceCount`, `uniqueFlows` (distinct `flowKey`s), `crossDependencySlices`,
`crossModuleSlices`, `reachableSlices`, `connectivity` (fraction of slices
whose walk is connected; 1.0 is the gate — but note it walks the edge list
built from the trace's own consecutive nodes, so it is 1.0 by construction
and catches only an id-assignment defect), `integrityViolations` (slices
failing any invariant, including the endpoint-kind check that `connectivity`
cannot see; 0 is the gate, and this is the one with teeth). All counts are
computed from the emitted slices; nothing here is a constant a gate reads
back. Also:
`summariesComputed`/`summariesByOrigin{}` — the summary table's size by
origin (`computed`, `pack`, `recursive-approx`); `summaryCrossingSlices` —
slices whose trace crossed at least one summary BOUNDARY;
`defaultOriginSlices` — those whose boundary origins are ALL `default`
(blanket propagation carried them); `dispatchJoins{}` — the histogram of
dispatch-join widths at virtual sites; `suspendCrossingSlices` — slices
whose trace crosses a suspend boundary. Also:
`bytecodeSummaries` — dependency summaries (origin `bytecode`) that a
workspace call site actually applied with a taint move — the gate's
producer-named numerator, never a count of every jar function summarised;
`crossDependencyBytecodeSlices` — slices whose trace enters a jar the tier
lowered AND whose boundary origins carry `bytecode`. Also:
`maxObservedDepth` — the deepest named-hop count any published slice
carries ("how deep does kosi actually go" as a report field, not a review
anecdote); `depthHistogram{}` — slice count by frame count, exact buckets;
`dispatchWidthHistogram{}` — targets CONSIDERED per virtual hop,
pre-narrowing (where `dispatchJoins{}` counts APPLIED summaries — both
stay because the bench reads the old one); `truncations{}` — every dataflow
cap that bound the run, by published name, with its cut count. Empty
`truncations{}` is the claim "no cap bound", which is what the deep tier's
gate asserts. Three kinds there COARSEN rather than cut, and their
`dataflow-truncated` diagnostic says so: `summary-path-widening` (facts
whose access paths were widened), `summary-scc-adaptive-widening` (SCCs
still moving with an exploding key, switched to widening) and
`summary-fact-explosion` (single visits that passed 10,000 facts on one
key or 500,000 derived facts, and widened themselves). A widened path
(`a.*`) matches every deeper reader and writer, so widening can add a flow
(an over-approximation) and never drops one; the count covers every
widening (the normaliser's, each collapsed cycle, each widened summary
path). `--dataflow-path-widening` turns widening on for the whole run and
is echoed in `options`.
`convergence{}`, present only when non-empty, counts aids that cost no
flow: `summary-scc-join`, SCCs still changing after four visits per member
and made monotone by joining each member's previous summary. A join keeps
every effect an earlier iterate had, so it can over-approximate and never
drops one; its diagnostic is `dataflow-convergence`. Narrowing modes (`reachable`, `crypto`) recompute the depth
measurements from the surviving slices and leave the run-level
`dispatchWidthHistogram`/`truncations` alone.

### dataFlow.summaries[] — FlowSummary

One entry per workspace function the summary fixpoint ran over (origin
`computed`, or `recursive-approx` when its SCC hit the iteration budget),
plus one per pack entry that actually moved taint at a call site (origin
`pack`, shaped by the pack entry itself), plus — under `--deps` — one per
dependency summary a workspace call site actually applied (origin
`bytecode`: a fixpoint over a jar's lowered body; the tier's approximation
state stays visible in `stats.sccIterationCapHits` over `stats.sccsProcessed`).
Parameter ids are `p<i>` over the
function's parameter list (dispatch receiver first when present).

| Attribute | Type | Purpose |
| --- | --- | --- |
| `functionId`, `function` | string | the function's canonical name (or the pack entry's pattern for pack-origin summaries) |
| `parameterNames[]`, `parameterTypes[]` | string[] | the parameter list the `p<i>` ids index |
| `paramToReturn[]` | string[] | parameters whose taint reaches the return value |
| `paramToReturnFields[]` | string[] | parameter-object FIELDS reaching the return's same field, as `p<i>.<suffix>` — `fun get(raw: String) = Session(token = raw)` publishes `p1.token`: the callee stored the argument into the returned object's field, and the caller reads it back off the result |
| `sourceFieldWrites[]` | string[] | taint born at a source INSIDE the callee and stored into parameter i's object, as `p<i>.<suffix>:<category>` — after the call, the caller's argument carries the write (`fun taint(job: Job) { job.command = readLine() }`) |
| `invokes[]` | string[] | what the body passes when it invokes a function-valued parameter — `p<j>(arg<k>)<-p<i>` (my parameter i's taint) or `p<j>(arg<k>)<-source:<category>` (a source born in me). This is the channel that lets a passed lambda's body consume taint that never leaves the callee |
| `invokedArgSinks[]` | string[] | sinks the body reaches with an argument it handed to an invoked function-valued parameter, as `p<j>(arg<k>).<path>` — the DSL builder's channel: `b.block(); b.go()` inside the callee sinks the very object it passed as argument k of the lambda, so a lambda that writes its capture into that argument's field (the write is the lambda's own `paramFieldWrites`) reaches that sink |
| `paramToParam[]` | string[] | write effects `p<i>->p<j>` (parameter i's taint lands on parameter j) |
| `paramToReceiver[]` | string[] | parameters whose taint is stored into the receiver |
| `paramToSink{}` | map<string, int[]> | parameter -> argument indexes of the sinks it reaches inside the callee |
| `sourceReturns[]` | string[] | categories born at a source call inside the body and returned |
| `sanitizes[]` | string[] | categories a pack sanitizer inside the body clears |
| `accessPaths{}` | map<string, string> | parameter -> the receiver access-path suffixes its taint is written to (`\|`-separated) |
| `origin` | string | `computed` (a real fixpoint over the body), `pack` (a pack entry supplied the effect), `bytecode` (a fixpoint over a dependency jar's lowered class file), `recursive-approx` (the workspace SCC hit its iteration budget; last iterate), `default` (the `--unknown-call` fallback at a call site, no body seen) |

A higher-order note: a lambda VALUE passed to a workspace callee is itself
summarised (the lowering extracts the body; `KirLambda.captures` name the
enclosing registers bound at application time). A `summary-iteration-cap`
diagnostic names SCCs that hit the budget; a `dispatch-join-width`
diagnostic names virtual sites whose join exceeded the width budget; a
`lambda-unresolved` diagnostic names lambda values (callable references,
local functions) with no extractable body.

### dataFlow.patterns — ModelPackRef

The effective pack: `builtin` names, `user` names, and the five entry counts
(`sourceCount`, `sinkCount`, `passthroughCount`, `sanitizerCount`,
`effectCount`). These are PACK sizes — the matched SITES in code are
`stats.sourceCount`/`stats.sinkCount`.

## apiEndpoints — ApiEndpoint (resolved tier)

Inbound entry points, one object per route/component. `framework` is a
closed vocabulary — the shipped `endpoints-pack-v0.json` ids: `android`,
`android-provider`, `aws-lambda`, `azure-functions`, `graphql`, `grpc`,
`http4k`, `javalin`, `ktor`, `micronaut`, `quarkus`,
`quarkus-reactive-routes`, `ratpack`, `servlet`, `sparkjava`,
`spring-actuator`, `spring-messaging`, `spring-mvc`, `spring-webflux`,
`springdoc`, `vertx`, plus the pseudo-framework `unattributed`. That value is a
routing call whose shape matched a DSL (`get("/x") { }`) but whose
framework no import or resolved receiver proves; it is never guessed onto
a framework, and its `foundBy` is `dsl-unattributed`. `foundBy` names HOW the endpoint was found:

- `annotation`: a mapping annotation at its resolved FQN, including a
  composed or meta-annotated one and a server-side `@HttpExchange`
  inherited from an interface. A mapping on a base class or an interface
  default method is published once per analysed controller that inherits
  the member without overriding it — through an unmarked class in between
  that overrides it without re-mapping it too — under that controller's own
  class-level path, or when it declares none the NEAREST one on its
  hierarchy the way Spring's merged-annotation search finds it (the class,
  its interfaces, then its superclass, recursively). The subclass must
  carry the controller marker itself and be concrete; an overload (same
  name, other parameter types) is not an override; `handlerSymbol` names
  the declaring member. A mapping path written as a constant, a template
  (`"${API}/x"`) or a concatenation folds against the analysed sources the
  way the compiler scopes the name — enclosing classes, the file's imports,
  its package, its star imports — never a same-named constant elsewhere; one
  that does not fold is `pathUnresolved`.
- `dsl`: a routing call, with the handler resolved to the extracted lambda
  body. This also covers:
  - registrations in code, such as Spring Boot's `ServletRegistrationBean`
    and `FilterRegistrationBean` and the WebSocket and STOMP handshake
    registries;
  - routes registered in a loop over a literal collection (`for (m in
    listOf(HttpMethod.Get, ..)) { method(m) { } }`), one route per element,
    with a destructured `(verb, path)` pair kept together. A `forEach` or
    `onEach` lambda's element parameter binds the same way
    (`listOf("/x", "/y").forEach { get(it) { } }`), and so does a local
    `val` holding the literal. A path that does not fold, including a loop
    over a parameter, a mutated collection, a top-level `var` something
    reassigns, or `forEachIndexed`, is published with an empty
    `pathTemplate` and `pathUnresolved`, never under a name taken from the
    code. A constant path argument (`get(Paths.USERS) { }`) resolves in the
    reading function's scope, never to a same-named constant elsewhere, and
    is never read as the route's verb.
- `manifest`: an Android component.
- `descriptor`: a `web.xml` servlet mapping.
- `implicit`: a route that has no handler in the source. These are served
  because of a dependency plus config:
  - Spring Data REST repository resources;
  - Actuator endpoints, filtered by
    `management.endpoints.web.exposure.include`/`exclude`, under
    `management.endpoints.web.base-path` and renamed by `path-mapping.<id>`;
  - springdoc's `/v3/api-docs` and Swagger UI.

The framework match is on type identity. An annotation the classpath
resolves is matched at its resolved FQN. One the classpath cannot resolve
is read at the FQN its file's explicit import names, which is Kotlin's own
resolution rule. A star import counts only when exactly one star package
holds a pack-modelled FQN of that name. Such a run carries the
`annotation-import-resolved` diagnostic. A same-named annotation from
another package never matches, so a homonym still never becomes an
endpoint.

| Attribute | Type | Notes |
| --- | --- | --- |
| `id` | string | `ep-NNNNNN`, assigned after sorting |
| `framework` | string | pack vocabulary, above |
| `httpMethod` | string[] | empty for RPC and for methods left open (`@RequestMapping` without a method); a mapping whose pack row names a `methodArgument` takes the site's own list (`@RequestMapping(method = [RequestMethod.POST])` → `["POST"]`). **Naming quirk, deliberate:** the JSON key is SINGULAR (`httpMethod`) while it holds an ARRAY — the internal schema field is `httpMethods`. This mismatch already cost cdxgen every verb (its collector read the plural key and got `undefined`, since fixed), and the singular key is now load-bearing for the cdxgen join and its OpenAPI naming convergence, so it stays. Consumers must read `httpMethod` and expect a list. |
| `pathTemplate` | string | the deployment base path first: per framework and per module, from that framework's own keys. Examples: `server.servlet.context-path`, `spring.mvc.servlet.path`, `spring.webflux.base-path`, `spring.data.rest.base-path`, `quarkus.http.root-path`, `micronaut.server.context-path`. Config is read the way a default Spring Boot run serves it. The base `application.*` and `application-default.*` files count. A key set only in another profile's file is profile-dependent, so it is unprovable and yields `pathUnresolved`. Two files of equal rank that disagree make the key unknown, and kosi never picks whichever file sorted first. Test resources are ignored. A base path set in code counts too: Javalin's `contextPath` and Ktor's `rootPath` on the engine environment. Two values in one module make it unproven (`pathUnresolved`). Then the class-level prefixes are composed (`/admin` + `/users`), including an http4k `"/api" bind routes(..)` mount and a JAX-RS sub-resource locator's path (§3.4.1). One spelling is published for every framework's syntax. An optional segment (Ktor `{id?}`, Azure `{id:int?}`) becomes one endpoint per URL it serves (`/user/{id}` and `/user`), since OpenAPI has no optional path parameter. A tailcard (`**`, Ktor `{...}`/`{rest...}`) is `**`; read from the framework's `pathArguments` in order (Spring: `value`, then `path`), and a mapping naming several paths publishes one endpoint per (class prefix, path) pair. The class prefix is the one declared in the handler's OWN file: a canonical name repeated across app modules is not one class; Android uses the action or component name; gRPC uses `/<Service>/<Method>` |
| `pathParameters` | string[] | `{id}` template parameters |
| `handlerSymbol` / `handlerCanonicalName` | string | the canonical name of the handler; EMPTY when no handler could be named — an Android component that declares no lifecycle override of its own, so the framework's is what runs. The resolved-handler gate counts empty as unresolved. Empty does NOT mean the component went unread: see `substantiated` |
| `substantiated` | boolean | whether kosi READ the code behind this endpoint. `true` by construction for annotation and DSL endpoints — they exist because a declaration was read. For a manifest component it is true exactly when the component's CLASS is among the analysed declarations, matching `Outer$Inner` and `Outer.Inner` as the one class they are. `false` says "the manifest declares this attack surface and kosi read none of it" — a library component, or a run that discovered none of the sources — and is counted in the `endpoint-unsubstantiated` diagnostic. A published endpoint is never a claim about behaviour that was not read |
| `exported`, `permissions`, `deepLinkHosts` | Android only | from the manifest; `exported` falls back to the intent-filter rule |
| `reachableSources` | string[] | the source categories the handler introduces (`untrusted-input` under `--endpoint-sources` when a flow enters here) |
| `routedBy` | RoutingAnnotation[]? | the annotations that route requests to the handler, see below. Absent when something else does: a routing call, a descriptor, a manifest or a supertype such as that of a gRPC service |
| `sliceIds` | string[] | endpoint-rooted slices (same flag) |
| `foundBy` | string | `annotation` \| `dsl` \| `dsl-unattributed` \| `manifest` \| `descriptor` \| `implicit` (above) |
| `anyMethod` | boolean? | present (`true`) only when the framework serves EVERY HTTP method at this route: `@RequestMapping` or `@HttpExchange` without `method`, a servlet, Vert.x `route()` or `routeWithRegex()`. `httpMethod` is then empty by design. An empty `httpMethod` WITHOUT this flag means kosi could not resolve the method |
| `pathUnresolved` | string? | present only when `pathTemplate` is known to be INCOMPLETE, and names why. Examples: a base-path key set to different values in one module's config files, a `setBasePath(..)` argument that did not fold, a DSL route's own path argument computed at run time, a mapping path held in a constant (or a template or concatenation over one) that neither the classpath nor the analysed sources fold (a constant from a library off the classpath, or a name its scope holds ambiguously), a Vert.x `*WithRegex` route (a regex, not a template), or a class that declares no route of its own. Counted in the `endpoint-path-unresolved` diagnostic. Absent means the template is the full served path as far as the analysed sources and config say |
| `transport` | string? | present only for an endpoint NOT served over HTTP: `messaging`, `grpc`, `android`, `function`. Absent means HTTP |

### apiEndpoints[].routedBy: RoutingAnnotation

| Attribute | Type | Notes |
| --- | --- | --- |
| `name` | string | the full name of the framework's annotation |
| `libraryPurl` | string? | the purl of the library that holds it, under the same rule as `usages[].libraryPurl`. Absent when it is not certain |
| `position` | Position | where the source has the annotation. A usage of the kind `annotation` is at the same place |

The list has the annotation that maps the function, the one with its path when
that is separate (`@GET @Path("/x")`), and the one with the path of the class,
such as `@RequestMapping`, `@Path` or Micronaut's `@Controller`. For an inherited
mapping these are on the overridden member and its class. When the project has an
annotation of its own that carries the mapping, also over several steps, `name`
and `libraryPurl` are those of the annotation of the framework at the end, and
`position` is where the project's annotation is used. The same holds for an
annotation that a library builds from those of the framework, when its jar is on
the classpath. The arguments given to such an annotation reach the framework's
through `@AliasFor`. An annotation of the project that only has the name of one
of a framework routes nothing. For a JAX-RS method
designator of the project that is `HttpMethod`. An annotation that only marks a
component, such as Spring's `@Controller` and `@RestController`, routes nothing
and is not in the list.

## services — ServiceRef and urls — UrlEvidence (resolved tier)

Outbound client calls the pack's `outbound[]` shapes match
(`java.net.URL`, `DriverManager.getConnection`, OkHttp, Retrofit, Ktor
client, RestTemplate, Redis, Kafka). Every value carries its
`resolution`: `literal` (a string constant), `folded` (const-folded from
a `const val` or a string template), `config` (resolved through
`application.yml`/`.properties`/`BuildConfig`), `env` (an
`System.getenv` read — the KEY is the evidence; kosi never reads the
analysed build's environment), or `unresolved` (never a guess). An
unresolved value kosi cannot render at all (a `URI` object, a computed
value) is named `<unresolved>`, never after an internal register, and
publishes no endpoint (nor does a key-less `${env}` read): it names no
value, and a consumer joining by endpoint would pool every such call site. `urls[]`
carries the same values with their enclosing symbol.

## securitySignals — SecuritySignal

| Attribute | Type | Purpose |
| --- | --- | --- |
| `code` | string | closed vocabulary (02-ARCHITECTURE.md §8); `native-interop`, `unsafe-interop` and `trusted-proxy-config` emit today |
| `message` | string | human explanation naming the seam |
| `modulePath`, `purl` | string | attribution (empty for cinterop `.def` files, which are not module sources) |
| `filePath` | string | relative path, or the `.def` file's repo-relative path |
| `position` | Position | 1-based |
| `symbol` | string? | the attaching symbol (the `external fun`'s canonical name, the function containing the `loadLibrary` call, the `.def` file path) — the key corpus `fn=` matching uses |

Emitted by structure, never by name heuristics: an `external` MODIFIER on a
lowered function (JNI seam), a RESOLVED `System/Runtime.loadLibrary|load`
call (the binding site), and `.def` files under the conventional cinterop
source-set directories (`nativeInterop/cinterop`, `cinterop`). A function
merely NAMED like a native one is a corpus negative, not a finding.

## memorySafetyFindings: MemorySafetyFinding

The native-boundary memory-safety findings, in the shape the three analyzers
share (`scripts/memsafe/README.md` in cdxgen-plugins-bin). The resolved tier
lowers the workspace to the KIR the collector reads; the syntax tier lowers
no IR, so its reports carry the empty array.

| Attribute | Type | Purpose |
| --- | --- | --- |
| `ruleId` | string | one of the ten `KOSI-MS-*` rules in `scripts/memsafe/rules.json`; the registry is the only id-to-metadata map |
| `cwe` | integer | the one CWE this finding reports (UNSAFE-002 picks 415, 416 or 401 per site) |
| `kind`, `severity`, `confidence` | string | the rule's registry values; UNSAFE-002 picks its confidence per CWE through the registry's `confidenceByCwe` |
| `message` | string | names the API and the function; never an argument or source-text value |
| `file`, `line`, `column` | string/int | the call site, relative to the analysed root, 1-based |
| `function` | string | the enclosing function's canonical name, the call graph's name |
| `purl` | string? | the component a dependency-tier finding is evidence about; absent in the project's own code |
| `flow[]` | step list | `{file, line, column, role, note}` steps: what contributed, with the API or fact named, never source text |
| `fingerprint` | string | 16 lowercase hex characters, stable over edits that move the site, so a run baselines against another |

The rules (the kosi plan registers ten): JNI-001, a native-method call whose
length is not the buffer's extent; JNI-002, untrusted data reaching a native
argument; UNSAFE-001, an Unsafe read or write beyond the extent the code
allocated; UNSAFE-002, the allocator lifecycle (double free 415, use after
free 416, leak 401); FFM-001 and FFM-002, the restricted `reinterpret`
shapes; JNA-001, Pointer offsets beyond the known extent and a Pointer built
from untrusted data; KN-001 and KN-002, the `kotlinx.cinterop` scope and
StableRef lifetimes; BUF-001, a direct ByteBuffer's reflected address passed
on. The rules stay silent where a fact is unknown, which is the difference
between a review candidate and a false positive.

The same collector emits the `unsafe-interop` security signal for every
boundary site no rule flagged, so the inventory stays visible on reports
where nothing is wrong. `--sarif-out` renders findings beside the data-flow
slices (the shared SARIF layout, `scripts/memsafe/golden-sarif.json`), and a
run with findings but no data flow writes the findings alone instead of
refusing: the inventory needs no taint engine.

## trusted-proxy-config: the forwarded-header switch

The `trusted-proxy-config` signal code marks where the code turns on handling
of the client-supplied `Forwarded` and `X-Forwarded-*` headers. The
`message` names the framework; a deployment is exposed only when the proxy in
front passes those headers through, which no source scan can see. The rules
key on the framework's own resolved symbol, and an explicitly off value
emits nothing. The signal's `symbol` is the function that flips the switch,
or `<config file>#server.forward-headers-strategy` for the property:

- Spring `ForwardedHeaderFilter` (both header families), unless it is in
  remove-only mode (`setRemoveOnly(true)`, which strips the headers).
- Tomcat `RemoteIpValve` (X-Forwarded-*).
- Jetty `ForwardedRequestCustomizer` (the RFC 7239 `Forwarded` header).
- Ktor's `ForwardedHeaders` and `XForwardedHeaders` plugins, by the resolved
  config type of the `install` call.
- `server.forward-headers-strategy` in the application config files:
  `native` (the container's X-Forwarded-* handling) or `framework`
  (Spring's filter, both families); `none` emits nothing.

## crypto — CryptoEvidence (resolved tier)

`assets[]` name algorithms and transforms with their parsed shape:
`algorithmFamily`, `primitive`, `mode`, `padding`, `keySizeBits`,
`curve` — every one read from the shipped mapping table
(`crypto-mappings-v0.json`), never inferred. `AES` alone is reported as
`AES` without a mode or padding: the JCA's defaults are the JCA's
business. `resolution` is the value's provenance (`literal`/`folded`/
`config`/`env`/`unresolved`) and `form` its syntactic shape
(`literal`/`const`/`template`/`config`) — the gate counts mode/padding
extraction per form. `materials[]` carry secret material BY NAME (kind,
file, position) — never a value. `findings[]` are the mapping rows' risk
codes (`ecb-mode`, `weak-digest`, `weak-cipher`, `weak-key`,
`insecure-tls-version`, `jwt-alg-none`, `trust-all-manager`,
`predictable-random`, `low-iteration-pbkdf2`). Crypto-flow slices are ordinary
`dataFlow.slices[]` whose source is a `hardcoded-secret` literal source
(the pack's `literalSources[]` name rule) and whose sink is
`crypto-asset` or `insecure-tls`.

`operation` is the JCA service whose `getInstance` named the algorithm:
`Cipher`, `MessageDigest`, `Mac`, `Signature`, `SecretKeyFactory`,
`KeyFactory`, `SSLContext`, `KeyStore`, `KeyGenerator`, `KeyPairGenerator`,
`AlgorithmParameterGenerator`, `KeyAgreement`, `KEM` or `KDF`. Each such call
adds an asset and an `operations[]` entry, whose `kind` is the same value, at
the call site. Kotlin and Java sources are read alike, with or without a
provider argument, including a class the attached JDK does not have (`KDF`
before JDK 25). Names match the mapping table without regard to case or
alias, and are reported in the table's spelling (`ARCFOUR` as `RC4`,
`DiffieHellman` as `DH`). A name the code does not prove (a parameter, for
example) gives an asset named after the service with `resolution:
unresolved`.

For `KeyGenerator`, `KeyPairGenerator` and `AlgorithmParameterGenerator`,
`keySizeBits` and `curve` come from the `initialize`/`init` calls made on that
generator: an int argument, `RSAKeyGenParameterSpec`, `DSAGenParameterSpec`,
`DHGenParameterSpec`, `ECGenParameterSpec` or `NamedParameterSpec`. A
parameter set narrows the name (`XDH` with `NamedParameterSpec.X25519` is
reported as `X25519`). A generator with no such call, or with a size that is
not constant, has a null `keySizeBits`; the table's default is not used. Two
different sizes (on two branches, or in two calls) give two assets. A curve
spec that goes to a generator adds no asset of its own. A generator passed to
another function, returned, or captured by a lambda is not followed. The
`weak-key` finding is an RSA, RSASSA-PSS, DSA or DH size below 2048 that the
code states. `KeyFactory`, `KeyAgreement`, `KEM` and `KDF` assets carry no
key size.

An `operations[]` entry of these three generators repeats the `keySizeBits` and
the `curve` its generator was given, so that two assets of one algorithm can
each be tied to a line. Both keys are left out when the code states no value,
and a generator given two sizes has an operation for each.

`assets[]`, `operations[]` and `findings[]` entries about one use of an
algorithm may carry `algorithmArgumentKind`, which says how the argument that
chooses the algorithm was written. Both fields are left out when nothing can be
shown, so a missing field means unknown.

| Kind | Meaning |
|---|---|
| `literal` | A string literal at the call, or an enum constant or static field written directly in a JWT `signWith`. |
| `constant` | A `const val`, a `val` with one known value, a static final Java field, a template of constants, or a `var` with one value. |
| `configuration` | `System.getenv`, `System.getProperty`, `Properties.getProperty`, Spring `Environment.getProperty`, or a Spring `@Value` placeholder. `?: "..."` and a literal default stay `configuration`. |
| `parameter` | A parameter of the enclosing function or constructor, passed on unmodified, including one with a default value. A `val` constructor property (or a `val` holding a constructor parameter) read on the same instance counts, because the value is still the caller's. |
| `conditional` | One of several known constants: an `if` or `when` over constants, an element of a `listOf`/`mapOf` of constants picked at run time, an enum property or name, or a `var` whose values are all known. |

`algorithmArgumentKey` is the name of the environment variable or property, and
appears only with `configuration` when that name is a literal or constant. The
value read is never reported.

The argument read is the name given to `getInstance`. A curve or a key size
given to a generator does not change it, because `getInstance` chose the
algorithm. When a parameter spec names the algorithm (`NamedParameterSpec` for
`X25519` on an `XDH` generator) or a curve spec has an asset of its own
(`ECGenParameterSpec`), the spec's argument is read instead.

The fields are absent for a value changed on the way, a property with a custom
getter or delegate, an open or overridden property, a lambda parameter, the
result of another function, a `var` with an unknown value, and two calls on one
line that disagree. In Java sources only a string literal given to
`getInstance` is read.

`securitySignals` is POPULATED — `native-interop` emits on a JNI seam, a
resolved `loadLibrary` binding site and a cinterop `.def` file, three rows on
the `native-interop` fixture. Two earlier readings of this document said the
field was reserved and empty, which was true when the envelope was defined
and has not been since; a consumer that skipped it on that advice skipped real
findings. The vocabulary is closed (02-ARCHITECTURE.md §8), so a new code is a
schema event and not a surprise.
