package io.cdxgen.kosi.schema

/**
 * Report stats (03-SCHEMA.md). The full key set is always emitted so consumers
 * can rely on it; phases that do not populate a counter emit zero rather than
 * omitting the key, and the diagnostic log explains why a counter is zero.
 *
 * Deliberate deviation from the v1 sketch, recorded for the PR: the
 * `analysisMillis` and `peakRssBytes` keys are NOT in the report. Embedding a
 * process's own timings inside an artifact whose contract is byte-identical
 * output makes the contract impossible; wall clock and peak RSS are measured
 * by the bench harness (BenchResult), which is a measurement tool, not a
 * deterministic artifact.
 */
data class Stats(
    val fileCount: Int,
    val declarationCount: Int,
    val usageCount: Int,
    val importCount: Int,
    val resolvedCallRatio: Double,
    /**
     * The denominator and numerator of [resolvedCallRatio], published next to
     * it: a ratio of 0.0 over zero calls (a fixture with no call expressions)
     * and a ratio of 0.0 over 400 calls (a resolved tier that resolved
     * nothing) are the same number and opposite facts. An unbroken-down
     * metric is not a result — the same reason `sliceCount` travels with
     * `connectivity`.
     */
    val callsTotal: Int,
    val callsResolved: Int,
    val unknownCallPropagations: Int,
    val loweringFailures: Map<String, Int>,
    /**
     * How many functions the lowering attempted — the denominator the
     * loweringFailures map was computed over. "0 failures" means nothing
     * until the function count says what was lowered; the map and the count
     * travel together (the gate's rule for the lowering rate).
     */
    val functionsLowered: Int,
    /**
     * How many Java callables (methods and constructors that carry a body)
     * the Java half of the lowering (see JavaKirLowering) lowered with no
     * failure counted. It is not a share of [functionsLowered], which counts
     * every body attempted, initializers included, whether or not it lowered
     * in full. The negative-control bench splits the lowering coverage per
     * language against that language's parsed callables, so a Java-only tree
     * passes only when most of its Java callables were read in full, and a
     * Kotlin function count can never stand in for Java bodies.
     */
    val functionsLoweredJava: Int = 0,
    /**
     * How many of [functionsLowered] the Java half attempted, with or
     * without failures. [functionsLowered] minus this is the Kotlin half's
     * attempt count, which the bench's coverage check compares with the
     * Kotlin parsed callables.
     */
    val javaFunctionsAttempted: Int = 0,
    val fixpointCapHits: Int,
    /**
     * How many functions the taint engine's worklist actually ran over —
     * the denominator [fixpointCapHits] was measured against, exactly as
     * [functionsLowered] is the denominator of [loweringFailures]. Zero with
     * no flow run (the syntax tier, or `--dataflow none`); a run that
     * analysed something never publishes the cap count without it.
     */
    val functionsAnalysed: Int,
    /**
     * Call sites where what runs is a function VALUE and the engine could
     * not name which function that is — a `FunctionN.invoke`, or a call on an
     * interface with no implementation the workspace carries, whose receiver
     * holds no known function.
     *
     * The taint stops at such a site. Before this count there was no way to
     * tell that apart from code with no flow: the report was byte-identical
     * either way, so "kosi found nothing" meant both "there is nothing" and
     * "there is something I cannot follow". `callgraph-unresolvedCalls` has
     * said this about the call graph since P8; this is the taint engine's
     * equivalent, and the same rule applies — counted, never silently absent.
     */
    val unnameableInvokes: Int = 0,
    val sourceCount: Int,
    val sinkCount: Int,
    val sliceCount: Int,
    val crossDependencySliceCount: Int,
    val crossModuleSliceCount: Int = 0,
    val reachableSliceCount: Int,
    /** SCCs the summary fixpoint processed — the cap counter's denominator. */
    val sccsProcessed: Int = 0,
    val sccIterationCapHits: Int = 0,
    /** Slices whose source and sink are separated by a suspend boundary. */
    val suspendCrossingSliceCount: Int = 0,
    /**
     * The `--deps` tier: class-file records whose body does not exist —
     * abstract/interface/native methods, stripped or non-`-parameters` classes,
     * methods the bytecode lowering declines. They are IGNORED ENTIRELY, never
     * concluded about: an empty body is indistinguishable from a no-op, so a
     * record summarised as "no flow" would be an invented sanitiser. The count
     * is the population excluded from every dependency-tier denominator.
     */
    val bodylessRecords: Int = 0,
    /** Classes actually lowered from dependency jars (the tier's denominator). */
    val dependencyClasses: Int = 0,
    /** Dependency methods lowered WITH bodies (the summary count's denominator). */
    val dependencyFunctions: Int = 0,
    val truncations: Map<String, Int>,
    /**
     * Skips BY POLICY (`generated-functions` under
     * `--dataflow-skip-generated`) — deliberate, lossless exclusions whose
     * summaries still apply. Beside [truncations] so the two vocabularies
     * stay separate: a cap that binds is a defect (09-PRECISION §3b), a
     * policy skip is working as intended.
     */
    val policySkips: Map<String, Int> = emptyMap(),
    val degraded: String?,
    /** How the classpath was acquired, and what each strategy found. */
    val classpath: ClasspathStats = ClasspathStats(),
    /** Source files discovered against source files present. */
    val sourceCoverage: SourceCoverage = SourceCoverage(),
) {
    fun writeJson(w: JsonWriter, key: String? = null) {
        w.beginObject(key)
        w.num("bodylessRecords", bodylessRecords)
        w.num("callsResolved", callsResolved)
        w.num("callsTotal", callsTotal)
        classpath.writeJson(w, "classpath")
        w.num("crossDependencySliceCount", crossDependencySliceCount)
        w.num("crossModuleSliceCount", crossModuleSliceCount)
        w.num("declarationCount", declarationCount)
        w.str("degraded", degraded)
        w.num("dependencyClasses", dependencyClasses)
        w.num("dependencyFunctions", dependencyFunctions)
        w.num("fileCount", fileCount)
        w.num("fixpointCapHits", fixpointCapHits)
        w.num("functionsAnalysed", functionsAnalysed)
        w.num("functionsLowered", functionsLowered)
        w.num("functionsLoweredJava", functionsLoweredJava)
        w.num("importCount", importCount)
        w.num("javaFunctionsAttempted", javaFunctionsAttempted)
        w.beginObject("loweringFailures")
        for (key in loweringFailures.keys.sorted()) {
            w.num(key, (loweringFailures[key] ?: 0).toLong())
        }
        w.endObject()
        w.beginObject("policySkips")
        for (key in policySkips.keys.sorted()) {
            w.num(key, (policySkips[key] ?: 0).toLong())
        }
        w.endObject()
        w.num("reachableSliceCount", reachableSliceCount)
        w.dbl("resolvedCallRatio", resolvedCallRatio)
        w.num("sccIterationCapHits", sccIterationCapHits)
        w.num("sccsProcessed", sccsProcessed)
        w.num("sinkCount", sinkCount)
        w.num("sliceCount", sliceCount)
        w.num("sourceCount", sourceCount)
        sourceCoverage.writeJson(w, "sourceCoverage")
        w.num("suspendCrossingSliceCount", suspendCrossingSliceCount)
        w.beginObject("truncations")
        for (key in truncations.keys.sorted()) {
            w.num(key, (truncations[key] ?: 0).toLong())
        }
        w.endObject()
        w.num("unknownCallPropagations", unknownCallPropagations)
        w.num("unnameableInvokes", unnameableInvokes)
        w.num("usageCount", usageCount)
        w.endObject()
    }
}

/**
 * The coverage denominator. `discovered` is files[]
 * (.kt/.java); `present` counts the same extensions under the analysed root
 * with the collector's own exclusion policy, so the two numbers answer one
 * question. Kotlinx.coroutines published 1/1 039 as a CLEAN report before
 * this existed; now the ratio is data and a large gap is a diagnostic, not
 * silence.
 */
data class SourceCoverage(
    val discovered: Int = 0,
    val present: Int = 0,
    /**
     * How many of [present] sit under a recognised test directory. A source
     * root is a MAIN source root, so test files are present-but-not-sought:
     * counting them in the denominator makes a repository with a large test
     * suite look like one whose modules were dropped, and those are opposite
     * facts. Both numbers are published; [nonTestRatio] is the one that
     * measures discovery.
     */
    val testPresent: Int = 0,
) {
    /** present == 0 is full coverage of an empty tree, not a division by zero. */
    val ratio: Double get() = if (present <= 0) 1.0 else discovered.toDouble() / present

    /** Discovery against the files a main source root could have held. */
    val nonTestRatio: Double get() {
        val denominator = present - testPresent
        if (denominator <= 0) return 1.0
        return minOf(1.0, discovered.toDouble() / denominator)
    }

    fun writeJson(w: JsonWriter, key: String? = null) {
        w.beginObject(key)
        w.num("discovered", discovered.toLong())
        w.dbl("nonTestRatio", nonTestRatio)
        w.num("present", present.toLong())
        w.dbl("ratio", ratio)
        w.num("testPresent", testPresent.toLong())
        w.endObject()
    }
}

/**
 * The classpath acquisition record. `strategy` names the ONE
 * strategy that produced the attached classpath — or `none` when nothing
 * attached, which is stated EXPLICITLY because a classpath-less run and a
 * run that found nothing produce the same sparse graph and are opposite
 * facts (the measured zero, the healthy-looking zero). `attempts[]`
 * records every strategy the chain tried and whether it fired, so "cache
 * located 4 of 41 declared coordinates" is readable from the report without
 * re-running anything. `note` is portable vocabulary — no absolute paths,
 * which is what keeps the golden digests location-independent.
 */
data class ClasspathStats(
    /** The winning [ClasspathStrategy] id, or `none`. */
    val strategy: String = "none",
    /** Jars the winner attached (the stdlib kosi itself adds is not counted). */
    val entries: Int = 0,
    /** Coordinates or files a fired strategy named but could not attach. */
    val missing: Int = 0,
    /** Attached jars whose version no build file states: the highest cached version stands in. */
    val versionUnknown: Int = 0,
    val attempts: List<ClasspathAttempt> = emptyList(),
) {
    fun writeJson(w: JsonWriter, key: String? = null) {
        w.beginObject(key)
        w.beginArray("attempts")
        for (attempt in attempts) {
            w.beginObject()
            w.num("jars", attempt.jars.toLong())
            w.str("note", attempt.note)
            w.str("strategy", attempt.strategy)
            w.endObject()
        }
        w.endArray()
        w.num("entries", entries.toLong())
        w.num("missing", missing.toLong())
        w.str("strategy", strategy)
        w.num("versionUnknown", versionUnknown.toLong())
        w.endObject()
    }
}

/** One acquisition attempt: jars > 0 means it fired. */
data class ClasspathAttempt(
    val strategy: String,
    val jars: Int,
    /** What the attempt looked at, in portable vocabulary (no absolute paths). */
    val note: String?,
)
