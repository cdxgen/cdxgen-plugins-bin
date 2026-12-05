package io.cdxgen.kosi.corpus

import io.cdxgen.kosi.schema.MemorySafetyFinding

/**
 * The negative-control gate behind corpus.toml's `max_high_findings`. An arm
 * whose sources are clean by construction (the jdk-foreign arm: the JDK
 * `test/jdk/java/foreign` suite, pinned by the FFM rules' plan section as the
 * negative control) cannot carry `kosi:want-not` annotations, because the
 * sources belong to upstream and not to this corpus. The gate takes the
 * findings themselves instead: a memory-safety finding at or above the
 * entry's gated confidence on such a tree is a false-positive candidate by
 * definition, and the violation line names the rule id and the file so the
 * candidate can be reduced without re-running the arm. The gated confidence
 * is `high` unless the entry declares `min_gated_confidence`; the field is
 * only valid next to `max_high_findings`, the ceiling it widens. An arm whose
 * upstream tests misuse an API on purpose lists those findings in
 * `known_findings`; the gate does not count them, and fails an entry that no
 * longer fires.
 *
 * The gate only means something once the arm lowers code. The rules read
 * lowered KIR functions, so the gate compares each language's lowered
 * callables with that language's parsed callables in [vacuityReason]: a
 * tree whose bodies never lowered yields no findings by construction, and
 * that green build measures nothing. A Java callable counts as lowered only
 * when its whole body lowered with no construct counted as a failure, so a
 * tree whose bodies lowered into placeholders does not pass either. The
 * bench row fails on the reason instead of passing.
 */
object NegativeControlGate {

    /**
     * The confidence level the gate counts BY DEFAULT. An entry widens the
     * gate with `min_gated_confidence` (the manifest field), because the
     * default is blind to exactly the rules an arm may exist to police: the
     * FFM rules report FFM-001 at medium and FFM-002 at low, so a ceiling at
     * HIGH never sees a false positive from either. The jdk-foreign arm pins
     * medium; the default stays high so widening is an arm's declaration,
     * never a silent global.
     */
    const val GATED_CONFIDENCE = "high"

    /**
     * The violation lines for findings at or above [minConfidence] (one of
     * [CONFIDENCE_LEVELS]) when their count is past [maxHigh] (the entry's
     * declared ceiling; the jdk-foreign arm pins 0). Every counted finding
     * is listed once the ceiling is exceeded, because which of them is the
     * false positive is not knowable from the count. Sorted by the finding
     * comparator so the lines are stable across runs. A finding matching a
     * [known] entry (same rule, file and function) is subtracted before the
     * ceiling applies, and a [known] entry that matches no gated finding is
     * reported as stale whether or not the ceiling is exceeded. Empty when
     * the arm is within its ceiling and every entry still fires, which is
     * the pass condition.
     */
    fun violations(
        findings: List<MemorySafetyFinding>,
        maxHigh: Int,
        minConfidence: String = GATED_CONFIDENCE,
        known: List<KnownFinding> = emptyList(),
    ): List<String> {
        require(maxHigh >= 0) { "max_high_findings must not be negative" }
        val gate = CONFIDENCE_LEVELS.indexOf(minConfidence)
        require(gate >= 0) { "min_gated_confidence must be one of ${CONFIDENCE_LEVELS.joinToString(", ")}" }
        val gated = findings
            .filter { finding ->
                // A confidence off the ladder is a schema violation, not a
                // gate level: it counts as below the gate, and the schema
                // validators are where it fails.
                val level = CONFIDENCE_LEVELS.indexOf(finding.confidence)
                level >= 0 && level <= gate
            }
            .sortedWith(MemorySafetyFinding.COMPARATOR)
        val stale = known
            .filter { entry -> gated.none { entry.matches(it) } }
            .map { entry ->
                "stale known_findings entry ${entry.rule} in ${entry.file} (${entry.function}) no longer fires; " +
                    "remove it from corpus.toml"
            }
        val counted = gated.filter { finding -> known.none { it.matches(finding) } }
        if (counted.size <= maxHigh) return stale
        return stale + counted
            .map { finding ->
                "${finding.confidence.uppercase()}-confidence memory-safety finding ${finding.ruleId} " +
                    "at ${finding.file}:${finding.line} " +
                    "in ${finding.function} (false-positive candidate on clean-by-construction sources)"
            }
    }

    /**
     * How many gated findings the [known] entries account for, the number
     * the bench row publishes next to the ceiling.
     */
    fun knownMatched(
        findings: List<MemorySafetyFinding>,
        minConfidence: String,
        known: List<KnownFinding>,
    ): Int {
        val gate = CONFIDENCE_LEVELS.indexOf(minConfidence)
        return findings.count { finding ->
            val level = CONFIDENCE_LEVELS.indexOf(finding.confidence)
            level >= 0 && level <= gate && known.any { it.matches(finding) }
        }
    }

    /** Rule, file and function, not line: an upstream edit that moves the statement keeps the entry valid. */
    private fun KnownFinding.matches(finding: MemorySafetyFinding): Boolean =
        rule == finding.ruleId && file == finding.file && function == finding.function

    /**
     * "Most" of a language's parsed callables, as [vacuityReason] reads it:
     * strictly more than half. A language is not asked to lower every
     * callable it parses, because the parse counts declarations the KIR has
     * no body for (abstract and native methods among them) and the lowering
     * counts functions the parse does not (accessors, initializers, lambdas);
     * the two populations overlap without coinciding, and a majority bound
     * is the tightest the mismatch allows.
     */
    const val MIN_LANGUAGE_SHARE = 0.5

    /** Whether one language's lowering covered most of its parsed callables. */
    private fun loweredMost(lowered: Int, callables: Int): Boolean =
        callables == 0 || lowered.toDouble() > callables * MIN_LANGUAGE_SHARE

    /**
     * Why a gated run measured (almost) nothing, or null when it measured
     * something. A ceiling of zero passes trivially when the analysis read
     * no function bodies, because there are no findings to count; that green
     * build measures nothing, the shape the warmed-classpath guard covers
     * for the vuln tier.
     *
     * The memory-safety rules read lowered KIR functions, so coverage is
     * checked PER LANGUAGE against that language's parsed callables, each
     * language asked to lower most of what it declares. The Kotlin figure is
     * the functions the Kotlin half attempted: [functionsLowered] (every body
     * attempted, both languages) minus [javaFunctionsAttempted]. The Java
     * figure is [functionsLoweredJava], the Java methods and constructors
     * whose body lowered with no failure counted; it is not a share of the
     * attempted count, because a body that lowered into placeholders for the
     * constructs it could not perform gives the rules nothing to read. A
     * total is never a numerator here. Lowering counts property accessors,
     * initializers and init blocks as functions, so a Kotlin total can dwarf
     * a Java denominator, and before the split a few hundred top-level Kotlin
     * properties stood in for a tree of Java bodies nobody read. A language
     * with zero parsed callables imposes no requirement; a language whose
     * callables went half-unlowered names itself in the reason, so the bench
     * row says which half of the tree was never read.
     */
    fun vacuityReason(
        functionsLowered: Int,
        javaFunctionsAttempted: Int,
        functionsLoweredJava: Int,
        kotlinCallables: Int,
        javaCallables: Int,
    ): String? {
        if (kotlinCallables + javaCallables == 0) {
            return "the run lowered $functionsLowered function(s) over " +
                "$kotlinCallables Kotlin and $javaCallables Java parsed callable(s)"
        }
        val short = buildList {
            val kotlinLowered = functionsLowered - javaFunctionsAttempted
            if (!loweredMost(kotlinLowered, kotlinCallables)) {
                add("Kotlin lowered $kotlinLowered of $kotlinCallables parsed callable(s)")
            }
            if (!loweredMost(functionsLoweredJava, javaCallables)) {
                add("Java lowered $functionsLoweredJava of $javaCallables parsed callable(s) with no construct failing")
            }
        }
        if (short.isEmpty()) return null
        return "most callables went unlowered: " + short.joinToString("; ")
    }
}
