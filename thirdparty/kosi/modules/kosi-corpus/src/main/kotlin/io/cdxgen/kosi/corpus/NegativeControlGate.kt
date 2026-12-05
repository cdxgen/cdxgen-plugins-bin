package io.cdxgen.kosi.corpus

import io.cdxgen.kosi.schema.MemorySafetyFinding

/**
 * The negative-control gate behind corpus.toml's `max_high_findings`. An arm
 * whose sources are clean by construction (the jdk-foreign arm: the JDK
 * `test/jdk/java/foreign` suite, pinned by the FFM rules' plan section as the
 * negative control) cannot carry `kosi:want-not` annotations, because the
 * sources belong to upstream and not to this corpus. The gate takes the
 * findings themselves instead: a HIGH-confidence memory-safety finding on
 * such a tree is a false-positive candidate by definition, and the violation
 * line names the rule id and the file so the candidate can be reduced
 * without re-running the arm.
 *
 * The gate only means something once the arm lowers code. The rules read
 * lowered KIR functions, so the gate compares each language's lowered
 * functions with that language's parsed callables in [vacuityReason]: a
 * tree whose bodies never lowered yields no findings by construction, and
 * that green build measures nothing. The bench row fails on the reason
 * instead of passing.
 */
object NegativeControlGate {

    /**
     * The confidence level the gate counts. Only HIGH counts, which follows
     * the literal wording of issue 187's done-when: the FFM rules report
     * FFM-001 at medium confidence and FFM-002 at low, so a false positive
     * from either cannot trip this gate. Counting medium would be a
     * maintainer decision.
     */
    const val GATED_CONFIDENCE = "high"

    /**
     * The violation lines for HIGH-confidence findings when their count is
     * past [maxHigh] (the entry's declared ceiling; the jdk-foreign arm pins
     * 0). Every HIGH finding is listed once the ceiling is exceeded, because
     * which of them is the false positive is not knowable from the count.
     * Sorted by the finding comparator so the lines are stable across runs.
     * Empty when the arm is within its ceiling, which is the pass condition.
     */
    fun violations(findings: List<MemorySafetyFinding>, maxHigh: Int): List<String> {
        require(maxHigh >= 0) { "max_high_findings must not be negative" }
        val high = findings
            .filter { it.confidence == GATED_CONFIDENCE }
            .sortedWith(MemorySafetyFinding.COMPARATOR)
        if (high.size <= maxHigh) return emptyList()
        return high
            .map { finding ->
                "HIGH-confidence memory-safety finding ${finding.ruleId} at ${finding.file}:${finding.line} " +
                    "in ${finding.function} (false-positive candidate on clean-by-construction sources)"
            }
    }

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
     * language asked to lower most of what it declares: [functionsLowered]
     * minus [functionsLoweredJava] for Kotlin, [functionsLoweredJava] for
     * Java. A total is never a numerator here. Lowering counts property
     * accessors, initializers and init blocks as functions, so a Kotlin
     * total can dwarf a Java denominator, and before the split a few hundred
     * top-level Kotlin properties stood in for a tree of Java bodies nobody
     * read. A language with zero parsed callables imposes no requirement;
     * a language whose callables went half-unlowered names itself in the
     * reason, so the bench row says which half of the tree was never read.
     */
    fun vacuityReason(
        functionsLowered: Int,
        functionsLoweredJava: Int,
        kotlinCallables: Int,
        javaCallables: Int,
    ): String? {
        if (kotlinCallables + javaCallables == 0) {
            return "the run lowered $functionsLowered function(s) over " +
                "$kotlinCallables Kotlin and $javaCallables Java parsed callable(s)"
        }
        val short = buildList {
            val kotlinLowered = functionsLowered - functionsLoweredJava
            if (!loweredMost(kotlinLowered, kotlinCallables)) {
                add("Kotlin lowered $kotlinLowered of $kotlinCallables parsed callable(s)")
            }
            if (!loweredMost(functionsLoweredJava, javaCallables)) {
                add("Java lowered $functionsLoweredJava of $javaCallables parsed callable(s)")
            }
        }
        if (short.isEmpty()) return null
        return "most callables went unlowered: " + short.joinToString("; ")
    }
}
