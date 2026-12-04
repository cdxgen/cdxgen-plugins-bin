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
 * lowered KIR functions and Java declarations never enter the KIR, so the
 * pinned JDK tree (Java only) yields no findings by construction; the bench
 * row fails on [measuredNothing] instead of passing. The arm needs Java body
 * lowering or a Kotlin negative-control corpus.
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
     * The smallest share of the parsed callables the lowering must have
     * reached for a gated run to count as having measured the tree.
     */
    const val MIN_LOWERED_RATIO = 0.25

    /**
     * Whether a gated run measured (almost) nothing. A ceiling of zero passes
     * trivially when the analysis lowered no function bodies, because there
     * are no findings to count; that green build measures nothing, the shape
     * the warmed-classpath guard covers for the vuln tier. The memory-safety
     * rules read lowered KIR functions, so [functionsLowered] is the count the
     * rules actually walk, and it is compared against [callablesParsed], the
     * callables the parse found: a tree of which a few Kotlin functions lower
     * while the rest (Java, whose declarations never enter the KIR) stay
     * unread is as unmeasured as one with none. The bench runner fails the
     * row when this returns true.
     */
    fun measuredNothing(functionsLowered: Int, callablesParsed: Int): Boolean =
        functionsLowered == 0 || functionsLowered.toDouble() < callablesParsed * MIN_LOWERED_RATIO
}
