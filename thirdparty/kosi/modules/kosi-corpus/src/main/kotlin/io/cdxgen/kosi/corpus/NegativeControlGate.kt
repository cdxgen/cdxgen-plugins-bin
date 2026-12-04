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
 */
object NegativeControlGate {

    /** The confidence level the gate counts. */
    const val GATED_CONFIDENCE = "high"

    /**
     * The violation lines for HIGH-confidence findings past [maxHigh] (the
     * entry's declared ceiling; the jdk-foreign arm pins 0). Sorted by the
     * finding comparator so the lines are stable across runs. Empty when the
     * arm is clean, which is the arm's pass condition.
     */
    fun violations(findings: List<MemorySafetyFinding>, maxHigh: Int): List<String> {
        require(maxHigh >= 0) { "max_high_findings must not be negative" }
        return findings
            .filter { it.confidence == GATED_CONFIDENCE }
            .sortedWith(MemorySafetyFinding.COMPARATOR)
            .drop(maxHigh)
            .map { finding ->
                "HIGH-confidence memory-safety finding ${finding.ruleId} at ${finding.file}:${finding.line} " +
                    "in ${finding.function} (false-positive candidate on clean-by-construction sources)"
            }
    }

    /**
     * Whether a gated run measured anything at all. A ceiling of zero passes
     * trivially when the analysis lowered no function bodies, because there
     * are no findings to count; that green build measures nothing, the shape
     * the warmed-classpath guard covers for the vuln tier. The bench runner
     * fails the row when this returns true, so the arm cannot go green
     * vacuously while its sources stay unanalysed.
     */
    fun measuredNothing(functionsAnalysed: Int): Boolean = functionsAnalysed == 0
}
