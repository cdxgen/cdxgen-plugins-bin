package io.cdxgen.kosi.bench

import io.cdxgen.kosi.corpus.NegativeControlGate
import io.cdxgen.kosi.front.Analyzer
import io.cdxgen.kosi.schema.MemorySafetyFinding
import java.nio.file.Files
import java.nio.file.Path
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

/**
 * The jdk-foreign arm's assertion, end to end but offline: a small local
 * fixture directory that mimics the arm's layout (a build-less tree laid out
 * as `test/jdk/java/foreign/`, which discovery scopes as a plain tree, the
 * same shape the sparse JDK checkout lands in), carrying CORRECT FFM usages
 * in Kotlin so the resolved tier lowers real KIR bodies and the FFM rules
 * genuinely evaluate instead of staying silent by construction.
 *
 * The negative-control property (issue 187's done-when): the arm's
 * `max_high_findings = 0` passes over correct usages, and the same gate a
 * bench row enforces names the rule id and file when a finding at or above
 * the arm's gated confidence exists (the arm widens the gate to medium, so
 * an FFM-rule false positive is counted too, not hidden below HIGH).
 */
class JdkForeignArmGateTest {

    /**
     * The fixture tree. Discovery sees no build files, no `src`, and falls
     * back to the whole root (ProjectDiscovery.plainTree), exactly the
     * layout `BenchRunner` materializes for the jdk-foreign entry.
     */
    private fun foreignFixture(): Path {
        val root = Files.createTempDirectory("jdk-foreign-fixture")
        val foreign = root.resolve("test/jdk/java/foreign")
        Files.createDirectories(foreign)
        Files.writeString(
            foreign.resolve("ForeignFixture.kt"),
            """
            // Correct FFM usages, the spellings the memory-safety rules must
            // stay silent on: a reinterpret bounded by the segment's own
            // byteSize, and an address segment reinterpreted into a confined
            // arena rather than one that outlives every scope.
            package test.jdk.java.foreign

            import java.lang.foreign.Arena
            import java.lang.foreign.MemorySegment
            import java.lang.foreign.SymbolLookup

            class ForeignFixture {

                fun goodSized(arena: Arena): MemorySegment {
                    val seg = arena.allocate(16)
                    return seg.reinterpret(seg.byteSize)
                }

                fun goodConfined(lookup: SymbolLookup): MemorySegment {
                    val addr = lookup.find("hash_init").orElseThrow()
                    return addr.reinterpret(64, Arena.ofConfined())
                }
            }
            """.trimIndent() + "\n",
        )
        return root
    }

    @Test
    fun theJdkTierRunsTheResolvedSlotOnly() {
        val slots = Matrix.slotsFor("jdk")
        assertEquals(listOf(MatrixSlot.RESOLVED_LABEL), slots.map { it.label })
    }

    @Test
    fun correctFfmUsagesOnTheForeignLayoutCarryNoHighConfidenceViolation() {
        val fixture = foreignFixture()
        try {
            val options = Matrix.slotsFor("jdk").single().options()
            val report = Analyzer.analyze(fixture, options, "test")
            // The gate must not pass VACUOUSLY: the analysis has to have
            // seen the mimic tree (discovery collected the layout) and the
            // functions lowered, or the negative control proves nothing.
            assertTrue(report.stats.fileCount >= 1, "discovery must collect the fixture's sources")
            assertTrue(report.stats.functionsLowered > 0, "the resolved tier must lower the fixture's functions")
            // BOTH gate widths must stay silent on correct usages: the HIGH
            // default, and the medium gate the arm actually runs, which
            // counts FFM-001 and FFM-002. A medium finding here would mean
            // the mimic tree itself is a false positive.
            for (confidence in listOf("high", "medium")) {
                val violations = NegativeControlGate.violations(report.memorySafetyFindings, 0, confidence)
                assertEquals(
                    emptyList(), violations,
                    "correct FFM usages must not trip the negative-control gate at $confidence, got: $violations",
                )
            }
        } finally {
            fixture.toFile().deleteRecursively()
        }
    }

    @Test
    fun aHighConfidenceFindingFailsTheGateWithItsRuleIdAndFile() {
        // The bench row adds these lines to the failures and fails the run;
        // assert on what a consumer of the failure would read.
        val finding = MemorySafetyFinding(
            ruleId = "KOSI-MS-UNSAFE-002",
            cwe = 416,
            kind = "native-memory-lifecycle",
            severity = "medium",
            confidence = "high",
            message = "message",
            file = "test/jdk/java/foreign/X.java",
            line = 42,
            column = 1,
            function = "test.jdk.X.free",
            purl = null,
            flow = emptyList(),
            fingerprint = "fingerprint",
        )
        val violations = NegativeControlGate.violations(listOf(finding), 0)
        assertEquals(1, violations.size)
        val line = violations.single()
        assertTrue("KOSI-MS-UNSAFE-002" in line, line)
        assertTrue("test/jdk/java/foreign/X.java:42" in line, line)
        assertTrue("false-positive candidate" in line, line)
    }

    @Test
    fun aMediumConfidenceFindingFailsOnlyTheWidenedGate() {
        // The shape the HIGH default hid: an FFM-rule false positive reports
        // at medium, so the arm's min_gated_confidence = medium is what
        // makes this finding a violation instead of an invisible one.
        val finding = MemorySafetyFinding(
            ruleId = "KOSI-MS-FFM-001",
            cwe = 125,
            kind = "unbounded-reinterpret",
            severity = "medium",
            confidence = "medium",
            message = "message",
            file = "test/jdk/java/foreign/Y.java",
            line = 9,
            column = 1,
            function = "test.jdk.Y.widen",
            purl = null,
            flow = emptyList(),
            fingerprint = "fingerprint",
        )
        assertEquals(emptyList(), NegativeControlGate.violations(listOf(finding), 0), "the HIGH default stays silent")
        val widened = NegativeControlGate.violations(listOf(finding), 0, "medium")
        assertEquals(1, widened.size)
        val line = widened.single()
        assertTrue("KOSI-MS-FFM-001" in line, line)
        assertTrue("MEDIUM-confidence" in line, "the line must name the counted confidence: $line")
    }
}
