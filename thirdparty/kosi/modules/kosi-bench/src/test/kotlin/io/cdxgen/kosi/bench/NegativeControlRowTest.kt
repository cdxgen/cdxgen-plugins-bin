package io.cdxgen.kosi.bench

import io.cdxgen.kosi.corpus.CorpusManifest
import java.nio.file.Files
import java.nio.file.Path
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

/**
 * `max_high_findings` as the bench runner enforces it, row by row, over a
 * temporary repository root: a HIGH-confidence finding fails the row, a run
 * that lowered (almost) none of the tree's functions fails the row, and an
 * analysis that throws fails the row. The jdk-foreign arm carries no
 * `kosi:` annotations, so none of these rows can lean on an expectation count.
 */
class NegativeControlRowTest {

    private val doubleFree = """
        package dev.memsafe.unsafe

        class UnsafeSlices(private val theUnsafe: sun.misc.Unsafe) {
            fun badDoubleFree(): Long {
                val addr = theUnsafe.allocateMemory(8)
                theUnsafe.freeMemory(addr)
                theUnsafe.freeMemory(addr)
                return 0L
            }
        }
    """.trimIndent() + "\n"

    private val cleanKotlin = """
        package dev.memsafe.clean

        class Clean(private val theUnsafe: sun.misc.Unsafe) {
            fun goodBounded(base: Long): Long {
                val addr = theUnsafe.allocateMemory(8)
                theUnsafe.putLong(addr, 0L, 1L)
                val v = theUnsafe.getLong(addr)
                theUnsafe.freeMemory(addr)
                return v
            }
        }
    """.trimIndent() + "\n"

    /** A Java tree with many callables; the KIR never carries Java declarations. */
    private fun javaMethods(count: Int): String =
        buildString {
            append("package dev.memsafe.java;\n\npublic class Many {\n")
            for (i in 0 until count) append("    public int m$i(int x) { return x + $i; }\n")
            append("}\n")
        }

    private fun withRoot(
        tier: String,
        files: Map<String, String>,
        block: (Path) -> Unit,
    ) {
        val root = Files.createTempDirectory("negative-control-row")
        try {
            val src = root.resolve("fixtures/arm/src/main")
            for ((name, text) in files) {
                val target = src.resolve(name)
                Files.createDirectories(target.parent)
                Files.writeString(target, text)
            }
            Files.writeString(
                root.resolve("corpus.toml"),
                """
                [[fixtures]]
                slug = "arm"
                tier = "$tier"
                path = "fixtures/arm"
                max_high_findings = 0
                capabilities = ["memory-safety"]
                """.trimIndent() + "\n",
            )
            block(root)
        } finally {
            root.toFile().deleteRecursively()
        }
    }

    private fun rows(root: Path, tier: String) =
        BenchRunner.run(root, BenchRunner.RunOptions(tiers = setOf(tier)), "test").results

    @Test
    fun aHighConfidenceFindingFailsTheRow() = withRoot("jdk", mapOf("kotlin/Unsafe.kt" to doubleFree)) { root ->
        val row = rows(root, "jdk").single()
        assertTrue(row.fail > 0, "a HIGH finding past the ceiling must fail the row: $row")
        assertTrue(
            row.failures.any { "KOSI-MS-UNSAFE-002" in it && "false-positive candidate" in it },
            "the failure must name the rule: ${row.failures}",
        )
    }

    @Test
    fun aTreeWithNoLoweredFunctionsFailsTheRow() = withRoot("jdk", mapOf("java/Many.java" to javaMethods(20))) { root ->
        val row = rows(root, "jdk").single()
        assertTrue(row.fail > 0, "a gated run that lowered nothing must fail the row: $row")
        assertTrue(row.failures.any { "negative-control gate" in it }, "the failure must say why: ${row.failures}")
    }

    @Test
    fun oneLoweredKotlinFunctionDoesNotRedeemAMostlyJavaTree() = withRoot(
        "jdk",
        mapOf("kotlin/Clean.kt" to cleanKotlin, "java/Many.java" to javaMethods(40)),
    ) { root ->
        val row = rows(root, "jdk").single()
        assertTrue(row.fail > 0, "one lowered function among forty Java callables must not pass: $row")
        assertTrue(row.failures.any { "negative-control gate" in it }, "the failure must say why: ${row.failures}")
    }

    @Test
    fun topLevelKotlinPropertiesDoNotRedeemAJavaTree() {
        val properties = buildString {
            append("package dev.memsafe.props\n\n")
            for (i in 0 until 200) append("val p$i = $i + 1\n")
        }
        withRoot(
            "jdk",
            mapOf("kotlin/Props.kt" to properties, "kotlin/Clean.kt" to cleanKotlin, "java/Many.java" to javaMethods(40)),
        ) { root ->
            val row = rows(root, "jdk").single()
            assertTrue(row.fail > 0, "lowered initializers must not cover forty Java callables: $row")
            assertTrue(row.failures.any { "negative-control gate" in it }, "the failure must say why: ${row.failures}")
        }
    }

    @Test
    fun aCleanKotlinTreePasses() = withRoot("jdk", mapOf("kotlin/Clean.kt" to cleanKotlin)) { root ->
        val row = rows(root, "jdk").single()
        assertEquals(0, row.fail, "a clean lowered tree must pass: ${row.failures}")
    }

    @Test
    fun theCeilingGatesTheResolvedSlotOnlyOnAMultiSlotTier() = withRoot("fixtures", mapOf("kotlin/Clean.kt" to cleanKotlin)) { root ->
        val rows = rows(root, "fixtures")
        assertTrue(rows.size > 1, "the fixtures tier runs more than one slot")
        for (row in rows) {
            assertEquals(0, row.fail, "${row.slot} must not fail a clean tree: ${row.failures}")
        }
    }

    @Test
    fun anAnalysisThatThrowsFailsTheRowEvenWithoutAnnotations() {
        val entry = CorpusManifest.parse(
            """
            [[fixtures]]
            slug = "arm"
            tier = "jdk"
            path = "fixtures/arm"
            max_high_findings = 0
            """.trimIndent(),
        ).entries.single()
        val row = BenchRunner.analysisFailureRow(
            entry, emptyList(), Matrix.slotsFor("jdk").single(), IllegalStateException("boom"),
        )
        assertTrue(row.fail > 0, "an analysis exception must fail the row: $row")
        assertTrue(row.failures.single().startsWith("analysis failed: boom"), row.failures.toString())
    }
}
