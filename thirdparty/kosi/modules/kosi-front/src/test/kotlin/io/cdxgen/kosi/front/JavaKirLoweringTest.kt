package io.cdxgen.kosi.front

import io.cdxgen.kosi.kir.KirBranch
import io.cdxgen.kosi.kir.KirFunction
import io.cdxgen.kosi.kir.KirReader
import java.nio.file.Files
import java.nio.file.Path
import kotlin.io.path.writeText
import kotlin.test.Test
import kotlin.test.assertTrue

/**
 * Per-construct tests for the Java half of the KIR lowering, shaped like
 * [KirLoweringTest] for the Kotlin half. The harness dumps the same merged
 * module the analysis reads, so a construct that lowers into an invalid CFG
 * fails here at the construct that caused it, not twenty frames deeper in a
 * consumer engine.
 */
class JavaKirLoweringTest {

    private fun project(sources: Map<String, String>): Path {
        val root = Files.createTempDirectory("kosi-java-kir-test")
        for ((path, text) in sources) {
            val file = root.resolve(path)
            Files.createDirectories(file.parent)
            file.writeText(text)
        }
        return root
    }

    private fun loweredFunctions(root: Path): List<KirFunction> {
        val options = io.cdxgen.kosi.schema.AnalyzeOptions(backend = io.cdxgen.kosi.schema.Backend.RESOLVED)
        val (module, _) = KirDumper.dumpWithWarnings(root, options)
        return KirReader.read(module).functions
    }

    @Test
    fun everyBranchNamesABlockTheBodyCarries() {
        val root = project(
            mapOf(
                "src/main/java/dev/t/Sw.java" to """
                package dev.t;

                public class Sw {
                    public int pick(int x) {
                        int r = 0;
                        switch (x) {
                            case 1:
                                r = 10;
                                break;
                            case 2:
                                r = 20;
                                break;
                            default:
                                r = 30;
                        }
                        return r;
                    }
                }
                """.trimIndent() + "\n",
            ),
        )
        val functions = loweredFunctions(root)
        val function = functions.single { "pick" in it.canonicalName }
        val body = function.body ?: throw AssertionError("pick must carry a body")
        val ids = body.blocks.map { it.id }.toSet()
        for (block in body.blocks) {
            for (ins in block.instructions) {
                if (ins is KirBranch) {
                    assertTrue(
                        ins.thenBlock in ids && ins.elseBlock in ids,
                        "branch in ${block.id} targets ${ins.thenBlock}/${ins.elseBlock}, " +
                            "but the body carries only $ids",
                    )
                }
            }
        }
        // The last label's false arm is the switch's exit: falling past the
        // last test leaves the statement, it does not enter a block that no
        // lowerer ever fills.
        val lastTest = body.blocks
            .flatMap { it.instructions }
            .filterIsInstance<KirBranch>()
            .filter { it.elseBlock in ids }
            .isNotEmpty()
        assertTrue(lastTest, "the chained label tests must survive the rewrite")
    }
}
