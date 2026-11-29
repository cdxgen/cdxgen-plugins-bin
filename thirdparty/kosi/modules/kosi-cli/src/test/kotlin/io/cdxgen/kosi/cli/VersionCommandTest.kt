package io.cdxgen.kosi.cli

import java.io.ByteArrayOutputStream
import java.io.PrintStream
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

/**
 * `kosi version` is the first command the release smoke test runs on a native
 * binary. Its document goes through the JSON writer like every report, so the
 * members of each object must be written in sorted order; this runs the
 * command in both output modes so a member written out of order fails here
 * rather than in the binary.
 */
class VersionCommandTest {

    private fun runVersion(vararg extra: String): Pair<Int, String> {
        val captured = ByteArrayOutputStream()
        val original = System.out
        System.setOut(PrintStream(captured, true, Charsets.UTF_8))
        val code = try {
            Main.run(arrayOf("version", *extra))
        } finally {
            System.setOut(original)
        }
        return code to captured.toString(Charsets.UTF_8)
    }

    @Test
    fun versionWritesItsDocument() {
        val (code, out) = runVersion()
        assertEquals(ExitCodes.OK, code, out)
        assertTrue(out.startsWith("{\"commit\":"), out)
        assertTrue(out.contains("\"components\":{\"analysis-api-standalone\":"), out)
    }

    @Test
    fun prettyVersionWritesItsDocument() {
        val (code, out) = runVersion("--pretty")
        assertEquals(ExitCodes.OK, code, out)
        assertTrue(out.trimStart().startsWith("{"), out)
        assertTrue(out.contains("\"firstNonDeprecated\""), out)
    }
}
