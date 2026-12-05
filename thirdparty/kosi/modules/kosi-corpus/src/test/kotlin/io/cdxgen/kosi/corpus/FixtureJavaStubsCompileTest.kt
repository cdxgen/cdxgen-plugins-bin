package io.cdxgen.kosi.corpus

import java.io.ByteArrayOutputStream
import java.nio.file.Files
import java.nio.file.Path
import javax.tools.ToolProvider
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotNull

/**
 * The Java stubs a fixture ships stand in for framework classes, and a stub
 * that javac rejects stands for nothing: the resolved tier reads the
 * declarations it can recover from a file that does not compile, so the
 * fixture's wants can pass over code no compiler accepts. This test compiles
 * the Java sources of the fixtures whose stubs are hand-written declarations.
 */
class FixtureJavaStubsCompileTest {

    private fun repoRoot(): Path {
        var dir = Path.of("").toAbsolutePath()
        repeat(6) {
            if (Files.isRegularFile(dir.resolve("corpus.toml")) && Files.isDirectory(dir.resolve("scripts"))) return dir
            dir = dir.parent ?: return@repeat
        }
        error("could not locate the kosi repository root from ${Path.of("").toAbsolutePath()}")
    }

    @Test
    fun forwardedHeadersStubsCompile() {
        val compiler = assertNotNull(ToolProvider.getSystemJavaCompiler(), "the tests run on a JDK")
        val sources = Files.walk(repoRoot().resolve("fixtures/forwarded-headers/src/main/java")).use { stream ->
            stream.filter { it.toString().endsWith(".java") }.map { it.toFile() }.toList()
        }
        assertEquals(true, sources.isNotEmpty(), "the fixture carries Java stubs")
        val output = Files.createTempDirectory("kosi-stub-compile")
        val diagnostics = ByteArrayOutputStream()
        try {
            val status = compiler.run(
                null,
                null,
                diagnostics,
                "-d", output.toString(),
                *sources.map { it.path }.toTypedArray(),
            )
            assertEquals(0, status, "javac rejected the fixture stubs:\n$diagnostics")
        } finally {
            output.toFile().deleteRecursively()
        }
    }
}
