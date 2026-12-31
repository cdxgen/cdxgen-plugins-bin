package io.cdxgen.kosi.project

import java.nio.file.Files
import java.nio.file.Path
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

/** Which files of a workspace count as naming a function although kosi does not analyse them. */
class UnreadFilesTest {

    private fun scan(vararg files: Pair<String, ByteArray>, analysed: String? = null): UnreadFiles.Result {
        val root = Files.createTempDirectory("kosi-unread")
        for ((path, bytes) in files) {
            val file = root.resolve(path)
            Files.createDirectories(file.parent)
            Files.write(file, bytes)
        }
        return UnreadFiles.scan(root, setOfNotNull(analysed?.let<String, Path> { root.resolve(it) }), setOf("load", "loadAll", "größe"))
    }

    @Test
    fun textInUtf16IsRead() {
        for (charset in listOf(Charsets.UTF_16, Charsets.UTF_16LE, Charsets.UTF_16BE)) {
            assertEquals(setOf("load"), scan("a.properties" to "run=load\n".toByteArray(charset)).words, "$charset")
        }
    }

    @Test
    fun namesAreWholeWords() {
        assertEquals(setOf("load"), scan("a.xml" to "<x init=\"load\"/> reload loaded".toByteArray()).words)
        assertEquals(setOf("größe"), scan("a.conf" to "größe".toByteArray()).words)
        assertEquals(emptySet(), scan("a.xml" to "loading Load".toByteArray()).words)
    }

    @Test
    fun aNameAtTheEndOfABlockOfTheFileIsFound() {
        for (offset in 65530..65540) assertEquals(setOf("loadAll"), scan("a.txt" to (" ".repeat(offset) + "loadAll").toByteArray()).words, "$offset")
    }

    @Test
    fun generatedSourcesCountAndOtherOutputDoesNot() {
        assertEquals(setOf("load"), scan("build/generated/G.kt" to "load()".toByteArray(), "build/report.html" to "loadAll".toByteArray()).words)
        assertEquals(emptySet(), scan(".git/x" to "load".toByteArray(), "README.md" to "load".toByteArray(), "a.bin" to byteArrayOf(0) + "load".toByteArray()).words)
    }

    @Test
    fun analysedFilesDoNotCount() {
        assertEquals(emptySet(), scan("src/A.kt" to "load()".toByteArray(), analysed = "src/A.kt").words)
        assertTrue(scan("src/A.kt" to "load()".toByteArray()).hasSources)
        assertFalse(scan("build.gradle.kts" to "load()".toByteArray()).hasSources)
    }
}
