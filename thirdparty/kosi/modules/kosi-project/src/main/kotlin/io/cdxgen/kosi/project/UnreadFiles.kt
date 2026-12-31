package io.cdxgen.kosi.project

import io.cdxgen.kosi.schema.SafeFiles
import java.io.InputStream
import java.io.SequenceInputStream
import java.nio.file.FileVisitResult
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.SimpleFileVisitor
import java.nio.file.attribute.BasicFileAttributes

/**
 * The names of functions and classes in the files of the workspace that kosi
 * does not analyse: tests, build scripts, resources, other languages, and
 * source files it could not read. Such a file may call what it names.
 */
object UnreadFiles {

    class Result(
        /** Those of the names asked for that a file has as a word. */
        val words: Set<String>,
        /** True when source code of a JVM language is among the files. */
        val hasSources: Boolean,
        /** True when a file or directory could not be read, or is a link that leads out of the workspace. */
        val hasUnreadable: Boolean,
    )

    private val SOURCES = setOf("kt", "kts", "java", "groovy", "scala")

    /** Documentation runs nothing. */
    private val DOCUMENTATION = setOf("md", "markdown", "adoc", "rst")
    private val SKIPPED_DIRS = setOf(".git", ".gradle", ".idea", ".corpus-cache", "node_modules", ".kosi")

    /** Their source files can be generated code. Everything else in them is output, except below a directory of sources or resources. */
    private val OUTPUT_DIRS = SourceCollector.EXCLUDED_DIRS - SKIPPED_DIRS
    private val INPUT_DIRS = setOf("src", "resources", "conf", "config")

    fun scan(root: Path, analysed: Set<Path>, names: Set<String>): Result {
        val words = HashSet<String>()
        var hasSources = false
        var hasUnreadable = false
        val start = root.toAbsolutePath().normalize()
        Files.walkFileTree(start, object : SimpleFileVisitor<Path>() {
            override fun preVisitDirectory(dir: Path, attrs: BasicFileAttributes): FileVisitResult =
                if (dir != start && dir.fileName.toString() in SKIPPED_DIRS) FileVisitResult.SKIP_SUBTREE else FileVisitResult.CONTINUE

            override fun visitFileFailed(file: Path, exc: java.io.IOException): FileVisitResult {
                hasUnreadable = true
                return FileVisitResult.CONTINUE
            }

            override fun postVisitDirectory(dir: Path, exc: java.io.IOException?): FileVisitResult = FileVisitResult.CONTINUE

            override fun visitFile(file: Path, attrs: BasicFileAttributes): FileVisitResult {
                val extension = file.fileName.toString().substringAfterLast('.', "").lowercase()
                val isSource = extension in SOURCES
                val dirs = start.relativize(file).map { it.toString() }.dropLast(1)
                val isOutput = dirs.indexOfFirst { it in OUTPUT_DIRS }.let { at -> at >= 0 && dirs.take(at).none { it in INPUT_DIRS } }
                if (file in analysed || extension in DOCUMENTATION || (isOutput && !isSource)) return FileVisitResult.CONTINUE
                if (isSource && !file.fileName.toString().endsWith(".gradle.kts")) hasSources = true
                if (attrs.isSymbolicLink) {
                    // What a link inside the workspace leads to is read in its own place.
                    if (Files.exists(file) && !SafeFiles.isInside(start, file)) hasUnreadable = true
                } else if (attrs.isRegularFile) {
                    SafeFiles.newInputStream(file)?.use { input -> if (!read(input, names, words)) hasUnreadable = true } ?: run { hasUnreadable = true }
                }
                return FileVisitResult.CONTINUE
            }
        })
        return Result(words, hasSources, hasUnreadable)
    }

    /**
     * Adds the words of [input] that are among [names]. A file with a zero byte
     * at its start is UTF-16 or no text. False when reading failed.
     */
    private fun read(input: InputStream, names: Set<String>, words: MutableSet<String>): Boolean = try {
        val head = input.readNBytes(HEAD)
        val charset = when {
            head.size < 2 || head.none { it == 0.toByte() } -> Charsets.UTF_8
            head[0] == 0xFF.toByte() && head[1] == 0xFE.toByte() -> Charsets.UTF_16LE
            head[0] == 0xFE.toByte() && head[1] == 0xFF.toByte() -> Charsets.UTF_16BE
            // In UTF-16, one byte of every two is zero for the letters a name has.
            isMostlyZero(head, 1) -> Charsets.UTF_16LE
            isMostlyZero(head, 0) -> Charsets.UTF_16BE
            else -> null
        }
        if (charset != null) wordsOf(SequenceInputStream(head.inputStream(), input).reader(charset), names, words)
        true
    } catch (_: java.io.IOException) {
        false
    }

    private fun isMostlyZero(head: ByteArray, first: Int): Boolean {
        val places = first until head.size step 2
        return places.count { head[it] == 0.toByte() } * 10 > places.count() * 9 && (1 - first until head.size step 2).none { head[it] == 0.toByte() }
    }

    private fun wordsOf(text: java.io.Reader, names: Set<String>, words: MutableSet<String>) {
        val buffer = CharArray(1 shl 16)
        val word = StringBuilder()
        fun end() {
            if (word.length in 1..MAX_NAME) {
                val whole = word.toString()
                // `App$Plug` names two classes.
                for (name in if ('$' in whole) whole.split('$') + whole else listOf(whole)) if (name in names) words.add(name)
            }
            word.setLength(0)
        }
        while (true) {
            val count = text.read(buffer)
            if (count < 0) break
            for (i in 0 until count) {
                val c = buffer[i]
                val isPart = c.code >= 128 || c == '_' || c == '$' || c in '0'..'9' || c in 'a'..'z' || c in 'A'..'Z'
                if (!isPart) end() else if (word.length <= MAX_NAME) word.append(c)
            }
        }
        end()
    }

    private const val HEAD = 1 shl 12
    private const val MAX_NAME = 512
}
