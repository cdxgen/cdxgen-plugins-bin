package io.cdxgen.kosi.project

import io.cdxgen.kosi.schema.SafeFiles
import java.io.InputStream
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
    )

    private val SOURCES = setOf("kt", "kts", "java", "groovy", "scala")

    /** Documentation runs nothing. */
    private val DOCUMENTATION = setOf("md", "markdown", "adoc", "rst")
    private val SKIPPED_DIRS = setOf(".git", ".gradle", ".idea", ".corpus-cache", "node_modules", ".kosi")

    /** Their source files can be generated code. Everything else in them is output. */
    private val OUTPUT_DIRS = SourceCollector.EXCLUDED_DIRS - SKIPPED_DIRS

    fun scan(root: Path, analysed: Set<Path>, names: Set<String>): Result {
        val words = HashSet<String>()
        var hasSources = false
        val start = root.toAbsolutePath().normalize()
        Files.walkFileTree(start, object : SimpleFileVisitor<Path>() {
            override fun preVisitDirectory(dir: Path, attrs: BasicFileAttributes): FileVisitResult =
                if (dir != start && dir.fileName.toString() in SKIPPED_DIRS) FileVisitResult.SKIP_SUBTREE else FileVisitResult.CONTINUE

            override fun visitFileFailed(file: Path, exc: java.io.IOException): FileVisitResult = FileVisitResult.CONTINUE
            override fun postVisitDirectory(dir: Path, exc: java.io.IOException?): FileVisitResult = FileVisitResult.CONTINUE

            override fun visitFile(file: Path, attrs: BasicFileAttributes): FileVisitResult {
                val extension = file.fileName.toString().substringAfterLast('.', "").lowercase()
                val isSource = extension in SOURCES
                val isOutput = start.relativize(file).any { it.toString() in OUTPUT_DIRS }
                if (file in analysed || extension in DOCUMENTATION || (isOutput && !isSource)) return FileVisitResult.CONTINUE
                if (isSource && !file.fileName.toString().endsWith(".gradle.kts")) hasSources = true
                SafeFiles.newInputStream(file)?.use { input -> read(input, names, words) }
                return FileVisitResult.CONTINUE
            }
        })
        return Result(words, hasSources)
    }

    /** Adds the words of [input] that are among [names]. A file with a zero byte at its start is no text. */
    private fun read(input: InputStream, names: Set<String>, words: MutableSet<String>) {
        val buffer = ByteArray(1 shl 16)
        val word = java.io.ByteArrayOutputStream()
        fun end() {
            if (word.size() in 1..MAX_NAME) word.toString(Charsets.UTF_8).let { if (it in names) words.add(it) }
            word.reset()
        }
        var isFirst = true
        while (true) {
            val count = try {
                input.read(buffer)
            } catch (_: java.io.IOException) {
                break
            }
            if (count < 0) break
            if (isFirst && (0 until count).any { buffer[it] == 0.toByte() }) return
            isFirst = false
            for (i in 0 until count) {
                val c = buffer[i].toInt()
                val isPart = c < 0 || c == '_'.code || c == '$'.code || c in '0'.code..'9'.code || c in 'a'.code..'z'.code || c in 'A'.code..'Z'.code
                if (!isPart) end() else if (word.size() <= MAX_NAME) word.write(c)
            }
        }
        end()
    }

    private const val MAX_NAME = 512
}
