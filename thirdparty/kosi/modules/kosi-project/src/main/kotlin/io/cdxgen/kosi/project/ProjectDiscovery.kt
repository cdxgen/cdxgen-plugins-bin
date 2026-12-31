package io.cdxgen.kosi.project

import io.cdxgen.kosi.schema.SafeFiles
import java.nio.file.FileVisitResult
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.SimpleFileVisitor
import java.nio.file.attribute.BasicFileAttributes

/**
 * Orchestrates project discovery. Decision order: Gradle (settings or build
 * file) → Maven (pom.xml) → plain source tree with a diagnostic, so an
 * unrecognized layout is visible rather than silently mis-scoped
 * (07-REVIEW-PROTOCOL.md failure mode 9).
 */
object ProjectDiscovery {

    fun discover(root: Path): DiscoveryResult {
        val hasGradleSettings = SafeFiles.isRegularFile(root.resolve("settings.gradle.kts")) ||
            SafeFiles.isRegularFile(root.resolve("settings.gradle")) ||
            SafeFiles.isRegularFile(root.resolve("settings.gradle.dcl"))
        val hasGradleBuild = SafeFiles.isRegularFile(root.resolve("build.gradle.kts")) ||
            SafeFiles.isRegularFile(root.resolve("build.gradle"))
        val hasPom = SafeFiles.isRegularFile(root.resolve("pom.xml"))
        return when {
            hasGradleSettings || hasGradleBuild -> GradleDiscovery.discover(root)
            hasPom -> MavenDiscovery.discover(root)
            else -> plainTree(root)
        }
    }

    /**
     * No build files: analyse the tree as a single JVM module. This keeps
     * `kosi analyze` useful on a random directory while stating plainly that
     * no build metadata was found.
     */
    fun plainTree(root: Path): DiscoveryResult {
        val modulePath = "."
        val roots = if (TextScan.isDirectory(root, "src")) {
            listOf("src")
        } else if (hasSourceFiles(root)) {
            listOf(modulePath)
        } else {
            emptyList()
        }
        val module = DiscoveredModule(
            name = root.fileName.toString(),
            modulePath = modulePath,
            platform = DiscoveredModule.PLATFORM_JVM,
            workspaceMember = modulePath,
            sourceRoots = roots,
            declaredLanguageVersion = null,
            declaredApiVersion = null,
            jvmTarget = null,
            purl = GradleDiscovery.purl(null, root.fileName.toString(), null),
        )
        return DiscoveryResult(listOf(module), buildSystem = "none")
    }

    private fun hasSourceFiles(root: Path): Boolean =
        Files.walk(root).use { stream ->
            stream.anyMatch { p ->
                val n = p.fileName.toString()
                // A linked source file is not one of the tree's own.
                SafeFiles.isRegularFile(p) && (n.endsWith(".kt") || n.endsWith(".java"))
            }
        }
}

/**
 * Collects the source files of a module list. Exclusions cover generated and
 * third-party trees; they are policy, not heuristics, and every excluded tree
 * category is documented in JSON_ATTRIBUTE_REFERENCE.md.
 */
object SourceCollector {

    val EXCLUDED_DIRS = setOf(
        "build", "target", ".git", ".gradle", ".idea", ".corpus-cache",
        "node_modules", ".kosi", "out",
    )

    data class CollectedFile(
        val absolutePath: Path,
        val relativePath: String,
        val modulePath: String,
        val modulePurl: String,
        val language: String,
    )

    fun collect(root: Path, modules: List<DiscoveredModule>): List<CollectedFile> {
        val files = mutableListOf<CollectedFile>()
        for (module in modules) {
            for (sourceRoot in module.sourceRoots.sorted()) {
                // The roots of a submodule can be relative to the module
                // (`src/main/kotlin` of `:producer`) or to the analysis root.
                // The directory of the module comes first, because the root
                // project can have a `src/main/kotlin` of its own.
                val rootDir = root.resolve(module.modulePath).resolve(sourceRoot).takeIf { Files.isDirectory(it) } ?: root.resolve(sourceRoot)
                if (!Files.isDirectory(rootDir)) continue
                // Resolving a source root follows links in its middle
                // components (`src` committed as a link to a directory
                // elsewhere), so the root itself must lie inside the tree.
                // The walk below does not descend into links, so a
                // contained start keeps every collected file contained.
                if (!SafeFiles.isInside(root, rootDir)) continue
                for (p in sourcesBelow(root, rootDir) { SafeFiles.isRegularFile(it) }) {
                    val language = if (p.fileName.toString().endsWith(".kt")) FileEvidence_LANGUAGE_KOTLIN else FileEvidence_LANGUAGE_JAVA
                    val rel = root.toAbsolutePath().normalize()
                        .relativize(p.toAbsolutePath().normalize()).toString().replace('\\', '/')
                    files.add(
                        CollectedFile(
                            // Normalized: a module root of "." produces
                            // "/./" segments that would break any
                            // consumer matching these paths against
                            // paths derived elsewhere.
                            absolutePath = p.toAbsolutePath().normalize(),
                            relativePath = rel,
                            modulePath = module.modulePath,
                            modulePurl = module.purl,
                            language = language,
                        ),
                    )
                }
            }
        }
        // A file reachable from SEVERAL modules (the root module's inferred
        // roots sweep the whole tree; a submodule's roots are precise) is
        // attributed to the MOST SPECIFIC module — the longest modulePath.
        // Distinct-by-path alone kept whichever module enumerated first, so
        // every multi-module file silently attributed to "." and per-module
        // consumers (cross-module slice flags among them) read one blob.
        //
        // closes the two escapes that attribution left open, both
        // found by asking what a build file can do to the collector's root:
        // (1) a `srcDir("../..")` or absolute `srcDir("/x")` makes
        // `root.resolve(sourceRoot)` point OUTSIDE the analysis root, so a
        // report could carry another project's code — the THREAT_MODEL.md
        // claim, broken by data; out-of-root files are DROPPED, never
        // collected. (2) the same file reachable at two relative paths (a
        // root sweeping "." beside a module's precise roots) was collected
        // TWICE — duplicated slices in one report — because the dedup keyed
        // on the relative path; the dedup key is the ABSOLUTE path now.
        val rootAbs = root.toAbsolutePath().normalize()
        return files
            .filter { it.absolutePath.startsWith(rootAbs) }
            .sortedWith(
                compareByDescending<CollectedFile> { it.modulePath.removePrefix(".").length }
                    .thenBy { it.modulePath }
                    .thenBy { it.modulePurl }
                    .thenBy { it.relativePath },
            )
            .distinctBy { it.absolutePath }
            .sortedBy { it.relativePath }
    }

    /**
     * The source files below [start] that are not in an output directory. A
     * directory that cannot be read costs its own files only. SORTED: the
     * order of directory entries is a matter of the filesystem, and the
     * collected order assigns the dfn ids, so it must be a function of the
     * tree for two machines to give the same report. `.kts` files are Gradle
     * build scripts, not application sources; they are never parsed.
     */
    private fun sourcesBelow(root: Path, start: Path, isFile: (Path) -> Boolean): List<Path> {
        val found = mutableListOf<Path>()
        Files.walkFileTree(start, object : SimpleFileVisitor<Path>() {
            override fun visitFile(file: Path, attrs: BasicFileAttributes): FileVisitResult {
                if (isSource(file) && isFile(file) && !isInExcludedDir(root, file)) found.add(file)
                return FileVisitResult.CONTINUE
            }

            override fun visitFileFailed(file: Path, exc: java.io.IOException): FileVisitResult = FileVisitResult.CONTINUE
            override fun postVisitDirectory(dir: Path, exc: java.io.IOException?): FileVisitResult = FileVisitResult.CONTINUE
        })
        return found.sorted()
    }

    private fun isSource(file: Path): Boolean = file.fileName.toString().let { it.endsWith(".kt") || it.endsWith(".java") }

    private fun isInExcludedDir(root: Path, file: Path): Boolean {
        val dirs = root.toAbsolutePath().normalize().relativize(file.toAbsolutePath().normalize()).map { it.toString() }.dropLast(1)
        val first = dirs.indexOfFirst { it in EXCLUDED_DIRS }
        return first >= 0 && !(dirs.none { it in NEVER_PACKAGES } && isPackage(file, dirs.drop(first)))
    }

    /** True when the source [file] is in a package that ends with [dirs], as `demo.build` is in `src/main/kotlin/demo/build`. */
    private fun isPackage(file: Path, dirs: List<String>): Boolean {
        val declared = SafeFiles.newInputStream(file)?.use { it.readNBytes(HEADER_BYTES) }?.toString(Charsets.UTF_8)?.let { PACKAGE.find(it) } ?: return false
        return ".${declared.groupValues[1].replace("`", "")}".endsWith("." + dirs.joinToString("."))
    }

    private val PACKAGE = Regex("(?m)^\\s*package\\s+([\\w.`$]+)")
    private const val HEADER_BYTES = 16_384
    private val NEVER_PACKAGES = setOf(".git", ".gradle", ".idea", ".corpus-cache", "node_modules", ".kosi")

    /**
     * How many `.kt`/`.java` files exist under the analysed root
     * under the SAME exclusion policy as [collect] — the denominator of
     * source coverage. A report that discovered 1 file where 1 039 exist
     * must be able to say so; without this number the two are the same
     * report. `.kts` stays excluded for the same reason [collect] excludes
     * it: build scripts are not application sources.
     */
    fun presentCount(root: Path): Int = presentCounts(root).first

    /**
     * Directory names that mark test sources, in every layout kosi reads:
     * Maven/Gradle (`src/test/...`), Android (`androidTest`), Kotlin
     * Multiplatform (`commonTest`, `jvmTest`, ...) and the kotlinx
     * convention (`<module>/<set>/test`).
     */
    private val TEST_DIRS = setOf(
        "test", "tests", "androidTest", "androidUnitTest", "testFixtures",
        "integrationTest", "sharedTest", "jmh",
    )

    private fun isTestPath(root: Path, file: Path): Boolean =
        root.toAbsolutePath().normalize().relativize(file.toAbsolutePath().normalize())
            .takeWhile { it.fileName != null }
            .any { segment ->
                val s = segment.toString()
                s in TEST_DIRS || (s.endsWith("Test") && s.first().isLowerCase())
            }

    /** Total present files, and how many of them are test sources. */
    fun presentCounts(root: Path): Pair<Int, Int> {
        val rootAbs = root.toAbsolutePath().normalize()
        return try {
            val sources = sourcesBelow(root, rootAbs) { Files.isRegularFile(it) }
            sources.size to sources.count { isTestPath(root, it) }
        } catch (_: Exception) {
            0 to 0
        }
    }

    private const val FileEvidence_LANGUAGE_KOTLIN = "kotlin"
    private const val FileEvidence_LANGUAGE_JAVA = "java"
}
