package io.cdxgen.kosi.project

import io.cdxgen.kosi.schema.ClasspathStrategy
import io.cdxgen.kosi.schema.SafeFiles
import java.nio.file.Files
import java.nio.file.Path
import kotlin.streams.toList

/**
 * Offline classpath resolution for the resolved tier (02-ARCHITECTURE.md §3,
 * acquisition order): explicit `--classpath`/`--classpath-file` jars first,
 * then a classpath file already present in the analysed tree (`classpath.txt`,
 * an Eclipse `.classpath`), then a jar directory (`libs/`), then coordinates
 * parsed as text from the project's own build files located in the local
 * Gradle/Maven caches and project-local build outputs. Nothing is downloaded
 * and no build is executed; every coordinate that cannot be found is reported
 * to the caller so the analysis can emit a `classpath-partial` diagnostic
 * naming it — a partial classpath is never silent.
 *
 * the strategies are a NAMED CHAIN, not one silent path. Each
 * attempt is recorded with whether it fired; the winner — or `none` — is
 * published in `stats.classpath` so a classpath-less run and a run that
 * found nothing are distinguishable in the report (the zero).
 *
 * Only the explicit flags are the operator's choice. Every discovery strategy
 * reads paths the analysed project wrote (a `classpath.txt` line, a `.classpath`
 * entry, a `libs/` symbolic link, a module directory or coordinate from a build
 * file), so a jar found by discovery is attached only when its real path lies
 * inside one of the directories [discoveryRoots] names: the analysed root, the
 * Gradle and Maven caches of the user running kosi (including a custom
 * `GRADLE_USER_HOME`), kosi's own AAR extraction directory, the Android SDK's
 * `platforms` and `build-tools`, `JAVA_HOME`, and any root the operator names
 * with `--classpath-root` or `KOSI_CLASSPATH_ROOTS`. Any other entry is
 * reported as missing, exactly like a path with nothing on disk, so the
 * diagnostic does not tell the project whether a file exists outside those
 * directories.
 */
object ClasspathResolver {

    /** Reads an environment variable; tests pass a map instead of the process environment. */
    fun interface Environment {
        operator fun invoke(name: String): String?
    }

    /** The process environment. */
    val SYSTEM_ENVIRONMENT = Environment { System.getenv(it) }

    /**
     * Environment variable naming extra directories discovery may attach
     * jars from, separated like `PATH` (`:` on Unix, `;` on Windows). The
     * `--classpath-root` flag adds to it.
     */
    const val CLASSPATH_ROOTS_ENV = "KOSI_CLASSPATH_ROOTS"

    /** A `group:artifact:version` dependency coordinate parsed from build files. */
    data class Coordinate(val group: String, val artifact: String, val version: String?) {
        override fun toString(): String = "$group:$artifact:${version ?: "?"}"
    }

    /**
     * One attached jar. [purl] is the component the jar is, without a version
     * when the build files do not state one. It is empty when the group and
     * the artifact are not known for certain, as for a jar with no coordinate.
     * [label] names the jar in every case. It orders the classpath and names
     * the session's library modules, and it is never published as a purl.
     */
    data class ResolvedJar(
        val jar: Path,
        val purl: String,
        val coordinate: Coordinate?,
        val label: String = purl,
    )

    /** One acquisition attempt; `jars > 0` means it fired. */
    data class Attempt(val strategy: String, val jars: Int, val note: String?)

    data class Result(
        val jars: List<ResolvedJar>,
        /** Coordinates named by the fired strategy but not found in any local cache. */
        val missing: List<String>,
        /**
         * Attached coordinates whose version no build file states, with the
         * cached version that was analysed in its place.
         */
        val unknownVersions: List<String>,
        /** True when the classpath came from explicit flags rather than discovery. */
        val fromExplicitFlags: Boolean,
        /** The winning [ClasspathStrategy] id, or `none` when nothing attached. */
        val strategy: String,
        /** Every strategy the chain tried, in order, with its outcome. */
        val attempts: List<Attempt>,
    )

    /**
     * One strategy's isolated collection: jars + what it could not attach.
     * [allowedRoots] is null for the explicit flags; otherwise a jar is
     * attached only when its real path lies under one of the roots.
     */
    private class AttemptRun(private val allowedRoots: List<Path>?, val environment: Environment) {
        val jars = linkedMapOf<String, ResolvedJar>()
        val missing = mutableSetOf<String>()
        val unknownVersions = sortedSetOf<String>()

        /**
         * Attaches [jar] when it is a regular file the run may read; otherwise
         * records [missingLabel]. A jar outside [allowedRoots] and a jar that
         * does not exist produce the same record. [component] is the
         * coordinate the jar is known to be, which becomes its purl.
         */
        fun add(
            jar: Path,
            coordinate: Coordinate?,
            component: Coordinate? = coordinate ?: cachedCoordinate(jar),
            missingLabel: String = coordinate?.toString() ?: jar.fileName.toString(),
        ) {
            if (!Files.isRegularFile(jar) || !permitted(jar)) {
                missing.add(missingLabel)
                return
            }
            val key = jar.toAbsolutePath().normalize().toString()
            if (jars.containsKey(key)) return
            val label = if (coordinate != null) {
                GradleDiscovery.purl(coordinate.group, coordinate.artifact, coordinate.version)
            } else {
                GradleDiscovery.purl(null, jar.fileName.toString().removeSuffix(".jar"), null)
            }
            jars[key] = ResolvedJar(jar, purlOf(component), coordinate, label)
        }

        /** Locates [coordinate] in the local caches and attaches what it finds. */
        fun addLocated(coordinate: Coordinate, root: Path, moduleDirs: Set<Path>) {
            val found = find(coordinate, root, moduleDirs, environment)
            if (found == null) {
                missing.add(coordinate.toString())
                return
            }
            add(found.jar, coordinate, found.component)
            if (coordinate.version == null && jars.values.any { it.coordinate == coordinate }) {
                unknownVersions.add("${coordinate.group}:${coordinate.artifact} (analysed ${found.cachedVersion ?: "a local build"})")
            }
        }

        private fun permitted(jar: Path): Boolean {
            val roots = allowedRoots ?: return true
            val real = realPathOrNull(jar) ?: return false
            return roots.any { real.startsWith(it) }
        }
    }

    /** The purl of a component, without a version when none is stated, or an empty string when its group is not known. */
    private fun purlOf(component: Coordinate?): String = when {
        component == null || component.group.isBlank() -> ""
        component.version.isNullOrBlank() -> "pkg:maven/${component.group}/${component.artifact}"
        else -> GradleDiscovery.purl(component.group, component.artifact, component.version)
    }

    /**
     * The coordinate a jar's place in a Gradle or Maven cache states:
     * `files-2.1/<group>/<artifact>/<version>/<hash>/<file>` and
     * `repository/<group path>/<artifact>/<version>/<artifact>-<version>.jar`.
     * Null for a jar anywhere else, whose file name alone proves nothing.
     */
    private fun cachedCoordinate(jar: Path): Coordinate? {
        val segments = jar.toAbsolutePath().normalize().map { it.toString() }
        val gradle = segments.lastIndexOf("files-2.1")
        if (gradle >= 0 && segments.size == gradle + 6) {
            return Coordinate(segments[gradle + 1], segments[gradle + 2], segments[gradle + 3])
        }
        // A group may have a `repository` segment of its own, so only the one
        // under `.m2`, or the only one, marks where the group starts.
        val maven = segments.indices.singleOrNull { segments[it] == "repository" }
            ?: segments.indices.firstOrNull { it > 0 && segments[it] == "repository" && segments[it - 1] == ".m2" }
            ?: -1
        if (maven >= 0 && segments.size >= maven + 5) {
            val (artifact, version, file) = segments.takeLast(3)
            if (file == "$artifact-$version.jar") {
                return Coordinate(segments.subList(maven + 1, segments.size - 3).joinToString("."), artifact, version)
            }
        }
        return null
    }

    private fun realPathOrNull(path: Path): Path? =
        try {
            path.toRealPath()
        } catch (_: Exception) {
            null
        }

    /**
     * The directories a discovered jar may live in, as real paths: the
     * analysed root, the user's Gradle caches (`~/.gradle` and
     * `$GRADLE_USER_HOME`) and Maven cache, the AAR extraction directory of
     * [usableArtifact], the `platforms` and `build-tools` directories of the
     * Android SDK named by `ANDROID_HOME` or `ANDROID_SDK_ROOT`, `JAVA_HOME`,
     * and the operator's [extraRoots] and [CLASSPATH_ROOTS_ENV] entries. Every
     * one of them comes from the operator's environment or flags, never from
     * the analysed tree. A directory that does not exist, a relative path and
     * a filesystem root are dropped.
     */
    fun discoveryRoots(root: Path, extraRoots: List<Path>, environment: Environment): List<Path> {
        val candidates = mutableListOf(m2Repository())
        ExtractionCache.SYSTEM.directory(AAR_KIND)?.let { candidates.add(it) }
        candidates.addAll(gradleCacheRoots(root, environment))
        for (name in listOf("ANDROID_HOME", "ANDROID_SDK_ROOT")) {
            val sdk = environmentPath(environment, name) ?: continue
            candidates.add(sdk.resolve("platforms"))
            candidates.add(sdk.resolve("build-tools"))
        }
        environmentPath(environment, "JAVA_HOME")?.let { candidates.add(it) }
        environment(CLASSPATH_ROOTS_ENV)
            ?.split(java.io.File.pathSeparatorChar)
            ?.mapNotNull { entry -> absolutePathOrNull(entry) }
            ?.let { candidates.addAll(it) }
        candidates.addAll(extraRoots)
        // A filesystem root would admit every path, so it never counts as one
        // of these directories.
        val trusted = candidates
            .filter { it.isAbsolute }
            .mapNotNull(::realPathOrNull)
            .filter { Files.isDirectory(it) && it.parent != null }
        return (listOfNotNull(realPathOrNull(root)) + trusted).distinct()
    }

    /** An absolute directory named by an environment variable, or null. */
    private fun environmentPath(environment: Environment, name: String): Path? =
        environment(name)?.let(::absolutePathOrNull)

    private fun absolutePathOrNull(value: String): Path? {
        val trimmed = value.trim()
        if (trimmed.isEmpty()) return null
        return try {
            Path.of(trimmed).takeIf { it.isAbsolute }
        } catch (_: Exception) {
            null
        }
    }

    fun resolve(
        root: Path,
        explicitJars: List<Path>,
        explicitFile: Path?,
        moduleDirs: List<Path>,
        strategy: ClasspathStrategy = ClasspathStrategy.AUTO,
        extraRoots: List<Path> = emptyList(),
        environment: Environment = SYSTEM_ENVIRONMENT,
    ): Result {
        // The chain. Explicit flags are AUTHORITATIVE: when the caller named
        // jars, explicit is the only strategy that runs (flags say exactly
        // what the classpath is — mixing a failed flag with discovery would
        // attach jars the caller never named, silently). Discovery runs only
        // flag-less: file -> jars -> cache, first to attach a jar wins.
        val chain: List<ClasspathStrategy> = when (strategy) {
            ClasspathStrategy.AUTO ->
                if (explicitJars.isNotEmpty() || explicitFile != null) listOf(ClasspathStrategy.EXPLICIT)
                else listOf(ClasspathStrategy.FILE, ClasspathStrategy.JARS, ClasspathStrategy.CACHE)
            ClasspathStrategy.NONE -> emptyList()
            else -> listOf(strategy)
        }

        val attempts = mutableListOf<Attempt>()
        var winner: Pair<ClasspathStrategy, AttemptRun>? = null
        var lastRun: AttemptRun? = null
        val confined by lazy { discoveryRoots(root, extraRoots, environment) }
        for (step in chain) {
            val run = AttemptRun(if (step == ClasspathStrategy.EXPLICIT) null else confined, environment)
            val note = when (step) {
                ClasspathStrategy.EXPLICIT -> runExplicit(run, explicitJars, explicitFile, root, moduleDirs.toSet())
                ClasspathStrategy.FILE -> runPresentFile(run, root, moduleDirs)
                ClasspathStrategy.JARS -> runJarDirectory(run, root, moduleDirs)
                ClasspathStrategy.CACHE -> runCacheScan(run, root, moduleDirs)
                else -> null
            }
            attempts.add(Attempt(step.id, run.jars.size, note))
            lastRun = run
            if (run.jars.isNotEmpty()) {
                winner = step to run
                break
            }
        }

        // Nothing fired: the run that DIDN'T fire last still owns the missing
        // list — the offline scan's unlocatable coordinates are the honest
        // `classpath-partial` diagnostic, and dropping them because zero jars
        // attached would report a clean classpath-less run (the shape).
        val (winningStrategy, run) = winner ?: (ClasspathStrategy.NONE to (lastRun ?: AttemptRun(null, environment)))
        return Result(
            jars = run.jars.values.sortedBy { it.label },
            missing = run.missing.toList().sorted(),
            unknownVersions = run.unknownVersions.toList(),
            fromExplicitFlags = winningStrategy == ClasspathStrategy.EXPLICIT,
            strategy = winningStrategy.id,
            attempts = attempts,
        )
    }

    // ---- explicit flags -----------------------------------------------------

    private fun runExplicit(
        run: AttemptRun,
        explicitJars: List<Path>,
        explicitFile: Path?,
        root: Path,
        moduleDirs: Set<Path>,
    ): String? {
        if (explicitJars.isEmpty() && explicitFile == null) {
            return "no flags given"
        }
        for (p in explicitJars) {
            run.add(p, null, missingLabel = p.toString())
        }
        var lines = 0
        if (explicitFile != null && Files.isRegularFile(explicitFile)) {
            lines = applyClasspathFileLines(run, explicitFile, root, moduleDirs)
        }
        return "flags: ${explicitJars.size} jar path(s), $lines classpath-file line(s)"
    }

    // ---- a classpath file already present in the analysed tree ---------------

    /**
     * `classpath.txt` at the analysed root (the warmed-corpus convention: jar
     * paths and `g:a:v` coordinates, `#` comments — the same grammar the
     * `--classpath-file` flag accepts), then an Eclipse `.classpath` whose
     * (both are read no-follow: they sit in the analysed tree, and a link
     * there is the tree reaching outside itself; the jars they name are
     * still real-path-contained by [AttemptRun.permitted])
     * `<classpathentry kind="lib">` rows name jars relative to the project
     * root. `kind="var"`/`"container"`/`"output"`/`"src"` rows are not jar
     * locations and are skipped.
     */
    private fun runPresentFile(run: AttemptRun, root: Path, moduleDirs: List<Path>): String? {
        val notes = mutableListOf<String>()
        val classpathTxt = root.resolve("classpath.txt")
        if (SafeFiles.isRegularFile(classpathTxt)) {
            applyClasspathFileLines(run, classpathTxt, root, moduleDirs.toSet())
            notes.add("classpath.txt")
        }
        val eclipse = root.resolve(".classpath")
        if (SafeFiles.isRegularFile(eclipse)) {
            val libs = eclipseLibEntries(eclipse)
            for (jar in libs) {
                val resolved = if (jar.isAbsolute) jar else root.resolve(jar)
                run.add(resolved, null, missingLabel = jar.toString())
            }
            notes.add(".classpath: ${libs.size} lib entries")
        }
        if (notes.isEmpty()) return "no classpath.txt or .classpath at the analysed root"
        return notes.joinToString("; ")
    }

    /**
     * The classpath-file grammar shared by `--classpath-file` and a discovered
     * `classpath.txt`. Lives here: a coordinate BOUND to a
     * committed jar (`g:a:v=libs/foo.jar`) attaches the jar WITH the
     * coordinate — dependency markers, purls and diagnostics are identical on
     * every machine — while a bare `g:a:v` line resolves against the
     * machine-local caches. Gradle tree lines can carry
     * `requested -> resolved` chains as `g:a:v1:v2`; the resolved (last)
     * version is what the cache holds. Version-less lines cannot be located;
     * ignoring them keeps the missing list meaningful. Returns how many
     * non-comment lines the file carried.
     */
    private fun applyClasspathFileLines(run: AttemptRun, file: Path, root: Path, moduleDirs: Set<Path>): Int {
        val boundCoordinates = LinkedHashMap<Coordinate, Path>()
        val fileCoordinates = LinkedHashMap<Coordinate, Int>()
        val jarLines = mutableListOf<Path>()
        var lines = 0
        for (line in SafeFiles.readLines(file)) {
            val trimmed = line.trim()
            if (trimmed.isEmpty() || trimmed.startsWith("#")) continue
            lines++
            val parts = trimmed.split(':')
            when {
                trimmed.endsWith(".jar") && trimmed.contains('=') && trimmed.substringBefore('=').split(':').size >= 3 -> {
                    val coord = trimmed.substringBefore('=').split(':')
                    val raw = Path.of(trimmed.substringAfter('='))
                    // RELATIVE entries resolve against the classpath file's
                    // own directory, so a committed fixture file stays
                    // portable (warm repo files carry absolute paths and
                    // are unaffected).
                    val resolved = if (raw.isAbsolute) raw else {
                        file.toAbsolutePath().normalize().parent?.resolve(raw) ?: raw
                    }
                    boundCoordinates.putIfAbsent(Coordinate(coord[0], coord[1], coord.last()), resolved)
                }
                trimmed.endsWith(".jar") -> {
                    val raw = Path.of(trimmed)
                    jarLines.add(if (raw.isAbsolute) raw else file.toAbsolutePath().normalize().parent?.resolve(raw) ?: raw)
                }
                parts.size >= 3 -> fileCoordinates.putIfAbsent(Coordinate(parts[0], parts[1], parts.last()), 0)
            }
        }
        for (p in jarLines) {
            run.add(p, null)
        }
        for ((coordinate, jar) in boundCoordinates) {
            run.add(jar, coordinate, missingLabel = "${coordinate}=${jar.fileName}")
        }
        for (coordinate in fileCoordinates.keys) {
            run.addLocated(coordinate, root, moduleDirs)
        }
        return lines
    }

    private fun eclipseLibEntries(file: Path): List<Path> {
        val document = try {
            XmlElement.parse(SafeFiles.readString(file) ?: return emptyList())
        } catch (_: Exception) {
            return emptyList()
        }
        // parse() yields a #document wrapper whose child is <classpath>; the
        // entries can also sit deeper in a hand-merged file, so the recursive
        // scan is the robust spelling either way.
        val entries = mutableListOf<XmlElement>()
        fun walk(element: XmlElement) {
            entries.addAll(element.childrenNamed("classpathentry"))
            element.children.forEach(::walk)
        }
        walk(document)
        return entries
            .filter { it.attr("kind") == "lib" }
            .mapNotNull { it.attr("path")?.takeIf { p -> p.isNotBlank() }?.let(Path::of) }
    }

    // ---- a jar directory ------------------------------------------------------

    /**
     * `libs/` directories at the analysed root and under the discovered
     * module directories (the Android convention ships plain jars there),
     * excluding `-sources`/`-javadoc`. Root first, then modules in sorted
     * order; deterministic everywhere.
     */
    private fun runJarDirectory(run: AttemptRun, root: Path, moduleDirs: List<Path>): String? {
        val dirs = (listOf(root) + moduleDirs).distinct()
        var jarDirs = 0
        for (dir in dirs) {
            val libs = dir.resolve("libs")
            if (!Files.isDirectory(libs)) continue
            jarDirs++
            val names = Files.list(libs).use { it.toList() }
                .map { it.fileName.toString() }
                .filter { it.endsWith(".jar") }
                .filter { !it.endsWith("-sources.jar") && !it.endsWith("-javadoc.jar") }
                .sorted()
            for (name in names) {
                val jar = libs.resolve(name)
                run.add(jar, null)
            }
        }
        if (jarDirs == 0) return "no libs/ directory at the root or a module"
        return "libs/: $jarDirs dir(s)"
    }

    // ---- the offline cache scan ----------------------------------------------

    private fun runCacheScan(run: AttemptRun, root: Path, moduleDirs: List<Path>): String? {
        val declared = LinkedHashSet<Coordinate>()
        val moduleSet = moduleDirs.toSet()
        for (dir in moduleDirs) {
            val files = collectBuildFiles(root, dir, moduleSet)
            // The module's own pom comes before its parents' poms, the order
            // in which Maven lets a property or a managed version win.
            val poms = files.filter { it.fileName.toString() == "pom.xml" }
            files.forEach { file -> declared.addAll(scan(file, poms)) }
        }
        // NESTED INDEPENDENT BUILDS. A repo whose root has no build file
        // (`koin`: `projects/` and `examples/` each carry their own
        // settings.gradle) is discovered as a plain tree, so the module scan
        // above sees zero build files and the cache strategy reports `none`
        // against a tree full of declarations. The fallback only fires when
        // the primary scan found NOTHING — a normal repo's nested samples
        // are not merged into its classpath.
        var nested = 0
        if (declared.isEmpty() && collectBuildFiles(root, root, moduleSet).isEmpty()) {
            val nestedFiles = findNestedBuildFiles(root)
            nested = nestedFiles.size
            nestedFiles.forEach { declared.addAll(scan(it)) }
        }
        // One build file may name a library without the version that another
        // one states, so only a library no file gives a version for is unknown.
        val versioned = declared.filter { it.version != null }.mapTo(HashSet()) { it.group to it.artifact }
        // Stated versions come first: when two names lead to one jar, the
        // exact one is recorded.
        val coordinates = declared.filter { it.version != null || (it.group to it.artifact) !in versioned }
            .sortedBy { it.version == null }
        for (coordinate in coordinates) {
            run.addLocated(coordinate, root, moduleSet)
        }
        // Project-local build outputs: jars this workspace itself produced.
        for (dir in moduleDirs) {
            val libs = dir.resolve("build/libs")
            if (Files.isDirectory(libs)) {
                val names = Files.list(libs).use { it.toList() }
                    .map { it.fileName.toString() }
                    .filter { it.endsWith(".jar") }
                    .filter { !it.endsWith("-sources.jar") && !it.endsWith("-javadoc.jar") }
                    .sorted()
                for (name in names) {
                    val jar = libs.resolve(name)
                    run.add(jar, null)
                }
            }
        }
        val nestedNote = if (nested > 0) ", $nested nested build file(s)" else ""
        return "${coordinates.size} coordinate(s) declared in build files$nestedNote"
    }

    /**
     * Build files of nested independent builds (dirs with their own
     * settings/build file below the analysed root), bounded in depth and
     * excluding the same trees source discovery excludes, sorted for
     * determinism. Capped at 200 files — a monorepo's full tree is not a
     * dependency declaration of the thing being analysed.
     */
    private fun findNestedBuildFiles(root: Path): List<Path> {
        val out = mutableListOf<Path>()
        val maxDepth = 4
        val seen = HashSet<Path>()
        fun walk(dir: Path, depth: Int) {
            if (out.size >= 200) return
            val entries = try {
                Files.list(dir).use { it.toList() }.sortedBy { it.fileName.toString() }
            } catch (_: Exception) {
                return
            }
            for (entry in entries) {
                val name = entry.fileName.toString()
                if (Files.isDirectory(entry)) {
                    if (name in NESTED_SCAN_EXCLUDED || depth >= maxDepth) continue
                    walk(entry, depth + 1)
                } else if (name == "build.gradle.kts" || name == "build.gradle" || name == "pom.xml") {
                    if (seen.add(entry.toAbsolutePath().normalize())) out.add(entry)
                }
            }
        }
        walk(root, 0)
        return out
    }

    private val NESTED_SCAN_EXCLUDED = setOf(
        "build", "target", ".git", ".gradle", ".idea", ".corpus-cache",
        "node_modules", ".kosi", "out", "buildSrc",
    )

    // ---- build-file collection ------------------------------------------

    private fun collectBuildFiles(root: Path, moduleDir: Path, moduleSet: Set<Path>): List<Path> {
        val files = mutableListOf<Path>()
        for (name in listOf("build.gradle.kts", "build.gradle")) {
            val f = moduleDir.resolve(name)
            if (Files.isRegularFile(f)) files.add(f)
        }
        val pom = moduleDir.resolve("pom.xml")
        if (Files.isRegularFile(pom)) files.add(pom)
        // Version catalogs live in the root project's gradle/ directory; every
        // module that references `libs.*` resolves its coordinates through one.
        val gradleDir = root.resolve("gradle")
        if (Files.isDirectory(gradleDir)) {
            val names = Files.list(gradleDir).use { it.toList() }
                .map { it.fileName.toString() }
                .filter { it.startsWith("libs.versions.toml") }
                .sorted()
            for (name in names) files.add(gradleDir.resolve(name))
        }
        // A parent pom's <dependencyManagement> governs module poms without
        // their own versions; include ancestor poms of nested modules.
        var parent = moduleDir.parent
        while (parent != null && moduleSet.contains(parent)) {
            val pom = parent.resolve("pom.xml")
            if (Files.isRegularFile(pom)) files.add(pom)
            parent = parent.parent
        }
        return files
    }

    // ---- text scanning ----------------------------------------------------

    /**
     * Scans one build file for dependency coordinates. This is a *parse*, not
     * an execution: string literals and XML elements only, so no build script
     * code ever runs (02-ARCHITECTURE.md §10). [poms] are the module's pom
     * and its parents' poms, nearest first, whose properties and managed
     * versions a pom's dependencies may use.
     */
    fun scan(file: Path, poms: List<Path> = listOf(file)): List<Coordinate> {
        val text = readOrNull(file) ?: return emptyList()
        return when {
            file.fileName.toString().endsWith(".toml") -> scanVersionsToml(text)
            file.fileName.toString() == "pom.xml" -> scanPom(XmlElement.parse(text), poms.mapNotNull(::readOrNull).map(XmlElement::parse))
            else -> scanGradle(text)
        }
    }

    private fun readOrNull(file: Path): String? =
        try {
            Files.readString(file)
        } catch (_: Exception) {
            null
        }

    /**
     * The one version [text] states, or null when it names none: a property
     * reference, a range (`[1.0,2.0)`), a dynamic version (`1.+`) or a
     * placeholder such as `latest.release` leave the choice to the build.
     */
    private fun statedVersion(text: String?): String? =
        text?.trim()?.takeIf { it.isNotEmpty() && VERSION_CHOICE.find(it) == null }

    /** `group:artifact:version` string literals in Gradle build scripts. */
    private fun scanGradle(text: String): List<Coordinate> {
        val out = mutableListOf<Coordinate>()
        for (match in GRADLE_COORDINATE.findAll(text)) {
            val parts = match.groupValues[1].split(':')
            if (parts.size < 2) continue
            out.add(Coordinate(parts[0], parts[1], statedVersion(parts.getOrNull(2))))
        }
        return out
    }

    /**
     * Version-catalog `[libraries]` entries in BOTH forms Gradle documents
     * (gradle docs, "Centralized declaration of versions": the short form
     * `name = "group:artifact:version"` and the map form
     * `name = { group = "...", name = "...", version = "..." }` or
     * `name = { module = "group:artifact", version = "..." }`), with
     * `version.ref = "alias"` resolved against the catalog's `[versions]`
     * table. A `version.ref` whose alias carries no literal (rich versions,
     * `{ strictly = ... }` — found `exposed` declaring its whole
     * dependency set this way) yields a version-less coordinate: the
     * locator's highest-cached-version rule applies, same as a build-script
     * property indirection.
     */
    private fun scanVersionsToml(text: String): List<Coordinate> {
        val out = mutableListOf<Coordinate>()
        var inVersions = false
        var inLibraries = false
        // [versions] aliases with a literal value, for version.ref lookups.
        val versionAliases = mutableMapOf<String, String>()
        for (raw in text.lines()) {
            val line = raw.substringBefore('#').trim()
            if (line.isEmpty()) continue
            if (line.startsWith("[")) {
                inVersions = line == "[versions]"
                inLibraries = line == "[libraries]"
                continue
            }
            if (inVersions) {
                val alias = line.substringBefore('=').trim()
                val value = line.substringAfter('=', "").trim()
                val literal = TOML_STRING.find(value)?.groupValues?.get(1)
                statedVersion(literal)?.let { versionAliases[alias] = it }
                continue
            }
            if (!inLibraries) continue
            val value = line.substringAfter('=', "").trim()
            // Short form: alias = "g:a[:v]" — a bare quoted string.
            if (value.startsWith("\"")) {
                val parts = value.trim('"', '\'').split(':')
                if (parts.size >= 2) out.add(Coordinate(parts[0], parts[1], statedVersion(parts.getOrNull(2))))
                continue
            }
            // Map forms: { module = "g:a[:v]", version[.ref] = "..." } and
            // { group = "...", name = "...", version[.ref] = "..." }
            val version = statedVersion(TOML_VERSION.find(value)?.groupValues?.get(1))
                ?: TOML_VERSION_REF.find(value)?.groupValues?.get(1)?.let { ref -> versionAliases[ref] }
            val module = TOML_MODULE.find(value)?.groupValues?.get(1)?.split(':')
            if (module != null) {
                if (module.size >= 2) out.add(Coordinate(module[0], module[1], statedVersion(module.getOrNull(2)) ?: version))
                continue
            }
            val group = TOML_GROUP.find(value)?.groupValues?.get(1) ?: continue
            val name = TOML_NAME.find(value)?.groupValues?.get(1) ?: continue
            out.add(Coordinate(group, name, version))
        }
        return out
    }

    /**
     * The dependencies of [project] and the ones its `<dependencyManagement>`
     * names. A dependency with no version of its own takes the managed one,
     * and `${...}` references are read from the properties of [poms], the
     * module's own pom first, as Maven does.
     */
    private fun scanPom(project: XmlElement, poms: List<XmlElement>): List<Coordinate> {
        val properties = pomProperties(poms)
        fun managed(pom: XmlElement): List<Coordinate> =
            coordinatesOf(pom.child("dependencyManagement")?.child("dependencies"), properties)
        val managedVersions = poms.flatMap(::managed).asReversed().associate { (it.group to it.artifact) to it.version }
        val direct = project.child("dependencies")
            ?: project.findRecursive("dependencies").takeIf { project.child("dependencyManagement") == null }
        return coordinatesOf(direct, properties).map {
            it.copy(version = it.version ?: managedVersions[it.group to it.artifact])
        } + managed(project)
    }

    private fun coordinatesOf(dependencies: XmlElement?, properties: Map<String, String>): List<Coordinate> {
        val out = mutableListOf<Coordinate>()
        for (dep in dependencies?.childrenNamed("dependency").orEmpty()) {
            val group = interpolate(dep.textOr("groupId"), properties) ?: continue
            val artifact = interpolate(dep.textOr("artifactId"), properties) ?: continue
            val scope = dep.textOr("scope")
            // test-scoped dependencies stay on the classpath: kosi analyses
            // test sources too, and resolution is read-only.
            if (scope == "provided" || scope == "import") continue
            out.add(Coordinate(group, artifact, statedVersion(interpolate(dep.textOr("version"), properties))))
        }
        return out
    }

    /** The properties [poms] define, nearest pom first, with the `project.*` values of the first one. */
    private fun pomProperties(poms: List<XmlElement>): Map<String, String> {
        val out = HashMap<String, String>()
        val project = poms.firstOrNull() ?: return out
        val parent = project.child("parent")
        for (name in listOf("groupId", "artifactId", "version")) {
            parent?.textOr(name)?.let { out["project.parent.$name"] = it }
            (project.textOr(name) ?: parent?.textOr(name))?.let { out["project.$name"] = it }
        }
        for (pom in poms) {
            for (property in pom.child("properties")?.children.orEmpty()) out.putIfAbsent(property.name, property.text.trim())
        }
        return out
    }

    /** [text] with its `${...}` references replaced, or null when one of them has no value. */
    private fun interpolate(text: String?, properties: Map<String, String>): String? {
        var value = text?.trim() ?: return null
        // A property may name another one. The bound ends a pair that name each other.
        repeat(MAX_PROPERTY_DEPTH) {
            val reference = POM_PROPERTY.find(value) ?: return value
            value = value.replace(reference.value, properties[reference.groupValues[1]] ?: return null)
        }
        return null
    }

    // ---- cache locators ----------------------------------------------------

    /**
     * Locates a coordinate in the local caches and project build outputs.
     * Kotlin multiplatform artifacts declare the UMBRELLA coordinate
     * (`kotlinx-coroutines-core`) while the caches store the JVM variant
     * under the `-jvm`-suffixed module name; without the fallback every
     * coroutines/ktor dependency read `classpath-partial` even against a
     * warm cache.
     *
     * adds the next layer, both driven by nowinandroid's 266 named
     * unlocatable coordinates: (1) Gradle Module Metadata — a publisher may
     * name its artifact file anything (`androidx.window:window-core-android`
     * ships `window-core.aar`, `app.cash.turbine:turbine-jvm` ships
     * `Turbine-jvm.jar`), and the `.module` file beside the artifact is the
     * publisher's own declaration of those names; (2) AndroidX multiplatform
     * publishing — the same API ships under sibling variant modules
     * (`animation`, `animation-android` AAR, `animation-desktop` jar,
     * `animation-jvmstubs` jar), and a variant whose binary was never
     * downloaded may still be locatable through a sibling that was. The
     * sibling chain only strips/extends the KNOWN variant suffixes, so a
     * different library in the same group is never picked up.
     */
    fun locate(
        coordinate: Coordinate,
        root: Path,
        moduleDirs: Set<Path>,
        environment: Environment = SYSTEM_ENVIRONMENT,
    ): Path? = find(coordinate, root, moduleDirs, environment)?.jar

    /**
     * A located artifact. [component] is the coordinate its purl names, with
     * a version only when it is the stated one, or null when the file may be
     * another artifact. [cachedVersion] is the version the cache holds the
     * file under, null for a project's own build output.
     */
    private class Found(val jar: Path, val component: Coordinate?, val cachedVersion: String?)

    private fun find(coordinate: Coordinate, root: Path, moduleDirs: Set<Path>, environment: Environment): Found? {
        val artifactNames = if (coordinate.artifact.endsWith("-jvm")) {
            listOf(coordinate.artifact)
        } else {
            listOf(coordinate.artifact, coordinate.artifact + "-jvm")
        }
        for (artifact in artifactNames) {
            val found = locateArtifact(coordinate.copy(artifact = artifact), root, moduleDirs, environment)
            if (found != null) return found
        }
        // Same-base variant siblings, in preference order: the real JVM
        // implementation first (desktop), then the plain JVM variant, the
        // umbrella, the JVM API stubs AndroidX publishes, and finally the
        // Android AAR (extracted by [usableArtifact]). The declared
        // coordinate was already tried above, so a sibling only wins when
        // the requested variant itself has no binary on disk.
        val base = variantBase(coordinate.artifact)
        for (suffix in VARIANT_SIBLING_SUFFIXES) {
            val sibling = base + suffix
            if (sibling == coordinate.artifact) continue
            val found = locateArtifact(coordinate.copy(artifact = sibling), root, moduleDirs, environment) ?: continue
            // The sibling stands in for the declared variant, which is the
            // one the project uses, so the declared coordinate stays the
            // component.
            return Found(found.jar, found.component?.let { coordinate.copy(version = it.version) }, found.cachedVersion)
        }
        return null
    }

    /**
     * The multiplatform variant suffixes: `animation-android` and the
     * umbrella `animation` share the base `animation`. An unsuffixed
     * artifact is its own base, and the suffix STRIPPING only applies once,
     * so `foo-android-release` is not mangled.
     */
    private fun variantBase(artifact: String): String {
        for (suffix in listOf("-androidRelease", "-android", "-jvmstubs", "-desktop", "-jvm")) {
            if (artifact.endsWith(suffix) && artifact.length > suffix.length) {
                return artifact.removeSuffix(suffix)
            }
        }
        return artifact
    }

    /** Sibling variant order: real JVM code first, API stubs before extraction. */
    private val VARIANT_SIBLING_SUFFIXES = listOf("-desktop", "-jvm", "", "-jvmstubs", "-android")

    private fun locateArtifact(
        coordinate: Coordinate,
        root: Path,
        moduleDirs: Set<Path>,
        environment: Environment,
    ): Found? {
        val version = coordinate.version
        if (version != null) {
            for (candidate in locatedByVersion(coordinate, version, root, environment)) {
                if (!Files.isRegularFile(candidate)) continue
                return Found(usableArtifact(candidate), coordinate, version)
            }
        } else {
            // Unknown version (build-script indirection): pick the highest
            // version the cache holds for group:artifact, deterministically.
            for (dir in gradleCacheRoots(root, environment)) {
                val artifactDir = dir.resolve(coordinate.group).resolve(coordinate.artifact)
                if (!Files.isDirectory(artifactDir)) continue
                val best = Files.list(artifactDir).use { it.toList() }
                    .map { it.fileName.toString() }
                    .filter { Files.isDirectory(artifactDir.resolve(it)) }
                    .maxWithOrNull { a, b -> compareVersions(a, b) }
                if (best != null) {
                    for (candidate in gradleHashDirs(artifactDir.resolve(best), coordinate.artifact, best)) {
                        if (Files.isRegularFile(candidate)) return Found(usableArtifact(candidate), coordinate, best)
                    }
                }
            }
            val m2Root = m2Repository()
            val m2ArtifactDir = m2Root.resolve(coordinate.group.replace('.', '/')).resolve(coordinate.artifact)
            if (Files.isDirectory(m2ArtifactDir)) {
                val best = Files.list(m2ArtifactDir).use { it.toList() }
                    .map { it.fileName.toString() }
                    .filter { Files.isDirectory(m2ArtifactDir.resolve(it)) }
                    .maxWithOrNull { a, b -> compareVersions(a, b) }
                if (best != null) {
                    val jar = m2ArtifactDir.resolve(best).resolve("${coordinate.artifact}-$best.jar")
                    if (Files.isRegularFile(jar)) return Found(jar, coordinate, best)
                }
            }
        }
        // Project-local outputs named after the artifact.
        for (dir in moduleDirs) {
            val libs = dir.resolve("build/libs")
            if (!Files.isDirectory(libs)) continue
            val match = Files.list(libs).use { it.toList() }
                .map { it.fileName.toString() }
                .filter { it.startsWith("${coordinate.artifact}-") && it.endsWith(".jar") }
                .filter { !it.endsWith("-sources.jar") && !it.endsWith("-javadoc.jar") }
                .sorted()
                .firstOrNull()
            if (match != null) {
                val built = match.removePrefix("${coordinate.artifact}-").removeSuffix(".jar")
                val component = when {
                    built == version -> coordinate
                    // `lib-extra-1.0.jar` is another artifact than `lib`.
                    built.firstOrNull()?.isDigit() == true -> coordinate.copy(version = null)
                    else -> null
                }
                return Found(libs.resolve(match), component, null)
            }
        }
        return null
    }

    private fun locatedByVersion(
        coordinate: Coordinate,
        version: String,
        root: Path,
        environment: Environment,
    ): List<Path> {
        val out = mutableListOf<Path>()
        for (cache in gradleCacheRoots(root, environment)) {
            val artifactDir = cache.resolve(coordinate.group).resolve(coordinate.artifact)
            out.addAll(gradleHashDirs(artifactDir.resolve(version), coordinate.artifact, version))
        }
        val m2 = m2Repository()
            .resolve(coordinate.group.replace('.', '/'))
            .resolve(coordinate.artifact)
            .resolve(version)
        out.add(m2.resolve("${coordinate.artifact}-$version.jar"))
        return out
    }

    /**
     * Android libraries are published as AARs; the FIR session reads jars,
     * so the AAR's classes.jar is extracted into kosi's [ExtractionCache]
     * (deterministic path, reused across runs) and returned instead.
     */
    internal fun usableArtifact(path: Path, cache: ExtractionCache = ExtractionCache.SYSTEM): Path {
        if (!path.fileName.toString().endsWith(".aar")) return path
        return try {
            val dir = cache.directory(AAR_KIND) ?: return path
            val target = dir.resolve(ExtractionCache.stamp(path)).resolve("classes.jar")
            if (Files.isRegularFile(target)) return target
            java.util.zip.ZipFile(path.toFile()).use { zip ->
                val entry = zip.getEntry("classes.jar") ?: return path
                ExtractionCache.publish(target) { temp ->
                    zip.getInputStream(entry).use { input ->
                        Files.copy(input, temp, java.nio.file.StandardCopyOption.REPLACE_EXISTING)
                    }
                }
            }
            target
        } catch (_: Exception) {
            // An unreadable AAR falls back to the AAR itself, which the
            // session will reject as a binary root — reported as an
            // unresolvable coordinate by the caller rather than pretended away.
            path
        }
    }

    /**
     * Gradle's modules-2 layout stores each version under content hashes:
     * <cache>/<group>/<artifact>/<version>/<hash>/<artifact>-<version>.jar.
     *
     * A KOTLIN MULTIPLATFORM library breaks that name. `io.ktor:ktor-server-core`
     * resolves, for a JVM consumer, to the artifact `ktor-server-core-jvm` —
     * and Gradle files it under the PARENT's directory, so the jar sitting in
     * `ktor-server-core/1.6.7/<hash>/` is called
     * `ktor-server-core-jvm-1.6.7.jar`. Looking only for the exact name meant
     * every multiplatform dependency was reported as an unlocatable
     * coordinate even with the jar already in the cache — and that is most of
     * the modern Kotlin ecosystem: all of Ktor, all of kotlinx. A real Ktor
     * application analysed against a fully warmed classpath still resolved a
     * third of its calls, because its own framework was missing.
     *
     * The platform-suffixed name is accepted only when the exact one is
     * absent, and only for the suffixes Kotlin's own publishing emits, so a
     * differently-named neighbour in the same directory is never picked up.
     */
    private fun gradleHashDirs(versionDir: Path, artifact: String, version: String): List<Path> {
        if (!Files.isDirectory(versionDir)) return emptyList()
        val hashDirs = Files.list(versionDir).use { it.toList() }
            .filter { Files.isDirectory(it) }
            .sortedBy { it.fileName.toString() }
        val exact = hashDirs.flatMap { hashDir ->
            listOf("$artifact-$version.jar", "$artifact-$version.aar").mapNotNull { name ->
                hashDir.resolve(name).takeIf { Files.isRegularFile(it) }
            }
        }
        if (exact.isNotEmpty()) return exact
        val suffixed = hashDirs.flatMap { hashDir ->
            KMP_TARGET_SUFFIXES.flatMap { suffix ->
                listOf("$artifact-$suffix-$version.jar", "$artifact-$suffix-$version.aar").mapNotNull { name ->
                    hashDir.resolve(name).takeIf { Files.isRegularFile(it) }
                }
            }
        }
        if (suffixed.isNotEmpty()) return suffixed
        // The publisher's own file names, from the Gradle Module Metadata
        // beside the artifact: `window-core.aar`, `Turbine-jvm.jar`,
        // `roborazzi-painter-jvm.jar` — none derivable from the module
        // name, all declared in the `.module` file a warm cache always
        // carries. Variants whose usage is metadata-only (kotlin-metadata,
        // docs) are skipped: their files are not binary roots. Gradle
        // stores EACH file under its own content hash, so the `.module`
        // and the artifact it names usually sit in DIFFERENT hash
        // directories — the declared names are searched across the whole
        // version directory, not beside the metadata file.
        val declaredNames = hashDirs.flatMap { hashDir -> moduleDeclaredArtifactNames(hashDir) }
        if (declaredNames.isNotEmpty()) {
            val found = hashDirs.flatMap { hashDir ->
                declaredNames.mapNotNull { name -> hashDir.resolve(name).takeIf { Files.isRegularFile(it) } }
            }
            if (found.isNotEmpty()) return found
        }
        return emptyList()
    }

    /**
     * Artifact FILE names the `.module` metadata in [hashDir] declares,
     * jar before aar, deterministic. A `.module` that is absent or
     * unparseable declares nothing — the caller falls through to the next
     * rule. Metadata-only and docs variants are excluded: their declared
     * files (kotlin-metadata jars, apiLevels.json, aggregated sources) are
     * not binary roots a session can load.
     */
    private fun moduleDeclaredArtifactNames(hashDir: Path): List<String> {
        val module = runCatching { Files.list(hashDir).use { it.toList() } }.getOrElse { emptyList() }
            .filter { Files.isRegularFile(it) && it.fileName.toString().endsWith(".module") }
            .sortedBy { it.fileName.toString() }
            .firstOrNull() ?: return emptyList()
        val declared = try {
            val root = io.cdxgen.kosi.schema.JsonReader.parse(Files.readString(module)).asObject()
            (root.arr("variants")?.objects() ?: emptyList())
                .filterNot { variant ->
                    val usage = variant.obj("attributes")?.str("org.gradle.usage") ?: ""
                    usage.contains("metadata") || usage.contains("docs")
                }
                .flatMap { variant -> variant.arr("files")?.objects() ?: emptyList() }
                .mapNotNull { file -> file.str("name") }
        } catch (_: Exception) {
            return emptyList()
        }
        return declared
            .filter { it.endsWith(".jar") || it.endsWith(".aar") }
            .filter { !it.endsWith("-sources.jar") && !it.endsWith("-javadoc.jar") }
            .sortedWith(compareBy({ !it.endsWith(".jar") }, { it }))
            .distinct()
    }

    private fun m2Repository(): Path = Path.of(System.getProperty("user.home"), ".m2", "repository")

    /** The [ExtractionCache] directory that [usableArtifact] extracts into. */
    private const val AAR_KIND = "aar"

    /** Kotlin multiplatform target suffixes a JVM consumer can load. */
    private val KMP_TARGET_SUFFIXES = listOf("jvm", "android", "androidRelease")

    /**
     * Gradle module caches to search, in order: `$GRADLE_USER_HOME` when the
     * operator set it, `~/.gradle`, and the project-local `.gradle`.
     */
    private fun gradleCacheRoots(root: Path, environment: Environment): List<Path> {
        val roots = mutableListOf<Path>()
        environmentPath(environment, "GRADLE_USER_HOME")
            ?.resolve("caches")?.resolve("modules-2")?.resolve("files-2.1")
            ?.takeIf { Files.isDirectory(it) }
            ?.let { roots.add(it) }
        val home = Path.of(System.getProperty("user.home"), ".gradle", "caches", "modules-2", "files-2.1")
        if (Files.isDirectory(home) && home !in roots) roots.add(home)
        // A project-local .gradle cache (Gradle reuses the global one, but the
        // directory is part of the documented search order).
        val local = root.resolve(".gradle")
        if (Files.isDirectory(local)) roots.add(local)
        return roots
    }

    /** Dotted-numeric version comparison: 2 > 10-lexicographically is false. */
    fun compareVersions(a: String, b: String): Int {
        val pa = a.split('.').map { it.trim().toIntOrNull() ?: 0 }
        val pb = b.split('.').map { it.trim().toIntOrNull() ?: 0 }
        for (i in 0 until maxOf(pa.size, pb.size)) {
            val va = pa.getOrElse(i) { 0 }
            val vb = pb.getOrElse(i) { 0 }
            if (va != vb) return va.compareTo(vb)
        }
        return a.compareTo(b)
    }

    private val TOML_MODULE = Regex("""module\s*=\s*"([^"]+)"""")
    private val TOML_GROUP = Regex("""\bgroup\s*=\s*"([^"]+)"""")
    private val TOML_NAME = Regex("""\bname\s*=\s*"([^"]+)"""")
    private val TOML_VERSION_REF = Regex("""version\.ref\s*=\s*"([^"]+)"""")
    private val TOML_VERSION = Regex("""\bversion\s*=\s*"([^"]+)"""")
    private val VERSION_CHOICE = Regex("""[\[\](),${'$'}{}\s]|\+$|^latest\.|^LATEST$|^RELEASE$""")
    private val POM_PROPERTY = Regex("""\$\{([^}]+)}""")
    private const val MAX_PROPERTY_DEPTH = 16
    private val TOML_STRING = Regex("""^\s*"([^"]+)"\s*$""")

    private val GRADLE_COORDINATE = Regex("""["']([A-Za-z0-9_.-]+:[A-Za-z0-9_.-]+(?::[A-Za-z0-9_.${'$'}{}-]+)?(?::[^"']*)?)["']""")
}
