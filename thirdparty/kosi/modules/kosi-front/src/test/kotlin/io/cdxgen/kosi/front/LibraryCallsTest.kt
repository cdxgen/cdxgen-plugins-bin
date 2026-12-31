package io.cdxgen.kosi.front

import io.cdxgen.kosi.schema.AnalyzeOptions
import io.cdxgen.kosi.schema.Backend
import io.cdxgen.kosi.schema.KosiReport
import java.net.URI
import java.nio.file.Files
import java.nio.file.Path
import java.util.jar.JarEntry
import java.util.jar.JarOutputStream
import javax.tools.JavaFileObject
import javax.tools.SimpleJavaFileObject
import javax.tools.ToolProvider
import kotlin.io.path.writeText
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * Which library functions a project calls, from which functions, and which
 * jar each one comes from: real jars in the project's own Gradle cache, real
 * build files, and the default options.
 */
class LibraryCallsTest {

    private fun project(vararg files: Pair<String, String>): Path {
        val root = Files.createTempDirectory("kosi-library-calls")
        for ((path, text) in files) {
            val file = root.resolve(path)
            Files.createDirectories(file.parent)
            file.writeText(text.trimIndent())
        }
        return root
    }

    /** Compiles [sources] (class name to Java source) into the jar the Gradle cache would hold. */
    private fun library(root: Path, group: String, artifact: String, version: String, vararg sources: Pair<String, String>) {
        val classes = Files.createTempDirectory("kosi-library-classes")
        val units = sources.map { (name, text) ->
            object : SimpleJavaFileObject(URI.create("string:///${name.replace('.', '/')}.java"), JavaFileObject.Kind.SOURCE) {
                override fun getCharContent(ignoreEncodingErrors: Boolean): CharSequence = text
            }
        }
        val compiler = ToolProvider.getSystemJavaCompiler()
        assertTrue(compiler.getTask(null, null, null, listOf("-d", classes.toString()), null, units).call())
        val dir = Files.createDirectories(root.resolve(".gradle/$group/$artifact/$version/abc"))
        JarOutputStream(Files.newOutputStream(dir.resolve("$artifact-$version.jar"))).use { jar ->
            // The shape of a multi-release jar.
            jar.putNextEntry(JarEntry("META-INF/versions/9/module-info.class"))
            Files.walk(classes).use { walk ->
                for (file in walk.filter { Files.isRegularFile(it) }.sorted()) {
                    jar.putNextEntry(JarEntry(classes.relativize(file).toString().replace('\\', '/')))
                    Files.copy(file, jar)
                }
            }
        }
    }

    private fun analyze(root: Path, options: AnalyzeOptions = AnalyzeOptions(backend = Backend.RESOLVED)): KosiReport =
        Analyzer.analyze(root, options, commit = "test")

    /** `caller -> callee [purl]` for every edge out of the workspace. */
    private fun libraryEdges(report: KosiReport): List<String> {
        val graph = assertNotNull(report.callGraph)
        val nodes = graph.nodes.associateBy { it.id }
        return graph.edges.filter { nodes.getValue(it.targetId).external }.map {
            val callee = nodes.getValue(it.targetId)
            "${nodes.getValue(it.sourceId).canonicalName} -> ${callee.canonicalName} [${callee.purl}]"
        }.sorted()
    }

    private fun projectWithLibraries(): Path {
        val root = project(
            "settings.gradle.kts" to """rootProject.name = "demo"""",
            "build.gradle.kts" to """plugins { kotlin("jvm") version "2.0.0" }""",
            "gradle/libs.versions.toml" to """
                [versions]
                io = "2.6"

                [libraries]
                commons-io = { module = "commons-io:commons-io", version.ref = "io" }
                json = { module = "com.lib.json:json", version = "2.8" }
                base = "com.lib:base:1.0"
            """,
            "src/main/kotlin/App.kt" to """
                package demo

                import com.lib.json.*
                import org.io.Names as N
                import org.io.Store

                typealias Alias = com.lib.base.Tool

                class LocalStore : Store { override fun put(value: String) {} }

                val atLoad = Json()

                object App {
                    @JvmStatic
                    fun main(args: Array<String>) {
                        println(N.normalize(args[0]))
                        println(Alias().run())
                        println(com.lib.base.Tool.VERSION.length)
                        save(LocalStore())
                        listOf("a").map(N::normalize).forEach { Json().parse(it) }
                        demo.java.Old.read(Json())
                    }
                }

                fun save(store: Store) { store.put("x") }

                fun neverCalled(json: Json) { json.name; json.parse("{}") }
            """,
            "src/main/java/demo/java/Old.java" to """
                package demo.java;
                public class Old {
                    public static String read(com.lib.json.Json json) { return json.getName(); }
                }
            """,
        )
        val normalize = "org.io.Names" to
            "package org.io; public class Names { public static String normalize(String s) { return s; } }"
        val store = "org.io.Store" to "package org.io; public interface Store { void put(String value); }"
        library(root, "commons-io", "commons-io", "2.6", normalize, store)
        library(root, "commons-io", "commons-io", "2.9", normalize, store)
        val json = "com.lib.json.Json" to
            "package com.lib.json; public class Json { public String getName() { return \"\"; } public void parse(String s) {} }"
        library(root, "com.lib.json", "json", "2.8", json)
        library(root, "com.lib.json", "json", "2.9", json)
        library(
            root, "com.lib", "base", "1.0",
            "com.lib.base.Tool" to
                "package com.lib.base; public class Tool { public static final String VERSION = \"1\"; public String run() { return \"\"; } }",
            "com.lib.Root" to "package com.lib; public class Root {}",
        )
        return root
    }

    private val io = "pkg:maven/commons-io/commons-io@2.6"
    private val json = "pkg:maven/com.lib.json/json@2.8"
    private val base = "pkg:maven/com.lib/base@1.0"

    @Test
    fun everyDirectLibraryCallHasAnEdgeWithThePurlOfItsJar() {
        val report = analyze(projectWithLibraries())
        assertEquals(
            listOf(
                "demo.App.main -> com.lib.base.Tool [$base]",
                "demo.App.main -> com.lib.base.Tool.run [$base]",
                "demo.App.main -> com.lib.json.Json [$json]",
                "demo.App.main -> org.io.Names.normalize [$io]",
                "demo.App.main\$lambda0 -> com.lib.json.Json [$json]",
                "demo.App.main\$lambda0 -> com.lib.json.Json.parse [$json]",
                "demo.atLoad -> com.lib.json.Json [$json]",
                "demo.java.Old.read -> com.lib.json.Json.getName [$json]",
                "demo.neverCalled -> com.lib.json.Json.getName [$json]",
                "demo.neverCalled -> com.lib.json.Json.parse [$json]",
                "demo.save -> org.io.Store.put [$io]",
            ),
            libraryEdges(report).distinct(),
        )
        assertEquals(
            mapOf("com.lib.json" to json, "org.io.Names" to io, "org.io.Store" to io),
            report.imports.associate { it.name to it.purl },
        )
        assertEquals(0, report.stats.classpath.missing)
        assertEquals(0, report.stats.classpath.versionUnknown)
        assertTrue(report.diagnostics.none { it.code == "classpath-version-unknown" })
    }

    @Test
    fun aJvmStaticMainInAnObjectIsAnEntryPoint() {
        val report = analyze(projectWithLibraries())
        val graph = assertNotNull(report.callGraph)
        val reached = graph.reachability.filter { it.reached }.map { it.nodeId }.toSet()
        val names = graph.nodes.filter { it.local && it.id in reached }.map { it.canonicalName }.toSet()
        assertTrue(names.containsAll(listOf("demo.App.main", "demo.save", "demo.LocalStore.put", "demo.java.Old.read")), "$names")
        assertTrue("demo.neverCalled" !in names)
    }

    @Test
    fun aUsageNamesTheFunctionAroundIt() {
        val report = analyze(projectWithLibraries())
        val nodes = assertNotNull(report.callGraph).nodes.associateBy { it.id }
        val enclosing = report.usages.filter { it.simpleName in setOf("Json", "parse", "put", "Alias") }
            .map { "${it.name}@${it.position.line} in ${it.enclosingFunctionId?.let { id -> nodes.getValue(id).canonicalName }}" }
            .sorted()
        assertEquals(
            listOf(
                "Alias@17 in demo.App.main",
                "Json.parse@20 in demo.App.main\$lambda0",
                "Json@11 in null",
                "Json@20 in demo.App.main\$lambda0",
                "Json@21 in demo.App.main",
                "json.parse@27 in demo.neverCalled",
                "store.put@25 in demo.save",
            ),
            enclosing,
        )
        val syntax = analyze(projectWithLibraries(), AnalyzeOptions(backend = Backend.SYNTAX))
        assertTrue(syntax.usages.isNotEmpty() && syntax.usages.all { it.enclosingFunctionId == null })
    }

    /**
     * A function that only an initializer, a constructor, an accessor or a
     * framework calls is not reached, and must not look like one that nothing
     * calls.
     */
    @Test
    fun aUsageThatMayRunUnseenNamesNoFunction() {
        val root = project(
            "src/main/kotlin/App.kt" to """
                package demo

                annotation class Scheduled

                class Service {
                    private val value = helper()
                    val size: Int get() = viaAccessor()
                    constructor(x: Int) { viaConstructor() }
                    @Scheduled fun tick() { println("tick") }
                    override fun toString(): String { return viaOverride() }
                }

                fun helper(): Int { return maxOf(1, 2) }
                fun viaAccessor(): Int { return maxOf(1, 2) }
                fun viaConstructor() { maxOf(1, 2) }
                fun viaOverride(): String { return maxOf("1", "2") }
                fun dead() { maxOf(1, 2) }
                fun main() { println(Service(1)) }
            """,
        )
        val report = analyze(root)
        val nodes = assertNotNull(report.callGraph).nodes.associateBy { it.id }
        assertEquals(
            listOf("demo.dead"),
            report.usages.filter { it.simpleName == "maxOf" }.mapNotNull { nodes[it.enclosingFunctionId]?.canonicalName },
        )
        assertNull(report.usages.single { it.position.line == 9 }.enclosingFunctionId)
        // Without a root, no function of the graph is known to be uncalled.
        val noRoot = analyze(root, AnalyzeOptions(backend = Backend.RESOLVED, roots = listOf("symbol:nothing")))
        assertTrue(noRoot.usages.all { it.enclosingFunctionId == null })
    }

    @Test
    fun aGuessedVersionIsReportedAndNamesNoPurl() {
        val root = project(
            "build.gradle.kts" to """
                val v = "1.0"
                dependencies { implementation("com.lib:base:${'$'}v") }
            """,
            "src/main/kotlin/App.kt" to """
                package demo
                import com.lib.base.Tool
                fun main() { Tool().run() }
            """,
        )
        for (version in listOf("1.0", "2.0")) {
            library(
                root, "com.lib", "base", version,
                "com.lib.base.Tool" to "package com.lib.base; public class Tool { public void run() {} }",
            )
        }
        val report = analyze(root)
        assertEquals(listOf("demo.main -> com.lib.base.Tool []", "demo.main -> com.lib.base.Tool.run []"), libraryEdges(report))
        assertNull(report.imports.single().purl)
        assertEquals(1, report.stats.classpath.versionUnknown)
        val diagnostic = report.diagnostics.single { it.code == "classpath-version-unknown" }
        assertTrue("com.lib:base (analysed 2.0)" in diagnostic.message, diagnostic.message)
    }
}
