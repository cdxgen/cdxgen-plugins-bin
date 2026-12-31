package io.cdxgen.kosi.front

import io.cdxgen.kosi.front.LibraryProjects.analyze
import io.cdxgen.kosi.front.LibraryProjects.kotlinLibrary
import io.cdxgen.kosi.front.LibraryProjects.library
import io.cdxgen.kosi.front.LibraryProjects.libraryEdges
import io.cdxgen.kosi.front.LibraryProjects.project
import io.cdxgen.kosi.schema.AnalyzeOptions
import io.cdxgen.kosi.schema.Backend
import java.nio.file.Path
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
                "Json@11 in demo.atLoad",
                "Json@20 in demo.App.main\$lambda0",
                "Json@21 in demo.App.main",
                "Json@27 in demo.neverCalled",
                "com.lib.json.Json@3 in demo.java.Old.read",
                "json.parse@27 in demo.neverCalled",
                "store.put@25 in demo.save",
            ),
            enclosing,
        )
        val syntax = analyze(projectWithLibraries(), AnalyzeOptions(backend = Backend.SYNTAX))
        assertTrue(syntax.usages.isNotEmpty() && syntax.usages.all { it.enclosingFunctionId == null })
    }

    /**
     * A function that only a framework calls, or an accessor that nothing in
     * the source reads, is not reached, and must not look like one that
     * nothing calls.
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

                class Kept { override fun toString(): String { return viaUnseenOverride() } }

                fun helper(): Int { return maxOf(1, 2) }
                fun viaAccessor(): Int { return maxOf(1, 2) }
                fun viaConstructor() { maxOf(1, 2) }
                fun viaOverride(): String { return maxOf("1", "2") }
                fun viaUnseenOverride(): String { return maxOf("1", "2") }
                fun dead() { maxOf(1, 2) }
                fun main() { println(Service(1)); Kept() }
            """,
        )
        val report = analyze(root)
        val nodes = assertNotNull(report.callGraph).nodes.associateBy { it.id }
        assertEquals(
            listOf("demo.helper", "demo.viaConstructor", "demo.viaOverride", "demo.dead"),
            report.usages.filter { it.simpleName == "maxOf" }.mapNotNull { nodes[it.enclosingFunctionId]?.canonicalName },
        )
        assertNull(report.usages.single { it.position.line == 9 }.enclosingFunctionId)
        // Without a root, no function of the graph is known to be uncalled.
        val noRoot = analyze(root, AnalyzeOptions(backend = Backend.RESOLVED, roots = listOf("symbol:nothing")))
        assertTrue(noRoot.usages.all { it.enclosingFunctionId == null })
    }

    /** The project holds a value of the core library and only calls the library that extends it. */
    @Test
    fun anExtensionOfATypeOfAnotherLibraryNamesBothLibraries() {
        val root = project(
            "build.gradle.kts" to """
                dependencies { implementation("sample:sample-core:1.0"); implementation("sample:sample-extensions:2.0") }
            """,
            "src/main/kotlin/App.kt" to """
                package demo
                import samples.extensions.*
                fun main() { println(newMapper().readAll("x") + newMapper().size + "x".own()) }
            """,
        )
        kotlinLibrary(root, "sample", "sample-core", "1.0", "samples.core")
        kotlinLibrary(root, "sample", "sample-extensions", "2.0", "samples.extensions")
        val nodes = assertNotNull(analyze(root).callGraph).nodes.filter { it.external && !it.stdlib }
        assertEquals(
            listOf(
                "samples.extensions.newMapper [pkg:maven/sample/sample-extensions@2.0] null",
                "samples.extensions.own [pkg:maven/sample/sample-extensions@2.0] null",
                "samples.extensions.readAll [pkg:maven/sample/sample-extensions@2.0] pkg:maven/sample/sample-core@1.0",
                "samples.extensions.size [pkg:maven/sample/sample-extensions@2.0] pkg:maven/sample/sample-core@1.0",
            ),
            nodes.map { "${it.canonicalName} [${it.purl}] ${it.receiverPurl}" }.sorted(),
        )
    }

    @Test
    fun aGuessedVersionIsReportedAndNotNamedInThePurl() {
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
        assertEquals(
            listOf("demo.main -> com.lib.base.Tool [pkg:maven/com.lib/base]", "demo.main -> com.lib.base.Tool.run [pkg:maven/com.lib/base]"),
            libraryEdges(report),
        )
        assertEquals("pkg:maven/com.lib/base", report.imports.single().purl)
        assertEquals(1, report.stats.classpath.versionUnknown)
        val diagnostic = report.diagnostics.single { it.code == "classpath-version-unknown" }
        assertTrue("com.lib:base (analysed 2.0)" in diagnostic.message, diagnostic.message)
    }
}
