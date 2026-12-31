package io.cdxgen.kosi.front

import io.cdxgen.kosi.front.LibraryProjects.analyze
import io.cdxgen.kosi.front.LibraryProjects.kotlinLibrary
import io.cdxgen.kosi.front.LibraryProjects.project
import io.cdxgen.kosi.schema.KosiReport
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotNull

/** An object of a library that is used as a value runs its constructor. A class or object that is only mentioned runs nothing. */
class ObjectValuesTest {

    private fun report(source: String, jar: Boolean = true): KosiReport {
        val root = project(
            "build.gradle.kts" to """dependencies { implementation("sample:sample-objects:1.0") }""",
            "src/main/kotlin/App.kt" to "package demo\nimport samples.objects.*\n" + source.trimIndent(),
        )
        if (jar) kotlinLibrary(root, "sample", "sample-objects", "1.0", "samples.objects")
        return analyze(root)
    }

    private fun usages(report: KosiReport): List<String> = report.usages.filter { it.usageKind == "object" || it.usageKind == "type" }
        .map { "${it.position.line} ${it.usageKind} ${it.name}" }.sorted()

    private fun initializers(report: KosiReport): List<String> {
        val graph = assertNotNull(report.callGraph)
        val nodes = graph.nodes.associateBy { it.id }
        return graph.edges.filter { it.callType == "initializer" }.map {
            val target = nodes.getValue(it.targetId)
            "${it.line} ${target.canonicalName} ${target.kind} ${target.purl.substringAfterLast('/').substringBefore('@')}"
        }.sorted()
    }

    @Test
    fun anObjectAsAValueRunsItsConstructor() {
        val report = report(
            """
            fun passed() = Client(Cio)
            fun companion() = Client(Format)
            fun qualified() = Client(samples.objects.Cio)
            fun alias() = Client(Alias)
            fun extended() = Cio.also { check(true) }
            fun reference() = Cio::start
            fun compared(e: Engine) = when (e) { Cio -> 1; else -> 2 }
            fun unused() = Client(Cio)
            """,
        )
        assertEquals(
            listOf("3 object Cio", "4 object Format", "5 object samples.objects.Cio", "6 object Alias", "7 object Cio", "9 object Cio", "10 object Cio").sorted(),
            usages(report).filterNot { it.contains(" type ") },
        )
        val cio = "samples.objects.Cio constructor sample-objects"
        assertEquals(
            listOf("3 $cio", "4 samples.objects.Format.Companion constructor sample-objects", "5 $cio", "6 $cio", "7 $cio", "8 $cio", "9 $cio", "10 $cio").sorted(),
            initializers(report),
        )
    }

    @Test
    fun aMemberOfAnObjectHasTheEdgeAndNoUsageOfTheObject() {
        val report = report("fun member() = Cio.start()\nfun property() = Cio.threads\nfun factory() = Format.of(\"a\")")
        assertEquals(emptyList(), usages(report))
        assertEquals(
            listOf("3 samples.objects.Cio", "4 samples.objects.Cio", "5 samples.objects.Format.Companion"),
            initializers(report).map { it.substringBefore(" constructor") },
        )
    }

    @Test
    fun aMentionRunsNothing() {
        val report = report(
            """
            fun literal() = Cio::class
            fun constant() = Cio.NAME + Format.DEFAULT
            fun nested() = Cio.Options()
            fun parameter(c: Cio?) = c is Cio
            fun created() = Format("a")
            """,
        )
        assertEquals(listOf("3 type Cio", "6 type Cio", "6 type Cio"), usages(report))
        assertEquals(emptyList(), initializers(report))
    }

    @Test
    fun withoutTheJarNothingIsKnown() {
        val report = report("fun passed() = Client(Cio)", jar = false)
        assertEquals(emptyList(), usages(report))
        assertEquals(emptyList(), initializers(report))
    }

    @Test
    fun javaUsesTheInstanceOfAnObject() {
        val root = project(
            "build.gradle.kts" to """dependencies { implementation("sample:sample-objects:1.0") }""",
            "src/main/java/demo/App.java" to "package demo;\nimport samples.objects.*;\npublic class App {\n" +
                "  Client a() { return new Client(Cio.INSTANCE); }\n  Client b() { return new Client(Format.Companion); }\n  Object c() { return Cio.INSTANCE.start(); }\n  String d() { return Cio.NAME; }\n}\n",
        )
        kotlinLibrary(root, "sample", "sample-objects", "1.0", "samples.objects")
        val report = analyze(root)
        assertEquals(listOf("4 object Cio.INSTANCE", "5 object Format.Companion", "6 object Cio.INSTANCE"), usages(report).filter { " object " in it })
        val cio = "samples.objects.Cio constructor sample-objects"
        assertEquals(listOf("4 $cio", "5 samples.objects.Format.Companion constructor sample-objects", "6 $cio"), initializers(report))
        // A class of the library that Java creates is known too.
        assertEquals(setOf("sample-objects"), report.usages.filter { it.name == "Client" }.mapTo(HashSet()) { it.libraryPurl.orEmpty().substringAfterLast('/').substringBefore('@') })
    }

    @Test
    fun anAliasOfTheProjectIsAUsageOfTheLibraryObject() {
        val report = report("typealias Own = Cio\nfun passed() = Client(Own)\n")
        assertEquals(listOf("4 object Own"), usages(report).filter { " object " in it })
        assertEquals("sample-objects", report.usages.single { it.name == "Own" && it.usageKind == "object" }.libraryPurl!!.substringAfterLast('/').substringBefore('@'))
        assertEquals(listOf("4 samples.objects.Cio constructor sample-objects"), initializers(report))
    }
}
