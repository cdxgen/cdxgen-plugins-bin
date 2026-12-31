package io.cdxgen.kosi.front

import io.cdxgen.kosi.front.LibraryProjects.analyze
import io.cdxgen.kosi.front.LibraryProjects.kotlinLibrary
import io.cdxgen.kosi.front.LibraryProjects.library
import io.cdxgen.kosi.front.LibraryProjects.project
import io.cdxgen.kosi.schema.AnalyzeOptions
import io.cdxgen.kosi.schema.Backend
import io.cdxgen.kosi.schema.KosiReport
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertTrue

/** What `usages` says about functions, annotations, types and properties of a library, and where. */
class LibraryUsagesTest {

    private val build = "build.gradle.kts" to
        """dependencies { implementation("sample:web:1.0"); implementation("sample:sample-operators:1.0") }"""

    private fun report(vararg files: Pair<String, String>, backend: Backend = Backend.RESOLVED): KosiReport {
        val root = project(build, *files)
        library(
            root, "sample", "web", "1.0",
            "web.Route" to "package web; public @interface Route { String value() default \"\"; Media media() default Media.JSON; }",
            "web.Body" to "package web; public @interface Body {}",
            "web.Media" to "package web; public enum Media { JSON, XML }",
            "web.Client" to "package web; public class Client { public int retries; public static final String NAME = \"\"; " +
                "public String getBody() { return null; } public static Client create() { return null; } public void send(String s) {} }",
            "web.Listener" to "package web; public interface Listener { void on(Client c); class Event {} }",
            "web.Page" to "package web; public class Page implements Iterable<Client>, AutoCloseable { " +
                "public java.util.Iterator<Client> iterator() { return null; } public void close() {} }",
        )
        kotlinLibrary(root, "sample", "sample-operators", "1.0", "samples.operators")
        return analyze(root, AnalyzeOptions(backend = backend, roots = listOf("exported")))
    }

    private fun kotlin(source: String) = "src/main/kotlin/App.kt" to
        "package demo\nimport samples.operators.*\nimport web.*\n" + source.trimIndent()

    private fun java(source: String) = "src/main/java/demo/App.java" to
        "package demo;\nimport web.*;\nimport static web.Client.create;\n" + source.trimIndent()

    /** `line kind name library` of the usages, the last without its version. */
    private fun usages(report: KosiReport, vararg kinds: String): List<String> =
        report.usages.filter { kinds.isEmpty() || it.usageKind in kinds }.sortedBy { it.position.line * 1000 + it.position.column }.map {
            "${it.position.line} ${it.usageKind} ${it.name} ${it.libraryPurl?.substringAfterLast('/')?.substringBefore('@') ?: "-"}"
        }

    @Test
    fun syntaxWithoutANameHasUsagesForLibraryFunctions() {
        val report = report(
            kotlin(
                """
                fun access(m: Member, l: MutableList<Int>) { m[0] = m[1]; l[0] = l[1] }
                fun step(m: Member) { m[0] += 1 }
                fun loop(m: Member, l: List<Int>) { for (x in m) check(true); for (y in l) check(true) }
                fun parts(e: Entry, p: Pair<Int, Int>) { val (_, v) = e; val (a, b) = p }
                fun branch(m: Member, n: Member, s: String) = when (m) { n -> when (s) { in n -> 1; "a" -> 2; else -> 3 }; else -> 4 }
                """,
            ),
        )
        assertEquals(
            listOf(
                "4 set sample-operators", "4 get sample-operators",
                "5 get sample-operators", "5 plus -", "5 set sample-operators",
                "6 iterator sample-operators", "6 hasNext sample-operators", "6 next sample-operators",
                "7 component2 sample-operators",
                "8 equals sample-operators", "8 contains sample-operators",
            ).sorted(),
            usages(report, "operator").map { it.replace(" operator", "") }.sorted(),
        )
        // Each of these usages is on the line of the edge.
        val graph = assertNotNull(report.callGraph)
        val edges = graph.edges.mapTo(HashSet()) { it.method to it.line }
        assertTrue(report.usages.filter { it.usageKind == "operator" && it.libraryPurl != null }.all { it.simpleName to it.position.line in edges })
        assertTrue(report.usages.filter { it.usageKind == "operator" }.all { it.enclosingFunctionId != null })
    }

    @Test
    fun anAssignmentIsNamedAfterItsFunction() = assertEquals(
        listOf("4 operator plus sample-operators", "5 operator plusAssign sample-operators", "6 operator plus -", "6 operator plusAssign -", "7 operator plusAssign -"),
        usages(
            report(
                kotlin(
                    """
                    fun plus(m: Member) { var c = m; c += m }
                    fun assign(s: Sum) { s += "x" }
                    fun standard(l: MutableList<Int>) { var n = 1; n += 1; l += 1 }
                    fun unknown(x: Missing) { x += 1 }
                    """,
                ),
            ),
            "operator",
        ),
    )

    @Test
    fun theSyntaxBackendNamesAssignmentsByTheirSign() =
        assertEquals(listOf("4 operator plusAssign -"), usages(report(kotlin("fun plus(m: Member) { var c = m; c += m; c[0] }"), backend = Backend.SYNTAX), "operator"))

    @Test
    fun annotationsAndTypesOfALibraryAreUsages() {
        val report = report(
            kotlin(
                """
                @Route("a") class Api : Listener {
                    @Route(media = Media.XML) fun get(@Body text: String): Client? = null
                    @Deprecated("") override fun on(c: Client) { c.send(c.body + Client.NAME); c.retries = 1 }
                    val events: List<Listener.Event>? = null
                    fun made() = Client::class.java.name + Client() + Client.create()
                }
                annotation class Own
                @Own class Local(val next: Local?)
                """,
            ),
        )
        assertEquals(
            listOf(
                "4 annotation Route web", "4 type Listener web",
                "5 annotation Route web", "5 property Media.XML web", "5 annotation Body web", "5 type Client web",
                "6 type Client web", "6 call c.send web", "6 property c.body web", "6 property Client.NAME web", "6 property c.retries web",
                "7 type Listener.Event web",
                "8 type Client web", "8 call Client web", "8 call Client.create web",
            ),
            usages(report).filterNot { " operator " in it },
        )
        assertEquals(
            listOf("demo.Api.get"),
            report.usages.filter { it.position.line == 5 }.map { usage -> report.callGraph!!.nodes.single { it.id == usage.enclosingFunctionId }.canonicalName }.distinct(),
        )
    }

    /** An import that names the class says where an annotation comes from when its jar is missing. */
    @Test
    fun aMissingLibraryIsNamedByTheImport() = assertEquals(
        listOf("3 annotation Gone -", "3 type Lost -"),
        usages(report("src/main/kotlin/App.kt" to "package demo\nimport gone.Gone; import gone.Lost\n@Gone class A(val lost: Lost, val other: Unknown)")),
    )

    @Test
    fun javaFilesHaveImportsAndUsages() {
        val report = report(
            java(
                """
                @Route("a") public class App implements Listener {
                  @Route(media = Media.XML) public Client get(@Body String text) { return new Client(); }
                  public void on(Client c) { c.send(c.getBody() + Client.NAME); c.retries = 1; create(); }
                  public void loop(Page p) throws Exception { for (Client c : p) { } try (p) { } for (int i : new int[0]) { } }
                  public java.util.function.Consumer<String> sends(Client c) { return c::send; }
                }
                """,
            ),
        )
        assertEquals(
            listOf("web star web", "web.Client.create - web"),
            report.imports.map { "${it.name} ${if (it.star) "star" else "-"} ${it.purl?.substringAfterLast('/')?.substringBefore('@')}" },
        )
        assertEquals(
            listOf(
                "4 annotation Route web", "4 type Listener web",
                "5 annotation Route web", "5 property Media.XML web", "5 type Client web", "5 annotation Body web", "5 call Client web",
                "6 type Client web", "6 call c.send web", "6 call c.getBody web", "6 property Client.NAME web", "6 property c.retries web", "6 call create web",
                "7 type Page web", "7 operator iterator web", "7 type Client web", "7 operator close web",
                "8 type Client web", "8 reference c::send web",
            ),
            usages(report),
        )
        val graph = assertNotNull(report.callGraph)
        val names = graph.nodes.associate { it.id to it.canonicalName }
        assertEquals(
            listOf("demo.App.get", "demo.App.loop", "demo.App.on", "demo.App.sends"),
            report.usages.mapNotNull { it.enclosingFunctionId }.map { names.getValue(it) }.distinct().sorted(),
        )
        assertTrue(report.usages.filter { it.position.line > 4 }.all { it.enclosingFunctionId != null })
    }
}
