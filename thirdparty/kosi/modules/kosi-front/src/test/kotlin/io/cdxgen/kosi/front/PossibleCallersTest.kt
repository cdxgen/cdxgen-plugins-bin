package io.cdxgen.kosi.front

import io.cdxgen.kosi.front.LibraryProjects.analyze
import io.cdxgen.kosi.front.LibraryProjects.library
import io.cdxgen.kosi.front.LibraryProjects.project
import io.cdxgen.kosi.schema.AnalyzeOptions
import io.cdxgen.kosi.schema.Backend
import io.cdxgen.kosi.schema.DiagnosticCodes
import io.cdxgen.kosi.schema.KosiReport
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertTrue

/** What a report says may run the functions that no root reaches, and create the classes that no code creates. */
class PossibleCallersTest {

    private val build = "build.gradle.kts" to """dependencies { implementation("sample:di:1.0") }"""

    private fun report(vararg files: Pair<String, String>, roots: String = "main"): KosiReport {
        val root = project(build, *files)
        library(
            root, "sample", "di", "1.0",
            "di.Inject" to "package di; public @interface Inject {}",
            "di.Task" to "package di; public interface Task { void run(); }",
            "di.Mapper" to "package di; public class Mapper { public <T> T read(Class<T> type) { return null; } public String write(Object o) { return null; } }",
        )
        return analyze(root, AnalyzeOptions(backend = Backend.RESOLVED, roots = listOf(roots)))
    }

    private fun kotlin(source: String) = "src/main/kotlin/App.kt" to "package demo\nimport di.*\n" + source.trimIndent()

    /** The reasons of each unreached function, without the package. */
    private fun callers(report: KosiReport): Map<String, List<String>> {
        val graph = assertNotNull(report.callGraph)
        val nodes = graph.nodes.associateBy { it.id }
        assertTrue(graph.reachability.none { it.reached && it.possibleCallers != null })
        return graph.reachability.mapNotNull { entry -> entry.possibleCallers?.let { nodes.getValue(entry.nodeId).canonicalName.removePrefix("demo.") to it } }.toMap()
    }

    private fun creators(report: KosiReport): Map<String, List<String>> =
        report.declarations.mapNotNull { d -> d.possibleCreators?.let { d.canonicalName.removePrefix("demo.") to it } }.toMap()

    private val none = emptyList<String>()

    @Test
    fun aPrivateFunctionWithoutACallHasNoCaller() {
        val report = report(
            kotlin(
                """
                fun main() { used(); missing.error("x") }
                private fun used() = 1
                private fun dead() = deeper { inner() }
                private fun deeper(f: () -> Int) = f()
                private fun inner() = 2
                internal fun error() = 3
                fun open() = 4
                """,
            ),
            "src/main/kotlin/Other.kt" to "package demo\nprivate fun error(n: Int) = n\n",
        )
        val callers = callers(report)
        assertEquals(none, callers["dead"])
        assertEquals(none, callers["dead\$lambda0"])
        assertEquals(none, callers["deeper"])
        assertEquals(none, callers["inner"])
        assertEquals(listOf("public-api"), callers["open"])
        // `error` did not resolve, and a private function of another file cannot be meant.
        val errors = report.callGraph!!.nodes.filter { it.canonicalName == "demo.error" }.associate { node ->
            node.position!!.filename.substringAfterLast('/') to report.callGraph!!.reachability.single { it.nodeId == node.id }.possibleCallers
        }
        assertEquals(mapOf("App.kt" to listOf("unresolved-call"), "Other.kt" to none), errors)
    }

    @Test
    fun aClassThatNothingCreatesRunsNoMethod() {
        val report = report(
            kotlin(
                """
                interface Codec { fun decode(s: String): String }
                class Json : Codec { override fun decode(s: String) = s }
                class Yaml : Codec { override fun decode(s: String) = helper(s) }
                internal class Toml : Codec { override fun decode(s: String) = s.trim() }
                private class Ini : Codec, Task { override fun decode(s: String) = s; override fun run() {} }
                private fun helper(s: String) = s
                internal class Late : Codec { override fun decode(s: String) = s }
                private fun dead(): Codec = Late()
                fun main() { val c: Codec = Json(); println(c.decode("a")) }
                """,
            ),
        )
        assertEquals(mapOf("Yaml" to listOf("public-api"), "Toml" to none, "Ini" to listOf("framework")), creators(report))
        val callers = callers(report)
        assertEquals(listOf("public-api"), callers["Yaml.decode"])
        assertEquals(listOf("public-api"), callers["helper"])
        assertEquals(none, callers["Toml.decode"])
        assertEquals(listOf("framework"), callers["Ini.decode"])
        assertEquals(listOf("framework"), callers["Ini.run"])
        // Created, but only in a function that never runs.
        assertEquals(none, callers["Late.decode"])
        assertEquals(none, callers["dead"])
    }

    @Test
    fun whatCanCreateAClassUnseenIsAReason() {
        val report = report(
            kotlin(
                """
                @Inject internal class Annotated { fun f() = 1 }
                internal class Constructor @Inject constructor(val part: Part) { fun f() = 1 }
                internal class Part { fun f() = 1 }
                internal class Token { fun f() = 1 }
                internal class Named { fun f() = 1 }
                internal class Service { fun f() = 1 }
                internal class Tested { fun f() = 1 }
                internal interface Shape
                internal class Round : Shape { fun f() = 1 }
                internal class Plain { fun f() = 1; fun next(): Plain = this }
                fun main() {
                    Mapper().read(Token::class.java)
                    Mapper().read(Shape::class.java)
                    println("demo.Named")
                }
                """,
            ),
            "src/main/resources/META-INF/services/demo.Shape" to "demo.Service",
            "src/test/kotlin/T.kt" to "package demo\nval t = Tested()",
            "README.md" to "Plain is never used.",
        )
        val expected = mapOf(
            "Annotated" to listOf("framework"), "Constructor" to listOf("framework"), "Part" to listOf("reflection"), "Token" to listOf("reflection"),
            "Named" to listOf("reflection"), "Service" to listOf("unread-file"), "Tested" to listOf("unread-file"), "Round" to listOf("reflection"), "Plain" to none,
        )
        assertEquals(expected, creators(report))
        val callers = callers(report)
        // An instance alone calls nothing, but a library may look for the functions of a class it has.
        val searched = setOf("Annotated", "Constructor", "Token", "Round")
        assertEquals(expected.mapValues { (name, reasons) -> if (name in searched) reasons else none }, expected.mapValues { (name, _) -> callers["$name.f"] })
    }

    @Test
    fun whatCanCallAFunctionUnseenIsAReason() {
        val report = report(
            kotlin(
                """
                private class Bean(val x: Int) { fun getName() = "n"; fun compute() = 1; override fun toString() = "t"; private fun secret() = 1 }
                private class Kept { override fun toString() = "k" }
                @Inject private fun injected() = 1
                private fun inTemplate() = 1
                private fun inText() = 1
                fun main() { Kept(); println(Mapper().write(Bean(1))); println("call inText now") }
                """,
            ),
            "src/main/resources/page.html" to "<p>{{ inTemplate() }}</p>",
        )
        assertEquals(
            mapOf(
                "Bean.getName" to listOf("framework"), "Bean.compute" to none, "Kept.toString" to listOf("framework"), "Bean.secret" to none,
                "injected" to listOf("framework"), "inTemplate" to listOf("unread-file"), "inText" to listOf("reflection"),
            ),
            callers(report),
        )
    }

    @Test
    fun aLookupByAComputedNameLeavesNothingCertain() {
        val source = """
            private fun dead() = 1
            internal class Unused
            fun load(name: String) = Class.forName(name)
        """
        val computed = report(kotlin("$source\n            fun main() { load(\"a\") }"))
        assertEquals(listOf("reflection"), callers(computed)["dead"])
        assertEquals(mapOf("Unused" to listOf("reflection")), creators(computed))
        val constant = report(kotlin(source.replace("forName(name)", "forName(\"demo.App\")") + "\n            fun main() { load(\"a\") }"))
        assertEquals(none, callers(constant)["dead"])
        assertEquals(mapOf("Unused" to none), creators(constant))
        val members = report(kotlin("private fun dead() = 1\nfun main() { println(String::class.java.declaredMethods.size) }"))
        assertEquals(listOf("reflection"), callers(members)["dead"])
    }

    @Test
    fun conventionsAreCallsOfTheGraph() {
        val report = report(
            kotlin(
                """
                import kotlin.reflect.KProperty
                internal class Lazy { operator fun getValue(a: Any?, p: KProperty<*>) = "v"; operator fun plus(n: Int) = this; operator fun component1() = 1 }
                private val delegated by Lazy()
                internal object Config { val value = compute(); private fun compute() = 1 }
                private fun unusedOperator() = Lazy() + 1
                fun main() { println(delegated); val (a) = Lazy(); println(Config.value + a) }
                """,
            ),
        )
        assertEquals(mapOf("Lazy.plus" to none, "unusedOperator" to none), callers(report))
    }

    @Test
    fun aCallAnywhereInTheCodeThatRunsCounts() {
        val report = report(
            kotlin(
                """
                private fun a() = 1; private fun b() = 1; private fun c() = 1; private fun d() = 1; private fun e() = 1; private fun f() = 1
                private fun g() = 1; private fun h() = 1; private fun i() = 1; private fun j() = 1; private fun k() = 1; private fun l() = 1
                private fun m() = 1; private fun n() = 1; private fun o() = 1; private fun p() = 1; private fun q() = 1; private fun r() = 1
                private fun s() = 1; private fun t() = 1; private fun u() = 1; private fun v() = 1; private fun w() = 1; private fun x() = 1
                private val held = ::a
                private val late by lazy { b() }
                private class Base(val n: Int = c()) { init { d() } }
                private open class Parent(n: Int) { constructor() : this(e()) }
                private class Child : Parent(f()) { val made = g(); var set = 0; set(value) { field = h() + value }; val got get() = i() }
                private enum class Kind(val n: Int) { ONE(j()) { override fun run() = k() }; abstract fun run(): Int }
                private interface Codec { fun decode(): Int; fun other(n: Int = l()) = n }
                private class Real : Codec { override fun decode() = m() }
                private class Wrapped(codec: Codec) : Codec by codec
                private class Alone : Codec { override fun decode() = n() }
                private typealias Other = Alone
                private fun Int.extended() = o()
                private inline fun <reified T> twice(block: () -> T) = block()
                fun main() {
                    held(); println(late); Base(); Parent(); val child = Child(); child.set = 1; println(child.got); Kind.ONE.run()
                    Wrapped(Real()).decode(); Real().other(); listOf<Codec>(Other()).map(Codec::decode); 1.extended()
                    println("${'$'}{p()}"); twice { q() }; fun local() = r(); local()
                    val value = object : Runnable { override fun run() { s() } }; Thread(value).start()
                    try { null ?: t() } finally { u() }
                    do { val done = v() } while (w() < done)
                    when { x() > 0 -> {} }
                }
                """,
            ),
        )
        assertEquals(emptyMap(), callers(report).filterValues { it.isEmpty() })
        val called = report.callGraph!!.let { graph -> graph.nodes.filter { node -> graph.reachability.any { it.nodeId == node.id && it.reached } } }
        // A thread runs the object it gets, so this one only has a reason.
        assertEquals((('a'..'x') - 's').map { "demo.$it" }, called.map { it.canonicalName }.filter { it.length == 6 }.sorted())
    }

    @Test
    fun javaHasTheSameAnswers() {
        val report = report(
            "src/main/java/demo/App.java" to """
                package demo;
                import di.*;
                public class App {
                    public static void main(String[] args) { new App().used(); }
                    private void used() {}
                    private void dead() { new Late().run(); }
                    void open() {}
                }
                class Never { void f() {} }
                class Late { void run() {} }
                class Part { void f() {} }
                class Built { @Inject Built(Part part) {} void f() {} }
            """,
        )
        assertEquals(mapOf("Never" to none, "Part" to listOf("reflection"), "Built" to listOf("framework")), creators(report))
        val callers = callers(report)
        assertEquals(none, callers["App.dead"])
        assertEquals(none, callers["App.open"])
        assertEquals(none, callers["Late.run"])
        assertEquals(none, callers["Never.f"])
        assertEquals(listOf("framework"), callers["Built.f"])
    }

    @Test
    fun aFileThatDoesNotParseCounts() {
        val report = report(kotlin("fun main() {}\nprivate fun dead() = 1"), "src/main/kotlin/Broken.kt" to "package demo\nfun broken( { dead() }")
        assertTrue("unread-file" in callers(report).getValue("dead"))
    }

    @Test
    fun withoutARootNothingIsSaid() {
        val report = report(kotlin("private fun dead() = 1\ninternal class Never { fun f() = 1 }"))
        assertEquals(emptyMap(), callers(report))
        assertTrue("possibleCallers" !in report.toJson(pretty = false))
    }

    @Test
    fun aWayFromCodeThatRunsLeavesNoReasonToGive() {
        val callers = callers(
            report(
                kotlin(
                    """
                    interface Step { fun go(): Int }
                    private class Known : Step { override fun go() = 1 }
                    private class Other : Step { override fun go() = helped() }
                    fun helped() = 1
                    private fun pick(step: Step) { if (step is Known) (step as Step).go() }
                    fun main() { val step: Step = Known(); step.go(); Other() }
                    fun open() = alsoOpen()
                    fun alsoOpen() = 1
                    """,
                ),
            ),
        )
        assertEquals(null, callers["helped"])
        assertEquals(listOf("public-api"), callers["alsoOpen"])
    }

    @Test
    fun aClassThatIsLoadedRunsItsStaticParts() {
        val callers = callers(
            report(
                kotlin(
                    """
                    @Inject class Service { companion object { val log = ofService() } }
                    private fun ofService() = 1
                    internal open class Base { val own = ofBase(); companion object { val shared = ofCompanion() } }
                    private fun ofBase() = 1
                    private fun ofCompanion() = 1
                    @Inject internal class Child : Base()
                    internal class Message { var kind: Kind? = null }
                    internal enum class Kind(val n: Int) { ONE(ofKind()) }
                    private fun ofKind() = 1
                    internal enum class Never(val n: Int) { ONE(ofNever()) }
                    private fun ofNever() = 1
                    fun main() { println(Message::class) }
                    """,
                ),
            ),
        )
        for (name in listOf("ofService", "ofBase", "ofCompanion")) assertTrue("framework" in callers.getValue(name), "$name ${callers[name]}")
        assertEquals(listOf("reflection"), callers["ofKind"])
        assertEquals(emptyList(), callers["ofNever"])
    }

    @Test
    fun aLibraryThatRunsScriptsOrLooksIntoAnObjectIsAReason() {
        val dead = "internal class Tool { fun render() = 1 }\n"
        fun of(use: String, vararg files: Pair<String, String>) = callers(report(kotlin(dead + use), *files)).getValue("Tool.render")
        assertEquals(listOf("reflection"), of("fun main() { java.beans.XMLDecoder(System.`in`).readObject() }"))
        assertEquals(listOf("reflection"), of("fun main() { Unknown.openCatalog(Tool()) }"))
        assertEquals(listOf("reflection"), of("fun main() { Unknown.catalogOf(Tool().javaClass) }"))
        val shell = "src/main/java/groovy/lang/GroovyShell.java" to "package groovy.lang; public class GroovyShell { public Object evaluate(java.io.File f) { return f; } }"
        assertEquals(emptyList(), of("fun main() { Tool(); groovy.lang.GroovyShell().evaluate(java.io.File(\"a\")) }", shell), "code of the workspace is read")
        assertEquals(emptyList(), of("fun main() { Tool(); Unknown.getLogger(Any().javaClass) }"))
    }

    @Test
    fun aModuleDeclarationNamesItsProviders() {
        val report = report(
            "src/main/java/module-info.java" to "import demo.Second;\nmodule demo { exports demo; uses demo.Service; provides demo.Service with demo.First, Second; }",
            "src/main/java/demo/Service.java" to "package demo; public interface Service { int go(); }",
            "src/main/java/demo/First.java" to "package demo; public class First { public static Service provider() { return made(); } private static Service made() { return () -> 1; } }",
            "src/main/java/demo/Second.java" to "package demo; public class Second implements Service { public int go() { return 1; } }",
            "src/main/java/demo/App.java" to "package demo; public class App { public static void main(String[] a) {} }",
        )
        assertEquals(emptyList(), report.diagnostics.filter { it.code == DiagnosticCodes.FILE_SKIPPED }.map { it.message })
        val callers = callers(report)
        for (name in listOf("First.provider", "First.made", "Second.go")) assertEquals(listOf("framework", "public-api"), callers[name], name)
    }
}
