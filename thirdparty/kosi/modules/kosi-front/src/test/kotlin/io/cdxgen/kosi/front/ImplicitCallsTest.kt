package io.cdxgen.kosi.front

import io.cdxgen.kosi.front.LibraryProjects.analyze
import io.cdxgen.kosi.front.LibraryProjects.library
import io.cdxgen.kosi.front.LibraryProjects.project
import io.cdxgen.kosi.schema.AnalyzeOptions
import io.cdxgen.kosi.schema.Backend
import io.cdxgen.kosi.schema.KosiReport
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotNull

/**
 * The code that runs without a call in the source: constructors,
 * initializers, accessors, delegates and default values. Each test lists
 * every edge of its project outside the standard library.
 */
class ImplicitCallsTest {

    private fun reportOf(vararg files: Pair<String, String>): KosiReport {
        val root = project(
            "build.gradle.kts" to """dependencies { implementation("lib:lib:1.0") }""",
            *files,
        )
        library(
            root, "lib", "lib", "1.0",
            "lib.Calls" to "package lib; public class Calls { " +
                listOf("one", "two", "three", "four", "five", "dead").joinToString(" ") { "public static String $it() { return \"\"; }" } + " }",
            "lib.Base" to "package lib; public class Base { public Base(String name) {} }",
            "lib.Once" to "package lib; import kotlin.reflect.KProperty; public class Once implements kotlin.properties.ReadWriteProperty<Object, String> { public Once(String name) {} " +
                "public String getValue(Object owner, KProperty<?> property) { return \"\"; } " +
                "public void setValue(Object owner, KProperty<?> property, String value) {} }",
        )
        return analyze(root)
    }

    private fun kotlin(source: String) = "src/main/kotlin/App.kt" to "package demo\nimport lib.*\n" + source.trimIndent()

    private fun edges(report: KosiReport): List<String> {
        val graph = assertNotNull(report.callGraph)
        val nodes = graph.nodes.associateBy { it.id }
        return graph.edges.filterNot { nodes.getValue(it.targetId).stdlib }
            .map { "${nodes.getValue(it.sourceId).canonicalName} -> ${nodes.getValue(it.targetId).canonicalName}" }
            .distinct().sorted()
    }

    private fun unreached(report: KosiReport): List<String> {
        val graph = assertNotNull(report.callGraph)
        val nodes = graph.nodes.associateBy { it.id }
        return graph.reachability.filterNot { it.reached }.map { nodes.getValue(it.nodeId) }.filter { it.local }.map { it.canonicalName }.sorted()
    }

    private fun assertEdges(report: KosiReport, vararg expected: String) = assertEquals(expected.sorted(), edges(report))

    @Test
    fun aDelegatedPropertyRunsItsDelegateWhenItIsRead() {
        val report = reportOf(
            kotlin(
                """
                class Config {
                    val lazily by lazy { Calls.one() }
                    val once: String by Once(Calls.two())
                    var kept: String by Kept()
                    fun read(): String = lazily + once + kept
                }
                class Kept {
                    operator fun getValue(owner: Any?, property: kotlin.reflect.KProperty<*>): String = Calls.three()
                    operator fun setValue(owner: Any?, property: kotlin.reflect.KProperty<*>, value: String) { Calls.four() }
                }
                fun main() { println(Config().read()) }
                fun dead() { Calls.dead() }
                """,
            ),
        )
        assertEdges(
            report,
            "demo.Config -> demo.Config.lazily",
            "demo.Config -> demo.Config.kept",
            "demo.Config -> demo.Config.once",
            "demo.Config.kept -> demo.Kept.getValue",
            "demo.Config.kept -> demo.Kept.setValue",
            "demo.Config.lazily -> demo.Config.lazily\$lambda0",
            "demo.Config.lazily\$lambda0 -> lib.Calls.one",
            "demo.Config.read -> demo.Config.lazily",
            "demo.Config.once -> lib.Calls.two",
            "demo.Config.once -> lib.Once",
            "demo.Config.once -> lib.Once.getValue",
            "demo.Config.read -> demo.Config.kept",
            "demo.Config.read -> demo.Config.once",
            "demo.Kept.getValue -> lib.Calls.three",
            "demo.Kept.setValue -> lib.Calls.four",
            "demo.dead -> lib.Calls.dead",
            "demo.main -> demo.Config",
            "demo.main -> demo.Config.read",
        )
        assertEquals(listOf("demo.dead"), unreached(report))
    }

    @Test
    fun creatingAnObjectRunsItsConstructorsAndInitializers() {
        val report = reportOf(
            kotlin(
                """
                open class Parent(val name: String) {
                    val made = Calls.one()
                    init { Calls.two() }
                }
                class Child : Parent(Calls.three())
                class Second {
                    val own = Calls.one()
                    constructor(a: Int) : this(Calls.four() + a)
                    constructor(a: String) { Calls.five() }
                }
                class FromLibrary : Base("x")
                fun main() { println(Child()); println(Second(1)); println(FromLibrary()) }
                """,
            ),
        )
        assertEdges(
            report,
            "demo.Child.<primary> -> demo.Parent",
            "demo.Child.<primary> -> lib.Calls.three",
            "demo.FromLibrary.<primary> -> lib.Base",
            "demo.Parent -> demo.Parent.<clinit>",
            "demo.Parent -> demo.Parent.<init>",
            "demo.Parent -> demo.Parent.made",
            "demo.Parent.<clinit> -> lib.Calls.two",
            "demo.Parent.made -> lib.Calls.one",
            "demo.Second.<init> -> demo.Second.<init>",
            "demo.Second.<init> -> demo.Second.own",
            "demo.Second.<init> -> lib.Calls.five",
            "demo.Second.<init> -> lib.Calls.four",
            "demo.Second.own -> lib.Calls.one",
            "demo.main -> demo.Child.<primary>",
            "demo.main -> demo.FromLibrary.<primary>",
            "demo.main -> demo.Second.<init>",
            "demo.main -> demo.Second.own",
        )
        assertEquals(emptyList(), unreached(report))
    }

    @Test
    fun aDefaultValueRunsInTheFunctionThatHasIt() {
        val report = reportOf(
            kotlin(
                """
                class Options(val url: String = Calls.one())
                fun greet(name: String = Calls.two()): String = name
                interface Port { fun send(text: String = Calls.three()) }
                class RealPort : Port { override fun send(text: String) {} }
                fun main() {
                    println(Options())
                    println(greet())
                    val port: Port = RealPort()
                    port.send()
                }
                """,
            ),
        )
        assertEdges(
            report,
            "demo.Options.<init> -> lib.Calls.one",
            "demo.Port.send\$default\$text -> lib.Calls.three",
            "demo.greet -> lib.Calls.two",
            "demo.main -> demo.Options.<init>",
            "demo.main -> demo.Port.send\$default\$text",
            "demo.main -> demo.RealPort.send",
            "demo.main -> demo.greet",
        )
    }

    @Test
    fun aDefaultValueDoesNotHideWhatTheCallerMayPass() {
        val report = reportOf(
            kotlin(
                """
                annotation class Marked(val names: Array<String> = [])
                open class Port { open fun send() { Calls.one() } }
                class Other : Port() { override fun send() { Calls.two() } }
                fun use(port: Port = Other()) { port.send() }
                fun main() { use(Port()) }
                """,
            ),
        )
        assertEquals(
            listOf("demo.use -> demo.Other.<primary>", "demo.use -> demo.Other.send", "demo.use -> demo.Port.send"),
            edges(report).filter { it.startsWith("demo.use ") },
        )
        assertEquals(emptyList(), report.diagnostics.filter { it.code == "lowering-failed" })
    }

    @Test
    fun dataFlowsThroughDefaultValuesAndSecondaryConstructors() {
        val report = reportOf(
            kotlin(
                """
                fun viaDefault(command: String = readLine() ?: "") { Runtime.getRuntime().exec(command) }
                class Second { val command: String; constructor(text: String) { command = text } }
                fun viaSecondary() { Runtime.getRuntime().exec(Second(readLine() ?: "").command) }
                """,
            ),
        )
        val flows = assertNotNull(report.dataFlow).slices.map { it.sourceFunction }
        assertEquals(listOf("demo.viaDefault", "demo.viaSecondary"), flows.distinct().sorted())
    }

    @Test
    fun theFirstUseOfAnObjectAFileOrAnEnumInitializesIt() {
        val report = reportOf(
            kotlin(
                """
                object Config {
                    val url = Calls.one()
                    init { Calls.two() }
                    fun read() = url
                }
                class Holder { companion object { val shared = Calls.three() } }
                enum class Level(val code: String) { LOW(Calls.four()) }
                object NeverUsed { val value = Calls.dead() }
                fun main() {
                    println(Config.read())
                    println(Holder.shared)
                    println(Level.LOW.code)
                    println(atTop)
                }
                """,
            ),
            "src/main/kotlin/Values.kt" to "package demo\nval atTop = lib.Calls.five()\nval second = 1\nconst val LIMIT = 2\n",
        )
        assertEdges(
            report,
            "demo.Config -> demo.Config.<clinit>",
            "demo.Config -> demo.Config.url",
            "demo.Config.<clinit> -> lib.Calls.two",
            "demo.Config.read -> demo.Config",
            "demo.Config.url -> lib.Calls.one",
            "demo.Holder.Companion.shared -> lib.Calls.three",
            "demo.Level.LOW -> demo.Level.<init>",
            "demo.Level.LOW -> lib.Calls.four",
            "demo.NeverUsed.value -> lib.Calls.dead",
            "demo.ValuesKt -> demo.atTop",
            "demo.ValuesKt -> demo.second",
            "demo.atTop -> lib.Calls.five",
            "demo.main -> demo.Config",
            "demo.main -> demo.Config.read",
            "demo.main -> demo.Holder.Companion.shared",
            "demo.main -> demo.Level.LOW",
            "demo.main -> demo.ValuesKt",
        )
        assertEquals(listOf("demo.LIMIT", "demo.NeverUsed.value"), unreached(report))
        val kinds = assertNotNull(report.callGraph).nodes.associate { it.canonicalName to it.kind }
        assertEquals("constructor" to "initializer", kinds["demo.Config"] to kinds["demo.ValuesKt"])
    }

    @Test
    fun readingAndWritingAPropertyRunsItsAccessor() {
        val report = reportOf(
            kotlin(
                """
                interface Named { val label: String }
                class Impl : Named { override val label: String get() = Calls.one() }
                var counted: String = "x"
                    get() = field + Calls.two()
                    set(value) { field = Calls.three() }
                fun main() {
                    val named: Named = Impl()
                    println(named.label)
                    println(counted)
                    val pair: Pair<Int, Int>? = Pair(1, 2)
                    println(pair?.first)
                }
                fun write() { counted = "y" }
                """,
            ),
        )
        assertEdges(
            report,
            "demo.Impl.getLabel -> lib.Calls.one",
            "demo.getCounted -> demo.counted",
            "demo.getCounted -> lib.Calls.two",
            "demo.main -> demo.Impl.getLabel",
            "demo.main -> demo.counted",
            "demo.main -> demo.getCounted",
            "demo.setCounted -> lib.Calls.three",
        )
        assertEquals(listOf("demo.setCounted", "demo.write"), unreached(report))
    }

    @Test
    fun readingAPropertyThatALibraryStoresIsACall() {
        val root = project(
            kotlin(
                """
                fun main() {
                    val pair = Pair(1, 2)
                    val none: Pair<Int, Int>? = null
                    println(pair.first)
                    println(none?.second)
                }
                """,
            ).let { (path, source) -> path to source.replace("import lib.*", "") },
        )
        val report = analyze(root, AnalyzeOptions(backend = Backend.RESOLVED, includeStdlib = true))
        val read = assertNotNull(report.callGraph).nodes.map { it.canonicalName }.filter { it.startsWith("kotlin.Pair.") }
        assertEquals(listOf("kotlin.Pair.first", "kotlin.Pair.second"), read.sorted())
    }

    @Test
    fun javaClassesAreInitializedInTheSameWay() {
        val report = reportOf(
            kotlin("fun main() { println(Old(1)); println(Old.go()); println(Plain()) }"),
            "src/main/java/demo/Old.java" to """
                package demo;
                import lib.Calls;
                public class Old extends Older {
                    static final String TOP = Calls.one();
                    String own = Calls.two();
                    public Old(int a) { Calls.three(); }
                    public static String go() { return TOP; }
                }
            """,
            "src/main/java/demo/Older.java" to
                "package demo;\npublic class Older { public Older() { lib.Calls.four(); } }",
            "src/main/java/demo/Plain.java" to "package demo;\npublic class Plain extends Older {}",
        )
        assertEdges(
            report,
            "demo.Old -> demo.Old.TOP",
            "demo.Old -> demo.Old.own",
            "demo.Old.<init> -> demo.Old",
            "demo.Old.<init> -> demo.Older.<init>",
            "demo.Old.<init> -> lib.Calls.three",
            "demo.Old.TOP -> lib.Calls.one",
            "demo.Old.go -> demo.Old.TOP",
            "demo.Old.own -> lib.Calls.two",
            "demo.Older.<init> -> lib.Calls.four",
            "demo.Plain.<init> -> demo.Older.<init>",
            "demo.main -> demo.Old",
            "demo.main -> demo.Old.<init>",
            "demo.main -> demo.Old.go",
            "demo.main -> demo.Plain.<init>",
        )
        assertEquals(emptyList(), unreached(report))
    }

    /**
     * What a class runs is not reached when only dead code creates the class.
     * It may run when nothing in the source does, or a framework may.
     */
    @Test
    fun onlyAClassThatTheSourceNeverCreatesMayBeCreatedUnseen() {
        val report = reportOf(
            kotlin(
                """
                annotation class Entity
                class Dead { val value = inDead() }
                class Unknown { val value = inUnknown() }
                @Entity class Managed { val value = inManaged() }
                fun inDead(): Int { return maxOf(1, 2) }
                fun inUnknown(): Int { return maxOf(1, 2) }
                fun inManaged(): Int { return maxOf(1, 2) }
                fun dead() { println(Dead()); println(Managed()) }
                fun main() {}
                """,
            ),
        )
        val nodes = assertNotNull(report.callGraph).nodes.associateBy { it.id }
        assertEquals(
            listOf("demo.inDead"),
            report.usages.filter { it.simpleName == "maxOf" }.mapNotNull { nodes[it.enclosingFunctionId]?.canonicalName },
        )
        assertEquals("demo.Dead.value", nodes[report.usages.single { it.simpleName == "inDead" }.enclosingFunctionId]?.canonicalName)
    }
}
