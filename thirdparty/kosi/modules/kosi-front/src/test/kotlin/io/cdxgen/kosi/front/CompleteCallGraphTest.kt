package io.cdxgen.kosi.front

import io.cdxgen.kosi.front.LibraryProjects.project
import io.cdxgen.kosi.schema.AnalyzeOptions
import io.cdxgen.kosi.schema.Backend
import io.cdxgen.kosi.schema.CallGraphMode
import io.cdxgen.kosi.schema.DiagnosticCodes
import io.cdxgen.kosi.schema.KosiReport
import java.nio.file.Files
import kotlin.io.path.writeText
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertTrue

/** Calls that ordinary Kotlin and Java make without naming the function that runs. Each has an edge, or a reason when no edge can be known. */
class CompleteCallGraphTest {

    private fun report(vararg files: Pair<String, String>): KosiReport = analyze(project("build.gradle.kts" to "", *files))

    private fun analyze(root: java.nio.file.Path, mode: CallGraphMode? = null): KosiReport {
        val options = AnalyzeOptions(backend = Backend.RESOLVED, roots = listOf("main"))
        return LibraryProjects.analyze(root, if (mode == null) options else options.copy(callgraph = mode))
    }

    private fun kotlin(source: String) = "src/main/kotlin/App.kt" to "package demo\n" + source.trimIndent()
    private fun java(name: String, source: String) = "src/main/java/demo/$name.java" to "package demo;\n" + source.trimIndent()

    private fun reached(report: KosiReport): Set<String> {
        val graph = assertNotNull(report.callGraph)
        val ids = graph.reachability.filter { it.reached }.mapTo(HashSet()) { it.nodeId }
        return graph.nodes.filter { it.local && it.id in ids }.mapTo(sortedSetOf()) { it.canonicalName.removePrefix("demo.") }
    }

    private fun callers(report: KosiReport): Map<String, List<String>> {
        val graph = assertNotNull(report.callGraph)
        val nodes = graph.nodes.associateBy { it.id }
        return graph.reachability.mapNotNull { entry -> entry.possibleCallers?.let { nodes.getValue(entry.nodeId).canonicalName.removePrefix("demo.") to it } }.toMap()
    }

    private fun assertReached(report: KosiReport, vararg names: String) = assertEquals(emptyList(), names.toList() - reached(report))

    @Test
    fun aTemplateMethodRunsTheOverrides() {
        assertReached(
            report(
                kotlin(
                    """
                    abstract class Job { fun run() = work(); protected abstract fun work(): Int; open val size: Int get() = 0; fun sized() = size }
                    class Mail : Job() { override fun work() = send(); private fun send() = 1; override val size get() = counted(); private fun counted() = 2 }
                    fun main() { val job: Job = Mail(); job.run(); job.sized(); Post().go() }
                    """,
                ),
                java("Base", "abstract class Base { void go() { step(); } abstract void step(); }"),
                java("Post", "class Post extends Base { void step() { posted(); } private void posted() {} }"),
            ),
            "Mail.send", "Mail.counted", "Post.posted",
        )
    }

    @Test
    fun javaCallsKotlinByTheNamesOfTheBytecode() {
        val report = report(
            "src/main/kotlin/util.kt" to """
                package demo
                fun top() = 1
                @JvmName("renamed") fun original() = 1
                @JvmOverloads fun shorter(a: Int = given(), b: Int = 2) = a + b
                private fun given() = 1
                fun String.extended() = 1
                suspend fun waits() = 1
                fun referenced() = 1
                class Item { var name = ""; set(value) { field = kept(value) }; private fun kept(s: String) = s; internal fun hidden() = 1; companion object { @JvmStatic fun fixed() = 1; fun plain() = 1 } }
                interface Greets { fun greet() = 1 }
                class Greeter : Greets
                object Single { fun only() = 1 }
            """.trimIndent(),
            java(
                "App",
                """
                public class App {
                    public static void main(String[] args) {
                        UtilKt.top(); UtilKt.renamed(); UtilKt.shorter(1); UtilKt.extended("a"); UtilKt.waits(null);
                        Runnable r = UtilKt::referenced; r.run();
                        new Item().setName("a"); new Item().hidden${'$'}main(); Item.fixed(); Item.Companion.plain(); new Greeter().greet(); Single.INSTANCE.only();
                    }
                }
                """,
            ),
        )
        assertReached(
            report, "top", "original", "shorter", "given", "extended", "waits", "referenced", "Item.kept", "Item.hidden", "Item.Companion.fixed", "Item.Companion.plain",
            "Greets.greet", "Single.only",
        )
        assertEquals(emptyList(), report.callGraph!!.nodes.filter { it.external && "UtilKt" in it.canonicalName }.map { it.canonicalName })
    }

    private val codecs = kotlin(
        """
        interface Codec { fun decode(): Int; fun next(): Codec = this }
        private class Known : Codec { override fun decode() = 1 }
        private class Other : Codec { override fun decode() = other(); private fun other() = 2 }
        private fun make(): Codec = Other()
        private fun pick(known: Boolean) { var codec: Codec = Known(); if (!known) codec = make(); codec.decode() }
        private class First : Codec { override fun decode() = 0; override fun next(): Codec = Last() }
        private class Last : Codec { override fun decode() = last(); private fun last() = 3 }
        private fun chain() { val codec: Codec = First(); codec.next().decode() }
        fun main() { pick(false); chain() }
        """,
    )

    @Test
    fun aValueOfWhichOnlySomeSourcesAreKnownCanBeAnyClass() {
        for (mode in CallGraphMode.entries - CallGraphMode.NONE - CallGraphMode.STATIC) {
            assertReached(analyze(project("build.gradle.kts" to "", codecs), mode), "Other.other", "Last.last")
        }
    }

    @Test
    fun theFirstUseOfAnEnumRunsItsEntries() {
        val uses = listOf("Kind.entries", "Kind.values()", "Kind.valueOf(\"ONE\")", "enumValues<Kind>()", "enumValueOf<Kind>(\"ONE\")", "Kind.ONE", "java.util.EnumSet.allOf(Kind::class.java)")
        for (use in uses) {
            val report = report(kotlin("enum class Kind(val n: Int) { ONE(first()) { override fun go() = body() }; abstract fun go(): Int }\nprivate fun first() = 1\nprivate fun body() = 2\nprivate fun any(k: Kind) = k.go()\nfun main() { println($use); any(Kind.ONE) }"))
            assertReached(report, "first", "body")
        }
    }

    @Test
    fun anInheritedMethodImplementsTheMemberOfAnInterface() {
        assertReached(
            report(
                kotlin(
                    """
                    interface Runs { fun go(): Int }
                    open class Base { fun go() = based(); private fun based() = 1 }
                    class Both : Base(), Runs
                    fun main() { val runs: Runs = Both(); runs.go(); val s: Top = Bottom(); s.call() }
                    """,
                ),
                java("Top", "public interface Top { void call(); }"),
                java("Middle", "abstract class Middle implements Top { public abstract void call(); }"),
                java("Bottom", "public class Bottom extends Middle { public void call() { called(); } private void called() {} }"),
            ),
            "Base.based", "Bottom.called",
        )
    }

    @Test
    fun aConstructorReferenceAndTheQualifierOfAReferenceCreate() {
        val report = report(
            java(
                "App",
                """
                import java.util.function.*;
                public class App {
                    public static void main(String[] args) { Supplier<App> s = App::new; s.get(); Runnable r = new Task()::go; r.run(); new Outer().new Inner().go(); }
                    App() { made(); }
                    private void made() {}
                }
                class Task { Task() { prepared(); } private void prepared() {} void go() { ran(); } private void ran() {} }
                class Outer { Outer() { outer(); } private void outer() {} class Inner { void go() { inner(); } private void inner() {} } }
                """,
            ),
        )
        assertReached(report, "App.made", "Task.prepared", "Task.ran", "Outer.outer", "Outer.Inner.inner")
    }

    @Test
    fun aNameInATextIsThatOfTheBytecode() {
        val report = report(
            kotlin(
                """
                class Outer { class Plug { init { nested() } } }
                private fun nested() = 1
                class Quiet { fun f() = 1 }
                @JvmName("renamed") internal fun original() = 1
                fun main() { Class.forName("demo.Outer\${'$'}Plug"); Class.forName("demo.AppKt").getMethod("renamed").invoke(null) }
                """,
            ),
            "src/main/resources/plugin.properties" to "names=demo.Outer\$Plug,configured",
            "src/main/kotlin/Tools.kt" to "@file:JvmName(\"Tools\")\npackage demo\n@JvmName(\"configured\") internal fun source() = 1\n",
        )
        val callers = callers(report)
        for (name in listOf("nested", "original", "source")) assertTrue(callers[name] == null || "reflection" in callers.getValue(name) || "unread-file" in callers.getValue(name), "$name ${callers[name]}")
        assertEquals(listOf("public-api"), callers["Quiet.f"])
    }

    @Test
    fun aLookupWithoutAConstantNameMayFindAnything() {
        val kotlin = listOf(
            "Any()::class.nestedClasses", "Any().javaClass.declaredClasses", "java.lang.reflect.Method::getName; Any().javaClass.declaredMethods",
            "java.beans.Introspector.getBeanInfo(Any().javaClass)", "java.lang.invoke.MethodHandles.lookup().bind(Any(), read(), null)", "java.beans.Statement(Any(), read(), arrayOf()).execute()",
        )
        for (code in kotlin) {
            val callers = callers(report(kotlin("private fun read() = readln()\ninternal class Target { fun f() = 1 }\nfun main() { $code }")))
            assertEquals(listOf("public-api", "reflection"), callers["Target.f"]?.plus("public-api")?.distinct()?.sorted(), code)
        }
        val java = listOf(
            "Function<String, Class<?>> f = n -> null; Call c = Class::forName;", "Function<Class<?>, Object> f = Class::getDeclaredMethods;",
            "new java.beans.Statement(args, args[0], null).execute();",
        )
        for (code in java) {
            val report = report(java("App", "import java.util.function.*;\npublic class App { interface Call { Object of(String s) throws Exception; } public static void main(String[] args) throws Exception { $code } }\nclass Target { void f() {} }"))
            assertTrue("reflection" in callers(report).getValue("Target.f"), code)
        }
        // A constant name is in the source, and the names of superclasses lead to nothing new.
        for (code in listOf("Class.forName(\"demo.Other\")", "Any().javaClass.superclass", "String::class.java.name")) {
            assertEquals(emptyList(), callers(report(kotlin("private fun dead() = 1\nfun main() { $code }")))["dead"], code)
        }
    }

    @Test
    fun aCallWithAnArgumentOfUnknownTypeMayRunEveryOverload() {
        // The compiler picks one of them all the same.
        val report = report(kotlin("import org.missing.Lib\nprivate fun over(n: Int) = 1\nprivate fun over(n: Any) = any()\nprivate fun any() = 2\nprivate fun dead() = 3\nfun main() { over(Lib().value()) }"))
        assertTrue("any" in reached(report) || callers(report)["any"] != emptyList<String>(), callers(report).toString())
        assertEquals(emptyList(), callers(report)["dead"])
    }

    @Test
    fun twoApplicationsMayHaveAClassOfOneName() {
        val report = report(
            "settings.gradle.kts" to "include(\":a\", \":b\")",
            "a/build.gradle.kts" to "", "b/build.gradle.kts" to "",
            "a/src/main/kotlin/Main.kt" to "package demo\nclass Service { fun run() = inA() }\nprivate fun inA() = 1\nfun main() { Service().run() }\n",
            "b/src/main/kotlin/Main.kt" to "package demo\nclass Service { fun run() = inB() }\nprivate fun inB() = 1\nfun main() { Service().run() }\n",
        )
        assertReached(report, "inA", "inB")
        assertEquals(2, report.callGraph!!.nodes.count { it.canonicalName == "demo.main" })
    }

    @Test
    fun aJavaMainNeedsNoModifiers() {
        assertReached(
            report(
                java("App", "class App { void main() { instance(); } private void instance() {} }"),
                java("Second", "class Second { static void main() { fixed(); } private static void fixed() {} }"),
            ),
            "App.instance", "Second.fixed",
        )
    }

    @Test
    fun aLocalClassThatRunsHasACreator() {
        val report = report(kotlin("fun main() { class Local { fun go() = 1 }; Local().go() }\nclass Never\nclass Upper : java.util.function.Function<String, String> { override fun apply(t: String) = upper(); private fun upper() = \"\" }"))
        val creators = report.declarations.filter { it.possibleCreators != null }.associate { it.canonicalName.removePrefix("demo.") to it.possibleCreators }
        assertEquals(null, creators.entries.firstOrNull { "Local" in it.key })
        assertEquals(listOf("public-api"), creators["Never"])
        // A program can find a function of java.util.function by scanning its classes.
        assertTrue("framework" in creators.getValue("Upper")!!)
    }

    @Test
    fun aLocalClassWithAConstructorInDeadCodeKeepsTheCallGraph() {
        val report = report(java("App", "public class App { public static void main(String[] a) { live(); } static void live() {} void dead() { class Loc { int z; Loc() { z = 1; } } new Loc(); } }"))
        assertReached(report, "App.live")
        assertEquals(emptyList(), callers(report)["App.dead"].orEmpty() - "public-api")
    }

    @Test
    fun aRecordNextToAPublicClassIsRead() {
        val report = report(java("App", "public class App { public static void main(String[] a) { new Sq(1).f(); new Sq(2).a(); } }\nrecord  Sq( int a )  implements S { int f() { return 1; } }\ninterface S {}"))
        assertReached(report, "Sq.f")
        assertEquals(emptyList(), report.diagnostics.filter { it.code == DiagnosticCodes.FILE_SKIPPED })
    }

    @Test
    fun anUnreadableFileMayNameAnything() {
        val root = project("build.gradle.kts" to "", kotlin("fun main() {}\nprivate fun dead() = 1"), "conf/app.xml" to "<x/>")
        assertEquals(emptyList(), callers(analyze(root))["dead"])
        val secret = root.resolve("conf/app.xml").toFile()
        assertTrue(secret.setReadable(false))
        try {
            // The super user reads every file.
            if (!secret.canRead()) assertEquals(listOf("unread-file"), callers(analyze(root))["dead"])
        } finally {
            secret.setReadable(true)
        }
    }

    @Test
    fun aLinkOutOfTheWorkspaceIsAnUnreadFile() {
        val root = project("build.gradle.kts" to "", kotlin("fun main() {}\nprivate fun dead() = 1"))
        val outside = Files.createTempFile("kosi-outside", ".properties").apply { writeText("run=dead") }
        Files.createSymbolicLink(root.resolve("run.properties"), outside)
        assertEquals(listOf("unread-file"), callers(analyze(root))["dead"])
    }

    @Test
    fun aPackageMayBeCalledLikeAnOutputFolder() {
        assertReached(
            report(
                "src/main/kotlin/demo/App.kt" to "package demo\nfun main() { demo.build.go(); demo.out.go() }\n",
                "src/main/kotlin/demo/build/Go.kt" to "package demo.build\nfun go() = 1\n",
                "src/main/kotlin/demo/out/Go.kt" to "package demo.out\nfun go() = 1\n",
            ),
            "build.go", "out.go",
        )
    }

    @Test
    fun anObjectRunsTheFunctionsItsInterfacesHave() {
        assertReached(
            report(
                kotlin(
                    """
                    interface Logs { fun info() { written() } }
                    private fun written() {}
                    class Service { fun go() { info() }; companion object : Logs }
                    interface Repository { fun all(): List<String>; fun first() = picked(all()) }
                    private fun picked(l: List<String>) = l.first()
                    object Memory : Repository { override fun all() = listOf("a") }
                    class Server(private val r: Repository) { fun serve() = r.first() }
                    interface Labelled { fun label() = labelled() }
                    private fun labelled() = "l"
                    enum class Kind : Labelled { ONE }
                    private fun show(l: Labelled) = l.label()
                    fun main() { Service().go(); Server(Memory).serve(); show(Kind.ONE) }
                    """,
                ),
            ),
            "Logs.info", "written", "Repository.first", "picked", "Labelled.label", "labelled",
        )
    }

    @Test
    fun aLambdaRunsTheFunctionsOfItsInterface() {
        assertReached(
            report(
                kotlin(
                    """
                    fun interface Step { fun apply(x: Int): Int; fun twice(x: Int) = apply(once(x)); fun once(x: Int) = counted(x) }
                    private fun counted(x: Int) = x
                    private val step = Step { it }
                    fun interface Rule { fun ok(): Boolean; fun not() = negated(ok()) }
                    private fun negated(b: Boolean) = !b
                    private fun yes() = true
                    fun interface Named { fun name(): String; fun long() = lengthened() }
                    private fun lengthened() = "long"
                    private fun check(n: Named) = n.long()
                    fun main() { step.twice(1); Rule(::yes).not(); check { "a" }; Gate.pass { 1 }; Event.show(); val f = { 1 }; Port.pass(f) }
                    """,
                ),
                java("Gate", "interface Gate { int id(); default int opened() { return Helper.open(); } static int pass(Gate g) { return g.opened(); } }\nclass Helper { static int open() { return 1; } static int port() { return 1; } static int event() { return 1; } static int rule() { return 1; } }"),
                java("Port", "interface Port { int id(); default int opened() { return Helper.port(); } static int pass(Port g) { return g.opened(); } }"),
                java(
                    "Event",
                    """
                    interface Event {
                        int id();
                        default int shown() { return Helper.event(); }
                        interface Rule { boolean ok(String s); default int both() { return Helper.rule(); } }
                        static void show() { Event e = () -> 3; e.shown(); Rule r = String::isEmpty; r.both(); }
                    }
                    """,
                ),
            ),
            "Step.twice", "Step.once", "counted", "negated", "lengthened", "Gate.opened", "Helper.open", "Helper.port", "Event.shown", "Helper.event", "Helper.rule",
        )
    }

    @Test
    fun theDefaultValueOfAnOverriddenFunctionRuns() {
        val report = report(
            kotlin(
                """
                open class Base { open fun draw(x: Int = given()) = x; fun fixed(x: Int = plain()) = x }
                class Child : Base() { override fun draw(x: Int) = x }
                private fun given() = 1
                private fun plain() = 1
                fun main() { val b: Base = Child(); b.draw(); b.fixed() }
                """,
            ),
        )
        assertReached(report, "given", "plain")
    }

    @Test
    fun ordinaryDeclarationsAllHaveASymbol() {
        val forms = listOf(
            "fun a(f: (Int) -> Unit) {}", "fun a(f: (x: Int, String) -> Unit) {}", "fun a(f: Int.(String) -> Unit) {}", "class A(val f: (List<Int>) -> Unit)",
            "val a: (Int) -> Unit = {}", "typealias A = (Int) -> (Int) -> Unit", "fun <T> a(f: suspend (T) -> Unit) {}", "fun a(l: List<(Int) -> Unit>) {}",
            "fun a() { val (x, y) = 1 to 2; for ((k, v) in mapOf(1 to 2)) println(x + y + k + v); try { a() } catch (e: Exception) { throw e } }",
            "val a = fun(x: Int): Int { return x }\nvar b = 1\n    set(value) { field = value }", "fun a() { val f = { (x, y): Pair<Int, Int>, _: Int -> x + y }; f(1 to 2, 3) }",
            "enum class A(val f: (Int) -> Int) { ONE({ it }) { override fun g() = 1 }; abstract fun g(): Int }", "context(s: String) fun a() = s.length",
            "class A { init { println() }; constructor(x: Int); operator fun invoke(vararg s: String) {}; companion object }", "inline fun <reified T : Any> a(noinline f: (T) -> Unit) {}",
            "fun interface A { fun a(f: (Int) -> Unit) }", "annotation class A(val names: Array<String>)", "@JvmInline value class A(val f: (Int) -> Unit)",
        )
        for (form in forms) {
            val report = report(kotlin("$form\nfun main() {}"))
            assertEquals(emptyList(), report.diagnostics.filter { it.code in setOf(DiagnosticCodes.SYMBOL_RESOLUTION_FAILED, DiagnosticCodes.LOWERING_FAILED) }.map { it.message }, form)
        }
    }

    @Test
    fun onlyTheCodeThatRunsInitializesAClass() {
        val callers = callers(
            report(
                kotlin(
                    """
                    private class Dead { init { created() }; companion object { val z = loaded() } }
                    private fun created() {}
                    private fun loaded() = 1
                    private fun user() { Dead() }
                    open class Base { init { based() }; companion object { val shared = shared() } }
                    class Entity : Base(), java.io.Serializable
                    private fun based() {}
                    private fun shared() = 1
                    fun open() = called()
                    private fun called() = 1
                    fun main() {}
                    """,
                ),
            ),
        )
        assertEquals(listOf(emptyList<String>(), emptyList()), listOf(callers["created"], callers["loaded"]))
        assertEquals(List(2) { listOf("framework", "public-api") }, listOf(callers["based"], callers["shared"]))
        assertEquals(listOf("public-api"), callers["called"])
    }

    @Test
    fun javaCallsTheStaticMethodsOfAnInterfaceAndTheGuardOfACase() {
        assertReached(
            report(
                java(
                    "App",
                    """
                    public class App {
                        interface Event {
                            int id();
                            Object KIND = made();
                            static Object made() { return new Object(); }
                            private static int hidden() { return 1; }
                            static String render(int i) { return "" + i + hidden(); }
                            default String show() { return render(id()); }
                        }
                        record Pair(int a, int b) {}
                        static boolean isLarge(int n) { return n > limit(); }
                        static int limit() { return 1; }
                        static int pick(Object o) {
                            return switch (o) { case Pair(int a, int b) when isLarge(a) -> large(); case Pair p -> 0; default -> 1; };
                        }
                        static int large() { return 1; }
                        public static void main(String[] args) { Event e = () -> 3; e.show(); Object k = Event.KIND; pick(new Pair(2, 3)); }
                    }
                    """,
                ),
            ),
            "App.Event.render", "App.Event.hidden", "App.Event.made", "App.isLarge", "App.limit", "App.large",
        )
    }

    @Test
    fun aContainerThatMakesAnObjectLoadsItsClass() {
        val files = arrayOf(
            "src/main/kotlin/di.kt" to "package org.springframework.stereotype\nannotation class Component",
            kotlin(
                """
                import org.springframework.stereotype.Component
                @Component class Billing(private val dep: Any) { companion object { private val log = logger() } }
                private fun logger() = "l"
                fun main() {}
                """,
            ),
            java("Mail", "@org.springframework.stereotype.Component class Mail { static final Object LOG = made(); static Object made() { return 1; } }"),
        )
        val report = LibraryProjects.analyze(project("build.gradle.kts" to "", *files), AnalyzeOptions(backend = Backend.RESOLVED, roots = listOf("main", "handlers")))
        assertReached(report, "logger", "Mail.made")
    }

    @Test
    fun aGraphOverTheWorkBudgetSaysWhatIsMissing() {
        val files = arrayOf("build.gradle.kts" to "", kotlin("fun main() { used() }\nprivate fun used() = 1\nprivate fun dead() = used()"))
        val options = AnalyzeOptions(backend = Backend.RESOLVED, roots = listOf("main"), callgraphTimeoutSeconds = 0)
        val report = LibraryProjects.analyze(project(*files), options)
        val messages = report.callGraph!!.diagnostics.filter { it.code == DiagnosticCodes.CALLGRAPH_TIMEOUT }.map { it.message }
        assertEquals(emptyMap(), callers(report))
        assertTrue(messages.any { "possibleCallers is left out" in it } && messages.any { "calls are missing" in it }, messages.toString())
    }

    @Test
    fun codeThatLeavesABlockRunsWhatFollowsIt() {
        val names = ('a'..'v').map { "$it$it" }
        assertReached(
            report(
                kotlin(
                    """
                    private inline fun <T> measured(block: () -> T): T { try { return block() } finally { aa() } }
                    private class Door : AutoCloseable { override fun close() { bb() } }
                    private fun leaves(): Int { Door().use { return 1 } }
                    private fun loops() { for (i in 1..2) { try { if (i == 1) continue else break } finally { cc() } } }
                    private fun fails() { try { try { throw IllegalStateException() } finally { dd() } } catch (e: Exception) { ee() } }
                    private fun handles(): Int { try { ff() } catch (e: Exception) { return 1 } finally { gg() }; return 2 }
                    private fun labels() { run { return@run hh() }; ii(); 1.let named@{ if (it > 0) return@named 1; jj() }; kk() }
                    private fun nested(): Int { try { try { return ll() } finally { mm() } } finally { nn() } }
                    private class Bus { val all = mutableMapOf<String, MutableList<Int>>(); var rest: List<Int>? = null
                        fun add(k: String) { all.getOrPut(k) { fresh() } += 1; (all[k]!!) += oo(); this.items() += pp(); val b: Bus? = this; b?.items()?.plusAssign(qq()) } 
                        private fun fresh() = mutableListOf<Int>().also { rr() }
                        private fun items() = mutableListOf<Int>().also { ss() } }
                    private fun returnsInside(): Int = listOf(1).run { forEach { if (it == 1) return tt() }; uu() }
                    private fun last(): Int { try { return 1 } finally { return vv() } }
                    ${names.joinToString("; ") { "private fun $it() = 1" }}
                    fun main() { measured { 1 }; leaves(); loops(); runCatching { fails() }; handles(); labels(); nested(); Bus().add("a"); returnsInside(); last() }
                    """,
                ),
            ),
            *names.toTypedArray(), "Bus.fresh", "Bus.items", "Door.close",
        )
    }

    @Test
    fun aLocalClassInJavaRunsTheMethodsItInherits() {
        val source = """
            class App {
                public static void main(String[] a) {
                    interface Local { default int own() { return ofLocal(); } private int ofLocal() { return 1; } }
                    abstract class Base { int based() { return ofBase(); } private int ofBase() { return 1; } }
                    class Heir extends Base { }
                    new Local() { }.own(); new Heir().based(); new Base() { };
                }
            }
        """
        val found = reached(report(java("App", source))).map { it.substringAfterLast('.') }
        assertEquals(emptyList(), listOf("own", "ofLocal", "based", "ofBase") - found.toSet())
    }

    @Test
    fun codeThatRunsInSeveralPlacesIsReportedOnce() {
        val weak = """java.security.MessageDigest.getInstance("MD5")"""
        val report = report(
            kotlin(
                """
                open class Base { open fun digest(d: java.security.MessageDigest = $weak) = d }
                class Heir : Base() { override fun digest(d: java.security.MessageDigest) = d }
                fun last(n: Int): Int { try { if (n == 1) return 1; println(n) } finally { $weak; listOf(1).forEach { println(it) } }; return 2 }
                fun main() { Heir().digest(); last(1) }
                """,
            ),
        )
        assertEquals(listOf(2, 4), assertNotNull(report.crypto).findings.map { it.position.line }.sorted())
        assertEquals(1, assertNotNull(report.callGraph).nodes.count { it.local && it.canonicalName.startsWith("demo.last\$") })
    }
}
