package io.cdxgen.kosi.front

import io.cdxgen.kosi.front.LibraryProjects.project
import io.cdxgen.kosi.schema.AnalyzeOptions
import io.cdxgen.kosi.schema.Backend
import io.cdxgen.kosi.schema.CallGraphMode
import io.cdxgen.kosi.schema.KosiReport
import java.io.File
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertTrue

/** A library calls functions of the objects it is given. Those functions run when the code that gives the object runs. */
class LibraryCallbacksTest {

    private fun report(vararg files: Pair<String, String>, mode: CallGraphMode = CallGraphMode.AUTO): KosiReport {
        val jars = System.getProperty("kosi.sampleLibraries").split(File.pathSeparator)
        val options = AnalyzeOptions(backend = Backend.RESOLVED, roots = listOf("main"), classpath = jars, callgraph = mode)
        return LibraryProjects.analyze(project("build.gradle.kts" to "", *files), options)
    }

    private fun kotlin(source: String) = "src/main/kotlin/App.kt" to
        "package demo\nimport java.io.*\nimport java.util.*\nimport java.util.concurrent.*\nimport kotlin.coroutines.*\nimport kotlinx.coroutines.*\n" + source.trimIndent()

    private fun java(source: String) = "src/main/java/demo/App.java" to "package demo;\nimport java.nio.file.*;\nimport java.util.*;\nimport java.util.concurrent.*;\n" + source.trimIndent()

    /** The edges of the kind `library-callback` as `source -> target`. */
    private fun callbacks(report: KosiReport): Set<String> {
        val graph = assertNotNull(report.callGraph)
        val names = graph.nodes.associate { it.id to it.canonicalName.removePrefix("demo.") }
        return graph.edges.filter { it.callType == "library-callback" }.mapTo(sortedSetOf()) { "${names[it.sourceId]} -> ${names[it.targetId]}" }
    }

    private fun reached(report: KosiReport): Set<String> {
        val graph = assertNotNull(report.callGraph)
        val ids = graph.reachability.filter { it.reached }.mapTo(HashSet()) { it.nodeId }
        return graph.nodes.filter { it.local && it.id in ids }.mapTo(sortedSetOf()) { it.canonicalName.removePrefix("demo.") }
    }

    @Test
    fun aLibraryRunsTheKotlinObjectsItIsGiven() {
        val report = report(
            kotlin(
                """
                private class Task : Runnable { override fun run() { worked() }; private fun worked() {}; fun other() {} }
                private class Job1 : Callable<Int> { override fun call() = 1 }
                private class Tick : TimerTask() { override fun run() {} }
                private class ByLength : Comparator<String> { override fun compare(a: String, b: String) = a.length - b.length }
                private class Numbers : Iterable<Int> { override fun iterator(): Iterator<Int> = Count() }
                private class Count : Iterator<Int> { private var n = 0; override fun hasNext() = n < 3; override fun next() = n++ }
                private class File1 : Closeable { override fun close() {} }
                private class Listener : java.beans.PropertyChangeListener { override fun propertyChange(e: java.beans.PropertyChangeEvent) {} }
                private class Handler : Thread.UncaughtExceptionHandler { override fun uncaughtException(t: Thread, e: Throwable) {} }
                private class Scope : CoroutineScope { override val coroutineContext: CoroutineContext get() = Dispatchers.Default }
                private class Worker : Thread() { override fun run() {} }
                private class Weight(val n: Int) : Comparable<Weight> { override fun compareTo(other: Weight) = n - other.n }
                private class Adds : (Int) -> Int { override fun invoke(n: Int) = n + 1 }
                fun thread() { Thread(Task()).start() }
                fun pool(pool: ExecutorService) { val job: Callable<Int> = Job1(); pool.submit(job) }
                fun timer(timer: Timer) { timer.schedule(Tick(), 1) }
                fun sorts() = listOf("a").sortedWith(ByLength())
                fun joins() = Numbers().joinToString()
                fun loops() { for (n in Count()) println(n) }
                fun closes() = File1().use { 1 }
                fun listens(b: java.beans.PropertyChangeSupport) { b.addPropertyChangeListener(Listener()) }
                fun stores(t: Thread) { t.uncaughtExceptionHandler = Handler() }
                fun launches() { Scope().launch { } }
                fun starts() { Worker().start() }
                fun weighs() = listOf(1).sortedBy { Weight(it) }
                fun maps() = listOf(1).map(Adds())
                fun literal() { Thread(object : Runnable { override fun run() {} }).start() }
                fun main() {
                    thread(); pool(Executors.newCachedThreadPool()); timer(Timer()); sorts(); joins(); loops(); closes(); listens(java.beans.PropertyChangeSupport(1))
                    stores(Thread()); launches(); starts(); weighs(); maps(); literal()
                }
                """,
            ),
        )
        val expected = setOf(
            "thread -> Task.run", "pool -> Job1.call", "timer -> Tick.run", "sorts -> ByLength.compare", "joins -> Numbers.iterator",
            "Numbers.iterator -> Count.hasNext", "Numbers.iterator -> Count.next", "loops -> Count.hasNext", "loops -> Count.next",
            "listens -> Listener.propertyChange", "stores -> Handler.uncaughtException", "launches -> Scope.getCoroutineContext",
            "starts -> Worker.run", "weighs\$lambda0 -> Weight.compareTo", "maps -> Adds.invoke",
        )
        val found = callbacks(report)
        assertEquals(expected, found.filterTo(sortedSetOf()) { "<object@" !in it })
        assertEquals(1, found.count { it.startsWith("literal -> <object@") })
        // The graph has the call of `close` that `use` makes as a written one.
        assertTrue(setOf("Task.worked", "File1.close").all { it in reached(report) })
        assertTrue("Task.other" !in reached(report))
        val graph = report.callGraph!!
        val run = graph.nodes.single { it.canonicalName == "demo.Task.run" }.id
        val edge = graph.edges.single { it.targetId == run }
        assertEquals(20 to "run", edge.line to edge.method)
        assertEquals(null, graph.reachability.single { it.nodeId == run }.possibleCallers)
    }

    @Test
    fun aLibraryRunsTheJavaObjectsItIsGiven() {
        val report = report(
            java(
                """
                public class App {
                    static class Task implements Runnable { public void run() { worked(); } private void worked() {} void other() {} }
                    static class Job implements Callable<String> { public String call() { return ""; } }
                    static class Tick extends TimerTask { public void run() {} }
                    static class ByLength implements Comparator<String> { public int compare(String a, String b) { return 0; } }
                    static class Numbers implements Iterable<Integer> { public Iterator<Integer> iterator() { return new Count(); } }
                    static class Count implements Iterator<Integer> { public boolean hasNext() { return false; } public Integer next() { return 1; } }
                    static class Files1 extends SimpleFileVisitor<Path> { @Override public FileVisitResult visitFile(Path p, java.nio.file.attribute.BasicFileAttributes a) { return FileVisitResult.CONTINUE; } }
                    static class Worker extends Thread { @Override public void run() {} void go() { start(); } }
                    static class Weight implements Comparable<Weight> { public int compareTo(Weight o) { return 0; } }
                    static class Text { @Override public String toString() { return ""; } }
                    static void thread() { new Thread(new Task()).start(); }
                    static void pool(ExecutorService pool) { Callable<String> job = new Job(); pool.submit(job); }
                    static void timer(Timer timer) { timer.schedule(new Tick(), 1); }
                    static void sorts(List<String> list) { list.sort(new ByLength()); }
                    static void joins() { for (int n : new Numbers()) System.out.println(n); }
                    static void visits(Path path) throws Exception { Files.walkFileTree(path, new Files1()); }
                    static void array() { Weight[] all = { new Weight() }; Arrays.sort(all); }
                    static void text() { System.out.println(new Text()); }
                    static void literal() { new Thread(new Runnable() { public void run() {} }).start(); }
                    static void supplies() { CompletableFuture.supplyAsync(() -> new Weight()); }
                    public static void main(String[] args) throws Exception {
                        thread(); pool(null); timer(null); sorts(null); joins(); visits(null); new Worker().go(); array(); text(); literal(); supplies();
                    }
                }
                """,
            ),
        )
        val expected = setOf(
            "thread -> App.Task.run", "pool -> App.Job.call", "timer -> App.Tick.run", "sorts -> App.ByLength.compare",
            "joins -> App.Count.hasNext", "joins -> App.Count.next", "Numbers.iterator -> App.Count.hasNext", "Numbers.iterator -> App.Count.next", "visits -> App.Files1.visitFile", "Worker.go -> App.Worker.run",
            "array -> App.Weight.compareTo", "text -> App.Text.toString", "supplies\$lambda0 -> App.Weight.compareTo",
        ).mapTo(sortedSetOf()) { "App.$it" }
        val found = callbacks(report)
        assertEquals(expected, found.filterTo(sortedSetOf()) { "<object@" !in it })
        assertEquals(1, found.count { it.startsWith("App.literal -> App.<object@") })
        assertTrue("App.Task.worked" in reached(report))
        assertTrue("App.Task.other" !in reached(report))
    }

    @Test
    fun theLibraryClassThatAClassExtendsCallsItToo() {
        val report = report(
            kotlin(
                """
                private class Letters : AbstractList<String>() { override val size get() = 2; override fun get(index: Int) = "" }
                private fun print(texts: Iterable<String>) = texts.joinToString()
                fun main() { print(Letters()) }
                """,
            ),
        )
        assertEquals(setOf("print -> Letters.get", "print -> Letters.getSize"), callbacks(report))
    }

    @Test
    fun aValueOfAnInterfaceIsOneOfTheClassesThatHaveAnInstance() {
        val source = """
            private class Made : Runnable { override fun run() {} }
            private class Late : Runnable { override fun run() {} }
            private class Never : Runnable { override fun run() {} }
            private class Other : Callable<Int>, Runnable { override fun call() = 1; override fun run() {} }
            private fun go(task: Runnable) { Thread(task).start(); later() }
            private fun later() { listOf(Late()) }
            fun main() { go(Made()); Executors.callable(Runnable { }) }
            fun unused() { Never() }
        """
        // `listOf` can also call the functions of what it holds.
        assertEquals(setOf("go -> Late.run", "go -> Made.run", "later -> Late.run"), callbacks(report(kotlin(source))))
        // Without instance types every implementation is a target.
        assertTrue(setOf("go -> Never.run", "go -> Made.run", "go -> Other.run").all { it in callbacks(report(kotlin(source), mode = CallGraphMode.CHA)) })
        assertEquals(emptySet(), callbacks(report(kotlin(source), mode = CallGraphMode.STATIC)))
    }

    @Test
    fun anObjectThatNoLibraryGetsStaysAsItWas() {
        val report = report(
            kotlin(
                """
                private class Kept : Runnable { override fun run() {} }
                private class Scoped : Runnable { override fun run() {}; fun own() = 1 }
                private class Plain { fun run() {}; fun compare(a: Int, b: Int) = a - b }
                private class Half : Runnable, Comparable<Half> { override fun run() {}; override fun compareTo(other: Half) = 0 }
                private class Dead : Runnable { override fun run() {} }
                private class Mine : Runnable { override fun run() {} }
                private fun mine(task: Any) = task
                private fun dead() { Thread(Dead()).start() }
                fun main() { Kept(); Scoped().let { it.own() }; Scoped().apply { own() }; println(listOf(Plain())); Thread(Half()).start(); mine(Mine()) }
                """,
            ),
        )
        assertEquals(setOf("main -> Half.run"), callbacks(report).filterTo(sortedSetOf()) { "dead" !in it })
        val reached = reached(report)
        assertEquals(emptyList(), listOf("Kept.run", "Scoped.run", "Plain.run", "Plain.compare", "Half.compareTo", "Dead.run", "Mine.run").filter { it in reached })
    }

    @Test
    fun aCallThatTheClassAnswersItselfGivesNothingToALibrary() {
        val report = report(
            kotlin(
                """
                private class Texts : AbstractMap<String, String>() { override val entries: MutableSet<MutableMap.MutableEntry<String, String>> get() = HashSet(); override fun get(key: String) = "" }
                private fun own(texts: Map<String, String>) = texts.get("a")
                private fun inherited(texts: Map<String, String>) = texts.containsKey("a")
                fun main() { val texts = Texts(); own(texts); inherited(texts) }
                """,
            ),
        )
        assertEquals(setOf("inherited -> Texts.get", "inherited -> Texts.getEntries"), callbacks(report))
    }

    @Test
    fun theMembersOfADataClassLeadToTheOnesOfItsProperties() {
        val report = report(
            kotlin(
                """
                private class Name(val s: String) { override fun hashCode() = 1; override fun equals(other: Any?) = other is Name }
                private data class Person(val name: Name)
                private data class Point(val x: Int)
                fun main() { println(setOf(Person(Name("a"))).size + setOf(Point(1)).size) }
                """,
            ),
        )
        assertEquals(setOf("main -> Person.equals", "main -> Person.hashCode"), callbacks(report))
        assertTrue(setOf("Name.equals", "Name.hashCode").all { it in reached(report) })
    }

    @Test
    fun aCallThatTheSourceWritesKeepsItsKind() {
        val report = report(
            kotlin(
                """
                private class Task : Runnable { override fun run() {} }
                fun main() { val task = Task(); Thread(task).start(); task.run() }
                """,
            ),
        )
        val graph = report.callGraph!!
        val run = graph.nodes.single { it.canonicalName == "demo.Task.run" }.id
        assertEquals(listOf("static"), graph.edges.filter { it.targetId == run }.map { it.callType })
    }
}
