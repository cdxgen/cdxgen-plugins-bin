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

/** The functions that Java code calls without writing the call. */
class JavaImplicitCallsTest {

    private val bag = arrayOf(
        "lib.Bag" to "package lib; public class Bag implements AutoCloseable { public Steps iterator() { return null; } public void close() {} " +
            "public String toString() { return \"\"; } public int hashCode() { return 1; } }",
        "lib.Items" to "package lib; public class Items implements Iterable<String>, AutoCloseable { public Steps iterator() { return null; } " +
            "public void close() {} public String toString() { return \"\"; } }",
        "lib.Steps" to "package lib; public class Steps implements java.util.Iterator<String> { public boolean hasNext() { return false; } " +
            "public String next() { return null; } }",
        "lib.Plain" to "package lib; public class Plain extends java.io.StringReader { public Plain() { super(\"\"); } }",
    )

    private fun report(vararg files: Pair<String, String>, options: AnalyzeOptions = AnalyzeOptions(backend = Backend.RESOLVED, roots = listOf("exported"))): KosiReport {
        val root = project("build.gradle.kts" to """dependencies { implementation("sample:bag:1.0") }""", *files)
        library(root, "sample", "bag", "1.0", *bag)
        return analyze(root, options)
    }

    /** The classes whose construction the tests write. */
    private val constructed = setOf("lib.Bag", "lib.Items", "lib.Plain")

    private fun main(body: String) =
        "src/main/java/demo/App.java" to "package demo;\nimport lib.*;\nimport java.util.*;\npublic class App {\n  public static void main(String[] args) throws Exception {\n$body\n  }\n}"

    /** `method @ line` of what `demo.App.main` calls in [prefix], without what is written as a call. */
    private fun calls(report: KosiReport, prefix: String): List<String> {
        val graph = assertNotNull(report.callGraph)
        val nodes = graph.nodes.associateBy { it.id }
        return graph.edges.filter { nodes.getValue(it.sourceId).canonicalName == "demo.App.main" }
            .map { nodes.getValue(it.targetId).canonicalName to it.line }.filter { it.first.startsWith(prefix) && it.first !in constructed }
            .map { "${it.first}@${it.second}" }.sorted()
    }

    @Test
    fun aLoopNamesTheIteratorOfALibrary() = assertEquals(
        listOf("lib.Items.iterator@6", "lib.Steps.hasNext@6", "lib.Steps.next@6"),
        calls(report(main("    for (String s : new Items()) System.out.println(s);")), "lib."),
    )

    @Test
    fun aLoopNamesTheIteratorOfTheProject() {
        val report = report(
            "src/main/java/demo/Names.java" to """
                package demo;
                import java.io.*;
                public class Names implements Iterable<String> {
                  public Cursor iterator() { return new Cursor(); }
                  public static class Cursor implements java.util.Iterator<String> {
                    public boolean hasNext() { return false; }
                    public String next() { try { return new BufferedReader(null).readLine(); } catch (IOException e) { return ""; } }
                  }
                }
            """,
            main("    for (String s : new Names()) Runtime.getRuntime().exec(s);"),
        )
        assertEquals(listOf("demo.Names.Cursor.hasNext@6", "demo.Names.Cursor.next@6", "demo.Names.iterator@6"), calls(report, "demo.Names"))
        assertEquals(1, assertNotNull(report.dataFlow).slices.size)
    }

    @Test
    fun aLoopOverAnArrayOrAStandardCollectionCallsNoLibrary() {
        val source = main("    for (String s : args) Runtime.getRuntime().exec(s);\n    for (String s : List.of(\"a\")) System.out.println(s);")
        val report = report(source)
        assertEquals(emptyList(), calls(report, "lib."))
        val all = calls(report(source, options = AnalyzeOptions(backend = Backend.RESOLVED, includeStdlib = true)), "kotlin.")
        assertEquals(listOf("hasNext@7", "iterator@7", "next@7"), all.map { it.substringAfterLast('.') })
    }

    @Test
    fun tryClosesItsResources() {
        val report = report(
            "src/main/kotlin/demo/Door.kt" to "package demo\nclass Door : AutoCloseable { override fun close() {} }",
            main(
                "    try (Bag a = new Bag(); Door b = new Door()) { System.out.println(1); }\n" +
                    "    Items c = new Items();\n    try (c) { System.out.println(2); }\n    try (Plain p = new Plain()) { p.read(); }",
            ),
        )
        assertEquals(listOf("lib.Bag.close@6", "lib.Items.close@8"), calls(report, "lib."))
        assertEquals(listOf("demo.Door.close@6"), calls(report, "demo."))
        assertEquals(emptyList(), report.diagnostics.filter { it.code == "callgraph-unresolved-calls" })
    }

    @Test
    fun aStringNamesTheToStringOfItsParts() {
        val report = report(
            "src/main/kotlin/demo/Kinds.kt" to """
                package demo
                class Own { override fun toString() = "own" }
                class Silent
                interface Shape
                class Circle : Shape { override fun toString() = "circle" }
            """,
            main(
                "    System.out.println(\"a\" + new Bag() + 1 + args.length + new Own() + new Silent());\n" +
                    "    Shape shape = new Circle();\n    String s = \"\";\n    s += shape;\n    System.out.println(s + args[0] + 'c' + null);",
            ),
        )
        assertEquals(listOf("lib.Bag.toString@6"), calls(report, "lib."))
        assertEquals(listOf("demo.Circle.toString@9", "demo.Own.toString@6"), calls(report, "demo."))
    }

    /** `case Pair(String a, var b)` reads the components with the accessors of the record. */
    @Test
    fun aRecordPatternCallsTheAccessors() {
        val report = report(
            "src/main/java/demo/Job.java" to
                "package demo; public record Job(String command, Inner inner) { public String command() { return command; } public record Inner(Bag bag) { public Bag bag() { return bag; } } }"
                    .replace("package demo;", "package demo; import lib.Bag;"),
            main(
                "    Object o = args;\n    if (o instanceof Job(String c, var i)) Runtime.getRuntime().exec(c);\n" +
                    "    switch (o) { case Job(var c, Job.Inner(var b)) -> System.out.println(c); default -> {} }\n" +
                    "    Object read = new Job(new java.io.BufferedReader(null).readLine(), null);\n    if (read instanceof Job(var c, var i)) Runtime.getRuntime().exec(c);",
            ),
        )
        assertEquals(listOf("demo.Job.Inner.bag@8", "demo.Job.command@10", "demo.Job.inner@10"), calls(report, "demo.Job").filterNot { "<" in it || "Job@" in it })
        assertEquals(1, assertNotNull(report.dataFlow).slices.size)
    }

    @Test
    fun aSwitchOnStringsCallsNoLibrary() =
        assertEquals(emptyList(), calls(report(main("    switch (args[0]) { case \"a\": break; default: System.out.println(1); }")), "lib."))

    /** The compiler writes the constructor, the accessors, `equals`, `hashCode` and `toString` of a record. */
    @Test
    fun aRecordHasTheMembersTheCompilerWrites() {
        val report = report(
            "src/main/java/demo/Job.java" to "package demo; public record Job(String command, lib.Bag bag) {}",
            "src/main/kotlin/demo/Use.kt" to "package demo\nfun text(a: Job) = \"${'$'}a\"\nfun same(a: Job, b: Job) = a == b\nfun read(a: Job) = a.command",
            main(
                "    Job job = new Job(new java.io.BufferedReader(null).readLine(), null);\n    Runtime.getRuntime().exec(job.command());\n" +
                    "    System.out.println(\"\" + job);\n    job.equals(job);\n    job.hashCode();",
            ),
        )
        assertEquals(
            listOf("demo.Job.<init>@6", "demo.Job.command@7", "demo.Job.equals@9", "demo.Job.hashCode@10", "demo.Job.toString@8"),
            calls(report, "demo.Job").filterNot { it == "demo.Job@6" },
        )
        val graph = assertNotNull(report.callGraph)
        val names = graph.nodes.associate { it.id to it.canonicalName }
        assertEquals(
            listOf("demo.Job.hashCode -> lib.Bag.hashCode", "demo.Job.toString -> lib.Bag.toString", "demo.read -> demo.Job.command", "demo.same -> demo.Job.equals", "demo.text -> demo.Job.toString"),
            graph.edges.map { "${names[it.sourceId]} -> ${names[it.targetId]}" }.filter { it.startsWith("demo.Job.") || it.startsWith("demo.read") || it.startsWith("demo.same") || it.startsWith("demo.text") }.sorted(),
        )
        assertEquals(1, assertNotNull(report.dataFlow).slices.size)
    }

    @Test
    fun aCallOnTheComponentOfARecordNamesTheLibrary() {
        val record = "src/main/java/demo/Job.java" to "package demo; public record Job(lib.Bag bag, String... names) { public Job { java.util.Objects.requireNonNull(bag); } }"
        val report = report(record, main("    new Job(null).bag().iterator().next();"))
        assertEquals(listOf("lib.Bag.iterator@6", "lib.Steps.next@6"), calls(report, "lib."))
        assertEquals(listOf("demo.Job.<init>", "demo.Job.bag", "demo.Job.names"), assertNotNull(report.callGraph).nodes.map { it.canonicalName }.filter { it.startsWith("demo.Job.") && it.substringAfterLast('.') !in ObjectMembers.NAMES }.sorted())
    }
}
