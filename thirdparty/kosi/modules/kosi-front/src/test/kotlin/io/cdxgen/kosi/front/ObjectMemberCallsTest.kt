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

/** Who calls `equals`, `hashCode` and `toString`, and what those that the compiler writes call. */
class ObjectMemberCallsTest {

    private fun report(source: String): KosiReport {
        val root = project(
            "build.gradle.kts" to """dependencies { implementation("sample:money:1.0"); implementation("sample:sample-operators:1.0") }""",
            "src/main/kotlin/App.kt" to "package demo\nimport lib.*\n" + source.trimIndent(),
        )
        library(
            root, "sample", "money", "1.0",
            "lib.Money" to "package lib; public class Money { public boolean equals(Object o) { return o == this; } " +
                "public int hashCode() { return 1; } public String toString() { return \"\"; } }",
            "lib.Mark" to "package lib; public class Mark { }",
        )
        kotlinLibrary(root, "sample", "sample-operators", "1.0", "samples.operators")
        return analyze(root, AnalyzeOptions(backend = Backend.RESOLVED, roots = listOf("exported")))
    }

    private fun calls(report: KosiReport, vararg members: String = arrayOf("equals", "hashCode", "toString")): List<String> {
        val graph = assertNotNull(report.callGraph)
        val nodes = graph.nodes.associateBy { it.id }
        // What a library may call is the subject of LibraryCallbacksTest.
        return graph.edges.filter { it.method in members && it.callType != "library-callback" }
            .map { "${nodes.getValue(it.sourceId).canonicalName} -> ${nodes.getValue(it.targetId).canonicalName}".replace("demo.", "") }.sorted()
    }

    @Test
    fun aDataClassComparesItsProperties() = assertEquals(
        listOf(
            "Order.equals -> Address.equals", "Order.equals -> lib.Money.equals",
            "Order.hashCode -> Address.hashCode", "Order.hashCode -> lib.Money.hashCode",
            "Order.toString -> Address.toString", "Order.toString -> lib.Money.toString",
            "chosen -> Order.equals", "code -> Order.hashCode", "different -> Order.equals", "same -> Order.equals",
            "shown -> Order.toString", "text -> Order.toString", "written -> Order.equals", "writtenText -> Order.toString",
        ),
        calls(
            report(
                """
                data class Address(val street: String, val mark: Mark)
                data class Order(val price: Money, val old: Money?, val address: Address, val count: Int, val lines: List<Money>)
                fun same(a: Order, b: Order) = a == b
                fun different(a: Order, b: Order?) = a != b
                fun chosen(a: Order, b: Order) = when (a) { b -> 1; else -> 2 }
                fun written(a: Order, b: Order) = a.equals(b)
                fun code(a: Order) = a.hashCode()
                fun writtenText(a: Order) = a.toString()
                fun text(a: Order) = "order ${'$'}a"
                fun shown(a: Order) = "order " + a
                fun identical(a: Order, b: Order) = a === b
                fun missing(a: Order?) = a == null
                """,
            ),
        ),
    )

    @Test
    fun aMemberThatTheSourceWritesIsNotGenerated() = assertEquals(
        listOf("Child.equals -> lib.Money.equals", "Child.hashCode -> lib.Money.hashCode", "Name.toString -> lib.Money.toString", "a -> Own.toString", "b -> Base.toString", "c -> Name.toString"),
        calls(
            report(
                """
                data class Own(val price: Money) {
                    override fun equals(other: Any?) = other is Own
                    override fun hashCode() = 1
                    override fun toString() = ""
                }
                abstract class Base { final override fun toString() = "" }
                data class Child(val price: Money) : Base()
                @JvmInline value class Name(val price: Money) { }
                fun a(x: Own) = "${'$'}x"
                fun b(x: Child) = "${'$'}x"
                fun c(x: Name) = "${'$'}x"
                """,
            ),
        ).filterNot { it.startsWith("Name.equals") || it.startsWith("Name.hashCode") },
    )

    @Test
    fun comparingAnInterfaceReachesItsImplementations() = assertEquals(
        listOf("same -> Circle.equals", "same -> Square.equals", "text -> Circle.toString"),
        calls(
            report(
                """
                interface Shape
                data class Circle(val radius: Int) : Shape
                class Square : Shape { override fun equals(other: Any?) = true; override fun hashCode() = 1 }
                class Other { override fun equals(other: Any?) = true; override fun hashCode() = 1; override fun toString() = "" }
                fun same(a: Shape, b: Shape) = a == b
                fun text(a: Shape) = "${'$'}a"
                fun any(a: Any, b: Any) = a == b
                fun list(a: List<Shape>) = "${'$'}a"
                fun make() = listOf(Circle(1), Square(), Other())
                """,
            ),
        ),
    )

    @Test
    fun aDataClassOfALibrary() = assertEquals(
        listOf("same -> samples.operators.Entry.equals", "text -> samples.operators.Entry.toString"),
        calls(report("import samples.operators.Entry\nfun same(a: Entry, b: Entry) = a == b\nfun text(a: Entry) = \"\${a}\"\nfun mark(a: Mark, b: Mark) = a == b")),
    )

    @Test
    fun copyRunsTheConstructor() {
        val report = report(
            """
            fun check(text: String) = text
            data class Job(val command: String) { init { check(command) } }
            fun again(a: Job) = a.copy(command = "x")
            """,
        )
        val graph = assertNotNull(report.callGraph)
        val nodes = graph.nodes.associateBy { it.id }
        assertEquals(
            listOf("demo.Job -> demo.Job.<clinit>", "demo.Job.<clinit> -> demo.check", "demo.Job.copy -> demo.Job", "demo.again -> demo.Job.copy"),
            graph.edges.filter { it.method != null || "<init>" !in nodes.getValue(it.targetId).canonicalName }.map { "${nodes.getValue(it.sourceId).canonicalName} -> ${nodes.getValue(it.targetId).canonicalName}" }.sorted(),
        )
    }

    /** The values of an object reach its text, also through the function that the compiler writes. */
    @Test
    fun dataFlowsThroughTheTextOfADataClass() {
        val report = report(
            """
            data class Job(val command: String)
            fun written() { Runtime.getRuntime().exec(Job(readLine() ?: "").toString()) }
            fun inText() { Runtime.getRuntime().exec("run ${'$'}{Job(readLine() ?: "")}") }
            """,
        )
        assertEquals(listOf("demo.inText", "demo.written"), assertNotNull(report.dataFlow).slices.map { it.sourceFunction }.distinct().sorted())
    }
}
