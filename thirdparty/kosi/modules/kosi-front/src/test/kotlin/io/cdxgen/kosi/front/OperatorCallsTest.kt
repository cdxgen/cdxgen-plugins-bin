package io.cdxgen.kosi.front

import io.cdxgen.kosi.front.LibraryProjects.analyze
import io.cdxgen.kosi.front.LibraryProjects.kotlinLibrary
import io.cdxgen.kosi.front.LibraryProjects.library
import io.cdxgen.kosi.front.LibraryProjects.project
import io.cdxgen.kosi.schema.AnalyzeOptions
import io.cdxgen.kosi.schema.Backend
import io.cdxgen.kosi.schema.KosiReport
import kotlin.io.path.Path
import kotlin.io.path.readText
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

/** The functions that operators, `for` loops and destructuring call. */
class OperatorCallsTest {

    private val library = "samples.operators"
    private val libraryPurl = "pkg:maven/sample/sample-operators@1.0"
    private val build = "build.gradle.kts" to """dependencies { implementation("sample:sample-operators:1.0") }"""

    private fun withLibrary(source: String, options: AnalyzeOptions = AnalyzeOptions(backend = Backend.RESOLVED)): KosiReport {
        val root = project(build, "src/main/kotlin/App.kt" to "package demo\nimport $library.*\n" + source.trimIndent())
        kotlinLibrary(root, "sample", "sample-operators", "1.0", library)
        return analyze(root, options)
    }

    private fun inWorkspace(source: String, roots: String = "exported"): KosiReport {
        val declarations = Path("src/test/kotlin/samples/operators/Operators.kt").readText().replace("package $library", "package own")
        return analyze(
            project("src/main/kotlin/Own.kt" to declarations, "src/main/kotlin/App.kt" to "package demo\nimport own.*\n" + source.trimIndent()),
            AnalyzeOptions(backend = Backend.RESOLVED, roots = listOf(roots)),
        )
    }

    private data class Edge(val caller: String, val callee: String, val descriptor: String?, val purl: String, val line: Int, val method: String?)

    private fun edges(report: KosiReport): List<Edge> {
        val graph = assertNotNull(report.callGraph)
        val nodes = graph.nodes.associateBy { it.id }
        // What a library may call is the subject of LibraryCallbacksTest.
        return graph.edges.filter { it.callType != "library-callback" }.map {
            val callee = nodes.getValue(it.targetId)
            Edge(nodes.getValue(it.sourceId).canonicalName, callee.canonicalName, callee.jvmDescriptor, callee.purl, it.line, it.method)
        }
    }

    /** One function for each construct, for a class [type] with its sum type [sum]. */
    private fun uses(type: String, sum: String) =
        """
        fun binary(a: $type, b: $type) { a + b; a - b; a * b; a / b; a % b; a..b; a..<b }
        fun unary(a: $type) { +a; -a; !a }
        fun steps(a: $type) { var c = a; c++; ++c; c--; --c; println(c) }
        fun assignments(a: $type) { var c = a; c += a; c -= a; c *= a; c /= a; c %= a; println(c) }
        fun augmented(a: $sum) { a += "x" }
        fun compared(a: $type, b: $type) { println(a < b || a >= b) }
        fun membership(a: $type) { println("x" in a); println("x" !in a) }
        fun inWhen(a: $type, x: String) = when (x) { in a -> 1; else -> 2 }
        fun indexed(a: $type) { a[0] = a[1] }
        fun indexedStep(a: $type) { a[0] += 1 }
        fun invoked(a: $type) = a("x")
        fun infix(a: $type, b: $type) = a join b
        fun loop(a: $type) { for (x in a) println(x) }
        fun declared(a: $type) { val (p, q) = a; println(p + q) }
        fun partly(a: $type) { val (_, q) = a; println(q) }
        fun inLoop(all: List<$type>) { for ((p, q) in all) println(p + q) }
        fun inLambda(all: List<$type>) { all.forEach { (p, q) -> println(p + q) } }
        """.trimIndent()

    /** The callee names for [uses], where [owner] is what the operator names follow. */
    private fun expected(owner: String, cursor: String, sum: String): Map<String, List<String>> = mapOf(
        "binary" to listOf("div", "minus", "plus", "rangeTo", "rangeUntil", "rem", "times").map { "$owner.$it" },
        "unary" to listOf("not", "unaryMinus", "unaryPlus").map { "$owner.$it" },
        "steps" to listOf("dec", "inc").map { "$owner.$it" },
        "assignments" to listOf("div", "minus", "plus", "rem", "times").map { "$owner.$it" },
        "augmented" to listOf("$sum.plusAssign"),
        "compared" to listOf("$owner.compareTo"),
        "membership" to listOf("$owner.contains"),
        "inWhen" to listOf("$owner.contains"),
        "indexed" to listOf("$owner.get", "$owner.set"),
        "indexedStep" to listOf("$owner.get", "$owner.set"),
        "invoked" to listOf("$owner.invoke"),
        "infix" to listOf("$owner.join"),
        "loop" to listOf("$cursor.hasNext", "$cursor.next", "$owner.iterator").sorted(),
        "declared" to listOf("$owner.component1", "$owner.component2"),
        "partly" to listOf("$owner.component2"),
        "inLoop" to listOf("$owner.component1", "$owner.component2"),
    )

    private fun assertCalls(report: KosiReport, pkg: String, purl: String, expected: Map<String, List<String>>) {
        val found = edges(report).filter { it.callee.startsWith("$pkg.") }
        val byCaller = found.groupBy({ it.caller.removePrefix("demo.") }, { it.callee }).mapValues { (_, names) -> names.distinct().sorted() }
        assertEquals(expected.toSortedMap(), byCaller.filterKeys { it in expected }.toSortedMap())
        assertEquals(expected.getValue("inLoop"), byCaller.entries.single { it.key.startsWith("inLambda") }.value)
        for (edge in found) {
            assertEquals(purl, edge.purl, "$edge")
            assertNotNull(edge.descriptor, "$edge")
            assertTrue(edge.line > 2, "$edge")
            assertEquals(edge.callee.substringAfterLast('.'), edge.method)
        }
    }

    @Test
    fun operatorsThatAreMembersOfALibraryClass() =
        assertCalls(withLibrary(uses("Member", "Sum")), library, libraryPurl, expected("$library.Member", "$library.Cursor", "$library.Sum"))

    @Test
    fun operatorsThatExtendALibraryClass() =
        assertCalls(withLibrary(uses("Extended", "ExtendedSum")), library, libraryPurl, expected(library, library, library))

    @Test
    fun operatorsThatAreMembersOfAWorkspaceClass() {
        val report = inWorkspace(uses("Member", "Sum"))
        assertCalls(report, "own", edgePurl(report), expected("own.Member", "own.Cursor", "own.Sum"))
    }

    @Test
    fun operatorsThatExtendAWorkspaceClass() {
        val report = inWorkspace(uses("Extended", "ExtendedSum"))
        assertCalls(report, "own", edgePurl(report), expected("own", "own", "own"))
    }

    private fun edgePurl(report: KosiReport) = assertNotNull(report.callGraph).nodes.first { it.local }.purl

    @Test
    fun equalityCallsTheEqualsOfTheClass() {
        val source = """
            fun same(a: Member, b: Member) = a == b
            fun other(a: Member, b: Member?) = a != b
            fun chosen(a: Member, b: Member) = when (a) { b -> 1; else -> 2 }
            fun identical(a: Member, b: Member) = a === b
            fun different(a: Member, b: Member) = a !== b
            fun noEquals(a: Extended, b: Extended) = a == b
        """
        for ((report, pkg) in listOf(withLibrary(source) to library, inWorkspace(source) to "own")) {
            assertEquals(
                listOf("demo.chosen", "demo.other", "demo.same"),
                edges(report).filter { it.callee == "$pkg.Member.equals" }.map { it.caller }.sorted(),
            )
            assertEquals(List(4) { "equals" }, report.usages.filter { it.usageKind == "operator" && it.filePath.endsWith("App.kt") }.map { it.name })
        }
        val all = withLibrary(source, AnalyzeOptions(backend = Backend.RESOLVED, includeStdlib = true))
        assertEquals(emptyList(), edges(all).filter { it.caller in setOf("demo.identical", "demo.different") })
    }

    @Test
    fun operatorsOfTheStandardLibraryCallNoLibrary() {
        val report = withLibrary(
            """
            fun numbers(a: Int, b: Long) { println(a + b - 1 * 2 / 3 % 4); println(-a); println(a < b); println(a in 1..3); println(a == 1) }
            fun texts(a: String, b: String) { println(a + b); println(a[0]); println(a == b); println("x" in a); println(!a.isEmpty()) }
            fun lists(a: MutableList<Int>, m: MutableMap<String, Int>) {
                a += 1; a[0] = a[1]; m["x"] = 1; m["x"] = m["x"]!! + 1
                for (x in a) println(x); for ((k, v) in m) println(k + v); for (i in 0 until 3) println(i)
                val (p, q) = "a" to "b"; println(p + q); println(a + a); m.forEach { (k, v) -> println(k + v) }
            }
            fun value(f: (String) -> String) = f("x")
            fun big(a: java.math.BigDecimal) = a + a
            """,
        )
        assertEquals(emptyList(), edges(report).filterNot { it.callee.startsWith("demo.") })
    }

    @Test
    fun aDataClassIsTakenApartByItsComponents() {
        val source = """
            fun main() { val (key, value) = Entry("a", "b"); println(key + value) }
        """
        for ((report, pkg) in listOf(withLibrary(source) to library, inWorkspace(source) to "own")) {
            assertEquals(
                listOf("$pkg.Entry.component1", "$pkg.Entry.component2"),
                edges(report).map { it.callee }.filter { "component" in it }.sorted(),
            )
        }
    }

    @Test
    fun anOperatorOfAnInterfaceCallsItsImplementations() {
        val report = inWorkspace(
            """
            interface Shape { operator fun plus(other: Shape): Shape; operator fun invoke(): String }
            class Circle : Shape { override fun plus(other: Shape) = other; override fun invoke() = "" }
            class Holder(val shape: Shape)
            fun add(a: Shape, b: Shape) = a + b
            fun main() { add(Circle(), Circle()); val shape: Shape = Circle(); shape(); Holder(shape).shape() }
            """,
        )
        val calls = edges(report).filter { "Circle." in it.callee }.map { "${it.caller} -> ${it.callee}" }.distinct().sorted()
        assertEquals(listOf("demo.add -> demo.Circle.plus", "demo.main -> demo.Circle.invoke"), calls)
    }

    /** What an operator returns need not have the type of its operands. */
    @Test
    fun theResultOfAnOperatorMayBeAnyImplementation() {
        val report = inWorkspace(
            """
            interface Shape { fun area(): Int; operator fun plus(other: Shape): Shape = Square(); operator fun get(index: Int): Shape = Square() }
            class Circle : Shape { override fun area() = 1 }
            class Dot : Shape { override fun area() = 3 }
            class Square : Shape { override fun area() = 2 }
            fun sum(first: Shape) { val dot = Dot(); val sum = first + dot; sum.area() }
            fun part() { val circle = Circle(); val part = circle[0]; part.area() }
            fun main() { sum(Circle()); part() }
            """,
        )
        val calls = edges(report).filter { it.method == "area" }.map { "${it.caller} -> ${it.callee}" }.toSet()
        val areas = listOf("Circle", "Dot", "Square").map { "demo.$it.area" }
        assertEquals(listOf("demo.part", "demo.sum").flatMap { caller -> areas.map { "$caller -> $it" } }, calls.sorted())
    }

    /** An infix function has a free choice of names, and a comparison of references leaves both branches open. */
    @Test
    fun aNamedInfixFunctionIsNotAnOperator() {
        val report = inWorkspace(
            """
            class Box { infix fun contains(other: Box?) = other == null; infix fun equals(other: Box?) = other == null }
            fun holds(a: Box, b: Box) = a contains b
            fun nothing(a: Box) = a equals null
            """,
        )
        assertEquals(
            listOf("demo.holds -> demo.Box.contains", "demo.nothing -> demo.Box.equals"),
            edges(report).filter { "Box." in it.callee }.map { "${it.caller} -> ${it.callee}" }.sorted(),
        )
    }

    @Test
    fun operatorsOfAJavaLibrary() {
        val root = project(
            build,
            "src/main/kotlin/App.kt" to """
                package demo
                import lib.Bag
                fun main() { val bag = Bag(); for (x in bag) println(x); println(bag[0]); println("x" in bag) }
            """,
        )
        library(
            root, "sample", "sample-operators", "1.0",
            "lib.Bag" to "package lib; public class Bag implements Iterable<String> { " +
                "public java.util.Iterator<String> iterator() { return null; } " +
                "public String get(int index) { return null; } public boolean contains(String text) { return false; } }",
        )
        assertEquals(
            listOf("lib.Bag", "lib.Bag.contains", "lib.Bag.get", "lib.Bag.iterator"),
            edges(analyze(root)).filter { it.caller == "demo.main" }.map { it.callee }.sorted(),
        )
    }

    /** The usage of an operator, the edge of its line and the node of that edge together name the library. */
    @Test
    fun anOperatorUsageLeadsToItsLibrary() {
        val report = withLibrary(
            """
            fun main() {
                val sum = Member() +
                    Member() -
                    Member()
                println(sum)
            }
            """,
        )
        val calls = edges(report).associateBy { it.method to it.line }
        for (usage in report.usages.filter { it.usageKind == "operator" }) {
            val edge = assertNotNull(calls[usage.simpleName to usage.position.line], "${usage.name}@${usage.position.line}")
            assertEquals(libraryPurl, edge.purl)
        }
        assertEquals(2, report.usages.count { it.usageKind == "operator" })
    }

    /** An operator that nothing uses is dead code; one that a call without a known callee may mean is not. */
    @Test
    fun anUnusedOperatorIsNotPossiblyLive() {
        val declared = """
            class Box { operator fun plus(other: Box): Box { maxOf(1, 2); return other } }
        """.trimIndent()
        fun plusUsage(main: String): String? {
            val report = inWorkspace("$declared\nfun main() { $main }", roots = "main")
            return report.usages.single { it.simpleName == "maxOf" }.enclosingFunctionId
        }
        assertNotNull(plusUsage("println(1)"))
        assertNotNull(plusUsage("println(Box() + Box())"))
        assertNull(plusUsage("println(missing + Box())"))
        assertNull(plusUsage("missing += Box()"))
    }

    /** `value(x)` calls `invoke` when `value` is not a function, which an unresolved one does not tell. */
    @Test
    fun anUnresolvedCallMayMeanInvoke() {
        val report = inWorkspace(
            """
            class Box { operator fun invoke(text: String) = maxOf(text, "") }
            fun main() { missing("x") }
            """,
            roots = "main",
        )
        assertNull(report.usages.single { it.simpleName == "maxOf" }.enclosingFunctionId)
    }

    @Test
    fun dataFlowsThroughOperators() {
        val report = withLibrary(
            """
            class Shell { operator fun plusAssign(text: String) { Runtime.getRuntime().exec(text) } }
            class Text(val text: String) { operator fun plus(other: Text) = Text(other.text) }
            class Lines(val lines: List<String>) { operator fun iterator() = lines.iterator() }
            data class Job(val name: String, val command: String)
            fun intoOperator() { val shell = Shell(); shell += readLine() ?: "" }
            fun throughOperator() { Runtime.getRuntime().exec((Text("a") + Text(readLine() ?: "")).text) }
            fun throughLoop() { for (line in Lines(listOf(readLine() ?: ""))) Runtime.getRuntime().exec(line) }
            fun throughComponent() { val (_, command) = Job("a", readLine() ?: ""); Runtime.getRuntime().exec(command) }
            fun throughLibrary() { for (x in Member()) Runtime.getRuntime().exec(x + readLine()) }
            """,
        )
        val flows = assertNotNull(report.dataFlow).slices.map { it.sourceFunction.removePrefix("demo.") }
        assertEquals(listOf("intoOperator", "throughComponent", "throughLibrary", "throughLoop", "throughOperator"), flows.distinct().sorted())
    }
}
