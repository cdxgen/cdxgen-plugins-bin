package io.cdxgen.kosi.front

import io.cdxgen.kosi.front.LibraryProjects.analyze
import io.cdxgen.kosi.front.LibraryProjects.project
import io.cdxgen.kosi.schema.AnalyzeOptions
import io.cdxgen.kosi.schema.Backend
import io.cdxgen.kosi.schema.CallGraphMode
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotNull

/** Classes with one name in two packages stay apart, and a class in a package extends those above it at any depth. */
class ClassNamesTest {

    /** The calls of [caller] that the class of an object decides, as the names of their targets. */
    private fun targets(caller: String, vararg files: Pair<String, String>, mode: CallGraphMode = CallGraphMode.AUTO): Set<String> {
        val report = analyze(project("build.gradle.kts" to "", *files), AnalyzeOptions(backend = Backend.RESOLVED, roots = listOf("main"), callgraph = mode))
        val graph = assertNotNull(report.callGraph)
        val names = graph.nodes.associate { it.id to it.canonicalName }
        return graph.edges.filter { names[it.sourceId] == caller && it.callType in setOf("interface-cha", "receiver-typed", "di-binding") }.mapTo(sortedSetOf()) { names.getValue(it.targetId) }
    }

    private val shapes = "src/main/kotlin/a/App.kt" to """
        package a
        interface Shape
        abstract class Base : Shape
        abstract class Round : Base()
        class Circle : Round() { override fun toString() = "circle" }
        interface Task { fun go() }
        class Work : Task { override fun go() {} }
        class Real : Task { override fun go() {} }
        fun text(shape: Shape) = "${'$'}shape"
        fun runs(task: Task) = task.go()
        fun main() { text(Circle()); runs(Real()); b.start() }
    """

    /** [shapes] uses a `Work` that nothing creates and has a `Shape` and a `Circle` of its own. */
    private val others = "src/main/kotlin/b/Others.kt" to """
        package b
        interface Shape
        class Circle : Shape { override fun toString() = "other" }
        class Work
        fun text(shape: Shape) = "${'$'}shape"
        fun start() { Work(); text(Circle()) }
    """

    @Test
    fun aClassExtendsWhatItsSuperclassesExtend() {
        for (mode in listOf(CallGraphMode.AUTO, CallGraphMode.CHA)) assertEquals(setOf("a.Circle.toString"), targets("a.text", shapes, others, mode = mode))
    }

    @Test
    fun anInstanceOfAClassIsNoneOfTheClassWithItsNameInAnotherPackage() {
        assertEquals(setOf("a.Real.go"), targets("a.runs", shapes, others))
        assertEquals(setOf("b.Circle.toString"), targets("b.text", shapes, others))
    }

    @Test
    fun aKnownClassRunsTheFunctionThatItInheritsFromAnyDepth() {
        val source = "src/main/kotlin/App.kt" to """
            package demo
            open class Top { open fun f() {} }
            open class Middle : Top()
            class Low : Middle()
            class Side : Top() { override fun f() {} }
            class Other : Top() { override fun f() {} }
            fun one(isLow: Boolean) { val top: Top = if (isLow) Low() else Side(); top.f() }
            fun main() { one(true); println(Other()) }
        """
        assertEquals(setOf("demo.Side.f", "demo.Top.f"), targets("demo.one", source))
    }

    /** The container creates `a.Service`, and nothing creates the class of that name in the other package. */
    @Test
    fun aContainerCreatesTheClassWithTheAnnotation() {
        val source = "src/main/kotlin/App.kt" to """
            package demo
            interface Store { fun save() }
            fun main() { save(null!!) }
            fun save(store: Store) = store.save()
        """
        val managed = "src/main/kotlin/a/Files.kt" to "package a\n@org.springframework.stereotype.Service class Files : demo.Store { override fun save() {} }"
        val annotation = "src/main/kotlin/Service.kt" to "package org.springframework.stereotype\nannotation class Service"
        val plain = "src/main/kotlin/b/Files.kt" to "package b\nclass Files : demo.Store { override fun save() {} }"
        assertEquals(setOf("a.Files.save", "b.Files.save"), targets("demo.save", source, annotation, managed, plain, mode = CallGraphMode.CHA))
        assertEquals(setOf("a.Files.save"), targets("demo.save", source, annotation, managed, plain))
    }
}
