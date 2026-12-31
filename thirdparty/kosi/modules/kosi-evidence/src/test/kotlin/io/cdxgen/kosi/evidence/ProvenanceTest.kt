package io.cdxgen.kosi.evidence

import io.cdxgen.kosi.kir.AccessPath
import io.cdxgen.kosi.kir.CallKind
import io.cdxgen.kosi.kir.KirAssign
import io.cdxgen.kosi.kir.KirBlock
import io.cdxgen.kosi.kir.KirBody
import io.cdxgen.kosi.kir.KirCall
import io.cdxgen.kosi.kir.KirCallee
import io.cdxgen.kosi.kir.KirConstant
import io.cdxgen.kosi.kir.KirDynamicCall
import io.cdxgen.kosi.kir.KirElvis
import io.cdxgen.kosi.kir.KirFieldGet
import io.cdxgen.kosi.kir.KirFieldSet
import io.cdxgen.kosi.kir.KirFunction
import io.cdxgen.kosi.kir.KirIns
import io.cdxgen.kosi.kir.KirLoad
import io.cdxgen.kosi.kir.KirNew
import io.cdxgen.kosi.kir.KirParam
import io.cdxgen.kosi.kir.KirReturn
import io.cdxgen.kosi.kir.KirStore
import kotlin.random.Random
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

/** The search for the origin of a value: what it finds, and how much work it takes. */
class ProvenanceTest {

    private val params = listOf(
        KirParam("p0", "buffer", "java.nio.ByteBuffer", receiver = false),
        KirParam("p1", "count", "Int", receiver = false),
    )

    private fun facts(instructions: List<KirIns>): NativeBoundary.FunctionFacts = NativeBoundary.factsOf(
        KirFunction(
            canonicalName = "demo.f", jvmDescriptor = null, purl = "", file = "F.kt", line = 1, column = 1, params = params,
            returnType = null, modifiers = emptySet(), visibility = "public", enclosingClass = null, overrides = emptyList(),
            overriddenBy = emptyList(), annotations = emptyList(), syntheticCause = null,
            body = KirBody(listOf(KirBlock("b0", entry = true, instructions = instructions))),
        ),
    )

    private fun call(result: String?, fqn: String, receiver: String?, args: List<String>, line: Int = 1, kind: CallKind = CallKind.VIRTUAL) =
        KirCall(result, KirCallee(fqn, null, kind), receiver, args, line)

    /** An instruction of one of [kinds], which the search tells apart, over registers that [any] picks. */
    private fun Random.instruction(kinds: List<Int>, result: String, line: Int, any: () -> String): KirIns = when (kinds.random(this)) {
        0 -> KirLoad(result, KirConstant.IntConst(nextInt(9).toLong()))
        1 -> KirLoad(result, KirConstant.Str(listOf("\"address\"", "address", "\"size\"").random(this)))
        2 -> any().let { KirFieldGet(result, it, AccessPath(it, listOf(AccessPath.Element.Field("size")))) }
        3 -> any().let { KirFieldGet(result, it, AccessPath(it, listOf(AccessPath.Element.Field("next")))) }
        4 -> call(result, "java.nio.ByteBuffer.remaining", any(), emptyList(), line)
        5 -> call(result, "java.lang.foreign.Arena.global", null, emptyList(), line)
        6 -> call(result, "java.lang.foreign.Arena.ofConfined", null, emptyList(), line)
        7 -> call(result, "java.lang.foreign.MemorySegment.ofAddress", null, listOf(any()), line)
        8 -> call(result, "java.nio.ByteBuffer.allocateDirect", null, listOf(any()), line)
        9 -> call(result, "sun.misc.Unsafe.allocateMemory", any(), listOf(any()), line)
        10 -> call(result, "java.lang.Class.getDeclaredField", any(), listOf(any()), line)
        11 -> call(result, "sun.misc.Unsafe.objectFieldOffset", any(), listOf(any()), line)
        12 -> call(result, "java.lang.reflect.Field.getLong", any(), listOf(any()), line)
        13 -> call(result, "sun.misc.Unsafe.getLong", any(), listOf(any(), any()), line)
        14 -> call(result, SOURCES.random(this), any(), listOf(any()), line)
        15 -> call(result, "kotlin.Int.plus", any(), listOf(any()), line, CallKind.OPERATOR)
        16 -> KirDynamicCall(result, "alloc", null, listOf(any()), line, importedCallees = listOf("kotlinx.cinterop.alloc"))
        17 -> KirDynamicCall(result, "other", any(), listOf(any()), line)
        18 -> KirNew(result, listOf("byte[]", "demo.Box").random(this), listOf(any()), line)
        19 -> KirElvis(result, any(), any())
        20 -> KirStore(result, any())
        21 -> any().let { KirFieldSet(it, AccessPath(it, listOf(AccessPath.Element.Field("kept"))), any()) }
        22 -> KirReturn(any())
        else -> KirAssign(result, any())
    }

    /** Some registers in any order, so that there are loops, several writes to one register and values without one. */
    private fun Random.graph(kinds: List<Int>): List<KirIns> {
        val registers = nextInt(2, 9)
        return List(nextInt(1, 14)) { line -> instruction(kinds, "r${nextInt(registers)}", line + 1) { if (nextInt(8) == 0) "p${nextInt(2)}" else "r${nextInt(registers)}" } }
    }

    /**
     * A chain about as long as the search goes back, with its facts at the
     * far end. Some have a second write or a way back to an earlier register.
     */
    private fun Random.chain(kinds: List<Int>): List<KirIns> {
        val length = nextInt(NativeBoundary.TRACE_DEPTH_CAP - 3, NativeBoundary.TRACE_DEPTH_CAP + 3)
        val chain = List(length) { i -> if (nextInt(3) == 0) instruction(kinds, "r$i", i + 1) { "r${i + 1}" } else KirAssign("r$i", "r${i + 1}") }
        val end = List(nextInt(1, 3)) { instruction(kinds, "r$length", length + it + 1) { "p0" } }
        val more = List(nextInt(3)) { instruction(kinds, "r${nextInt(length)}", length + it + 4) { "r${nextInt(length + 1)}" } }
        return chain + end + more
    }

    @Test
    fun aKeptResultIsTheOneThatThePlainSearchFinds() {
        val random = Random(323)
        var compared = 0
        val seen = HashMap<String, Int>()
        repeat(2000) { round ->
            // A few kinds in each graph, so that those which only mean something together meet.
            val kinds = if (round % 5 == 0) ADDRESS_READ else List(random.nextInt(3, 12)) { random.nextInt(KINDS) }
            val instructions = if (round % 2 == 0) random.graph(kinds) else random.chain(kinds)
            val kept = facts(instructions)
            val registers = (instructions.indices.map { "r$it" } + params.map { it.register }).shuffled(random)
            for (register in registers) for (depth in listOf(0, 0, random.nextInt(NativeBoundary.TRACE_DEPTH_CAP + 1))) {
                val plain = PlainTrace(limit = 1_500)
                val expected = try {
                    plain.trace(kept, register, depth)
                } catch (_: PlainTrace.TooLong) {
                    continue
                }
                val found = NativeBoundary.trace(kept, register, depth)
                // The order counts: a rule names the first of several.
                val expectedFacts = listOf(
                    expected.registers.map(kept::numberOf).toSet(), expected.extentOf.map(kept::numberOf).toSet(), expected.constants.take(2),
                    expected.strings.any { it.trim('"') == "address" }, expected.sources.toList(), expected.allocs.toList(), expected.addressApis.toList(),
                    expected.news.toList(), expected.paramTypes.toList(), expected.arithmetic, expected.arenaGlobal, expected.arenaScoped,
                    expected.addressFieldRef, expected.rawAddress, expected.rawAddressSite,
                )
                val foundFacts = listOf(
                    found.registers.stream().toArray().toSet(), found.extentOf.stream().toArray().toSet(), found.constants.toList(),
                    found.namesAddressField, found.sources.toList(), found.allocs.toList(), found.addressApis.toList(),
                    found.news.toList(), found.paramTypes.toList(), found.arithmetic, found.arenaGlobal, found.arenaScoped,
                    found.addressFieldRef, found.rawAddress, found.rawAddressSite,
                )
                if (expectedFacts != foundFacts) assertEquals(expectedFacts, foundFacts, "$register at $depth of $instructions")
                compared++
                val facts = mapOf(
                    "several constants" to (expected.constants.size > 2), "source" to expected.sources.isNotEmpty(), "raw address" to expected.rawAddress,
                    "extent" to expected.extentOf.isNotEmpty(), "long" to (plain.steps > 500),
                )
                for ((name, holds) in facts) if (holds) seen.merge(name, 1, Int::plus)
            }
            for (register in registers) assertEquals(PlainTrace(0).escapes(kept, register), register in kept.escaping, "$register of $instructions")
        }
        assertTrue(compared > 50_000, "$compared")
        assertTrue(seen.size == 5 && seen.values.all { it > 50 }, "$seen")
    }

    /** `sum += next(sum)`, written [writes] times. */
    private fun sums(writes: Int): NativeBoundary.FunctionFacts = facts(
        listOf(KirStore("sum", "p1")) + (1..writes).flatMap {
            listOf(call("next$it", "demo.next", null, listOf("sum")), call("plus$it", "kotlin.Int.plus", "sum", listOf("next$it"), it, CallKind.OPERATOR), KirStore("sum", "plus$it"))
        },
    )

    @Test
    fun manyWritesToOneVariableTakeWorkInProportion() {
        for (writes in listOf(2, 8, 40, 1000)) {
            val facts = sums(writes)
            val definitions = facts.instructions.size
            for (register in facts.defs.keys) assertTrue(NativeBoundary.trace(facts, register).arithmetic)
            assertTrue(facts.tracedDefinitions <= definitions * NativeBoundary.TRACE_DEPTH_CAP, "${facts.tracedDefinitions} for $definitions definitions")
        }
    }

    private companion object {
        /** The number of cases of [instruction]. */
        const val KINDS = 24

        /** The cases that together read the address of a buffer. */
        val ADDRESS_READ = listOf(1, 1, 10, 10, 11, 12, 13, 20)

        val SOURCES = listOf("io.ktor.http.Parameters.get", "android.os.Bundle.getString", "demo.any")
    }
}
