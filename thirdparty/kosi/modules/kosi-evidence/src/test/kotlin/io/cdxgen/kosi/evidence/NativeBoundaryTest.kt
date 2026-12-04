package io.cdxgen.kosi.evidence

import io.cdxgen.kosi.kir.KirBlock
import io.cdxgen.kosi.kir.KirBody
import io.cdxgen.kosi.kir.KirCall
import io.cdxgen.kosi.kir.KirCallee
import io.cdxgen.kosi.kir.KirFunction
import io.cdxgen.kosi.kir.KirIns
import io.cdxgen.kosi.kir.KirLoad
import io.cdxgen.kosi.kir.KirModule
import io.cdxgen.kosi.kir.KirParam
import io.cdxgen.kosi.kir.KirConstant
import io.cdxgen.kosi.kir.CallKind
import io.cdxgen.kosi.schema.MemorySafetyRuleRegistry
import java.nio.file.Path
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

class NativeBoundaryTest {

    private val attribution = NativeInterop.Attribution(
        byAbsoluteFilePath = mapOf("/proj/src/Main.kt" to ("src/Main.kt" to "")),
        purlByModulePath = emptyMap(),
    )

    /** A lowered function with one entry block holding [instructions]. */
    private fun fn(
        name: String,
        params: List<KirParam> = emptyList(),
        instructions: List<KirIns>,
    ): KirFunction = KirFunction(
        canonicalName = name,
        jvmDescriptor = null,
        purl = "",
        file = "/proj/src/Main.kt",
        line = 1,
        column = 1,
        params = params,
        returnType = null,
        modifiers = emptySet(),
        visibility = "public",
        enclosingClass = null,
        overrides = emptyList(),
        overriddenBy = emptyList(),
        annotations = emptyList(),
        syntheticCause = null,
        body = KirBody(listOf(KirBlock("b0", entry = true, instructions = instructions))),
    )

    private fun call(
        result: String?,
        fqn: String,
        receiver: String?,
        args: List<String>,
        line: Int,
        kind: CallKind = CallKind.VIRTUAL,
    ): KirCall = KirCall(result, KirCallee(fqn, null, kind), receiver, args, line)

    private fun collect(vararg functions: KirFunction): NativeBoundary.Result =
        NativeBoundary.collect(Path.of("/proj"), KirModule(functions.toList()), emptyList(), attribution)

    // ---- the JNI rules -------------------------------------------------------

    @Test
    fun jniLengthMismatchFiresAndTheBoundedLengthStaysSilent() {
        val native = fn(
            "dev.memsafe.nativeCopy",
            params = listOf(
                KirParam("%0", "data", "ByteArray", receiver = false),
                KirParam("%1", "len", "Int", receiver = false),
            ),
            instructions = emptyList(), // external: no body
        ).copy(modifiers = setOf("external"))

        val bad = fn(
            "dev.memsafe.bad",
            params = listOf(KirParam("%1", "input", "ByteArray", receiver = false)),
            instructions = listOf(
                KirLoad("%len", KirConstant.IntConst(4096)),
                call(null, "dev.memsafe.nativeCopy", null, listOf("%1", "%len"), 10),
            ),
        )
        val good = fn(
            "dev.memsafe.good",
            params = listOf(KirParam("%1", "input", "ByteArray", receiver = false)),
            instructions = listOf(
                call("%size", "kotlin.Array.getSize", "%1", emptyList(), 20),
                call(null, "dev.memsafe.nativeCopy", null, listOf("%1", "%size"), 20),
            ),
        )
        val result = collect(native, bad, good)
        val findings = result.findings
        assertEquals(1, findings.count { it.ruleId == "KOSI-MS-JNI-001" && it.function == "dev.memsafe.bad" })
        assertTrue(findings.none { it.function == "dev.memsafe.good" }, "the extent-derived length stays silent")
    }

    // ---- the Unsafe lifecycle -------------------------------------------------

    @Test
    fun doubleFreeUseAfterFreeAndCleanPair() {
        fun unsafeCalls(body: List<KirIns>, name: String) = fn("dev.memsafe.$name", instructions = body)

        val bad = unsafeCalls(
            listOf(
                call("%addr", "sun.misc.Unsafe.allocateMemory", null, listOf("%eight"), 10),
                call(null, "sun.misc.Unsafe.freeMemory", "%u", listOf("%addr"), 11),
                call(null, "sun.misc.Unsafe.freeMemory", "%u", listOf("%addr"), 12),
            ),
            "doubleFree",
        )
        val clean = unsafeCalls(
            listOf(
                call("%addr", "sun.misc.Unsafe.allocateMemory", null, listOf("%eight"), 20),
                call(null, "sun.misc.Unsafe.putLong", "%u", listOf("%addr", "%zero", "%one"), 21),
                call(null, "sun.misc.Unsafe.freeMemory", "%u", listOf("%addr"), 22),
            ),
            "cleanPair",
        )
        val result = collect(bad, clean)
        assertEquals(1, result.findings.count { it.ruleId == "KOSI-MS-UNSAFE-002" && it.cwe == 415 })
        assertEquals("high", result.findings.first { it.cwe == 415 }.confidence, "the per-CWE confidence rides the registry")
        assertTrue(result.findings.none { it.function == "dev.memsafe.cleanPair" }, "the alloc/free pair stays silent")
    }

    // ---- BUF-001 --------------------------------------------------------------

    @Test
    fun bufferAddressReadAndPassedOnFires() {
        val body = listOf(
            call("%cls", "kotlin.jvm.java", "%bufferClass", emptyList(), 10),
            KirLoad("%name", KirConstant.Str("address")),
            call("%field", "java.lang.Class.getDeclaredField", "%cls", listOf("%name"), 10),
            call("%addr", "java.lang.reflect.Field.getLong", "%field", listOf("%bb"), 11),
            call(null, "dev.memsafe.passToNative", null, listOf("%addr"), 12),
        )
        val result = collect(
            fn(
                "dev.memsafe.bufUser",
                params = listOf(
                    KirParam("%bb", "bb", "java.nio.ByteBuffer", receiver = false),
                    KirParam("%bufferClass", "bufferClass", null, receiver = false),
                ),
                instructions = body,
            ),
        )
        val finding = result.findings.singleOrNull { it.ruleId == "KOSI-MS-BUF-001" }
        assertTrue(finding != null, "the raw address passed on is BUF-001, got: ${result.findings}")
    }
}
