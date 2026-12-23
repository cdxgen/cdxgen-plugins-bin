package io.cdxgen.kosi.crypto

import io.cdxgen.kosi.kir.CallKind
import io.cdxgen.kosi.kir.KirBlock
import io.cdxgen.kosi.kir.KirBody
import io.cdxgen.kosi.kir.KirCall
import io.cdxgen.kosi.kir.KirCallee
import io.cdxgen.kosi.kir.KirConstant
import io.cdxgen.kosi.kir.KirDynamicCall
import io.cdxgen.kosi.kir.KirFunction
import io.cdxgen.kosi.kir.KirIns
import io.cdxgen.kosi.kir.KirLoad
import io.cdxgen.kosi.kir.KirModule
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNull

/**
 * Every listed `getInstance` entry point reports an asset and an operation.
 * KeyGenerator and KeyPairGenerator were once listed with no dispatch branch,
 * so their calls vanished from the CBOM.
 */
class JcaServiceDispatchTest {

    private fun collect(vararg instructions: KirIns) = CryptoCollector.collect(
        CryptoCollector.Input(
            module = KirModule(
                listOf(
                    KirFunction(
                        canonicalName = "t.f",
                        jvmDescriptor = "()V",
                        purl = "",
                        file = "T.kt",
                        line = 1,
                        column = 1,
                        params = emptyList(),
                        returnType = null,
                        modifiers = emptySet(),
                        visibility = "public",
                        enclosingClass = null,
                        overrides = emptyList(),
                        overriddenBy = emptyList(),
                        annotations = emptyList(),
                        body = KirBody(listOf(KirBlock("b0", true, instructions.toList()))),
                    ),
                ),
            ),
            sourceTexts = emptyMap(),
            configValues = emptyMap(),
            configKeys = emptySet(),
        ),
    )

    private val name = KirLoad("t0", KirConstant.Str("\"SomeAlgorithm\""))

    @Test
    fun everyListedEntryPointReportsAnAssetAndAnOperation() {
        for (service in JcaService.entries) {
            val call = KirCall("t1", KirCallee(service.getInstance, null, CallKind.STATIC), null, listOf("t0"), line = 3)
            val result = collect(name, call)
            assertEquals(listOf("SomeAlgorithm"), result.assets.map { it.name }, service.name)
            assertEquals(listOf(service.op), result.assets.map { it.operation }, service.name)
            assertEquals(listOf(service.op to "SomeAlgorithm"), result.operations.map { it.kind to it.asset }, service.name)
            assertEquals(3, result.operations.single().position.line, service.name)
        }
    }

    @Test
    fun anEntryPointTheJdkDoesNotHaveIsReadFromTheImports() {
        for (service in JcaService.entries) {
            val call = KirDynamicCall(
                "t1", "getInstance", null, listOf("t0"),
                importedCallees = listOf(service.getInstance), importedStatic = true,
            )
            assertEquals(listOf(service.op), collect(name, call).operations.map { it.kind }, service.name)
        }
    }

    @Test
    fun aGetInstanceOfAnotherClassReportsNothing() {
        val call = KirCall("t1", KirCallee("t.Registry.getInstance", null, CallKind.STATIC), null, listOf("t0"))
        val result = collect(name, call)
        assertEquals(emptyList(), result.assets)
        assertEquals(emptyList(), result.operations)
    }

    @Test
    fun aGeneratorWithNoInitialiseCallHasNoSize() {
        val call = KirCall(
            "t1",
            KirCallee(JcaService.KEY_PAIR_GENERATOR.getInstance, null, CallKind.STATIC),
            null,
            listOf("t0"),
        )
        val result = collect(KirLoad("t0", KirConstant.Str("\"RSA\"")), call)
        assertNull(result.assets.single().keySizeBits)
        assertEquals(emptyList(), result.findings)
    }
}
