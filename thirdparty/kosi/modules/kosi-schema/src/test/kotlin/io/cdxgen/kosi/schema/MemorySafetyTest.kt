package io.cdxgen.kosi.schema

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNull
import kotlin.test.assertTrue

class MemorySafetyTest {

    private fun finding(flow: List<MemorySafetyFlowStep> = emptyList()) = MemorySafetyFinding(
        ruleId = "KOSI-MS-JNI-001",
        cwe = 130,
        kind = "native-call-length-mismatch",
        severity = "medium",
        confidence = "medium",
        message = "f passes a buffer to the native method copyInto with a length that is not its size",
        file = "src/main/kotlin/Native.kt",
        line = 42,
        column = 9,
        function = "dev.kosi.copy",
        purl = null,
        flow = flow,
        fingerprint = MemorySafetyRuleRegistry.fingerprint("KOSI-MS-JNI-001", "dev.kosi.copy", "src/main/kotlin/Native.kt", flow),
    )

    // ---- negative tests first ---------------------------------------------

    @Test
    fun unknownRuleYieldsNoFinding() {
        assertNull(
            MemorySafetyRuleRegistry.builtin.buildFinding(
                "KOSI-MS-NOPE-999", 130, "api", "fn", "f.kt", 1, 1, emptyList(), null,
            ),
        )
    }

    @Test
    fun cweOutsideTheRuleYieldsNoFinding() {
        // KOSI-MS-JNI-001 reports CWE-130 only; a 125 on it would publish a
        // rule/CWE pair the registry never declared.
        assertNull(
            MemorySafetyRuleRegistry.builtin.buildFinding(
                "KOSI-MS-JNI-001", 125, "api", "fn", "f.kt", 1, 1, emptyList(), null,
            ),
        )
    }

    @Test
    fun wrongToolRulesAreAbsent() {
        // The compiled-in registry is the KOSI filter of the shared file; a
        // RUSI id must not resolve here or a kosi finding could carry rusi
        // metadata.
        assertNull(MemorySafetyRuleRegistry.builtin.rule("RUSI-MS-TRUST-001"))
    }

    @Test
    fun fingerprintExcludesLineNumbers() {
        val flow = listOf(
            MemorySafetyFlowStep("src/main/kotlin/Native.kt", 40, 1, "untrusted-call", "getParameter"),
            MemorySafetyFlowStep("src/main/kotlin/Native.kt", 41, 1, "length", "copyInto"),
        )
        val moved = flow.map { it.copy(line = it.line + 10, column = it.column + 3) }
        assertEquals(
            MemorySafetyRuleRegistry.fingerprint("KOSI-MS-JNI-002", "fn", "file.kt", flow),
            MemorySafetyRuleRegistry.fingerprint("KOSI-MS-JNI-002", "fn", "file.kt", moved),
            "the fingerprint must survive an edit that only moves the site",
        )
    }

    @Test
    fun fingerprintSeparatesFindings() {
        val one = MemorySafetyRuleRegistry.fingerprint("KOSI-MS-JNI-002", "fn", "file.kt", emptyList())
        val other = MemorySafetyRuleRegistry.fingerprint(
            "KOSI-MS-JNI-002",
            "fn",
            "file.kt",
            listOf(MemorySafetyFlowStep("file.kt", 1, 1, "role", "note")),
        )
        assertTrue(one != other, "different flows must not share a fingerprint")
    }

    @Test
    fun jsonRoundTripsSortedAndComplete() {
        val f = finding(
            listOf(
                MemorySafetyFlowStep("src/main/kotlin/Native.kt", 41, 1, "untrusted-call", "getParameter"),
                MemorySafetyFlowStep("src/main/kotlin/Native.kt", 42, 9, "length", "copyInto"),
            ),
        )
        val w = JsonWriter()
        f.writeJson(w)
        val json = w.render()
        val read = JsonReader(json).read().asObject()
        assertEquals(130, read["cwe"]?.asLong()?.toInt())
        assertEquals("KOSI-MS-JNI-001", read.str("ruleId"))
        assertEquals(2, read.arr("flow")?.items?.size)
        // The member order is the writer's sorted order, which the digest
        // pins; assert the first key to catch a reordering early.
        assertTrue(json.startsWith("{\"column\":9,"), "sorted key order, got: $json")
    }

    @Test
    fun purlOmittedWhenEmpty() {
        val w = JsonWriter()
        finding().writeJson(w)
        assertTrue("\"purl\"" !in w.render(), "a workspace finding carries no purl")
    }

    @Test
    fun sarifDocumentCarriesTheContractShape() {
        val registry = MemorySafetyRuleRegistry.builtin
        val document = MemorySafetySarif.write(
            listOf(finding()),
            registry,
            "kosi",
            "test",
            "https://example.test",
            "file:///project/",
        )
        val root = JsonReader(document).read().asObject()
        assertEquals("2.1.0", root.str("version"))
        val run = root.arr("runs")?.items?.single()?.asObject()
        assertEquals("kosi", run?.obj("tool")?.obj("driver")?.str("name"))
        val result = run?.arr("results")?.items?.single()?.asObject()
        assertEquals("KOSI-MS-JNI-001", result?.str("ruleId"))
        assertEquals("warning", result?.str("level"), "a medium severity maps to warning")
        assertEquals(
            finding().fingerprint,
            result?.obj("partialFingerprints")?.str("memorySafetyFinding/v1"),
        )
        val rule = run?.obj("tool")?.obj("driver")?.arr("rules")?.items?.single()?.asObject()
        assertEquals("KOSI-MS-JNI-001", rule?.str("id"))
        assertEquals("https://cwe.mitre.org/data/definitions/130.html", rule?.str("helpUri"))
        assertEquals("note", MemorySafetySarif.level("low"))
        assertEquals("error", MemorySafetySarif.level("high"))
    }

    // ---- agreement with the shared contract --------------------------------

    /**
     * The registry held here is the KOSI filter of
     * `scripts/memsafe/rules.json`; this test reads the shared file from the
     * checkout and holds every entry equal, so a metadata edit that skips the
     * copy fails here. Skipped when the checkout layout is not the plugins
     * repository (a standalone module build).
     */
    @Test
    fun registryMatchesTheSharedCopy() {
        val shared = java.nio.file.Path.of("../../../../scripts/memsafe/rules.json")
        // A standalone module build (the checkout layout lost) has no shared
        // file to agree with; the sync holds where the file exists.
        if (!java.nio.file.Files.isRegularFile(shared)) return
        val sharedRules = MemorySafetyRuleRegistry.load(java.nio.file.Files.readString(shared))
            .rules.filter { it.tool == "kosi" }
        assertEquals(
            sharedRules,
            MemorySafetyRuleRegistry.builtin.rules,
            "the compiled-in kosi rules must equal the shared registry's kosi rules",
        )
    }

    /**
     * The fingerprint algorithm is tool-independent: the same basis the rusi
     * implementation pins (`scripts/memsafe/README.md`) must come out of this
     * implementation, or the three analyzers would not baseline together.
     */
    @Test
    fun fingerprintMatchesTheSharedAlgorithm() {
        val flow = listOf(
            MemorySafetyFlowStep("src/find.rs", 41, 12, "untrusted-call", "Borrow::borrow"),
            MemorySafetyFlowStep("src/find.rs", 42, 9, "index", "get_unchecked"),
        )
        assertEquals(
            "476f38d3ab67ca38",
            MemorySafetyRuleRegistry.fingerprint("RUSI-MS-TRUST-001", "find_byte", "src/find.rs", flow),
        )
    }
}
