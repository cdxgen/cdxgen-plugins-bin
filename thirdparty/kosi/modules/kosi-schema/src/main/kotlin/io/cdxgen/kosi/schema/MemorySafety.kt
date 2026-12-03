package io.cdxgen.kosi.schema

import java.io.Writer
import java.nio.charset.StandardCharsets
import java.security.MessageDigest

/**
 * The memory-safety finding model of the shared rusi/golem/kosi contract
 * (`scripts/memsafe/README.md` in cdxgen-plugins-bin). One finding carries a
 * rule id, one CWE, a kind, severity and confidence, a message that names the
 * API and the function, the site, an evidence flow, and a fingerprint that
 * survives unrelated edits. The rule registry is data, compiled in from the
 * `memsafe-rules.json` resource beside this module: a filtered copy of the
 * shared `scripts/memsafe/rules.json`, held in sync by a test.
 */
data class MemorySafetyFlowStep(
    val file: String,
    val line: Int,
    val column: Int,
    /**
     * What the step contributed: `breaks-invariant`, `untrusted-call`,
     * `guard-missing`, `length`, `offset`, `address`, `alloc`, `free`,
     * `escape`, `use-after-free` and friends. Lowercase words and hyphens.
     */
    val role: String,
    /** The API or fact the step names. Never source text, never a value. */
    val note: String,
) {
    fun writeJson(w: JsonWriter) {
        w.beginObject()
        w.num("column", column)
        w.str("file", file)
        w.num("line", line)
        w.str("note", note)
        w.str("role", role)
        w.endObject()
    }

    companion object {
        val COMPARATOR = compareBy<MemorySafetyFlowStep>({ it.file }, { it.line }, { it.column }, { it.role }, { it.note })
    }
}

data class MemorySafetyFinding(
    val ruleId: String,
    val cwe: Int,
    val kind: String,
    val severity: String,
    val confidence: String,
    /** Names the API and the function. Never an argument or environment value. */
    val message: String,
    /** Relative to the analysed root, forward slashes. */
    val file: String,
    val line: Int,
    val column: Int,
    /** The canonical name of the enclosing function, kosi's call-graph name. */
    val function: String,
    /** The component the finding is evidence about; null in the project's own code. */
    val purl: String?,
    val flow: List<MemorySafetyFlowStep>,
    val fingerprint: String,
) {
    fun writeJson(w: JsonWriter) {
        w.beginObject()
        w.num("column", column)
        w.str("confidence", confidence)
        w.num("cwe", cwe)
        w.str("file", file)
        w.str("fingerprint", fingerprint)
        w.beginArray("flow")
        for (step in flow.sortedWith(MemorySafetyFlowStep.COMPARATOR)) step.writeJson(w)
        w.endArray()
        w.str("function", function)
        w.str("kind", kind)
        w.num("line", line)
        w.str("message", message)
        purl?.let { w.str("purl", it) }
        w.str("ruleId", ruleId)
        w.str("severity", severity)
        w.endObject()
    }

    companion object {
        val COMPARATOR =
            compareBy<MemorySafetyFinding>({ it.file }, { it.line }, { it.column }, { it.ruleId }, { it.function })
    }
}

data class MemorySafetyRule(
    val id: String,
    val tool: String,
    val classId: String,
    val cwes: List<Int>,
    val kind: String,
    val severity: String,
    val confidence: String,
    val capabilities: List<String>,
    /**
     * The per-CWE confidence override the registry names
     * (`KOSI-MS-UNSAFE-002`: high for a double free or a use after free,
     * low for a leak). Empty when the rule carries one default.
     */
    val confidenceByCwe: Map<String, String>,
    /** The message template; `{api}` and `{function}` are filled per finding. */
    val message: String,
)

/**
 * The registry compiled into this binary: the filtered copy of the shared
 * `scripts/memsafe/rules.json`. The registry is the only place a rule id maps
 * to its metadata.
 */
data class MemorySafetyRuleRegistry(val rules: List<MemorySafetyRule>) {

    fun rule(id: String): MemorySafetyRule? = rules.firstOrNull { it.id == id }

    /** The confidence a finding on [cwe] carries by default: the per-CWE override when one is named, else the rule's own. */
    fun confidenceFor(rule: MemorySafetyRule, cwe: Int): String =
        rule.confidenceByCwe[cwe.toString()] ?: rule.confidence

    /**
     * Fills one finding's metadata from its rule: kind, severity, the message
     * template with `{api}` and `{function}` substituted, the per-CWE
     * confidence, and the fingerprint. The caller supplies the confidence to
     * override the default when its evidence names one; pass null to take the
     * registry's.
     */
    fun buildFinding(
        ruleId: String,
        cwe: Int,
        api: String,
        function: String,
        file: String,
        line: Int,
        column: Int,
        flow: List<MemorySafetyFlowStep>,
        purl: String?,
        confidenceOverride: String? = null,
        severityOverride: String? = null,
    ): MemorySafetyFinding? {
        val rule = rule(ruleId) ?: return null
        if (cwe !in rule.cwes) return null
        val confidence = confidenceOverride ?: confidenceFor(rule, cwe)
        val message = rule.message.replace("{api}", api).replace("{function}", function)
        return MemorySafetyFinding(
            ruleId = rule.id,
            cwe = cwe,
            kind = rule.kind,
            severity = severityOverride ?: rule.severity,
            confidence = confidence,
            message = message,
            file = file,
            line = line,
            column = column,
            function = function,
            purl = purl?.takeIf { it.isNotEmpty() },
            flow = flow,
            fingerprint = fingerprint(rule.id, function, file, flow),
        )
    }

    companion object {
        private const val RESOURCE = "memsafe-rules.json"

        /** The registry compiled into this binary, read once. */
        val builtin: MemorySafetyRuleRegistry by lazy { loadBuiltinResource() }

        /** Parses a registry document: the compiled-in copy, or a test's. */
        fun load(text: String): MemorySafetyRuleRegistry {
            val root = JsonReader(text).read().asObject()
            val rules = root.arr("rules")?.objects().orEmpty().map { entry ->
                MemorySafetyRule(
                    id = entry.str("id") ?: "",
                    tool = entry.str("tool") ?: "",
                    classId = entry.str("class") ?: "",
                    cwes = entry.arr("cwes")?.items?.map { it.asLong().toInt() } ?: emptyList(),
                    kind = entry.str("kind") ?: "",
                    severity = entry.str("severity") ?: "",
                    confidence = entry.str("confidence") ?: "",
                    capabilities = entry.strList("capabilities"),
                    confidenceByCwe = entry.obj("confidenceByCwe")?.members
                        ?.mapValues { (_, v) -> v.asString() }
                        ?: emptyMap(),
                    message = entry.str("message") ?: "",
                )
            }
            return MemorySafetyRuleRegistry(rules)
        }

        private fun loadBuiltinResource(): MemorySafetyRuleRegistry {
            val text = MemorySafetyRuleRegistry::class.java.getResourceAsStream("/$RESOURCE")
                ?.bufferedReader(Charsets.UTF_8)?.use { it.readText() }
                ?: error("the compiled-in rule registry $RESOURCE is missing from the build")
            return load(text)
        }

        /**
         * The finding fingerprint: 16 lowercase hex characters, the first 16
         * of the SHA-256 of the rule id, the canonical function, the relative
         * file and the sorted, deduplicated, lowercased notes of the flow.
         * No line numbers go in, so a finding survives unrelated edits and a
         * run can be baselined against another.
         */
        fun fingerprint(ruleId: String, function: String, file: String, flow: List<MemorySafetyFlowStep>): String {
            val apis = flow.map { it.note.lowercase() }.toSortedSet()
            val basis = ruleId + "\u0000" + function + "\u0000" + file + "\u0000" + apis.joinToString(",")
            val digest = MessageDigest.getInstance("SHA-256").digest(basis.toByteArray(StandardCharsets.UTF_8))
            return digest.take(8).joinToString("") { "%02x".format(it) }
        }
    }
}

/**
 * The SARIF 2.1.0 layout the shared `golden-sarif.json` pins, for the
 * memory-safety findings: one run, only the fired rules in `tool.driver.rules`
 * sorted by id, one result per finding with its flow as a code flow and its
 * fingerprint in `partialFingerprints`. Written through the deterministic
 * writer (sorted keys, minified), so the bytes are stable across runs.
 */
object MemorySafetySarif {

    /** The severity-to-level mapping the contract defines. */
    fun level(severity: String): String = when (severity) {
        "critical", "high" -> "error"
        "medium" -> "warning"
        else -> "note"
    }

    const val SARIF_VERSION = "2.1.0"
    const val SARIF_SCHEMA = "https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json"

    fun write(
        findings: List<MemorySafetyFinding>,
        registry: MemorySafetyRuleRegistry,
        toolName: String,
        toolVersion: String,
        toolInformationUri: String,
        sourceRootUri: String,
    ): String {
        val sink = java.io.StringWriter()
        write(sink, findings, registry, toolName, toolVersion, toolInformationUri, sourceRootUri)
        return sink.toString()
    }

    fun write(
        sink: Writer,
        findings: List<MemorySafetyFinding>,
        registry: MemorySafetyRuleRegistry,
        toolName: String,
        toolVersion: String,
        toolInformationUri: String,
        sourceRootUri: String,
    ) {
        val fired = firedRules(findings, registry)
        val w = JsonWriter(false, sink)
        w.beginObject()
        w.str("\$schema", SARIF_SCHEMA)
        w.beginArray("runs")
        w.beginObject()
        w.beginObject("originalUriBaseIds")
        w.beginObject("%SRCROOT%")
        w.str("uri", sourceRootUri)
        w.endObject()
        w.endObject()
        w.beginArray("results")
        for (finding in findings.sortedWith(MemorySafetyFinding.COMPARATOR)) {
            result(w, finding, fired.indexOfFirst { it.id == finding.ruleId }.coerceAtLeast(0))
        }
        w.endArray()
        w.beginObject("tool")
        w.beginObject("driver")
        w.str("informationUri", toolInformationUri)
        w.str("name", toolName)
        w.beginArray("rules")
        for (rule in fired) {
            w.beginObject()
            w.beginObject("defaultConfiguration")
            w.str("level", level(rule.severity))
            w.endObject()
            w.str("helpUri", "https://cwe.mitre.org/data/definitions/${rule.cwes.first()}.html")
            w.str("id", rule.id)
            w.str("name", rule.kind)
            w.beginObject("properties")
            w.str("confidence", rule.confidence)
            w.beginArray("tags")
            w.str("memory-safety")
            w.str("CWE-${rule.cwes.first()}")
            w.str(rule.kind)
            w.endArray()
            w.endObject()
            w.beginObject("shortDescription")
            w.str("text", "CWE-${rule.cwes.first()} ${rule.kind}")
            w.endObject()
            w.endObject()
        }
        w.endArray()
        w.str("version", toolVersion)
        w.endObject()
        w.endObject()
        w.endObject()
        w.endArray()
        w.str("version", SARIF_VERSION)
        w.endObject()
        w.finish()
    }

    /** One entry per fired rule, in id order, read from the registry. */
    fun firedRules(findings: List<MemorySafetyFinding>, registry: MemorySafetyRuleRegistry): List<MemorySafetyRule> =
        findings.map { it.ruleId }.toSortedSet().mapNotNull { registry.rule(it) }

    /** The CONTENTS of one result object; the caller opens and closes it. */
    fun result(w: JsonWriter, finding: MemorySafetyFinding, ruleIndex: Int) {
        w.beginObject()
        w.beginArray("codeFlows")
        w.beginObject()
        w.beginArray("threadFlows")
        w.beginObject()
        w.beginArray("locations")
        for (step in finding.flow.sortedWith(MemorySafetyFlowStep.COMPARATOR)) {
            w.beginObject()
            w.beginObject("location")
            w.beginObject("message")
            w.str("text", "${step.role}: ${step.note}")
            w.endObject()
            w.beginObject("physicalLocation")
            w.beginObject("artifactLocation")
            w.str("uri", step.file)
            w.str("uriBaseId", "%SRCROOT%")
            w.endObject()
            w.beginObject("region")
            w.num("startColumn", step.column)
            w.num("startLine", step.line)
            w.endObject()
            w.endObject()
            w.endObject()
            w.endObject()
        }
        w.endArray()
        w.endObject()
        w.endArray()
        w.endObject()
        w.endArray()
        w.str("level", level(finding.severity))
        w.beginArray("locations")
        w.beginObject()
        w.beginObject("physicalLocation")
        w.beginObject("artifactLocation")
        w.str("uri", finding.file)
        w.str("uriBaseId", "%SRCROOT%")
        w.endObject()
        w.beginObject("region")
        w.num("startColumn", finding.column)
        w.num("startLine", finding.line)
        w.endObject()
        w.endObject()
        w.endObject()
        w.endArray()
        w.beginObject("message")
        w.str("text", finding.message)
        w.endObject()
        w.beginObject("partialFingerprints")
        w.str("memorySafetyFinding/v1", finding.fingerprint)
        w.endObject()
        w.str("ruleId", finding.ruleId)
        w.num("ruleIndex", ruleIndex)
        w.endObject()
    }
}
