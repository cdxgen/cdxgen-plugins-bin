package io.cdxgen.kosi.export

import io.cdxgen.kosi.schema.DataFlowEvidence
import io.cdxgen.kosi.schema.FlowNode
import io.cdxgen.kosi.schema.JsonWriter
import io.cdxgen.kosi.schema.MemorySafetyFinding
import io.cdxgen.kosi.schema.MemorySafetyRule
import io.cdxgen.kosi.schema.MemorySafetyRuleRegistry
import io.cdxgen.kosi.schema.MemorySafetySarif

/**
 * SARIF 2.1.0 export of the data-flow slices (the item; the same shape
 * golem ships) AND of the native-boundary memory-safety findings (the shared
 * rusi/golem/kosi contract layout, scripts/memsafe/golden-sarif.json). One
 * RULE per rule id, one RESULT per slice or finding: the slice's sink is its
 * result location, the trace is the RELATED LOCATIONS list in walk order
 * (source first), the same walk is a `codeFlow` for consumers that render
 * paths; a finding carries its flow as a code flow and its fingerprint in
 * partialFingerprints. Hand-rolled through the schema's deterministic writer
 * like every other kosi output: sorted keys, minified by default. A slice
 * whose `elided` is set keeps its related locations — the export renders
 * what the report carries, and the report already says the trace was cut.
 */
object Sarif {

    const val VERSION = "2.1.0"
    const val SCHEMA = "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json"

    fun write(
        dataFlow: DataFlowEvidence?,
        toolName: String,
        toolVersion: String,
        apiEndpoints: List<io.cdxgen.kosi.schema.ApiEndpoint> = emptyList(),
        memorySafetyFindings: List<MemorySafetyFinding> = emptyList(),
        registry: MemorySafetyRuleRegistry = MemorySafetyRuleRegistry.builtin,
        sourceRootUri: String = "",
    ): String {
        val sink = java.io.StringWriter()
        write(sink, dataFlow, toolName, toolVersion, apiEndpoints, memorySafetyFindings, registry, sourceRootUri)
        return sink.toString()
    }

    /**
     * Streams the SARIF document into [sink]: one result is written as soon
     * as it is complete, so a report with a flow per call site never holds
     * the whole document again. The bytes are the ones [write] returns. A
     * run with findings but no data flow writes the findings alone, so the
     * export no longer refuses when dataflow is unavailable.
     */
    fun write(
        sink: java.io.Writer,
        dataFlow: DataFlowEvidence?,
        toolName: String,
        toolVersion: String,
        apiEndpoints: List<io.cdxgen.kosi.schema.ApiEndpoint> = emptyList(),
        memorySafetyFindings: List<MemorySafetyFinding> = emptyList(),
        registry: MemorySafetyRuleRegistry = MemorySafetyRuleRegistry.builtin,
        sourceRootUri: String = "",
    ) {
        val w = JsonWriter(false, sink)
        // JsonWriter sorts object keys: the bytes are deterministic across
        // runs, which the corpus' byte-identity gates read, even though
        // SARIF's own examples order keys conventionally.
        w.beginObject()
        w.str("\$schema", SCHEMA)
        w.beginArray("runs")
        w.beginObject()
        if (memorySafetyFindings.isNotEmpty()) {
            // The findings' locations are report-relative; %SRCROOT% carries
            // the analysed root so the URIs resolve in a SARIF viewer.
            w.beginObject("originalUriBaseIds")
            w.beginObject("%SRCROOT%")
            w.str("uri", sourceRootUri)
            w.endObject()
            w.endObject()
        }
        if (dataFlow != null) {
            w.beginObject("properties")
            w.str("dataflowMode", dataFlow.mode)
            w.endObject()
        }
        val byId = dataFlow?.nodes?.associateBy { it.id } ?: emptyMap()
        // A slice that entered through an endpoint carries the endpoint's
        // declaration into the export: without this, the
        // authentication requirement and media types were facts kosi
        // computed and threw away at the first export boundary — a result
        // about a route nobody protects is exactly the fact a SARIF
        // consumer wants first. Endpoint ids are stable; a slice links to
        // at most one endpoint in practice, and the first (lowest id) wins
        // deterministically if several do.
        val endpointBySliceId = apiEndpoints
            .sortedByDescending { it.id }
            .flatMap { ep -> ep.sliceIds.map { it to ep } }
            .toMap() // later pairs win, so descending order leaves the LOWEST id
        val slices = dataFlow?.slices ?: emptyList()
        val findingRules = MemorySafetySarif.firedRules(memorySafetyFindings, registry)
        // One list over both rule kinds, id-sorted, each entry rendered in
        // its own shape: a slice rule describes a taint model, a finding
        // rule carries the shared contract's metadata. Built before results
        // are emitted so every finding's ruleIndex names its slot in the
        // merged driver.rules array rather than the unmerged finding slice.
        val mergedRules = buildList<Pair<String, Any>> {
            for (rule in sliceRules(dataFlow)) add(rule.id to rule)
            for (rule in findingRules) add(rule.id to rule)
        }.sortedBy { it.first }
        val findingRuleIndex = mergedRules.withIndex().associate { (index, entry) -> entry.first to index }
        w.beginArray("results")
        for (slice in slices) {
            w.beginObject()
            w.beginArray("codeFlows")
            w.beginObject()
            w.beginArray("threadFlows")
            w.beginObject()
            w.beginArray("locations")
            for (nodeId in slice.nodeIds) {
                byId[nodeId]?.let {
                    w.beginObject()
                    // A threadFlowLocation WRAPS a location: the walk's node
                    // sits one level down, the same shape the memory-safety
                    // findings' code flows carry.
                    w.beginObject("location")
                    location(w, it)
                    w.endObject()
                    w.endObject()
                }
            }
            w.endArray()
            w.endObject()
            w.endArray()
            w.endObject()
            w.endArray()
            w.str("level", level(slice.severity))
            w.beginArray("locations")
            byId[slice.sinkId]?.let {
                w.beginObject()
                location(w, it)
                w.endObject()
            }
            w.endArray()
            w.beginObject("message")
            w.str(
                "text",
                "${slice.ruleName}: ${slice.sourceCategory} flows to ${slice.sinkCategory}" +
                    " (${slice.sourceName} -> ${slice.sinkName})",
            )
            w.endObject()
            w.beginObject("properties")
            w.str("confidence", slice.confidence)
            w.bool("crossesDependency", slice.crossesDependency)
            w.bool("crossesModule", slice.crossesModule)
            endpointBySliceId[slice.id]?.let { ep ->
                w.beginObject("endpoint")
                w.beginArray("authentication")
                for (a in ep.authentication) w.str(a)
                w.endArray()
                w.beginArray("consumes")
                for (c in ep.consumes) w.str(c)
                w.endArray()
                w.str("framework", ep.framework)
                w.str("path", ep.pathTemplate)
                w.beginArray("produces")
                for (p in ep.produces) w.str(p)
                w.endArray()
                w.endObject()
            }
            w.str("flowKey", slice.flowKey)
            w.str("kosiSliceId", slice.id)
            w.beginArray("origins")
            for (o in slice.origins.sorted()) w.str(o)
            w.endArray()
            w.str("riskScore", slice.riskScore)
            w.beginArray("taintKinds")
            for (t in slice.taintKinds) w.str(t)
            w.endArray()
            w.endObject()
            w.beginArray("relatedLocations")
            for (nodeId in slice.nodeIds) {
                byId[nodeId]?.let {
                    w.beginObject()
                    location(w, it)
                    w.endObject()
                }
            }
            w.endArray()
            w.str("ruleId", slice.ruleId)
            w.endObject()
        }
        for (finding in memorySafetyFindings.sortedWith(MemorySafetyFinding.COMPARATOR)) {
            MemorySafetySarif.result(w, finding, findingRuleIndex[finding.ruleId] ?: 0)
        }
        w.endArray()
        w.beginObject("tool")
        w.beginObject("driver")
        w.str("informationUri", "https://github.com/cdxgen/cdxgen-plugins-bin/tree/main/thirdparty/kosi")
        w.str("name", toolName)
        w.beginArray("rules")
        for ((_, rule) in mergedRules) {
            w.beginObject()
            when (rule) {
                is SliceRule -> {
                    w.beginObject("fullDescription")
                    w.str("text", rule.description)
                    w.endObject()
                    w.str("id", rule.id)
                    w.beginObject("properties")
                    w.str("category", rule.category)
                    w.str("name", rule.name)
                    w.endObject()
                }

                is MemorySafetyRule -> {
                    w.beginObject("defaultConfiguration")
                    w.str("level", MemorySafetySarif.level(rule.severity))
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
                }
            }
            w.endObject()
        }
        w.endArray()
        w.str("semanticVersion", toolVersion)
        w.endObject()
        w.endObject()
        w.endObject()
        w.endArray()
        w.str("version", VERSION)
        w.endObject()
        w.finish()
    }

    private data class SliceRule(
        val id: String,
        val name: String,
        val description: String,
        val category: String,
    )

    /** One rule per slice rule id, first description wins; deterministic order. */
    private fun sliceRules(dataFlow: DataFlowEvidence?): List<SliceRule> =
        dataFlow?.slices
            ?.groupBy { it.ruleId }
            ?.map { (id, slices) ->
                val first = slices.first()
                SliceRule(id, first.ruleName, first.description, first.sinkCategory)
            }
            .orEmpty()

    /** SARIF level from the slice severity string; unknown maps to note. */
    private fun level(severity: String): String = when (severity) {
        "critical", "high", "error" -> "error"
        "medium", "warning" -> "warning"
        else -> "note"
    }

    /** The CONTENTS of one location object; the caller opens/closes it. */
    private fun location(w: JsonWriter, node: FlowNode) {
        w.beginObject("message")
        w.str("text", node.name)
        w.endObject()
        w.beginObject("physicalLocation")
        w.beginObject("artifactLocation")
        w.str("uri", node.filePath)
        w.endObject()
        node.position?.let { p ->
            w.beginObject("region")
            w.num("startColumn", p.column)
            w.num("startLine", p.line)
            w.endObject()
        }
        w.endObject()
    }
}
