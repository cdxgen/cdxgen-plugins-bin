package io.cdxgen.kosi.bench

import io.cdxgen.kosi.corpus.Annotation
import io.cdxgen.kosi.corpus.AnnotationParser
import io.cdxgen.kosi.corpus.CorpusEntry
import io.cdxgen.kosi.corpus.CorpusManifest
import io.cdxgen.kosi.corpus.Evaluator
import io.cdxgen.kosi.corpus.NegativeControlGate
import io.cdxgen.kosi.front.Analyzer
import io.cdxgen.kosi.schema.AnalyzeOptions
import io.cdxgen.kosi.schema.JsonReader
import io.cdxgen.kosi.schema.JsonWriter
import java.nio.file.Files
import java.nio.file.Path

/**
 * Runs the corpus matrix and computes the metrics (06-CORPUS.md §4).
 * Structural recall, per-mode, per fixture; flow recall/precision become
 * measurable once slices exist and are reported as
 * not-yet-evaluatable until then, never as zeros that look like results.
 */
object BenchRunner {

    data class FixtureResult(
        val slug: String,
        val tier: String,
        val slot: String,
        val annotations: Int,
        val positives: Int,
        val negatives: Int,
        val pass: Int,
        val fail: Int,
        val xfail: Int,
        val xpass: Int,
        val positivesPassed: Int,
        val positivesRecallDenominator: Int,
        val recall: Double,
        val connectivity: Double,
        /**
         * Number of slices connectivity was computed over. Zero means the
         * 1.0 above is vacuous, which is why the count travels with it (an
         * unbroken-down metric is not a result).
         */
        val sliceCount: Int,
        val integrityViolations: Int,
        val wallMillis: Long,
        val parseErrors: Int,
        /**
         * stats.resolvedCallRatio of this slot's report, surfaced so the
         * gate reads per-repo ratios directly from the bench result (the
         * gate is per repo, never an average). Null only for legacy
         * baselines written previously.
         */
        val resolvedCallRatio: Double? = null,
        /**
         * The counts [resolvedCallRatio] was computed from, carried across
         * the bench boundary rather than left behind in the report. The gate
         * reads its ratios from here, so dropping the denominator here makes
         * the GATE unable to tell 0 of 0 calls (a fixture with no call sites)
         * from 0 of 400 (a resolved tier that resolved nothing). Null only
         * for baselines written previously.
         */
        val callsTotal: Int? = null,
        val callsResolved: Int? = null,
        /**
         * The lowering's failures by construct and the function count they
         * were computed over (03-SCHEMA.md `stats.loweringFailures` /
         * `stats.functionsLowered`), surfaced so the lowering gate reads
         * them from the bench result instead of being measured by hand once
         * and never again. Empty map + null count is a earlier baseline.
         */
        val loweringFailures: Map<String, Int> = emptyMap(),
        val functionsLowered: Int? = null,
        /**
         * Call-graph facts, read from the slot's report. Null only for
         * slots that publish no graph (the syntax tiers) or baselines
         * written previously, — never defaulted to zero, which would read as
         * an empty graph that was actually measured.
         */
        val graphNodes: Int? = null,
        val graphEdges: Int? = null,
        val graphLocalNodes: Int? = null,
        val graphStdlibNodes: Int? = null,
        val graphDependencyNodes: Int? = null,
        val graphSyntheticNodes: Int? = null,
        val graphLocalEdges: Int? = null,
        val graphStdlibEdges: Int? = null,
        val graphDependencyEdges: Int? = null,
        val graphSyntheticEdges: Int? = null,
        val reachedNodes: Int? = null,
        val connectedNodes: Int? = null,
        /**
         * The edge-traversed subset of the above: nodes at distance > 0 and
         * how many of them a walk over the emitted edges confirms. Roots are
         * excluded on purpose — being a root is not evidence about edges.
         */
        val reachedViaEdge: Int? = null,
        val connectedViaEdge: Int? = null,
        val collapsedEdges: Int? = null,
        val publicCallables: Int? = null,
        val reachedPublicCallables: Int? = null,
        val graphAlgorithm: String? = null,
        /**
         * taint facts. `flowPositives`/`flowPositivesMatched` are the
         * non-known-fail flow EXPECTATIONS evaluated in this slot and how
         * many were satisfied — taint recall's numerator and denominator.
         * `flowTruePositives` counts reported slices an expectation actually
         * asked for; against [sliceCount] it is precision per flow.
         * `fixpointCapHits`/`functionsAnalysed` are the worklist cap count
         * and the function count it was measured over. `crossDependencySlices`
         * is the report's count of slices claiming to cross a dependency,
         * which the intraprocedural engine cannot produce. Null only for
         * baselines written previously.
         */
        val flowPositives: Int = 0,
        val flowPositivesMatched: Int = 0,
        val flowTruePositives: Int = 0,
        val crossDependencySlices: Int? = null,
        val fixpointCapHits: Int? = null,
        val functionsAnalysed: Int? = null,
        /**
         * Summary facts, read from the slot's report. Null/empty only for
         * slots that ran no dataflow or baselines written previously, — never
         * defaulted to a measured-looking zero.
         */
        val summariesComputed: Int? = null,
        val summariesByOrigin: Map<String, Int> = emptyMap(),
        val defaultOriginSlices: Int? = null,
        val summaryCrossingSlices: Int? = null,
        val crossModuleSlices: Int? = null,
        /** SCC counters: the summary cap and the population it was measured over. */
        val sccsProcessed: Int? = null,
        val sccIterationCapHits: Int? = null,
        /** Slices crossing a suspend boundary. */
        val suspendCrossingSlices: Int? = null,
        /**
         * Endpoint facts: the endpoint count and how many handler symbols
         * resolve to a call-graph node (the resolved-handler gate's two
         * counts), endpoint-rooted slices, and the per-framework endpoint
         * expectations [matched, total]. Null/empty only for baselines
         * written previously.
         */
        val endpointCount: Int? = null,
        val endpointsResolvedHandler: Int? = null,
        val endpointRootedSlices: Int? = null,
        val endpointRecallByFramework: Map<String, List<Int>> = emptyMap(),
        /** Config-resolution counts (the gate's denominator and numerator). */
        val configValuesTotal: Int? = null,
        val configValuesResolved: Int? = null,
        /** Crypto facts. `cryptoMappingHits` name the mapping rows this fixture exercised. */
        val cryptoAssets: Int? = null,
        val cryptoMappingHits: List<String> = emptyList(),
        val cryptoFlowSlices: Int? = null,
        /** Per-form Cipher mode/padding extraction: form -> [extracted, total]. */
        val cryptoModePaddingByForm: Map<String, List<Int>> = emptyMap(),
        /**
         * `--deps` facts: summaries the workspace applied from the
         * bytecode tier, and the slices whose trace enters a jar with a
         * `bytecode` boundary origin — the cross-dependency gate's two
         * counts. Null for slots that never asked for the tier.
         */
        val bytecodeSummaries: Int? = null,
        val crossDependencyBytecodeSlices: Int? = null,
        /** Body-less records excluded from the tier (never summarised). */
        val bodylessRecords: Int? = null,
        /** Classes lowered from the jars (the tier's denominator). */
        val dependencyClasses: Int? = null,
        /**
         * Dependency methods lowered WITH bodies (what summaries were
         * computed over) and classes selected but CUT by the budget — the
         * two numbers that tell a zero apart from an absent tier (the
         * 571-classes-zero-functions shape) from a cap truncation.
         */
        val dependencyFunctions: Int? = null,
        val depsCutClasses: Int? = null,
        /**
         * This slot's peak RSS window (max of the samples around the
         * run). Process-cumulative peak stays on [BenchResult]; the per-repo
         * criterion needs a per-row number. Null for rows that predate the
         * field.
         */
        val peakRssBytes: Long? = null,
        val digest: Digests.FixtureDigest,
        /**
         * The entry's declared `min_findings` floor, carried across
         * the bench boundary so the promotion gate reads it from the row it
         * measures — the same pattern as `tier`. Null on entries that
         * declare none.
         */
        val minFindings: Int? = null,
    /**
     * The entry's declared `max_high_findings` ceiling, carried across the
     * bench boundary beside [minFindings] so a consumer of the JSON can tell
     * a row GATED for memory-safety findings (the jdk-foreign arm, ceiling
     * 0) from a row that publishes findings without an assertion. The name
     * is historical: the ceiling counts findings at or above
     * [gatedConfidence], which is `high` unless the entry widens it. Null on
     * entries that declare none.
     */
    val maxHighFindings: Int? = null,
    /**
     * The lowest confidence [maxHighFindings] counted for this row (the
     * entry's `min_gated_confidence`, `high` by default). It travels next to
     * the ceiling because a ceiling of 0 means different things at `high`
     * and at `medium`, and a consumer reading the JSON cannot tell which
     * from the number alone. Null exactly when [maxHighFindings] is null.
     */
    val gatedConfidence: String? = null,
    /**
     * How many findings the entry's `known_findings` subtracted before the
     * ceiling applied (the deliberate misuse in an arm's upstream negative
     * tests). It travels next to the ceiling because a ceiling of 0 over four
     * known findings is a different claim from a ceiling of 0 over none. Null
     * exactly when [maxHighFindings] is null.
     */
    val knownFindingsMatched: Int? = null,
        /**
         * True when the entry DECLARES a `classpath_file` that is not on
         * disk: a warm-classpath step that never ran (the shape). The
         * vuln tier's finding floors are measured against a warmed
         * classpath; measuring them against an empty one quietly reports
         * zero findings with a green build — the exact failure mode
         * shipped. Null on rows written previously.
         */
        val classpathFileMissing: Boolean? = null,
        val failures: List<String> = emptyList(),
    ) {
        fun toJson(w: JsonWriter, key: String? = null) {
            // Members arrive in the sorted order the writer contract promises,
            // which is also the order the bytes had when objects sorted them
            // at render time.
            w.beginObject(key)
            w.num("annotations", annotations)
            bodylessRecords?.let { w.num("bodylessRecords", it) }
            bytecodeSummaries?.let { w.num("bytecodeSummaries", it) }
            callsResolved?.let { w.num("callsResolved", it) }
            callsTotal?.let { w.num("callsTotal", it) }
            classpathFileMissing?.let { w.bool("classpathFileMissing", it) }
            collapsedEdges?.let { w.num("collapsedEdges", it) }
            configValuesResolved?.let { w.num("configValuesResolved", it) }
            configValuesTotal?.let { w.num("configValuesTotal", it) }
            connectedNodes?.let { w.num("connectedNodes", it) }
            connectedViaEdge?.let { w.num("connectedViaEdge", it) }
            w.dbl("connectivity", connectivity)
            crossDependencyBytecodeSlices?.let { w.num("crossDependencyBytecodeSlices", it) }
            crossDependencySlices?.let { w.num("crossDependencySlices", it) }
            crossModuleSlices?.let { w.num("crossModuleSlices", it) }
            cryptoAssets?.let { w.num("cryptoAssets", it) }
            cryptoFlowSlices?.let { w.num("cryptoFlowSlices", it) }
            w.beginArray("cryptoMappingHits")
            for (hit in cryptoMappingHits.sorted()) w.str(hit)
            w.endArray()
            w.beginObject("cryptoModePaddingByForm")
            for (form in cryptoModePaddingByForm.keys.sorted()) {
                val pair = cryptoModePaddingByForm[form] ?: continue
                w.beginArray(form)
                w.num((pair.getOrNull(0) ?: 0).toLong())
                w.num((pair.getOrNull(1) ?: 0).toLong())
                w.endArray()
            }
            w.endObject()
            defaultOriginSlices?.let { w.num("defaultOriginSlices", it) }
            dependencyClasses?.let { w.num("dependencyClasses", it) }
            dependencyFunctions?.let { w.num("dependencyFunctions", it) }
            depsCutClasses?.let { w.num("depsCutClasses", it) }
            w.str("digest", digest.combined)
            endpointCount?.let { w.num("endpointCount", it) }
            w.beginObject("endpointRecallByFramework")
            for (framework in endpointRecallByFramework.keys.sorted()) {
                val pair = endpointRecallByFramework[framework] ?: continue
                w.beginArray(framework)
                w.num((pair.getOrNull(0) ?: 0).toLong())
                w.num((pair.getOrNull(1) ?: 0).toLong())
                w.endArray()
            }
            w.endObject()
            endpointRootedSlices?.let { w.num("endpointRootedSlices", it) }
            endpointsResolvedHandler?.let { w.num("endpointsResolvedHandler", it) }
            w.num("fail", fail)
            fixpointCapHits?.let { w.num("fixpointCapHits", it) }
            w.num("flowPositives", flowPositives)
            w.num("flowPositivesMatched", flowPositivesMatched)
            w.num("flowTruePositives", flowTruePositives)
            functionsAnalysed?.let { w.num("functionsAnalysed", it) }
            functionsLowered?.let { w.num("functionsLowered", it) }
            gatedConfidence?.let { w.str("gatedConfidence", it) }
            graphAlgorithm?.let { w.str("graphAlgorithm", it) }
            graphDependencyEdges?.let { w.num("graphDependencyEdges", it) }
            graphDependencyNodes?.let { w.num("graphDependencyNodes", it) }
            graphEdges?.let { w.num("graphEdges", it) }
            graphLocalEdges?.let { w.num("graphLocalEdges", it) }
            graphLocalNodes?.let { w.num("graphLocalNodes", it) }
            graphNodes?.let { w.num("graphNodes", it) }
            graphStdlibEdges?.let { w.num("graphStdlibEdges", it) }
            graphStdlibNodes?.let { w.num("graphStdlibNodes", it) }
            graphSyntheticEdges?.let { w.num("graphSyntheticEdges", it) }
            graphSyntheticNodes?.let { w.num("graphSyntheticNodes", it) }
            w.num("integrityViolations", integrityViolations)
            knownFindingsMatched?.let { w.num("knownFindingsMatched", it) }
            w.beginObject("loweringFailures")
            for (construct in loweringFailures.keys.sorted()) {
                w.num(construct, (loweringFailures[construct] ?: 0).toLong())
            }
            w.endObject()
            maxHighFindings?.let { w.num("maxHighFindings", it) }
            minFindings?.let { w.num("minFindings", it) }
            w.num("negatives", negatives)
            w.num("parseErrors", parseErrors)
            w.num("pass", pass)
            peakRssBytes?.let { w.num("peakRssBytes", it) }
            w.num("positives", positives)
            w.num("positivesPassed", positivesPassed)
            w.num("positivesRecallDenominator", positivesRecallDenominator)
            publicCallables?.let { w.num("publicCallables", it) }
            reachedNodes?.let { w.num("reachedNodes", it) }
            reachedPublicCallables?.let { w.num("reachedPublicCallables", it) }
            reachedViaEdge?.let { w.num("reachedViaEdge", it) }
            w.dbl("recall", recall)
            resolvedCallRatio?.let { w.dbl("resolvedCallRatio", it) }
            sccIterationCapHits?.let { w.num("sccIterationCapHits", it) }
            sccsProcessed?.let { w.num("sccsProcessed", it) }
            w.num("sliceCount", sliceCount)
            w.str("slot", slot)
            w.str("slug", slug)
            w.beginObject("summariesByOrigin")
            for (origin in summariesByOrigin.keys.sorted()) {
                w.num(origin, (summariesByOrigin[origin] ?: 0).toLong())
            }
            w.endObject()
            summariesComputed?.let { w.num("summariesComputed", it) }
            summaryCrossingSlices?.let { w.num("summaryCrossingSlices", it) }
            suspendCrossingSlices?.let { w.num("suspendCrossingSlices", it) }
            w.str("tier", tier)
            w.num("wallMillis", wallMillis)
            w.num("xfail", xfail)
            w.num("xpass", xpass)
            w.endObject()
        }

        fun failuresJson(w: JsonWriter, key: String? = null) {
            w.beginArray(key)
            for (f in failures) w.str(f)
            w.endArray()
        }
    }

    data class BenchResult(
        val results: List<FixtureResult>,
        val toolCommit: String,
        val medianWallMillis: Long,
        val worstWallMillis: Long,
        val peakRssBytes: Long,
    ) {
        fun toJson(): String {
            val sink = java.io.StringWriter()
            toJson(sink)
            return sink.toString()
        }

        /**
         * Streams the bench report into [sink]; the bytes are the ones
         * [toJson] returns. The members arrive in the sorted order the
         * writer contract promises, which is also the order the bytes had
         * before, since objects are emitted key-sorted either way.
         */
        fun toJson(sink: java.io.Writer) {
            val w = JsonWriter(sink = sink)
            w.beginObject()
            w.beginObject("failures")
            for (r in results.filter { it.failures.isNotEmpty() }) {
                r.failuresJson(w, r.slug + "/" + r.slot)
            }
            w.endObject()
            w.num("medianWallMillis", medianWallMillis)
            w.num("peakRssBytes", peakRssBytes)
            w.beginArray("results")
            for (r in results) r.toJson(w)
            w.endArray()
            w.str("toolCommit", toolCommit)
            totals().toJson(w, "totals")
            w.num("worstWallMillis", worstWallMillis)
            w.endObject()
            w.finish()
        }

        fun totals(): FixtureResult {
            val pass = results.sumOf { it.pass }
            val fail = results.sumOf { it.fail }
            val xfail = results.sumOf { it.xfail }
            val xpass = results.sumOf { it.xpass }
            val positives = results.sumOf { it.positives }
            val positivesPassed = results.sumOf { it.positivesPassed }
            val recallDenominator = results.sumOf { it.positivesRecallDenominator }
            val negatives = results.sumOf { it.negatives }
            val annotations = results.sumOf { it.annotations }
            val parseErrors = results.sumOf { it.parseErrors }
            val integrity = results.sumOf { it.integrityViolations }
            val crossDependency = results.mapNotNull { it.crossDependencySlices }
            val capHits = results.mapNotNull { it.fixpointCapHits }
            val analysed = results.mapNotNull { it.functionsAnalysed }
            val summaries = results.mapNotNull { it.summariesComputed }
            val defaultOrigin = results.mapNotNull { it.defaultOriginSlices }
            val summaryCrossing = results.mapNotNull { it.summaryCrossingSlices }
            val crossModule = results.mapNotNull { it.crossModuleSlices }
            val sccs = results.mapNotNull { it.sccsProcessed }
            val sccHits = results.mapNotNull { it.sccIterationCapHits }
            val suspendCrossings = results.mapNotNull { it.suspendCrossingSlices }
            val byOrigin = results
                .flatMap { r -> r.summariesByOrigin.entries.map { e -> e.key to e.value } }
                .groupBy({ it.first }, { it.second })
                .mapValues { (_, vs) -> vs.sum() }
            val recall = if (recallDenominator == 0) 1.0 else positivesPassed.toDouble() / recallDenominator
            val connectivity = if (results.isEmpty()) {
                1.0
            } else {
                results.minOf { it.connectivity }
            }
            return FixtureResult(
                slug = "TOTAL",
                tier = "all",
                slot = "all",
                annotations = annotations,
                positives = positives,
                negatives = negatives,
                pass = pass,
                fail = fail,
                xfail = xfail,
                xpass = xpass,
                positivesPassed = positivesPassed,
                positivesRecallDenominator = recallDenominator,
                recall = recall,
                connectivity = connectivity,
                sliceCount = results.sumOf { it.sliceCount },
                integrityViolations = integrity,
                wallMillis = results.sumOf { it.wallMillis },
                parseErrors = parseErrors,
                flowPositives = results.sumOf { it.flowPositives },
                flowPositivesMatched = results.sumOf { it.flowPositivesMatched },
                flowTruePositives = results.sumOf { it.flowTruePositives },
                // An absent measurement (earlier baseline) must stay absent,
                // never read as a measured zero.
                crossDependencySlices = if (crossDependency.isEmpty()) null else crossDependency.sum(),
                fixpointCapHits = if (capHits.isEmpty()) null else capHits.sum(),
                functionsAnalysed = if (analysed.isEmpty()) null else analysed.sum(),
                summariesComputed = if (summaries.isEmpty()) null else summaries.sum(),
                summariesByOrigin = byOrigin,
                defaultOriginSlices = if (defaultOrigin.isEmpty()) null else defaultOrigin.sum(),
                summaryCrossingSlices = if (summaryCrossing.isEmpty()) null else summaryCrossing.sum(),
                crossModuleSlices = if (crossModule.isEmpty()) null else crossModule.sum(),
                sccsProcessed = if (sccs.isEmpty()) null else sccs.sum(),
                sccIterationCapHits = if (sccHits.isEmpty()) null else sccHits.sum(),
                suspendCrossingSlices = if (suspendCrossings.isEmpty()) null else suspendCrossings.sum(),
                // One digest over every fixture digest, so the totals row
                // changes whenever any fixture's report changes. An empty
                // section map here would publish the digest of the empty
                // string, which never changes and means nothing.
                digest = Digests.FixtureDigest(
                    slug = "TOTAL",
                    slot = "all",
                    sections = results.associate { "${it.slug}/${it.slot}" to it.digest.combined },
                ),
            )
        }

        companion object {
            fun fromJson(text: String): BenchResult {
                val root = JsonReader.parse(text).asObject()
                val results = root.arr("results")?.objects()?.map { r ->
                    FixtureResult(
                        slug = r.str("slug") ?: "",
                        tier = r.str("tier") ?: "",
                        slot = r.str("slot") ?: "",
                        annotations = (r.long("annotations") ?: 0).toInt(),
                        positives = (r.long("positives") ?: 0).toInt(),
                        negatives = (r.long("negatives") ?: 0).toInt(),
                        pass = (r.long("pass") ?: 0).toInt(),
                        fail = (r.long("fail") ?: 0).toInt(),
                        xfail = (r.long("xfail") ?: 0).toInt(),
                        xpass = (r.long("xpass") ?: 0).toInt(),
                        positivesPassed = (r.long("positivesPassed") ?: 0).toInt(),
                        positivesRecallDenominator = (r.long("positivesRecallDenominator") ?: 0).toInt(),
                        recall = r.dbl("recall") ?: 0.0,
                        connectivity = r.dbl("connectivity") ?: 0.0,
                        sliceCount = (r.long("sliceCount") ?: 0).toInt(),
                        integrityViolations = (r.long("integrityViolations") ?: 0).toInt(),
                        wallMillis = r.long("wallMillis") ?: 0,
                        parseErrors = (r.long("parseErrors") ?: 0).toInt(),
                        // Every field the gates read must be read back here.
                        // resolvedCallRatio was written but never parsed, so
                        // every baseline loaded from disk carried null and the
                        // per-repo ratio gate's regression and target arms
                        // could not fire at all (see FixtureResultJsonTest,
                        // which round-trips through this parser).
                        resolvedCallRatio = r.dbl("resolvedCallRatio"),
                        callsTotal = r.long("callsTotal")?.toInt(),
                        callsResolved = r.long("callsResolved")?.toInt(),
                        loweringFailures = r.obj("loweringFailures")?.members.orEmpty()
                            .mapValues { (_, v) -> v.asLong().toInt() },
                        functionsLowered = r.long("functionsLowered")?.toInt(),
                        graphNodes = r.long("graphNodes")?.toInt(),
                        graphEdges = r.long("graphEdges")?.toInt(),
                        graphLocalNodes = r.long("graphLocalNodes")?.toInt(),
                        graphStdlibNodes = r.long("graphStdlibNodes")?.toInt(),
                        graphDependencyNodes = r.long("graphDependencyNodes")?.toInt(),
                        graphSyntheticNodes = r.long("graphSyntheticNodes")?.toInt(),
                        graphLocalEdges = r.long("graphLocalEdges")?.toInt(),
                        graphStdlibEdges = r.long("graphStdlibEdges")?.toInt(),
                        graphDependencyEdges = r.long("graphDependencyEdges")?.toInt(),
                        graphSyntheticEdges = r.long("graphSyntheticEdges")?.toInt(),
                        reachedNodes = r.long("reachedNodes")?.toInt(),
                        connectedNodes = r.long("connectedNodes")?.toInt(),
                        reachedViaEdge = r.long("reachedViaEdge")?.toInt(),
                        connectedViaEdge = r.long("connectedViaEdge")?.toInt(),
                        collapsedEdges = r.long("collapsedEdges")?.toInt(),
                        publicCallables = r.long("publicCallables")?.toInt(),
                        reachedPublicCallables = r.long("reachedPublicCallables")?.toInt(),
                        graphAlgorithm = r.str("graphAlgorithm"),
                        flowPositives = (r.long("flowPositives") ?: 0).toInt(),
                        flowPositivesMatched = (r.long("flowPositivesMatched") ?: 0).toInt(),
                        flowTruePositives = (r.long("flowTruePositives") ?: 0).toInt(),
                        crossDependencySlices = r.long("crossDependencySlices")?.toInt(),
                        fixpointCapHits = r.long("fixpointCapHits")?.toInt(),
                        functionsAnalysed = r.long("functionsAnalysed")?.toInt(),
                        summariesComputed = r.long("summariesComputed")?.toInt(),
                        summariesByOrigin = r.obj("summariesByOrigin")?.members.orEmpty()
                            .mapValues { (_, v) -> v.asLong().toInt() },
                        defaultOriginSlices = r.long("defaultOriginSlices")?.toInt(),
                        summaryCrossingSlices = r.long("summaryCrossingSlices")?.toInt(),
                        crossModuleSlices = r.long("crossModuleSlices")?.toInt(),
                        sccsProcessed = r.long("sccsProcessed")?.toInt(),
                        sccIterationCapHits = r.long("sccIterationCapHits")?.toInt(),
                        suspendCrossingSlices = r.long("suspendCrossingSlices")?.toInt(),
                        endpointCount = r.long("endpointCount")?.toInt(),
                        endpointsResolvedHandler = r.long("endpointsResolvedHandler")?.toInt(),
                        endpointRootedSlices = r.long("endpointRootedSlices")?.toInt(),
                        endpointRecallByFramework = r.obj("endpointRecallByFramework")?.members.orEmpty()
                            .mapValues { (_, v) ->
                                (v as? io.cdxgen.kosi.schema.JsonArr)?.items?.map { it.asLong().toInt() } ?: emptyList()
                            },
                        configValuesTotal = r.long("configValuesTotal")?.toInt(),
                        configValuesResolved = r.long("configValuesResolved")?.toInt(),
                        cryptoAssets = r.long("cryptoAssets")?.toInt(),
                        cryptoMappingHits = r.arr("cryptoMappingHits")?.strings() ?: emptyList(),
                        cryptoFlowSlices = r.long("cryptoFlowSlices")?.toInt(),
                        cryptoModePaddingByForm = r.obj("cryptoModePaddingByForm")?.members.orEmpty()
                            .mapValues { (_, v) ->
                                (v as? io.cdxgen.kosi.schema.JsonArr)?.items?.map { it.asLong().toInt() } ?: emptyList()
                            },
                        bytecodeSummaries = r.long("bytecodeSummaries")?.toInt(),
                        crossDependencyBytecodeSlices = r.long("crossDependencyBytecodeSlices")?.toInt(),
                        bodylessRecords = r.long("bodylessRecords")?.toInt(),
                        dependencyClasses = r.long("dependencyClasses")?.toInt(),
                        dependencyFunctions = r.long("dependencyFunctions")?.toInt(),
                        depsCutClasses = r.long("depsCutClasses")?.toInt(),
                        peakRssBytes = r.long("peakRssBytes"),
                        digest = Digests.FixtureDigest(r.str("slug") ?: "", r.str("slot") ?: "", emptyMap()),
                        minFindings = r.long("minFindings")?.toInt(),
                        maxHighFindings = r.long("maxHighFindings")?.toInt(),
                        gatedConfidence = r.str("gatedConfidence"),
                        knownFindingsMatched = r.long("knownFindingsMatched")?.toInt(),
                        classpathFileMissing = r.bool("classpathFileMissing"),
                    )
                } ?: emptyList()
                return BenchResult(
                    results = results,
                    toolCommit = root.str("toolCommit") ?: "",
                    medianWallMillis = root.long("medianWallMillis") ?: 0,
                    worstWallMillis = root.long("worstWallMillis") ?: 0,
                    peakRssBytes = root.long("peakRssBytes") ?: 0,
                )
            }
        }
    }

    class BenchException(message: String) : RuntimeException(message)

    data class RunOptions(
        val tiers: Set<String> = setOf("fixtures"),
        val only: String? = null,
        val skipMissingRepos: Boolean = false,
    )

    fun run(repoRoot: Path, runOptions: RunOptions, commit: String): BenchResult {
        val manifest = CorpusManifest.load(repoRoot.resolve("corpus.toml"))
        val entries = manifest.select(runOptions.tiers, runOptions.only)
        if (entries.isEmpty()) {
            throw BenchException(
                "no corpus entries for tiers ${runOptions.tiers} (check corpus.toml)",
            )
        }
        val results = mutableListOf<FixtureResult>()
        val trace = !System.getenv("KOSI_TRACE").isNullOrBlank()
        for (entry in entries) {
            val dir = materialize(repoRoot, entry, runOptions.skipMissingRepos) ?: continue
            val annotations = parseAnnotations(dir, entry)
            // The deep tier runs the default slot only (Matrix.slotsFor,
            // 10-DEEP-EVIDENCE.md §3's cost discipline).
            for (slot in Matrix.slotsFor(entry.tier)) {
                // CI death diagnosis (the pkg corpusQuick hang): when a
                // runner kills this JVM mid-run, stderr's last marker names
                // the exact fixture and slot it died on.
                if (trace) System.err.println("TRACE: bench ${entry.slug} ${slot.label} start")
                results.add(
                    try {
                        runSlot(entry, dir, annotations, slot, commit)
                    } catch (t: Throwable) {
                        // A slot whose analysis dies is a NAMED failure row,
                        // never a silent skip and never a dead run: the
                        // corpus degrades by exactly one countable row and
                        // the other slots still publish (07-REVIEW-PROTOCOL
                        // #9 — a degradation nobody can see is the one that
                        // ships). http4k's partial offline classpath trips
                        // an upstream Analysis API checker and lands here.
                        analysisFailureRow(entry, annotations, slot, t)
                    },
                )
            }
        }
        if (trace) System.err.println("TRACE: bench assembling result (" + results.size + " rows)")
        val walls = results.map { it.wallMillis }.sorted()
        return BenchResult(
            results = results.sortedWith(compareBy({ it.slug }, { it.slot })),
            toolCommit = commit,
            medianWallMillis = if (walls.isEmpty()) 0 else walls[walls.size / 2],
            worstWallMillis = walls.maxOrNull() ?: 0,
            peakRssBytes = PeakRss.bytes(),
        )
    }

    /**
     * Declaration kinds that are callable: a graph node, and a function the
     * negative-control gate expects the lowering to have read.
     */
    internal val CALLABLE_KINDS = setOf("function", "method", "extension-function", "constructor")

    /**
     * The row a slot publishes when its analysis throws: a named failure,
     * never a skipped slot. The row always counts as at least one failure,
     * whatever the entry's annotations say, because an entry without
     * annotations (the jdk-foreign arm) would otherwise report zero failed
     * expectations for an analysis that never finished.
     */
    internal fun analysisFailureRow(
        entry: CorpusEntry,
        annotations: List<Annotation>,
        slot: MatrixSlot,
        t: Throwable,
    ): FixtureResult {
        val message = (t.message ?: t::class.simpleName ?: "error").take(200)
        return FixtureResult(
            slug = entry.slug,
            tier = entry.tier,
            slot = slot.label,
            annotations = annotations.size,
            positives = annotations.count { !it.isNegative },
            negatives = annotations.count { it.isNegative },
            pass = 0,
            fail = annotations.count { !it.isNegative }.coerceAtLeast(1),
            xfail = 0,
            xpass = 0,
            positivesPassed = 0,
            positivesRecallDenominator = annotations.count { !it.isNegative },
            recall = 0.0,
            connectivity = 0.0,
            sliceCount = 0,
            integrityViolations = 0,
            wallMillis = 0,
            parseErrors = 0,
            digest = Digests.FixtureDigest(entry.slug, slot.label, emptyMap()),
            failures = listOf("analysis failed: $message"),
        )
    }


    private fun materialize(repoRoot: Path, entry: CorpusEntry, skipMissing: Boolean): Path? {
        if (entry.path != null) {
            val dir = repoRoot.resolve(entry.path)
            if (!Files.isDirectory(dir)) {
                if (skipMissing) return null
                throw BenchException("fixture ${entry.slug}: missing directory ${entry.path}")
            }
            return dir
        }
        // Pinned upstream repo, cached under .corpus-cache/<slug>/ at an exact sha.
        val sha = entry.sha
            ?: throw BenchException("fixture ${entry.slug}: repo entries must pin a sha (corpus.toml)")
        val repoUrl = entry.repo
            ?: throw BenchException("fixture ${entry.slug}: neither path nor repo is set (corpus.toml)")
        val cache = repoRoot.resolve(".corpus-cache").resolve(entry.slug)
        if (isCheckedOutAt(cache, sha)) return cache
        if (Files.isDirectory(cache)) {
            if (Files.isDirectory(cache.resolve(".git"))) {
                // Cache present but not at the pinned sha (another tier may
                // have checked out a different one): fetch and hard-checkout
                // rather than failing with a "destination exists" clone error.
                git(cache, entry.slug, "fetch", "--quiet", "--all", "--tags")
                git(cache, entry.slug, "checkout", "--quiet", "--force", sha)
            }
            if (!isCheckedOutAt(cache, sha)) {
                // Not a usable repo (interrupted clone, corrupted cache):
                // start over rather than analyse a stale tree.
                cache.toFile().deleteRecursively()
            }
        }
        if (!isCheckedOutAt(cache, sha)) {
            Files.createDirectories(cache.parent)
            val fetch = ProcessBuilder(
                "git", "clone", "--quiet", repoUrl, cache.toString(),
            ).redirectErrorStream(true).start()
            val output = fetch.inputStream.bufferedReader().readText()
            fetch.waitFor()
            if (fetch.exitValue() != 0) {
                if (skipMissing) return null
                throw BenchException("fixture ${entry.slug}: git clone failed:\n$output")
            }
            git(cache, entry.slug, "checkout", "--quiet", sha)
        }
        if (!isCheckedOutAt(cache, sha)) {
            if (skipMissing) return null
            throw BenchException("fixture ${entry.slug}: could not check out $sha")
        }
        return cache
    }

    private fun git(dir: Path, slug: String, vararg args: String) {
        val process = ProcessBuilder("git", "-C", dir.toString(), *args)
            .redirectErrorStream(true)
            .start()
        val output = process.inputStream.bufferedReader().readText()
        process.waitFor()
        if (process.exitValue() != 0) {
            throw BenchException("fixture $slug: git ${args.first()} failed:\n$output")
        }
    }

    private fun isCheckedOutAt(dir: Path, sha: String): Boolean {
        if (!Files.isDirectory(dir)) return false
        val process = ProcessBuilder("git", "-C", dir.toString(), "rev-parse", "HEAD")
            .redirectErrorStream(true).start()
        val out = process.inputStream.bufferedReader().readText().trim()
        process.waitFor()
        return process.exitValue() == 0 && out == sha
    }

    private fun parseAnnotations(dir: Path, entry: CorpusEntry): List<Annotation> {
        val parsed = AnnotationParser.parseDir(dir, dir)
        val failures = parsed.filterIsInstance<AnnotationParser.Failure>()
        if (failures.isNotEmpty()) {
            throw BenchException(
                "fixture ${entry.slug}: annotation errors:\n" +
                    failures.joinToString("\n") { "  ${it.file}:${it.line}: ${it.error}" },
            )
        }
        return parsed.filterIsInstance<AnnotationParser.Success>().map { it.annotation }
    }

    private fun runSlot(
        entry: CorpusEntry,
        dir: Path,
        annotations: List<Annotation>,
        slot: MatrixSlot,
        commit: String,
    ): FixtureResult {
        // A build-produced classpath file (warm-corpus-classpath.sh) rides
        // the entry; kosi itself never executes the project's build to make
        // one. Absent file -> offline resolution, gaps diagnosed. A DECLARED
        // file that is missing is not a quiet condition: the warming
        // script failure downloaded nothing for every repo while the runs
        // looked fine, so the row carries the fact and the vuln tier's
        // finding-floor gate fails on it.
        val declaredClasspath = entry.classpathFile?.let { entryDir -> dir.resolve(entryDir) }
        val classpathFileMissing = declaredClasspath != null && !Files.isRegularFile(declaredClasspath)
        // Entry-relative, like the golden runner: the recorded option must not
        // carry this checkout's absolute location into a digest.
        val options = declaredClasspath
            ?.takeIf { Files.isRegularFile(it) }
            ?.let { slot.options().copy(classpathFile = entry.classpathFile) }
            ?: slot.options()
        // A per-entry deps-class cap keeps one heavyweight repo's deps slot
        // measurable instead of terminal: with AndroGoat's transitive
        // classpath the default 500-class lowering fills any heap the
        // corpus JVM can spare, `ExitOnOutOfMemoryError` then ends the
        // whole run mid-tier, and the cut is still named by the
        // deps-class-limit diagnostic.
        val optionsWithCaps = entry.depsMaxClasses
            ?.takeIf { slot.deps }
            ?.let { options.copy(depsMaxClasses = it) }
            ?: options
        // Wall clock is measured OUTSIDE the report: the report itself must
        // stay byte-identical across runs on the same input. The per-row
        // RSS window brackets the run the same way.
        val rssBefore = PeakRss.currentBytes()
        val start = System.nanoTime()
        val report = Analyzer.analyze(dir, optionsWithCaps, commit)
        val wallMillis = (System.nanoTime() - start) / 1_000_000
        val rssAfter = PeakRss.currentBytes()
        val evaluation = Evaluator.evaluate(report, annotations, mode = slot.label, backend = options.backend.id)
        val failureDetails = (evaluation.fail + evaluation.xpass).map { outcome ->
            val status = if (outcome.status == Evaluator.Status.XPASS) "XPASS" else "FAIL"
            "${outcome.annotation.file}:${outcome.annotation.line}: $status ${outcome.annotation.kind.id} " +
                "(${outcome.detail}) [${outcome.annotation.want} at line ${outcome.annotation.line}]"
        }.toMutableList()
        // A DECLARED classpath that is missing fails the row itself — for
        // the entries whose MEASUREMENT the classpath makes or breaks: the
        // floor-carrying vuln tier, which would otherwise ratchet a number
        // nobody measured (the shape). Entries without a floor keep
        // the documented offline behaviour: the detail line below names the
        // gap, their analysis failures stay counted rows, and pathological
        // monorepos (http4k's build resolves 16k coordinates) are not
        // forced into a warm they cannot survive.
        val classpathFailureCount = if (classpathFileMissing && entry.minFindings != null) 1 else 0
        if (classpathFileMissing) {
            failureDetails.add(
                "corpus.toml: ${entry.slug} declares classpath_file '${entry.classpathFile}' which is not on disk — " +
                    "run scripts/warm-corpus-classpath.sh ${entry.slug}; measuring this tier against an empty classpath " +
                    "reports zero findings with a green build",
            )
        }
        // A fixture's resolution-error classes are a RATCHET. The
        // entry declares the ERROR-severity factories its sources carry
        // (`tolerated_resolution_errors`); a class that appears without
        // being declared fails the row — shipped a stub package that
        // did not typecheck (missing import, unimplemented member) and every
        // want passed over it, because nothing compared the fixture's
        // compiler diagnostics against what it used to carry. Absent field
        // = ungated (repo tiers resolve real code under partial classpaths).
        var undeclaredResolutionErrors = 0
        val tolerated = entry.toleratedResolutionErrors
        if (tolerated != null && (options.backend.id == "resolved" || options.backend.id == "compile")) {
            val seen = sortedSetOf<String>()
            for (diag in report.diagnostics) {
                if (diag.code != io.cdxgen.kosi.schema.DiagnosticCodes.RESOLUTION_ERRORS) continue
                Regex("([A-Z][A-Z0-9_]+)=\\d+").findAll(diag.message).forEach { seen.add(it.groupValues[1]) }
            }
            undeclaredResolutionErrors = seen.count { it !in tolerated }
            for (code in seen) {
                if (code !in tolerated) {
                    failureDetails.add(
                        "${entry.slug}/${slot.label}: UNDECLARED resolution error class $code — the sources no longer " +
                            "typecheck as declared; fix the fixture or add the class to tolerated_resolution_errors " +
                            "as a reviewed change (the shape)",
                    )
                }
            }
        }
        // The negative-control arms (corpus.toml's `max_high_findings`, the
        // jdk-foreign tier): an upstream tree that is clean by construction
        // carries no want-not annotations, so the gate reads the findings
        // directly and every one at or above the entry's gated confidence
        // (`min_gated_confidence`, `high` unless widened) past the ceiling
        // fails the row, named by rule id and file as a
        // false-positive candidate. Findings the entry lists in
        // `known_findings` are subtracted first, and a listed entry that no
        // longer fires fails the row as stale. The ceiling applies to every slot that
        // runs the resolved backend (the default, exported and deps slots
        // alike, which differ in roots and dependency lowering but all lower
        // the KIR the memory-safety rules read); the syntax slots lower
        // nothing and would fail the lowering guard below every time.
        val gateCeiling = entry.maxHighFindings?.takeIf { options.backend.id == "resolved" }
        val negativeControlFailures = gateCeiling
            ?.let {
                NegativeControlGate.violations(
                    report.memorySafetyFindings,
                    it,
                    entry.minGatedConfidence,
                    entry.knownFindings,
                )
            }
            ?: emptyList()
        failureDetails.addAll(negativeControlFailures)
        // A gated entry whose run lowered nothing, or whose lowering left
        // most of one language's callables unread, passes its ceiling for no
        // reason, so the row fails instead. The memory-safety rules read
        // lowered KIR functions, so coverage is per language, each against
        // its own parsed callables: a Kotlin total says nothing about Java
        // bodies (lowering counts accessors and initializers, which the KIR
        // carries as functions), and Java bodies lower like Kotlin ones now,
        // so an unlowered Java half is a real gap, not a structural absence.
        val callables = report.declarations.filter { it.kind in CALLABLE_KINDS }
        val javaCallables = callables.count { it.filePath.endsWith(".java") }
        val kotlinCallables = callables.size - javaCallables
        val vacuousNegativeControl =
            if (gateCeiling != null) {
                NegativeControlGate.vacuityReason(
                    report.stats.functionsLowered,
                    report.stats.javaFunctionsAttempted,
                    report.stats.functionsLoweredJava,
                    kotlinCallables,
                    javaCallables,
                )?.let { reason ->
                    failureDetails.add(
                        "${entry.slug}/${slot.label}: the negative-control gate's $reason, so the " +
                            "max_high_findings ceiling (counting ${entry.minGatedConfidence} and above) " +
                            "passes vacuously; the memory-safety rules read lowered " +
                            "KIR functions, and a tree whose bodies never lowered reports no findings from " +
                            "a zero that means nothing",
                    )
                    1
                } ?: 0
            } else {
                0
            }
        val connectivity = Connectivity.of(report)
        val integrity = Connectivity.integrityViolations(report)
        val graphMetrics = GraphMetrics.of(report)
        // Fixture digest: full report serialization is deterministic; reuse it.
        val digest = Digests.FixtureDigest(
            slug = entry.slug,
            slot = slot.label,
            sections = Digests.compute(report.toJson(pretty = false)),
        )
        return FixtureResult(
            slug = entry.slug,
            tier = entry.tier,
            slot = slot.label,
            annotations = annotations.size,
            positives = annotations.count { !it.isNegative },
            negatives = annotations.count { it.isNegative },
            pass = evaluation.pass.size,
            positivesPassed = evaluation.pass.count { it.annotation.want },
            positivesRecallDenominator = evaluation.outcomes.count { it.annotation.want && it.annotation.knownFailFor(options.backend.id) == null },
            fail = evaluation.fail.size + classpathFailureCount + undeclaredResolutionErrors +
                negativeControlFailures.size + vacuousNegativeControl,
            xfail = evaluation.xfail.size,
            xpass = evaluation.xpass.size,
            recall = evaluation.recall(options.backend.id),
            connectivity = connectivity,
            sliceCount = report.dataFlow?.slices?.size ?: 0,
            integrityViolations = integrity,
            wallMillis = wallMillis,
            parseErrors = report.diagnostics.count { it.code == "parse-error" },
            resolvedCallRatio = report.stats.resolvedCallRatio,
            callsTotal = report.stats.callsTotal,
            callsResolved = report.stats.callsResolved,
            loweringFailures = report.stats.loweringFailures,
            functionsLowered = report.stats.functionsLowered,
            graphNodes = graphMetrics.nodeCount,
            graphEdges = graphMetrics.edgeCount,
            graphLocalNodes = graphMetrics.localNodes,
            graphStdlibNodes = graphMetrics.stdlibNodes,
            graphDependencyNodes = graphMetrics.dependencyNodes,
            graphSyntheticNodes = graphMetrics.syntheticNodes,
            graphLocalEdges = graphMetrics.localEdges,
            graphStdlibEdges = graphMetrics.stdlibEdges,
            graphDependencyEdges = graphMetrics.dependencyEdges,
            graphSyntheticEdges = graphMetrics.syntheticEdges,
            reachedNodes = graphMetrics.reachedNodes,
            connectedNodes = graphMetrics.connectedNodes,
            reachedViaEdge = graphMetrics.reachedViaEdge,
            connectedViaEdge = graphMetrics.connectedViaEdge,
            collapsedEdges = graphMetrics.collapsedEdges,
            publicCallables = graphMetrics.publicCallables,
            reachedPublicCallables = graphMetrics.reachedPublicCallables,
            graphAlgorithm = graphMetrics.algorithm,
            flowPositives = evaluation.flowPositives,
            flowPositivesMatched = evaluation.flowPositivesMatched,
            flowTruePositives = evaluation.flowTruePositives,
            crossDependencySlices = report.dataFlow?.stats?.crossDependencySlices,
            fixpointCapHits = report.stats.fixpointCapHits,
            functionsAnalysed = report.stats.functionsAnalysed,
            summariesComputed = report.dataFlow?.stats?.summariesComputed,
            summariesByOrigin = report.dataFlow?.stats?.summariesByOrigin ?: emptyMap(),
            defaultOriginSlices = report.dataFlow?.stats?.defaultOriginSlices,
            summaryCrossingSlices = report.dataFlow?.stats?.summaryCrossingSlices,
            crossModuleSlices = report.dataFlow?.stats?.crossModuleSlices,
            sccsProcessed = report.stats.sccsProcessed.takeIf { report.stats.functionsAnalysed > 0 },
            sccIterationCapHits = report.stats.sccIterationCapHits.takeIf { report.stats.functionsAnalysed > 0 },
            suspendCrossingSlices = report.dataFlow?.stats?.suspendCrossingSlices,
            endpointCount = report.apiEndpoints.size,
            endpointsResolvedHandler = EndpointMetrics.resolvedHandlers(report),
            endpointRootedSlices = EndpointMetrics.rootedSlices(report),
            endpointRecallByFramework = EndpointMetrics.recallByFramework(evaluation),
            configValuesTotal = report.services.count { it.resolution != "literal" && it.resolution != "folded" },
            configValuesResolved = report.services.count { it.resolution == "config" },
            cryptoAssets = report.crypto.assets.size,
            cryptoMappingHits = report.crypto.assets.flatMap { CryptoMetrics.mappingKeys(it) }.distinct().sorted(),
            cryptoFlowSlices = report.dataFlow?.slices?.count { CryptoMetrics.isCryptoFlow(it) },
            cryptoModePaddingByForm = CryptoMetrics.modePaddingByForm(report),
            bytecodeSummaries = report.dataFlow?.stats?.bytecodeSummaries,
            crossDependencyBytecodeSlices = report.dataFlow?.stats?.crossDependencyBytecodeSlices,
            bodylessRecords = report.stats.bodylessRecords.takeIf { it > 0 },
            dependencyClasses = report.stats.dependencyClasses.takeIf { it > 0 },
            dependencyFunctions = report.stats.dependencyFunctions.takeIf { it > 0 },
            depsCutClasses = report.diagnostics
                .firstOrNull { it.code == io.cdxgen.kosi.schema.DiagnosticCodes.DEPS_CLASS_LIMIT }
                ?.count?.takeIf { it > 0 },
            peakRssBytes = maxOf(rssBefore, rssAfter),
            digest = digest,
            failures = failureDetails,
            minFindings = entry.minFindings,
            maxHighFindings = entry.maxHighFindings,
            gatedConfidence = entry.minGatedConfidence.takeIf { entry.maxHighFindings != null },
            knownFindingsMatched = gateCeiling?.let {
                NegativeControlGate.knownMatched(report.memorySafetyFindings, entry.minGatedConfidence, entry.knownFindings)
            },
            classpathFileMissing = classpathFileMissing.takeIf { it },
        )
    }
}

/**
 * The tiers that name real PINNED REPOSITORIES. Several gates are per-repo
 * and must not mistake other fixture tiers for repos: the async tier is
 * bundled fixtures, the eap tier is a syntax probe — counting either as
 * repo mass would let micro-fixtures hold a repo gate (or fail it) for the
 * wrong reason.
 */
val REPO_TIERS: Set<String> = setOf("small", "medium", "large", "android", "kmp", "hybrid", "vuln", "vuln-repo", "ported")

/**
 * Call-graph metrics read from a slot's report (the artifact production
 * publishes — never recomputed from in-memory structures). [connectedNodes]
 * is the numerator of edge connectivity: reached view nodes a breadth-first
 * walk over the EMITTED edges confirms, root nodes (distance 0) included.
 * A view filter that severed a path without re-bridging it shows up here as
 * connectedNodes < reachedNodes, which is exactly what the gate fails on.
 *
 * [reachedViaEdge] is the honest denominator underneath that. A ROOT is
 * reached at distance 0 by definition — no edge is involved — so a gate that
 * divides by [reachedNodes] can read 1.000 having followed no edge at all,
 * which is what the corpus did before `reachable-depth` existed. Only
 * nodes at distance > 0 are reached BECAUSE of an edge, and only those can
 * witness a severance.
 */
data class GraphMetrics(
    val nodeCount: Int?,
    val edgeCount: Int?,
    val localNodes: Int?,
    val stdlibNodes: Int?,
    val dependencyNodes: Int?,
    val syntheticNodes: Int?,
    val localEdges: Int?,
    val stdlibEdges: Int?,
    val dependencyEdges: Int?,
    val syntheticEdges: Int?,
    val reachedNodes: Int?,
    val connectedNodes: Int?,
    val reachedViaEdge: Int?,
    val connectedViaEdge: Int?,
    val collapsedEdges: Int?,
    val publicCallables: Int?,
    val reachedPublicCallables: Int?,
    val algorithm: String?,
) {
    companion object {

        fun of(report: io.cdxgen.kosi.schema.KosiReport): GraphMetrics {
            val graph = report.callGraph ?: return GraphMetrics(
                null, null, null, null, null, null, null, null, null, null,
                null, null, null, null, null, null, null, null,
            )
            val adjacency = graph.edges.groupBy({ it.sourceId }) { it.targetId }
            val rootIds = graph.reachability.filter { it.distance == 0 }.map { it.nodeId }.toSet()
            val reachedIds = graph.reachability.filter { it.reached }.map { it.nodeId }.toSet()
            val viaEdgeIds = graph.reachability
                .filter { it.reached && it.distance > 0 }
                .map { it.nodeId }
                .toSet()
            val confirmed = GraphConnectivity.connectedCount(rootIds, reachedIds, adjacency)
            val confirmedViaEdge = GraphConnectivity.connectedCount(rootIds, viaEdgeIds, adjacency)
            // The exported-reach denominator comes from `declarations`, NOT
            // from the graph's own node set. Counting public NODES made the
            // gate a tautology: the exported root selector picks exactly the
            // public local nodes, a root is reached at distance 0, so the
            // fraction was 1.0000 by construction on every fixture and every
            // repo. `declarations` is published by the front end independently
            // of graph construction, so a public callable that never became a
            // node — the failure the gate exists to catch — now costs a point.
            val declaredPublic = publicCallableNames(report.declarations)
            val reachedNames = graph.nodes
                .filter { it.id in reachedIds }
                .map { it.canonicalName }
                .toSet()
            return GraphMetrics(
                nodeCount = graph.nodes.size,
                edgeCount = graph.edges.size,
                localNodes = graph.stats.localNodes,
                stdlibNodes = graph.stats.stdlibNodes,
                dependencyNodes = graph.stats.dependencyNodes,
                syntheticNodes = graph.stats.syntheticNodes,
                localEdges = graph.stats.localEdges,
                stdlibEdges = graph.stats.stdlibEdges,
                dependencyEdges = graph.stats.dependencyEdges,
                syntheticEdges = graph.stats.syntheticEdges,
                reachedNodes = reachedIds.size,
                connectedNodes = confirmed,
                reachedViaEdge = viaEdgeIds.size,
                connectedViaEdge = confirmedViaEdge,
                collapsedEdges = graph.edges.count { it.callType == "collapsed" },
                publicCallables = declaredPublic.size,
                reachedPublicCallables = declaredPublic.count { it in reachedNames },
                algorithm = graph.algorithmUsed,
            )
        }

        /** Declaration kinds that own members and can hide them. */
        private val OWNER_KINDS = setOf(
            "class", "interface", "enum", "annotation", "data-class", "sealed-class", "object", "companion",
        )

        private val API_VISIBILITIES = setOf("public", "protected", "unknown")

        /**
         * Public API callables as `declarations` records them: a callable
         * whose own visibility is consumer-nameable and whose enclosing
         * declaration, if any, is too. Kotlin's default visibility is public,
         * so an absent or `unknown` visibility counts IN — the denominator
         * must never shrink because a fact was missing.
         */
        fun publicCallableNames(declarations: List<io.cdxgen.kosi.schema.Declaration>): Set<String> {
            val ownerVisibility = declarations
                .filter { it.kind in OWNER_KINDS }
                .associate { it.canonicalName to it.visibility }
            return declarations
                .filter { decl ->
                    decl.kind in BenchRunner.CALLABLE_KINDS &&
                        decl.visibility in API_VISIBILITIES &&
                        (ownerVisibility[decl.canonicalName.substringBeforeLast('.', "")]
                            ?: "unknown") in API_VISIBILITIES
                }
                .map { it.canonicalName }
                .toSet()
        }
    }
}

/** BFS over the emitted view; the path-existence check behind connectivity. */
object GraphConnectivity {

    fun connectedCount(
        rootIds: Set<String>,
        reachedIds: Set<String>,
        adjacency: Map<String, List<String>>,
    ): Int {
        if (reachedIds.isEmpty()) return 0
        val seen = mutableSetOf<String>()
        val queue = ArrayDeque<String>()
        for (root in rootIds.sorted()) {
            if (seen.add(root)) queue.addLast(root)
        }
        while (queue.isNotEmpty()) {
            for (next in adjacency[queue.removeFirst()].orEmpty()) {
                if (seen.add(next)) queue.addLast(next)
            }
        }
        return reachedIds.count { it in seen }
    }
}

/** Slice connectivity and integrity invariants (03-SCHEMA.md). */
object Connectivity {

    /**
     * Fraction of slices whose edgeIds form a connected path from sourceId to
     * sinkId. With zero slices the value is 1.0 (vacuously true) — reported
     * with that caveat by the promotion gate, never as a flow result.
     */
    fun of(report: io.cdxgen.kosi.schema.KosiReport): Double {
        val dataFlow = report.dataFlow ?: return 1.0
        if (dataFlow.slices.isEmpty()) return 1.0
        val edgesById = dataFlow.edges.associateBy { it.id }
        val connected = dataFlow.slices.count { isConnected(it, edgesById) }
        return connected.toDouble() / dataFlow.slices.size
    }

    fun integrityViolations(report: io.cdxgen.kosi.schema.KosiReport): Int {
        val dataFlow = report.dataFlow ?: return 0
        val edgesById = dataFlow.edges.associateBy { it.id }
        return dataFlow.slices.count { !invariantsHold(it, edgesById) }
    }

    /** sourceId ∈ nodeIds, sinkId ∈ nodeIds, and edgeIds walk source -> sink. */
    fun isConnected(
        slice: io.cdxgen.kosi.schema.FlowSlice,
        edgesById: Map<String, io.cdxgen.kosi.schema.FlowEdge>,
    ): Boolean {
        val nodeIds = slice.nodeIds.toSet()
        if (slice.sourceId !in nodeIds) return false
        if (slice.sinkId !in nodeIds) return false
        if (slice.edgeIds.isEmpty()) return slice.sourceId == slice.sinkId
        var current = slice.sourceId
        for (edgeId in slice.edgeIds) {
            val edge = edgesById[edgeId] ?: return false
            if (edge.sourceId != current) return false
            current = edge.targetId
        }
        return current == slice.sinkId
    }

    /** Full invariant set asserted by `kosi bench` on every slice. */
    fun invariantsHold(
        slice: io.cdxgen.kosi.schema.FlowSlice,
        edgesById: Map<String, io.cdxgen.kosi.schema.FlowEdge>,
    ): Boolean {
        if (!isConnected(slice, edgesById)) return false
        if (slice.ruleId.isBlank()) return false
        if (slice.severity.isBlank()) return false
        if (slice.confidence.isBlank()) return false
        if (slice.riskScore.isBlank()) return false
        if (slice.flowKey.isBlank()) return false
        return true
    }
}
