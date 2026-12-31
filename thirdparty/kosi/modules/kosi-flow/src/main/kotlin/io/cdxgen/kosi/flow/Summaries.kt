package io.cdxgen.kosi.flow

import io.cdxgen.kosi.kir.AccessPath
import io.cdxgen.kosi.kir.CallKind
import io.cdxgen.kosi.kir.KirCall
import io.cdxgen.kosi.kir.KirDynamicCall
import io.cdxgen.kosi.kir.KirFunction
import io.cdxgen.kosi.kir.KirIns
import io.cdxgen.kosi.kir.KirLambda
import io.cdxgen.kosi.kir.KirNew
import io.cdxgen.kosi.kir.KirReturn
import io.cdxgen.kosi.kir.KirStore
import io.cdxgen.kosi.models.ModelPack

/**
 * the interprocedural half: bottom-up function summaries over the call
 * graph's SCC condensation, applied at call sites under the dispatch
 * modes, with an `origin` label on every boundary move so a reviewer can
 * tell a computed summary from blanket propagation.
 *
 * The origin vocabulary is closed and documented in
 * JSON_ATTRIBUTE_REFERENCE.md:
 *   computed         — a real fixpoint over the callee's body;
 *   pack             — a model-pack entry supplied the effect;
 *   bytecode         — the fixpoint ran over a dependency jar's lowered
 *                      class file (`--deps`);
 *   recursive-approx — the SCC hit its iteration budget and this is the
 *                      last iterate;
 *   default          — the `--unknown-call` fallback, no body was seen.
 */
object SummaryOrigin {
    const val COMPUTED = "computed"
    const val PACK = "pack"
    const val BYTECODE = "bytecode"
    const val RECURSIVE_APPROX = "recursive-approx"
    const val DEFAULT = "default"
}

/**
 * The identity of one function in every map the flow engine keeps.
 * A canonical name is the package-and-member path with no descriptor, so
 * Kotlin overloads share one — the fold lost a verdict to a namesake
 * through exactly such a key, and this module's summary table answered one
 * overload's question with another's by the same spelling (`associateBy`
 * kept the LAST overload and never summarised the rest). The descriptor
 * makes the pair unique for every declared function (the JVM forbids two
 * methods of one class sharing name and descriptor); extracted lambdas have
 * none, and the lowering names them uniquely per module (KirLowering's
 * module-wide ordinal).
 */
internal fun functionKey(f: KirFunction): String = f.canonicalName + "\u0000" + (f.jvmDescriptor ?: "")

/** The key of a function known by name only (a lambda's canonical). */
internal fun functionKeyByName(canonicalName: String): String = canonicalName + "\u0000"

/** `KOSI_TRACE_FN=<substring>`: per-callee application costs inside matching visits (a measurement aid). */
internal val TRACE_FN: String? = System.getenv("KOSI_TRACE_FN")?.takeIf { it.isNotBlank() }

/** Visits per SCC member after which a still-moving SCC widens its paths (see Summarizer). */
internal const val ADAPTIVE_ROUNDS = 4

/**
 * ...and whose visits hold more than this many facts on one key. Rounds
 * alone also catch a small recursive SCC that is merely slow to settle
 * (class-delegation's decorator cycle), whose exact paths carry a real flow.
 */
internal const val ADAPTIVE_KEY_FACTS = 256

/** One key's fact count at which a single summary analysis widens on its own ([SummaryAnalysis.exploded]). */
internal const val EXPLOSION_KEY_FACTS = 10_000

/**
 * ...or once one visit has derived this many facts through callee
 * summaries: a recursive function applying its own large summary at every
 * call site (dagger's XTypeNames.replaceTypeVariablesWithBounds, 44 s in
 * one visit) explodes in work before any single key reaches the count.
 */
internal const val EXPLOSION_DERIVATIONS = 500_000L

/** `KOSI_TRACE` set: name summary visits over 200 ms on stderr (a measurement aid, like the effect-budget trace). */
private val TRACE_SLOW = !System.getenv("KOSI_TRACE").isNullOrBlank()

/** Function keys by canonical name, without scanning a summary table (see Summarizer.keysByName). */
internal interface OverloadIndex {
    fun keysNamed(canonicalName: String): List<String>
}

/** One interprocedurally-visible escape: a parameter's taint reaches a sink. */
internal data class SummarySinkEffect(
    /** Index into the summary's function's [KirFunction.params]. */
    val paramIndex: Int,
    /**
     * The access path from the parameter to the value that reached the
     * sink ("" = the parameter value itself, "command" = its `.command`
     * field). The caller matches its own taint on the same path.
     */
    val paramPath: String,
    /** Global site id of the sink call inside the (possibly deeper) callee. */
    val sinkSite: Int,
    val sinkCalleeFqn: String,
    val sinkCategory: String,
    val sinkSeverity: String,
    val sinkArgumentIndex: Int,
    val sinkAccessPath: String,
    /**
     * Forward site path from this function's entry to the sink: this
     * function's moves, then (for escapes through a deeper call) the call
     * site and the deeper function's path. Endpoints are site ids in the
     * GLOBAL id space, so one path can span functions.
     */
    val path: List<Int>,
    /** True when the path could not be fully walked (cap, cycle, missing provenance). */
    val elided: Boolean,
)

/**
 * A summary fact: `param` facts (a parameter's taint, no category — the
 * caller's categories travel over the channel at application time) and
 * `source` facts (born at a source call inside the body, category-carrying).
 * [path] is the access path from the parameter root to the value carrying
 * this fact: seeds start at "", and a field READ of the parameter's base
 * extends it — so a sink reached through `job.command` records paramPath
 * "command", and the caller looks for its taint on the SAME path of its own
 * argument (field sensitivity at the boundary, the clean-sibling negative
 * preserved).
 */
internal data class SummaryFact(
    val param: Int?,
    val site: Int?,
    val category: String,
    val path: String = "",
) : Comparable<SummaryFact> {
    // Hand-written, because this is the hottest frame in the engine.
    // Every fact lives in a TreeSet, so every insertion runs this O(log n)
    // times, and on a repo like Exposed jstack lands here on most samples.
    // `compareValuesBy` builds a selector array and boxes both nullable Ints
    // on EVERY call; the ordering below is identical, key for key, and the
    // 599 goldens are what says so.
    override fun compareTo(other: SummaryFact): Int {
        val p1 = param ?: -1
        val p2 = other.param ?: -1
        if (p1 != p2) return if (p1 < p2) -1 else 1
        val s1 = site ?: -1
        val s2 = other.site ?: -1
        if (s1 != s2) return if (s1 < s2) -1 else 1
        val byCategory = category.compareTo(other.category)
        if (byCategory != 0) return byCategory
        return path.compareTo(other.path)
    }

    fun withPath(newPath: String): SummaryFact = SummaryFact(param, site, category, newPath)
}

/**
 * Taint born at a source INSIDE the callee and stored into one of
 * its parameters' objects — `fun taint(job: Job) { job.command = readLine()
 * }`. The caller must see the write on its own argument's field after the
 * call. [path] is the walk from the source site to the field write, for
 * trace stitching.
 */
internal data class SourceFieldWrite(
    val paramIndex: Int,
    val suffix: String,
    val path: List<Int>,
)

/**
 * What a function passes when it invokes a function-valued
 * parameter — the channel that lets a passed lambda's body consume taint
 * that never leaves the callee. `block(raw)` records, for the invoked
 * parameter and each argument position, WHERE the argument's taint came
 * from: [fromParam] (my parameter i, at [fromParamPath]) or a source born
 * in me at [sourceSite] carrying [category]. [path] is the walk from the
 * birth to the invoke site, for trace stitching.
 */
internal data class InvokeBind(
    val invokedParam: Int,
    val argIndex: Int,
    val fromParam: Int?,
    val fromParamPath: String,
    val category: String?,
    val sourceSite: Int?,
    val path: List<Int>,
)

/**
 * A sink the body reaches with an argument it handed to an INVOKED
 * function-valued parameter — the DSL builder's missing half. `b.block();
 * b.go()` inside `fun build(block: Builder.() -> Unit)` sinks `go`'s
 * receiver (`b`, the very register passed as the invoke's argument 0), but
 * the taint arrives only through the LAMBDA the caller passed: the body's
 * `cmd = raw` writes the lambda's CAPTURE into its receiver, and neither the
 * capture nor the lambda is nameable inside `build`. This channel says the
 * parametric half the callee CAN see — "argument k of my invoked parameter
 * j, read at [SummarySinkEffect.paramPath], reaches this sink" — and the
 * caller completes it with the lambda's [FunctionSummary.paramFieldWrites]:
 * a write whose target parameter is that same argument position and whose
 * suffix covers the sunk path fires the sink with the capture's facts.
 */
internal data class InvokedArgSink(
    val invokedParam: Int,
    val argIndex: Int,
    val effect: SummarySinkEffect,
)

/**
 * The summary of one function: what taint entering through its parameters
 * does inside it. Parameter facts are tracked WITHOUT categories — a summary
 * says "p0 reaches the sink", and the caller's real categories travel over
 * that channel at application time. Source facts (taint born at a source
 * call inside the body) do carry categories, because `sourceReturns` is
 * category-valued in the schema.
 */
internal class FunctionSummary(
    val function: KirFunction,
    /** Parameters whose taint reaches the return value. */
    val paramToReturn: Set<Int>,
    /** Write effects: param i's taint lands on param j's register. */
    val paramToParam: Map<Int, Set<Int>>,
    /**
     * Field write effects: param i's taint stored into param j's object at
     * these access-path suffixes (`box.command = raw` is from=1 to=0
     * suffix=command). The receiver is just param j = the receiver index;
     * the schema's paramToReceiver/accessPaths project that case.
     */
    val paramFieldWrites: Map<Int, Map<Int, Set<String>>>,
    /** Kept for the schema projection: the receiver-part of [paramFieldWrites]. */
    val receiverWrites: Map<Int, Set<String>>,
    val sinkEffects: List<SummarySinkEffect>,
    /** Taint born at a source call inside the body, returned: category -> forward path. */
    val sourceReturns: Map<String, List<Int>>,
    /** Categories a pack sanitizer inside the body clears (report data). */
    val sanitizes: Set<String>,
    /** Function-valued parameters whose value the body invokes. */
    val invokedParams: Set<Int>,
    val origin: String,
    /**
     * Witness path per returning parameter — the callee-internal
     * sites the boundary move stitches past, so the frame list names the
     * hops the value took (and the RETURN frame exists at all).
     */
    val paramToReturnPaths: Map<Int, List<Int>> = emptyMap(),
    /**
     * Parameter i's object FIELD reaches the return's same field —
     * `fun get(raw: String) = Session(token = raw)` returned and read as
     * `session.token`. The base-key channel ([paramToReturn]) could not say
     * this: the fact lives at (param, "token"), which the return probe at
     * the bare key never saw, so an object carrying taint in a field lost it
     * the moment it crossed back to the caller.
     */
    val paramToReturnFields: Map<Int, Set<String>> = emptyMap(),
    /** Witness path per field-channel return, keyed `param\u0000suffix`. */
    val paramToReturnFieldPaths: Map<String, List<Int>> = emptyMap(),
    /** Source-born field writes into parameters' objects. */
    val sourceFieldWrites: Map<String, List<SourceFieldWrite>> = emptyMap(),
    /** What the body passes when it invokes function-valued parameters. */
    val invokedBinds: List<InvokeBind> = emptyList(),
    /**
     * Sinks the body reaches with an argument it handed to an invoked
     * function-valued parameter — the callee's half of the DSL-builder
     * channel; see [InvokedArgSink]. The caller completes each entry with
     * the passed lambda's [paramFieldWrites].
     */
    val invokedArgSinks: List<InvokedArgSink> = emptyList(),
    /**
     * Source-born taint stored into a FIELD of the returned object —
     * `fun make() = Wrapped(readLine() ?: "")`. The RETURN mirror of
     * [sourceFieldWrites]'s write half: the constructor synthesis writes
     * source facts into constructed objects' fields (where they belong), but
     * the return channel probed only the bare key, so a summary whose source
     * reaches the caller exclusively through a field said "returns nothing
     * tainted" and every caller went clean — http4k's delegation getters,
     * measured as 22 dropped findings no gate watched.
     */
    val sourceReturnFields: Map<String, Set<String>> = emptyMap(),
    /** Witness path per source-return field, keyed `category\u0000suffix`. */
    val sourceReturnFieldPaths: Map<String, List<Int>> = emptyMap(),
    /**
     * Parameter i's FIELD reaches the return VALUE —
     * `override val body: String get() = raw`, the getter every Kotlin class
     * with a private backing property has.
     *
     * This is the INVERSE of [paramToReturnFields], and it was the missing
     * one. That channel says "the argument's value lands on a FIELD of the
     * result"; this one says "a FIELD of the argument becomes the result".
     * Every accessor on a workspace class is this shape, and without it the
     * summary recorded only `paramToReturn = {0}` — true, but path-less —
     * while the caller-side application read the argument's BARE key, where
     * an object carrying its taint in a field has nothing. Both ends were
     * broken, so the channel could not be repaired from either alone.
     *
     * The measured consequence is the remainder: got the source back
     * inside the returned object's field and http4k's 22 findings still did
     * not return, because their consumers read that field through a getter
     * — and a getter is exactly this shape.
     */
    val paramFieldToReturn: Map<Int, Set<String>> = emptyMap(),
    /** Witness path per field-to-return channel, keyed `param\u0000suffix`. */
    val paramFieldToReturnPaths: Map<String, List<Int>> = emptyMap(),
    /**
     * Parameter i's FIELD reaches a FIELD of the return —
     * `fun toCommand(r: Req) = Cmd(r.customerName, r.note)`, the mapper
     * every layered application has between its DTO and its domain type.
     *
     * With [paramToReturn], [paramToReturnFields] and [paramFieldToReturn],
     * this completes the matrix: the parameter channels record (path in,
     * path out), and until this entry existed each channel carried ONE
     * side's path and silently dropped the other's. A mapper was therefore
     * summarised as "the whole argument reaches the result's `name` field"
     * — both wrong (only one field does) and useless (the caller then
     * probed the argument's bare key, where a DTO built by a constructor
     * has nothing).
     *
     * Encoded `from\u0000to`, both sides non-empty.
     */
    val paramPathToReturnPath: Map<Int, Set<String>> = emptyMap(),
) {
    /**
     * The summary's own path channels under [SummaryPaths]' rules: each path
     * cycle-collapsed, and a parameter's set past [SummaryPaths.WIDEN_AT]
     * widened to first segment plus `*`. Applied only to an ADAPTIVE SCC
     * (see Summarizer): facts are bounded by the normaliser, but the moves a
     * summary records (`a.b` -> `c.d`) grew on their own and kept http4k's
     * ChaosTriggers cycle running to its visit budget.
     */
    fun widenPaths(): FunctionSummary {
        fun widenSet(paths: Set<String>, one: (String) -> String, wide: (String) -> String): Set<String> {
            val collapsed = paths.mapTo(sortedSetOf(), one)
            return if (collapsed.size <= SummaryPaths.WIDEN_AT) collapsed else collapsed.mapTo(sortedSetOf(), wide)
        }
        fun first(p: String) = if ('.' in p) p.substringBefore('.') + ".*" else p
        fun pair(m: String, f: (String) -> String) = f(m.substringBefore('\u0000')) + "\u0000" + f(m.substringAfter('\u0000'))
        val fields = paramFieldToReturn.mapValues { (_, v) -> widenSet(v, ::collapseCycle, ::first) }
        // Each exact path's witness moves to the path it widened to (the
        // shortest where several meet): filtered to the widened keys alone,
        // the trace lost every hop inside the callee.
        val fieldWitnesses = HashMap<String, List<Int>>()
        for ((param, paths) in paramFieldToReturn) {
            val widenedAll = paths.mapTo(sortedSetOf(), ::collapseCycle).size > SummaryPaths.WIDEN_AT
            for (path in paths) {
                val witness = paramFieldToReturnPaths["$param\u0000$path"] ?: continue
                val to = collapseCycle(path).let { if (widenedAll) first(it) else it }
                val key = "$param\u0000$to"
                val existing = fieldWitnesses[key]
                if (existing == null || witness.size < existing.size ||
                    (witness.size == existing.size && witness.joinToString(",") < existing.joinToString(","))
                ) fieldWitnesses[key] = witness
            }
        }
        return FunctionSummary(
            function = function, paramToReturn = paramToReturn, paramToParam = paramToParam,
            paramFieldWrites = paramFieldWrites, receiverWrites = receiverWrites, sinkEffects = sinkEffects,
            sourceReturns = sourceReturns, sanitizes = sanitizes, invokedParams = invokedParams, origin = origin,
            paramToReturnPaths = paramToReturnPaths, paramToReturnFields = paramToReturnFields,
            paramToReturnFieldPaths = paramToReturnFieldPaths, sourceFieldWrites = sourceFieldWrites,
            invokedBinds = invokedBinds, invokedArgSinks = invokedArgSinks, sourceReturnFields = sourceReturnFields,
            sourceReturnFieldPaths = sourceReturnFieldPaths,
            paramFieldToReturn = fields,
            paramFieldToReturnPaths = fieldWitnesses.filterKeys { key ->
                val param = key.substringBefore('\u0000').toIntOrNull()
                param != null && key.substringAfter('\u0000') in fields[param].orEmpty()
            },
            paramPathToReturnPath = paramPathToReturnPath.mapValues { (_, v) ->
                widenSet(v, { pair(it, ::collapseCycle) }, { pair(it, ::first) })
            },
        )
    }

    /** How many of this summary's own paths [widenPaths] replaced: every widening is counted. */
    fun widenedPathCount(widened: FunctionSummary): Int =
        paramFieldToReturn.entries.sumOf { (k, v) -> (v - widened.paramFieldToReturn[k].orEmpty()).size } +
            paramPathToReturnPath.entries.sumOf { (k, v) -> (v - widened.paramPathToReturnPath[k].orEmpty()).size }

    fun sameAs(other: FunctionSummary): Boolean =
        paramToReturn == other.paramToReturn &&
            paramToParam == other.paramToParam &&
            paramFieldWrites == other.paramFieldWrites &&
            receiverWrites == other.receiverWrites &&
            sinkEffects == other.sinkEffects &&
            sourceReturns == other.sourceReturns &&
            sanitizes == other.sanitizes &&
            invokedParams == other.invokedParams &&
            // The new channels are compared by their STRUCTURE — which
            // effects exist — never by their witness PATHS. Two bodies
            // declared under one function key (the corpus's duplicated
            // framework stubs) compute the same effects with different site
            // ids; comparing paths made `sameAs` flip every SCC round, and
            // ten stubs came out `recursive-approx` on the merged tree for
            // no semantic difference at all. A witness is a presentation of
            // an effect, chosen deterministically by the last writer.
            paramToReturnPaths.keys == other.paramToReturnPaths.keys &&
            paramToReturnFields == other.paramToReturnFields &&
            paramToReturnFieldPaths.keys == other.paramToReturnFieldPaths.keys &&
            sourceFieldWrites.mapValues { (_, w) -> w.mapTo(sortedSetOf()) { "${it.paramIndex}\u0000${it.suffix}" } } ==
                other.sourceFieldWrites.mapValues { (_, w) -> w.mapTo(sortedSetOf()) { "${it.paramIndex}\u0000${it.suffix}" } } &&
            invokedBinds.map { Triple(it.invokedParam, it.argIndex, it.fromParam ?: it.category) }.toSet() ==
                other.invokedBinds.map { Triple(it.invokedParam, it.argIndex, it.fromParam ?: it.category) }.toSet() &&
            invokedArgSinks.map { Triple(it.invokedParam, it.argIndex, it.effect.copy(path = emptyList())) }.toSet() ==
                other.invokedArgSinks.map { Triple(it.invokedParam, it.argIndex, it.effect.copy(path = emptyList())) }.toSet() &&
            sourceReturnFields == other.sourceReturnFields &&
            sourceReturnFieldPaths.keys == other.sourceReturnFieldPaths.keys &&
            paramFieldToReturn == other.paramFieldToReturn &&
            paramPathToReturnPath == other.paramPathToReturnPath

    /**
     * The may-analysis union with [other]: every effect either summary has,
     * the joined summary has. Used where a consumer can only name the
     * FUNCTION (the deps tier's FQN lookups), never one overload — the
     * honest answer to "what can this name do" is the union, not whichever
     * overload a map happened to keep last. Sorted/merged fields
     * keep the join commutative and deterministic.
     */
    fun join(other: FunctionSummary): FunctionSummary = FunctionSummary(
        function = function,
        paramToReturn = paramToReturn + other.paramToReturn,
        paramToParam = mergeSets(paramToParam, other.paramToParam),
        paramFieldWrites = mergeWith(paramFieldWrites, other.paramFieldWrites) { a, b -> mergeSets(a, b) },
        receiverWrites = mergeSets(receiverWrites, other.receiverWrites),
        // One effect per canonical effect (its witness path aside), the
        // shortest witness chosen, as for every other channel below. A plain
        // concatenation was harmless while joins were one-off unions of
        // overloads; once an SCC joins each round (Summarizer's monotone
        // mode) it appended the same effects every round — layered-app
        // published one flow 30 times, and the growing list kept `sameAs`
        // false so the SCC never settled (atom-tools#95).
        sinkEffects = (sinkEffects + other.sinkEffects)
            .groupBy { it.copy(path = emptyList()) }
            .map { (_, effects) -> effects.minWithOrNull(compareBy({ it.path.size }, { it.path.joinToString(",") }))!! }
            .sortedWith(
                compareBy({ it.paramIndex }, { it.paramPath }, { it.sinkSite }, { it.sinkCalleeFqn }, { it.sinkArgumentIndex }, { it.sinkAccessPath }),
            ),
        // NOT a union: this value is a WITNESS PATH, not a set of effects.
        // `recordSourceReturn` prepends it verbatim to the published slice's
        // trace, so unioning two overloads' paths (a later review —
        // `(a + b).distinct().sorted()`) fabricated a trace out of sites
        // interleaved from two different bodies, ordered by site id: a walk
        // no execution can take, published as evidence. Every other field
        // here is a set and unions soundly; a witness can only be CHOSEN.
        // The choice is the rule `toSummary` already uses when one body
        // offers several witnesses for a category — the shortest, ties
        // broken lexicographically — so the joined path is always a real
        // path of a real overload.
        sourceReturns = mergeWith(sourceReturns, other.sourceReturns) { a, b ->
            listOf(a, b).minWithOrNull(compareBy({ it.size }, { it.joinToString(",") }))!!
        },
        sanitizes = sanitizes + other.sanitizes,
        invokedParams = invokedParams + other.invokedParams,
        // The new channels are effect sets with witness paths — the
        // paths are CHOSEN per canonical key (shortest, lexicographic
        // tie-break), the same rule `toSummary` applies. Unioning two
        // witnesses would fabricate a walk no execution takes.
        paramToReturnPaths = mergeWitnesses(paramToReturnPaths, other.paramToReturnPaths),
        paramToReturnFields = mergeSets(paramToReturnFields, other.paramToReturnFields),
        paramToReturnFieldPaths = mergeWitnesses(paramToReturnFieldPaths, other.paramToReturnFieldPaths),
        sourceFieldWrites = mergeWith(sourceFieldWrites, other.sourceFieldWrites) { a, b ->
            (a + b)
                .groupBy { it.paramIndex to it.suffix }
                .map { (_, writes) -> writes.minWithOrNull(compareBy({ it.path.size }, { it.path.joinToString(",") }))!! }
                .sortedWith(compareBy({ it.paramIndex }, { it.suffix }))
        },
        invokedBinds = run {
            (invokedBinds + other.invokedBinds)
                .groupBy { Triple(it.invokedParam, it.argIndex, it.fromParam ?: -(it.sourceSite ?: -1)) }
                .map { (_, binds) -> binds.minWithOrNull(compareBy({ it.path.size }, { it.path.joinToString(",") }))!! }
                .sortedWith(compareBy({ it.invokedParam }, { it.argIndex }, { it.fromParam ?: -1 }, { it.sourceSite ?: -1 }))
        },
        invokedArgSinks = run {
            (invokedArgSinks + other.invokedArgSinks)
                .groupBy { Triple(it.invokedParam, it.argIndex, it.effect.copy(path = emptyList())) }
                .map { (_, sinks) -> sinks.minWithOrNull(compareBy({ it.effect.path.size }, { it.effect.path.joinToString(",") }))!! }
                .sortedWith(
                    compareBy(
                        { it.invokedParam },
                        { it.argIndex },
                        { it.effect.sinkSite },
                        { it.effect.paramPath },
                    ),
                )
        },
        sourceReturnFields = mergeSets(sourceReturnFields, other.sourceReturnFields),
        // Their witnesses too: left out, both maps defaulted to empty, and an
        // SCC joined each round lost every callee hop from its traces
        // (class-delegation: depth 14 to 8, atom-tools#95 review).
        sourceReturnFieldPaths = mergeWitnesses(sourceReturnFieldPaths, other.sourceReturnFieldPaths),
        paramFieldToReturn = mergeSets(paramFieldToReturn, other.paramFieldToReturn),
        paramFieldToReturnPaths = mergeWitnesses(paramFieldToReturnPaths, other.paramFieldToReturnPaths),
        paramPathToReturnPath = mergeSets(paramPathToReturnPath, other.paramPathToReturnPath),
        // The join answers name-keyed lookups, and the only name-keyed
        // consumer is the deps tier, whose summaries uniformly carry
        // `bytecode` — so the joined origin is this one's.
        origin = origin,
    )

    /** One shortest witness per key, chosen (never unioned). */
    private fun <K> mergeWitnesses(a: Map<K, List<Int>>, b: Map<K, List<Int>>): Map<K, List<Int>> {
        val out = HashMap(a)
        for ((key, path) in b) {
            val existing = out[key]
            out[key] = if (existing == null || path.size < existing.size ||
                (path.size == existing.size && path.joinToString(",") < existing.joinToString(","))
            ) {
                path
            } else {
                existing
            }
        }
        return out
    }

    private fun <K, V> mergeSets(into: Map<K, Set<V>>, other: Map<K, Set<V>>): Map<K, Set<V>> {
        val out = HashMap(into)
        for ((k, v) in other) out[k] = out[k]?.let { it + v } ?: v
        return out
    }

    private fun <K, V> mergeWith(into: Map<K, V>, other: Map<K, V>, merge: (V, V) -> V): Map<K, V> {
        val out = HashMap(into)
        for ((k, v) in other) out[k] = out[k]?.let { merge(it, v) } ?: v
        return out
    }

    /** Projects onto the schema type (param ids `p<i>` over the params list). */
    fun toSchema(): io.cdxgen.kosi.schema.FlowSummary {
        val names = function.params.map { it.name }
        val receiverIndex = function.params.indexOfFirst { it.receiver }
        fun pid(index: Int): String = "p$index"
        return io.cdxgen.kosi.schema.FlowSummary(
            functionId = function.canonicalName,
            function = function.canonicalName,
            parameterNames = names.map { it ?: "p${names.indexOf(it)}" },
            parameterTypes = function.params.map { it.type ?: "" },
            returnType = function.returnType ?: "",
            paramToReturn = paramToReturn.map { pid(it) },
            paramToParam = (paramToParam.flatMap { (from, tos) -> tos.map { "${pid(from)}->${pid(it)}" } } +
                paramFieldWrites.flatMap { (from, tos) ->
                    tos.filterKeys { to -> to != receiverIndex }.flatMap { (_, suffixes) ->
                        if (suffixes.isEmpty()) emptyList() else listOf("${pid(from)}->${pid(tos.keys.first())}")
                    }
                }),
            paramToReceiver = paramFieldWrites
                .filterKeys { from -> receiverIndex in (paramFieldWrites[from] ?: emptyMap()) }
                .keys.map { pid(it) },
            paramToSink = sinkEffects
                .groupBy { pid(it.paramIndex) }
                .mapValues { (_, effects) -> effects.map { it.sinkArgumentIndex }.distinct().sorted() },
            sourceReturns = sourceReturns.keys.sorted(),
            sanitizes = sanitizes.sorted(),
            accessPaths = receiverWrites.entries
                .filter { it.value.isNotEmpty() }
                .associate { (param, suffixes) -> pid(param) to suffixes.sorted().joinToString("|") },
            paramToReturnFields = paramToReturnFields.entries
                .sortedWith(compareBy({ it.key }, { it.value.firstOrNull() ?: "" }))
                .flatMap { (param, suffixes) -> suffixes.sorted().map { "${pid(param)}.${it}" } },
            sourceFieldWrites = sourceFieldWrites.entries
                .sortedWith(compareBy({ it.key }, { it.value.firstOrNull()?.paramIndex ?: 0 }, { it.value.firstOrNull()?.suffix ?: "" }))
                .flatMap { (category, writes) -> writes.sortedWith(compareBy({ it.paramIndex }, { it.suffix })).map { "${pid(it.paramIndex)}.${it.suffix}:${category}" } },
            paramFieldToReturn = paramFieldToReturn.entries
                .sortedWith(compareBy({ it.key }, { it.value.minOrNull() ?: "" }))
                .flatMap { (param, suffixes) -> suffixes.sorted().map { sfx -> "${pid(param)}.$sfx" } },
            sourceReturnFields = sourceReturnFields.entries
                .sortedWith(compareBy({ it.key }, { it.value.minOrNull() ?: "" }))
                .flatMap { (category, suffixes) -> suffixes.sorted().map { sfx -> "$sfx:$category" } },
            invokes = invokedBinds.sortedWith(compareBy({ it.invokedParam }, { it.argIndex }, { it.fromParam ?: -1 }, { it.sourceSite ?: -1 })).map { bind ->
                val from = bind.fromParam?.let { pid(it) } ?: "source:${bind.category}"
                "${pid(bind.invokedParam)}(arg${bind.argIndex})<-$from"
            },
            invokedArgSinks = invokedArgSinks.sortedWith(
                compareBy({ it.invokedParam }, { it.argIndex }, { it.effect.sinkSite }, { it.effect.paramPath }),
            ).map { sink ->
                val path = if (sink.effect.paramPath.isEmpty()) "" else ".${sink.effect.paramPath}"
                "${pid(sink.invokedParam)}(arg${sink.argIndex})$path"
            },
            origin = origin,
        )
    }
}

/**
 * Resolves call sites to workspace callee sets, per the run's dispatch mode.
 * Built ONLY from the KIR's facts — canonical names, jvmDescriptors,
 * `overrides`, enclosing classes and owner flags — with missing facts
 * widening toward MORE candidates, never fewer (the rule).
 */
internal class CallIndex(
    compiled: List<CompiledFunction>,
    private val dispatchMode: String,
    /**
     * EVERY lowered function of the analysed module, bodyless declarations
     * included. The DI facts are SIGNATURE facts — an `@Binds` method is
     * abstract by shape, an interface's methods have no bodies — and reading
     * them off the compiled (bodies-only) list dropped exactly the binding
     * declarations the container exists to read (the fixture's
     * NoopAuditStore smear). Nothing else uses this list; dispatch itself
     * stays over the compiled functions.
     */
    private val allFunctions: List<KirFunction> = compiled.map { it.function },
) {
    private val workspaceClasses: Set<String> = compiled
        .mapNotNull { it.function.enclosingClass }
        .toSortedSet()

    /**
     * VTA's exact-type facts per function: registers whose type is known by
     * CONSTRUCTION (a `KirNew`, a constructor call), propagated through
     * copies, stores, phis and elvis joins to a per-function fixpoint — the
     * same site-local pre-pass the graph runs. Registers with no known
     * type yield an empty set and their sites fall back to the RTA
     * candidate set; unknown never narrows. Keyed by [functionKey], not the
     * canonical name: overloads share a name, and an `associate` here kept
     * the LAST overload's type facts and answered the other's VTA question
     * with them (the sweep's second instance of the shape).
     */
    private val registerTypesByFunction: Map<String, Map<String, Set<String>>> = compiled.associate { cf ->
        val body = cf.blocks
        val types = HashMap<String, MutableSet<String>>()
        val parameters = cf.function.params.mapTo(HashSet()) { it.register }
        fun learn(reg: String, type: String): Boolean = types.getOrPut(reg) { sortedSetOf() }.add(type)
        fun propagate(target: String, source: String?): Boolean {
            if (source == null) return false
            val sourceTypes = types[source] ?: return false
            if (sourceTypes.isEmpty()) return false
            return types.getOrPut(target) { sortedSetOf() }.addAll(sourceTypes)
        }

        var changed = true
        var passes = 0
        while (changed && passes < 8) {
            changed = false
            passes++
            for (block in body) {
                for (ins in block.instructions) {
                    when (ins) {
                        is KirNew -> changed = learn(ins.result, ins.type) || changed
                        is KirCall ->
                            changed = when (ins.callee.kind) {
                                CallKind.CONSTRUCTOR -> learn(ins.result ?: continue, ins.callee.fqn) || changed
                                else -> propagate(ins.result ?: continue, ins.receiver) || changed
                            }

                        is io.cdxgen.kosi.kir.KirAssign -> changed = propagate(ins.result, ins.source) || changed
                        is KirStore -> changed = propagate(ins.target, ins.value) || changed
                        is io.cdxgen.kosi.kir.KirPhi -> for ((_, source) in ins.inputs) changed = propagate(ins.result, source) || changed
                        // A parameter with a default value holds what the caller passes, so the default does not narrow it.
                        is io.cdxgen.kosi.kir.KirElvis -> if (ins.value !in parameters) {
                            changed = propagate(ins.result, ins.value) || changed
                            changed = propagate(ins.result, ins.fallback) || changed
                        }

                        else -> {}
                    }
                }
            }
        }
        functionKey(cf.function) to types
    }

    /** A package-qualified receiver type narrows to chain-form classes by suffix. */
    private fun knownTypes(fn: KirFunction, receiver: String?): Set<String> {
        if (receiver == null) return emptySet()
        val raw = registerTypesByFunction[functionKey(fn)]?.get(receiver).orEmpty()
        if (raw.isEmpty()) return emptySet()
        return raw.flatMap { type -> canonicalClasses(type) }.toSet()
    }

    /**
     * Narrows [candidates] by the receiver's known construction types. Only
     * POSITIVE evidence narrows: an empty intersection means the type facts
     * disagree with the override index, and the override index — the sound
     * superset — wins.
     */
    fun narrowByReceiverType(fn: KirFunction, receiver: String?, candidates: List<KirFunction>): List<KirFunction> {
        val known = knownTypes(fn, receiver)
        if (known.isEmpty()) return candidates
        val narrowed = candidates.filter { f ->
            val owner = f.enclosingClass ?: return@filter false
            known.any { it == owner || owner.startsWith("$it.") || it.endsWith(".$owner") || owner == it }
        }
        return narrowed.ifEmpty { candidates }
    }

    /**
     * Overload candidates by canonical name — the value is the LIST of every
     * overload with that name, so the non-unique key is the point: a call
     * site names an FQN, and narrowing to one body is [targets]' job on
     * descriptor/exactness evidence, never the index's (sweep: the
     * key is correct exactly because nothing reads it as one function).
     */
    private val byCanonical: Map<String, List<KirFunction>> = compiled
        .groupBy { it.function.canonicalName }
        .mapValues { (_, fs) -> fs.map { it.function }.sortedBy { it.jvmDescriptor ?: "" } }

    /**
     * Overridden symbol fqn -> workspace functions with bodies overriding it.
     * The key names a SYMBOL, not one function, and the value is the list of
     * every overrider — a dispatch candidate set, never one body (sweep).
     */
    private val overriders: Map<String, List<KirFunction>> = compiled
        .flatMap { cf -> cf.function.overrides.map { it to cf.function } }
        .groupBy({ it.first }, { it.second })
        .mapValues { (_, fs) -> fs.sortedWith(compareBy({ it.canonicalName }, { it.jvmDescriptor ?: "" })) }

    /** Workspace classes a DI container constructs. */
    val diManagedClasses: Set<String> =
        io.cdxgen.kosi.kir.DiStereotypes.managedClasses(allFunctions)

    /**
     * Declarations by canonical name, BODYLESS INCLUDED — an
     * interface method (`fun findByLastName(...)` on a repository interface)
     * has no body, so the compiled index cannot see it, and the interface
     * sink is declared exactly there.
     */
    val declarationsByCanonical: Map<String, List<KirFunction>> = allFunctions
        .groupBy { it.canonicalName }
        .mapValues { (_, fs) -> fs.sortedWith(compareBy({ it.jvmDescriptor ?: "" }, { it.file }, { it.line })) }

    /** The declared callee (interface methods included); null when foreign. */
    fun declaredCallee(fqn: String, descriptor: String?): KirFunction? {
        val candidates = declarationsByCanonical[fqn] ?: return null
        if (descriptor != null) {
            return candidates.firstOrNull { it.jvmDescriptor == descriptor } ?: candidates.first()
        }
        return candidates.first()
    }

    /** Workspace classes the engine saw constructed: KirNew sites + constructor calls + singletons. */
    private val instantiatedClasses: Set<String> = buildSet {
        for (cf in compiled) {
            for (block in cf.blocks) {
                for (ins in block.instructions) {
                    when (ins) {
                        is KirNew -> addAll(canonicalClasses(ins.type))
                        is KirCall ->
                            if (ins.callee.kind == CallKind.CONSTRUCTOR) {
                                addAll(canonicalClasses(ins.callee.fqn))
                            } else {
                                {}
                            }
                        else -> {}
                    }
                }
            }
            val flags = cf.function.ownerFlags
            val owner = cf.function.enclosingClass
            if (owner != null && flags.any { it == "object" || it == "companion" || it == "enum" }) add(owner)
        }
        // A DI stereotype is a construction site the CONTAINER
        // performs. Without it an injected implementation is a class the run
        // never saw constructed, so RTA dropped it and the taint died at the
        // service boundary — the shape every Spring, Micronaut, Hilt and CDI
        // application has. The same predicate the call graph's dispatch index
        // reads (one question, one answer).
        addAll(diManagedClasses)
    }


    /** A package-qualified type FQN matches the KIR's chain-form classes by suffix. */
    private fun canonicalClasses(typeFqn: String): List<String> =
        workspaceClasses.filter { typeFqn == it || typeFqn.endsWith(".$it") }

    /** Exact dispatch needs positive evidence — the [isExact] rule. */
    private fun isExact(f: KirFunction): Boolean {
        if (f.enclosingClass == null) return true
        if ("final" in f.modifiers) return true
        if (f.visibility == "private") return true
        val flags = f.ownerFlags
        return flags.any { it == "final" || it == "object" || it == "companion" || it == "enum" }
    }

    private val usesRta: Boolean get() = dispatchMode == "rta" || dispatchMode == "vta" || dispatchMode == "auto"

    /**
     * Workspace functions whose bodies can execute at a call site. Static
     * kinds resolve exactly through the canonical index; virtual kinds join
     * the overriding bodies under the mode's narrowing. A constructor has no
     * summary to apply — an empty list is the honest answer, and the pack
     * (constructor sinks) has already matched before this is consulted.
     */
    fun targets(calleeFqn: String, descriptor: String?, kind: CallKind): List<KirFunction> {
        if (kind == CallKind.CONSTRUCTOR) return emptyList()
        val declared = byCanonical[calleeFqn].orEmpty().filter { it.body != null }
        val exact = declared.firstOrNull { descriptor != null && it.jvmDescriptor == descriptor }
            ?: declared.firstOrNull()
        if (kind != CallKind.VIRTUAL) {
            return listOfNotNull(exact)
        }
        if (exact != null && isExact(exact)) return listOf(exact)
        if (dispatchMode == "static" || dispatchMode == "none") return emptyList()
        val candidates = (overriders[calleeFqn].orEmpty() + listOfNotNull(exact))
            .filter { it.body != null }
            .distinctBy { it.canonicalName + "\u0000" + (it.jvmDescriptor ?: "") }
            .sortedWith(compareBy({ it.canonicalName }, { it.jvmDescriptor ?: "" }))
        if (usesRta) {
            // Keep only targets whose owner the run saw instantiated; a class
            // with no constructor site and no singleton flag never executes.
            val ready = candidates.filter { it.enclosingClass == null || it.enclosingClass in instantiatedClasses }
            if (ready.isNotEmpty()) {
                // Remember WHEN the container's binding is what
                // decided the site — survivors all container-managed, and
                // something dropped. The narrowing reason belongs in the
                // trace (a narrowing that rests on an annotation is
                // different evidence from one that rests on a `new`), and
                // only this function knows it.
                if (ready.size < candidates.size &&
                    ready.all { it.enclosingClass != null && it.enclosingClass in diManagedClasses }
                ) {
                    diDecidedSites.add(calleeFqn)
                }
                return ready
            }
        }
        return candidates
    }

    /** Callee FQNs whose target set the DI bindings decided. */
    private val diDecidedSites = java.util.Collections.synchronizedSet(sortedSetOf<String>())

    fun narrowedByDiBinding(calleeFqn: String): Boolean = calleeFqn in diDecidedSites
}

/**
 * The ONE matcher for interface-declared sinks, read by both
 * engines' hosts (the rule: one question, one answer). A declaration
 * matches a pack row when its enclosing INTERFACE's direct supertypes name
 * one (Spring Data: the repository bases) or its own and its owner's
 * annotations do (Room: a @Dao interface's @Query methods).
 */
internal object InterfaceSinks {
    /**
     * The pack-sink SHAPE of an interface-declared sink for one call site —
     * the synthesis both engines' hosts and the slice builder share (one
     * question, one answer).
     */
    fun sinkPatternFor(
        callIndex: CallIndex,
        pack: io.cdxgen.kosi.models.ModelPack,
        ins: KirCall,
    ): io.cdxgen.kosi.models.SinkPattern? {
        val declaration = callIndex.declaredCallee(ins.callee.fqn, ins.callee.descriptor) ?: return null
        if (declaration.body != null) return null
        val row = match(declaration, pack.interfaceSinks) ?: return null
        val arity = if (ins.receiver != null) ins.args.size else ins.args.size - 1
        return io.cdxgen.kosi.models.SinkPattern(
            pattern = ins.callee.fqn,
            category = row.category,
            relevantArguments = (0..arity).toList(),
            receiverType = null,
            severity = row.severity,
        )
    }

    fun match(
        declaration: KirFunction,
        rows: List<io.cdxgen.kosi.models.InterfaceSinkPattern>,
    ): io.cdxgen.kosi.models.InterfaceSinkPattern? {
        if (declaration.enclosingClass == null) return null
        if (!declaration.ownerFlags.any { it == "interface" || it == "fun-interface" }) return null
        for (row in rows) {
            if (row.supertypes.isNotEmpty()) {
                val hit = declaration.supertypes.any { supertype ->
                    row.supertypes.any { it == supertype || supertype.endsWith(".$it") }
                }
                if (hit) return row
            }
            if (row.interfaceAnnotations.isNotEmpty() || row.methodAnnotations.isNotEmpty()) {
                val ownerHit = row.interfaceAnnotations.all { pattern ->
                    declaration.ownerAnnotations.any { it == pattern || it.endsWith(".$pattern") }
                }
                val methodHit = row.methodAnnotations.any { pattern ->
                    declaration.annotations.any { it == pattern || it.endsWith(".$pattern") }
                }
                if (ownerHit && methodHit && (row.interfaceAnnotations.isNotEmpty() || row.methodAnnotations.isNotEmpty())) {
                    return row
                }
            }
        }
        return null
    }
}

/**
 * Computes [FunctionSummary]s: Tarjan's SCC condensation of the call graph,
 * processed in reverse topological order (callees before callers), each SCC
 * iterated to a fixpoint — recursion converges, it does not bail out. A
 * budget caps the per-SCC iterations; a hit stamps the members' summaries
 * `recursive-approx` and is COUNTED over the SCC count (a cap without its
 * population is the shape).
 */
internal class Summarizer(
    private val compiledInOrder: List<CompiledFunction>,
    private val callIndex: CallIndex,
    private val pack: ModelPack,
    private val options: TaintEngine.Options,
    /**
     * The origin stamped on every summary this run computes: `computed` for
     * the workspace tier, `bytecode` for the `--deps` tier — the label
     * the promotion gate reads, so a jar-derived summary is never mistaken
     * for a workspace one.
     */
    private val originLabel: String = SummaryOrigin.COMPUTED,
    /**
     * The `--deps` tier, when present: workspace call sites whose callees
     * resolve to no workspace function look up dependency summaries here, so
     * a workspace summary composes the effects of a call that enters a jar.
     */
    private val deps: TaintEngine.DepsTier? = null,
    /** What static fields carry, from an earlier pass (see [StaticSeeds]). */
    private val staticSeeds: StaticSeeds = StaticSeeds.NONE,
) {
    class Result(
        /** Keyed by [functionKey]: one summary per FUNCTION, never per name. */
        val table: Map<String, FunctionSummary>,
        val sccsProcessed: Int,
        val sccIterationCapHits: Int,
        /** Functions whose summary was skipped: oversized body or state. */
        val skipped: Map<String, Int>,
        /** The diagnostic code whose budget stopped the run early, when one did. */
        val stoppedBy: String? = null,
        /** Composed param paths the depth cap dropped (exact drops). */
        val composedPathDrops: Int = 0,
    )

    /**
     * All overloads by [functionKey]. Previously, this was `associateBy`
     * canonical name — it kept the LAST overload and the other overloads
     * were never summarised at all, while the table's one name-keyed entry
     * answered every overload's call sites with that namesake's effects:
     * a missed flow in one direction (the constant overload's empty summary
     * swallowed the tainted one's) and a confident wrong one in the other.
     */
    private val byKey: Map<String, List<CompiledFunction>> =
        compiledInOrder.groupBy { functionKey(it.function) }

    /**
     * Canonical name -> every function key it can ever have in this run,
     * sorted. A constructor call looks up its class's overloads by name, and
     * scanning the whole table for them cost O(table) per call AND recorded
     * the whole table as the caller's dependency, so any change in an SCC
     * revisited every member that constructs anything (atom-tools#95,
     * http4k). The universe is every compiled key, not the current table, so
     * an overload not yet summarised is still a recorded dependency.
     */
    private val keysByName: Map<String, List<String>> =
        byKey.keys.groupBy { it.substringBefore('\u0000') }.mapValues { (_, v) -> v.sorted() }

    fun compute(): Result {
        // Constructor call edges. `CallIndex.targets` answers empty
        // for CONSTRUCTOR calls (a constructor has no dispatch), so the SCC
        // graph had NO edge from a constructor call site to the synthesised
        // `<init>` body — the caller's SCC could converge before the
        // constructor was ever summarised, and the field-write channel was
        // order-dependent (Box.<init> happened to sort first; Session.<init>
        // did not). The edge resolves the same way the application does: by
        // the class's `<init>` name.
        val constructorKeysByName = compiledInOrder
            .filter { it.function.canonicalName.endsWith(".<init>") }
            .groupBy { it.function.canonicalName }
            .mapValues { (_, cfs) -> cfs.map { functionKey(it.function) }.sorted() }
        val edges = HashMap<String, MutableSet<String>>()
        for (cf in compiledInOrder) {
            val out = edges.getOrPut(functionKey(cf.function)) { sortedSetOf() }
            for (block in cf.blocks) {
                for (ins in block.instructions) {
                    if (ins !is KirCall) continue
                    if (ins.callee.kind == io.cdxgen.kosi.kir.CallKind.CONSTRUCTOR) {
                        constructorKeysByName[ins.callee.fqn + ".<init>"]?.let { out.addAll(it) }
                        continue
                    }
                    for (target in callIndex.targets(ins.callee.fqn, ins.callee.descriptor, ins.callee.kind)) {
                        out.add(functionKey(target))
                    }
                }
            }
        }
        val order = compiledInOrder.map { functionKey(it.function) }.sorted()
        val sccs = Tarjan.sccs(order, edges)

        val table = HashMap<String, FunctionSummary>()
        val skipped = sortedMapOf<String, Int>()
        var capHits = 0
        var composedPathDrops = 0
        var stoppedBy: String? = null
        for (scc in sccs) {
            // The budget is checked between SCCs: a trip keeps every
            // summary already converged and ships them, and the run says so.
            options.shouldStop?.invoke()?.let {
                stoppedBy = it
                break
            }
            val members = scc.sorted()
            // The fixpoint is driven by a WORKLIST over the SCC's own
            // call edges, not by rounds over every member.
            //
            // The round-robin this replaces recomputed `computeSummary` — a
            // full intraprocedural dataflow fixpoint over the whole body —
            // for every member of the SCC on every round, whether or not
            // anything that member reads had changed. In a large SCC almost
            // every one of those recomputations re-derives the identical
            // summary from identical inputs, and the cost is
            // rounds x members x body, with the useful work a small fraction
            // of it. That is the shape profiled to `applySummaryWith`
            // and confirmed was not a hot constant: it is not that a
            // summary application is slow, it is that we do enormously many
            // that cannot possibly change anything.
            //
            // A member is re-examined exactly when a callee it actually
            // calls, inside this SCC, has published a different summary.
            // That is the standard worklist formulation of the SAME least
            // fixed point: same lattice, same transfer function, same
            // result — only the visit ORDER and the number of redundant
            // visits differ. The gates that would catch any drift are the
            // 599 goldens and the corpus digests, not this comment.
            // Who must be re-examined when M changes: whoever READ M.
            //
            // The obvious dependency set is the SCC's call edges, and it is
            // WRONG — measured, not reasoned: built that way, this loop
            // moved `class-delegation`'s dataFlow in all four slots. The
            // edges come from `callIndex.targets`, while `computeSummary`
            // reads the table through the summary application, which
            // resolves a callee by its own rules (delegation forwarders are
            // the case that exposed it). An edge set that is narrower than
            // the reads is under-propagation: a summary changes and someone
            // who depended on it is never revisited.
            //
            // So the dependency is not inferred, it is OBSERVED: each visit
            // records the keys its computation actually looked up, and those
            // are exactly the keys whose change must bring it back. Reads of
            // absent keys count too — that is how a REMOVED summary
            // propagates.
            val dependents = HashMap<String, MutableSet<String>>()
            // Sorted worklist: determinism is a contract here (two runs on
            // one input produce byte-identical evidence), so the visit order
            // may not depend on hash iteration.
            val worklist = java.util.TreeSet<String>(members)
            var rounds = 0
            // The old budget counted PASSES over the SCC; this one counts
            // member visits, so the equivalent ceiling is the old one times
            // the member count. A single-member SCC keeps a usable budget
            // through the lower bound.
            val visitBudget = maxOf(
                options.summaryIterationBudget.toLong() * members.size,
                options.summaryIterationBudget.toLong(),
            )
            val hit = { capHits++ }
            val sccStarted = if (TRACE_SLOW) System.nanoTime() else 0L
            // ADAPTIVE widening (atom-tools#95): an SCC still moving after
            // ADAPTIVE_ROUNDS visits per member WHILE one of its keys holds
            // more than ADAPTIVE_KEY_FACTS facts is growing access paths, not
            // converging — http4k's 17-member InputStream.read cycle ran 170
            // rounds with single visits past four seconds and climbing,
            // bound for the visit budget, whose fallback publishes the last
            // iterate as recursive-approx anyway. Widening from there
            // converges it; an SCC that converges normally (every fixture's)
            // never reaches the switch and keeps exact paths.
            val adaptiveAfter = members.size.toLong() * ADAPTIVE_ROUNDS
            var adaptive = false
            var exploding = false
            var joining = false
            while (worklist.isNotEmpty()) {
                if (!adaptive && !options.pathWidening && exploding && rounds > adaptiveAfter) {
                    adaptive = true
                    skipped.merge("summary-scc-adaptive-widening", 1, Int::plus)
                    if (TRACE_SLOW) System.err.println("TRACE: adaptive-widening scc=${members.size} first=${members.first()}")
                }
                if (rounds++ > visitBudget) {
                    hit()
                    break
                }
                val member = worklist.pollFirst()!!
                // Every table lookup this visit makes is a dependency of
                // this member, recorded as it happens (see `dependents`).
                val reads = ReadRecordingTable(table, keysByName)
                val previousSummary = table[member]
                // Several bodies can share one function key (the
                // corpus's duplicated framework stubs - and, since the
                // primary-constructor synthesis, their `<init>`s with
                // genuinely DIFFERENT parameter lists). The answer for a key
                // is the may-UNION of its bodies (an effect any body has is
                // an effect the key carries), REPLACED by the next visit's
                // union - never accumulated with it, which composes a
                // recursive member's effects into itself and grows without
                // bound.
                var union: FunctionSummary? = null
                for (cf in byKey[member].orEmpty()) {
                    // The same body budget the main analysis enforces — a
                    // function too big to analyse is too big to summarise.
                    val instructionCount = cf.sitesByBlock.values.sumOf { it.size }
                    if (instructionCount > options.maxFunctionInstructions) {
                        skipped.merge("summary-oversized-function", 1, Int::plus)
                        table.remove(member)
                        continue
                    }
                    val started = if (TRACE_SLOW) System.nanoTime() else 0L
                    val analysis = computeSummary(cf, reads, options.pathWidening || adaptive)
                    if (TRACE_SLOW) {
                        val ms = (System.nanoTime() - started) / 1_000_000
                        if (ms >= 200) System.err.println("TRACE: slow-summary ${ms}ms $member scc=${members.size} round=$rounds peakKeyFacts=${analysis.maxKeyFacts} widened=${analysis.pathWidenings}")
                    }
                    composedPathDrops += analysis.composedPathDrops
                    if (analysis.maxKeyFacts > ADAPTIVE_KEY_FACTS) exploding = true
                    if (analysis.exploded) skipped.merge("summary-fact-explosion", 1, Int::plus)
                    if (analysis.pathWidenings > 0) skipped.merge("summary-path-widening", analysis.pathWidenings, Int::plus)
                    if (analysis.overBudget) {
                        // The state or the escape set exploded past its
                        // budget: publish NO summary rather than a partial
                        // one — callers then fall to the labelled unknown
                        // default instead of a silently truncated summary.
                        skipped.merge(analysis.overBudgetLabel, 1, Int::plus)
                        table.remove(member)
                        // Measurement aid: name the functions the
                        // degradation touches, on stderr, only under
                        // KOSI_TRACE — a number without names invited nobody
                        // to ask what the budget cost.
                        if (!System.getenv("KOSI_TRACE").isNullOrBlank() && analysis.overBudgetLabel == "summary-effect-budget") {
                            System.err.println("TRACE: summary-effect-budget dropped $member")
                        }
                        continue
                    }
                    val next = analysis.summary
                    union = union?.join(next) ?: next
                }
                // Record what this visit depended on, so a later change to
                // any of it brings this member back.
                // Self-dependency is kept, not filtered out: an SCC member
                // that reads its OWN summary is a recursive function, and
                // when its summary moves it must be recomputed against the
                // new one — which is precisely what the round-robin did for
                // free on the next pass.
                for (key in reads.observed) {
                    dependents.getOrPut(key) { sortedSetOf() }.add(member)
                }
                // MONOTONE past the adaptive point (atom-tools#95): a visit
                // REPLACES the member's summary, which is right while the SCC
                // is settling, but a recursive SCC can then OSCILLATE forever
                // (http4k: BodyTest's read ran paramFieldToReturn 27, 5, 16,
                // 21, 5, 10 ... for 546 rounds, to the visit budget). Joining
                // the previous summary from there makes the iteration
                // ascending, so it converges; a join only ADDS effects, so no
                // flow is dropped (one an earlier iterate had may be kept: an
                // over-approximation). SCCs that settle first never reach it.
                if (union != null && previousSummary != null && rounds > adaptiveAfter) {
                    if (!joining) {
                        joining = true
                        skipped.merge("summary-scc-join", 1, Int::plus)
                    }
                    union = previousSummary.join(union)
                }
                if (union != null && adaptive) {
                    val widened = union.widenPaths()
                    union.widenedPathCount(widened).takeIf { it > 0 }?.let { skipped.merge("summary-path-widening", it, Int::plus) }
                    union = widened
                }
                val nowSummary = if (union != null) union else table[member]
                if (union != null) table[member] = union
                // A change is a change in EITHER direction: a new or altered
                // summary, or one a budget removed. Both alter what a
                // dependent would compute, so both must propagate.
                val movedOn = when {
                    previousSummary == null && nowSummary == null -> false
                    previousSummary == null || nowSummary == null -> true
                    else -> !nowSummary.sameAs(previousSummary)
                }
                if (movedOn) worklist.addAll(dependents[member].orEmpty())
            }
            if (TRACE_SLOW) {
                val ms = (System.nanoTime() - sccStarted) / 1_000_000
                if (ms >= 1000) System.err.println("TRACE: slow-scc ${ms}ms members=${members.size} rounds=$rounds first=${members.first()}")
            }

            if (rounds > visitBudget) {
                // The last iterate is what callers saw: honest, but labelled
                // — on the WORKSPACE tier. The `--deps` tier keeps
                // `origin=bytecode` (the PRODUCER the gate reads; flipping it
                // would hide which summaries come from jars at all): its
                // approximation stays visible in sccIterationCapHits over
                // sccsProcessed, which the tier publishes.
                if (originLabel == SummaryOrigin.COMPUTED) {
                    for (member in members) {
                        table[member]?.let { current ->
                            if (current.origin == SummaryOrigin.COMPUTED) {
                                table[member] = current.withOrigin(SummaryOrigin.RECURSIVE_APPROX)
                            }
                        }
                    }
                }
            }
        }
        return Result(table, sccs.size, capHits, skipped, stoppedBy, composedPathDrops)
    }

    private fun FunctionSummary.withOrigin(origin: String): FunctionSummary = FunctionSummary(
        function, paramToReturn, paramToParam, paramFieldWrites, receiverWrites, sinkEffects,
        sourceReturns, sanitizes, invokedParams, origin,
        paramToReturnPaths, paramToReturnFields, paramToReturnFieldPaths, sourceFieldWrites, invokedBinds,
        invokedArgSinks, sourceReturnFields, emptyMap(), paramFieldToReturn, emptyMap(), paramPathToReturnPath,
    )

    /**
     * One summary iterate: the same forward, field-sensitive fixpoint the
     * main engine runs, seeded with a fact per parameter and driven by the
     * summary handler (pack entries first, then callee summaries, then the
     * unknown default). Escapes are recorded in the final sweep, at fixpoint.
     * Returns the summary, the over-budget LABEL (which budget tripped),
     * whether any budget tripped — a tripped budget drops the summary whole —
     * and how many composed paths the depth cap dropped.
     */
    private class SummaryOutcome(
        val summary: FunctionSummary,
        val overBudgetLabel: String,
        val overBudget: Boolean,
        val composedPathDrops: Int,
        val pathWidenings: Int,
        /** The largest fact set any one key held at the end of the visit. */
        val maxKeyFacts: Int,
        /** The visit crossed [EXPLOSION_KEY_FACTS] and widened itself. */
        val exploded: Boolean,
    )

    /**
     * A read-through view of the summary table that remembers which
     * keys were looked up.
     *
     * The worklist needs the data dependence of one visit, and the only
     * authority on that is the computation itself — inferring it from the
     * call edges was measurably wrong (`class-delegation` moved in all four
     * slots, because the summary application resolves a delegation
     * forwarder's callee by a key the edge builder never produced). Reads of
     * ABSENT keys are recorded too: a caller that asked for a summary and
     * found none must be revisited when one appears, and when one is removed.
     */
    private class ReadRecordingTable(
        private val backing: Map<String, FunctionSummary>,
        private val keysByName: Map<String, List<String>>,
    ) : Map<String, FunctionSummary>, OverloadIndex {
        val observed = HashSet<String>()

        override fun keysNamed(canonicalName: String): List<String> {
            val keys = keysByName[canonicalName].orEmpty()
            observed.addAll(keys)
            // The by-name key too: a lookup that finds nothing still depends
            // on that key appearing.
            observed.add(functionKeyByName(canonicalName))
            return keys.filter { backing.containsKey(it) }
        }

        override fun get(key: String): FunctionSummary? {
            observed.add(key)
            return backing[key]
        }

        override fun containsKey(key: String): Boolean {
            observed.add(key)
            return backing.containsKey(key)
        }

        // The rest delegate. Whole-map traversals record everything, which
        // is conservative in the safe direction: too many revisits costs
        // time, too few costs correctness.
        override val entries: Set<Map.Entry<String, FunctionSummary>>
            get() = backing.entries.also { observed.addAll(backing.keys) }
        override val keys: Set<String> get() = backing.keys.also { observed.addAll(backing.keys) }
        override val values: Collection<FunctionSummary>
            get() = backing.values.also { observed.addAll(backing.keys) }
        override val size: Int get() = backing.size
        override fun isEmpty(): Boolean = backing.isEmpty()
        override fun containsValue(value: FunctionSummary): Boolean {
            observed.addAll(backing.keys)
            return backing.containsValue(value)
        }
    }

    private fun computeSummary(cf: CompiledFunction, table: Map<String, FunctionSummary>, widen: Boolean = options.pathWidening): SummaryOutcome {
        val analysis = SummaryAnalysis(cf, table, callIndex, pack, options, originLabel, deps, widen, staticSeeds)
        analysis.run()
        if (analysis.traceCosts.isNotEmpty()) {
            val top = analysis.traceCosts.entries.sortedByDescending { it.value[0] }.take(8)
            System.err.println("TRACE: fn-costs endEpochMs=${System.currentTimeMillis()} ${cf.function.canonicalName} " + top.joinToString("; ") { (k, v) -> "${v[0] / 1_000_000}ms x${v[1]} maxFacts=${v[2]} $k" })
        }
        val exact = analysis.toSummary()
        val summary = if (analysis.exploded) exact.widenPaths() else exact
        return SummaryOutcome(
            summary, analysis.overBudgetLabel, analysis.stateOverBudget, analysis.composedPathDrops,
            // Every widening is counted: the normaliser's, each collapsed
            // cycle, and the published summary's own widened paths.
            analysis.pathWidenings + analysis.calleeWidenings + analysis.ops.collapsed + exact.widenedPathCount(summary),
            analysis.maxKeyFacts(), analysis.exploded,
        )
    }
}

/** Tarjan's SCC, iterative, over sorted adjacency for determinism. */
internal object Tarjan {

    fun sccs(nodes: List<String>, edges: Map<String, Set<String>>): List<List<String>> {
        val index = HashMap<String, Int>()
        val low = HashMap<String, Int>()
        val onStack = HashSet<String>()
        val stack = ArrayDeque<String>()
        val out = mutableListOf<List<String>>()
        var counter = 0
        for (root in nodes) {
            if (index.containsKey(root)) continue
            // (node, successor cursor) frame stack — no recursion.
            val frames = ArrayDeque<Pair<String, MutableIterator<String>>>()
            fun push(node: String) {
                index[node] = counter
                low[node] = counter
                counter++
                stack.addLast(node)
                onStack.add(node)
                frames.addLast(node to edges[node].orEmpty().toSortedSet().iterator())
            }
            push(root)
            while (frames.isNotEmpty()) {
                val (node, cursor) = frames.last()
                if (cursor.hasNext()) {
                    val next = cursor.next()
                    if (!index.containsKey(next)) {
                        push(next)
                    } else if (next in onStack) {
                        low[node] = minOf(low[node] ?: 0, index[next] ?: 0)
                    }
                } else {
                    frames.removeLast()
                    if (frames.isNotEmpty()) {
                        val parent = frames.last().first
                        low[parent] = minOf(low[parent] ?: 0, low[node] ?: 0)
                    }
                    if (low[node] == index[node]) {
                        val component = mutableListOf<String>()
                        while (true) {
                            val member = stack.removeLast()
                            onStack.remove(member)
                            component.add(member)
                            if (member == node) break
                        }
                        out.add(component)
                    }
                }
            }
        }
        return out
    }
}

/** Summary facts derive along field reads of their parameter roots only. */
internal class SummaryFactOps(
    /** `--dataflow-path-widening`, or an exploded analysis: collapse repeated segments ([collapseCycle]). */
    private val collapse: () -> Boolean = { false },
) : FactOps<SummaryFact> {
    constructor(collapseCycles: Boolean) : this({ collapseCycles })
    private val collapseCycles: Boolean get() = collapse()

    /** DISTINCT derived paths a cycle collapse coarsened: counted, as every widening is. */
    private val collapsedPaths = HashSet<String>()
    val collapsed: Int get() = collapsedPaths.size

    override fun categoryOf(fact: SummaryFact): String = fact.category

    override fun deriveOnFieldRead(fact: SummaryFact, suffix: String): SummaryFact? = fact.param?.let {
        val path = joinPath(fact.path, suffix, collapseCycles)
        if (collapseCycles && path != joinPath(fact.path, suffix)) collapsedPaths.add("${fact.param}\u0000${joinPath(fact.path, suffix)}")
        fact.withPath(path)
    }

    companion object {
        /** Exact paths: what every run uses unless widening is asked for. */
        val EXACT = SummaryFactOps({ false })
    }
}

/**
 * Access-path bounding for summary facts (`--dataflow-path-widening` for
 * every summary; in a default run, only where a visit explodes or an SCC
 * keeps growing — atom-tools#95). A value reached through many fields across
 * a wide dispatch (http4k's InputStream decorators: 38 `read` targets)
 * derives one fact per path combination, over a thousand per key, and a
 * summary pass over http4k's core did not finish in five minutes. Widening:
 *
 *  1. CYCLE COLLAPSE ([collapseCycle]): a repeated segment ends the path
 *     at `*` (`buffer.buffer.x` is `buffer.*`);
 *  2. SUBSUMPTION: `p.*` beside `p.x` and `p.x.*` keeps only `p.*`;
 *  3. WIDENING past [WIDEN_AT] paths for one (param, site, category):
 *     paths of depth two or more become their first segment plus `.*`, and
 *     past it again the group is `*`.
 *
 * Why it is not the default for every summary: precision. A widened path
 * (`a.*`) matches every deeper reader and writer ([FlowState.factsOf]), so
 * it can add a flow and never drops one — until that lookup existed a
 * widened fact MISSED deeper readers (class-delegation's `twoWrappersDeep`
 * under this flag; default-mode explosions too, atom-tools#95 review). A
 * default run widens only a visit that explodes or an SCC that keeps
 * growing. Every widening is COUNTED as `summary-path-widening` in
 * `dataFlow.stats.truncations` — the normaliser's, each collapsed cycle and
 * each widened summary path — and the option is written into the report's
 * `options`.
 */
internal object SummaryPaths {
    const val WIDEN_AT = 64

    /** Returns how many paths it subsumed or widened. */
    fun normalize(set: java.util.TreeSet<SummaryFact>): Int {
        // Each (param, site, category) group is computed on its own path set
        // and only its changes touch [set]: O(n log n). The first version
        // re-filtered the whole set once per group, quadratic in the number
        // of groups (46 s for one dagger visit, atom-tools#95).
        var widened = 0
        val groups = LinkedHashMap<Triple<Int?, Int?, String>, MutableList<SummaryFact>>()
        for (f in set) groups.getOrPut(Triple(f.param, f.site, f.category)) { mutableListOf() }.add(f)
        for (facts in groups.values) {
            if (facts.size < 2) continue
            val paths = facts.mapTo(java.util.TreeSet()) { it.path }
            // 1. Subsumption by a star path.
            val stars = paths.mapNotNullTo(HashSet()) { p -> if (p == "*") "" else if (p.endsWith(".*")) p.removeSuffix(".*") else null }
            if (stars.isNotEmpty()) {
                // Covered when a PROPER dot-boundary prefix of the path is a
                // star root: each path tests its own prefixes against the
                // set, O(paths x depth). Testing every star against every
                // path was quadratic (the rest of bridge.into's 86 s).
                val coversAll = "" in stars
                val before = paths.size
                paths.removeIf { p ->
                    if (p.isEmpty() || p == "*") return@removeIf false
                    if (coversAll) return@removeIf true
                    var i = p.indexOf('.')
                    while (i > 0) {
                        val prefix = p.substring(0, i)
                        if (prefix in stars && p != "$prefix.*") return@removeIf true
                        i = p.indexOf('.', i + 1)
                    }
                    false
                }
                widened += before - paths.size
            }
            // 2. Widening past the budget: first segment plus `*`, then `*`.
            var replaced = 0
            if (paths.size > WIDEN_AT) {
                val wide = java.util.TreeSet<String>()
                for (p in paths) {
                    val w = if (p.isEmpty() || p == "*" || '.' !in p) p else p.substringBefore('.') + ".*"
                    if (w != p) replaced++
                    wide.add(w)
                }
                paths.clear()
                paths.addAll(wide)
                if (paths.size > WIDEN_AT) {
                    replaced += paths.count { it.isNotEmpty() && it != "*" }
                    paths.removeIf { it.isNotEmpty() && it != "*" }
                    paths.add("*")
                }
            }
            widened += replaced
            val template = facts.first()
            for (f in facts) if (f.path !in paths) set.remove(f)
            val present = facts.mapTo(HashSet()) { it.path }
            for (p in paths) if (p !in present) set.add(template.withPath(p))
        }
        return widened
    }
}

/**
 * Joins two access-path suffixes, COLLAPSING to `*` past
 * [AccessPath.DEFAULT_DEPTH] elements — the same cap
 * [io.cdxgen.kosi.kir.AccessPath.of] applies to every path built from KIR.
 *
 * this was the one path builder in the engine with no cap, and it
 * was harmless only because nothing RECORDED the result. The moment
 * `paramFieldToReturn` published it, a decorator that forwards to its own
 * interface (`class W(val inner: I): I` — http4k's shape, and every
 * `by`-delegation wrapper) made the SCC fixpoint chase
 * `inner`, `inner.inner`, `inner.inner.inner`, … forever: the summary never
 * converged, the iteration budget tripped, and the members shipped EMPTY
 * under `origin=recursive-approx`. A wrapper around an interface summarised
 * as "does nothing" is worse than an approximation — it is a silent zero.
 */
/**
 * reads "register at access path" in the SUMMARY engine, which
 * carries a value's path in two different places and needs both.
 *
 *  - on the FACT, when the value came from a parameter — an entry fact is
 *    bare and a `fieldget` of `p` derives a fact whose path is `p`;
 *  - on the KEY, when a callee's summary DEPOSITED it there ('s
 *    `paramToReturnFields`, and the path-to-path channel below).
 *
 * A caller that consulted only one representation saw half the state. That
 * is why the layered fixture's flow died between its mapper and its getter
 * while both worked alone: the mapper writes the key, the getter reads the
 * fact.
 */
internal fun readAtPath(
    state: FlowState<SummaryFact>,
    register: String,
    path: String,
    aliases: Set<String> = setOf(register),
    ops: SummaryFactOps = SummaryFactOps.EXACT,
): Pair<TaintKey, List<SummaryFact>> {
    val out = mutableListOf<SummaryFact>()
    // One join per DISTINCT fact path, not per fact: the bare key's facts
    // routinely share a path and differ only in param, site or category, and
    // this call runs once per recorded suffix of every applied summary (the
    // hottest frame on http4k, atom-tools#95). Same facts, same order.
    val joined = HashMap<String, SummaryFact?>()
    for (base in aliases.sorted()) {
        out += state.factsOf(TaintKey(base, path))
        for (fact in state.factsOf(TaintKey(base, ""))) {
            if (fact.param == null) continue
            val template = joined.getOrPut(fact.path) { ops.deriveOnFieldRead(fact, path) } ?: continue
            out += if (template.param == fact.param && template.site == fact.site && template.category == fact.category) {
                template
            } else {
                fact.withPath(template.path)
            }
        }
    }
    return TaintKey(register, path) to out.distinct()
}

internal fun joinPath(prefix: String, suffix: String, collapseCycles: Boolean = false): String =
    when {
        prefix.isEmpty() -> suffix
        suffix.isEmpty() -> prefix
        collapseCycles -> capPath(collapseCycle("$prefix.$suffix"))
        else -> capPath("$prefix.$suffix")
    }

/**
 * `--dataflow-path-widening` only ([SummaryPaths]): ends a path at its first
 * repeated segment (`buffer.buffer.x` is `buffer.*`, `next.value.next` is
 * `next.*`), and nothing extends a `*`. A recursive structure otherwise
 * derives one fact per unrolling until the depth cap.
 */
internal fun collapseCycle(path: String): String {
    if (path.indexOf('.') < 0) return path
    val segments = path.split('.')
    val seen = HashSet<String>()
    for ((i, segment) in segments.withIndex()) {
        if (segment == "*") return if (i == segments.size - 1) path else segments.subList(0, i + 1).joinToString(".")
        if (!seen.add(segment)) return segments.subList(0, i).joinToString(".") + ".*"
    }
    return path
}


/** Collapses an access path to `*` beyond the KIR's default depth. */
internal fun capPath(path: String): String {
    if (path.isEmpty()) return path
    // Allocation-free. This is called once per derived fact per field
    // read, which on a DSL-heavy repo is the hottest line in the engine
    // (jstack on koin lands here repeatedly), and the readable version
    // allocated THREE objects every call — the `split` list, the `take`
    // list, and the joined string — to answer a question about dot counts
    // that needs none of them. Same answer, character for character; the
    // 599 goldens are what says so.
    //
    // (tried a memo over the old body and measured no gain on a repo
    // that already completed. Not allocating at all is a different fix from
    // caching the allocation, and it is measured below on one that did not.)
    val depth = io.cdxgen.kosi.kir.AccessPath.DEFAULT_DEPTH
    var dots = 0
    for (i in path.indices) if (path[i] == '.') dots++
    val size = dots + 1
    if (size <= depth) return path
    if (size == depth + 1 && path.length >= 2 && path[path.length - 1] == '*' && path[path.length - 2] == '.') {
        return path
    }
    var seen = 0
    for (i in path.indices) {
        if (path[i] == '.') {
            seen++
            if (seen == depth) return path.substring(0, i) + ".*"
        }
    }
    return path
}

/**
 * The summary-mode analysis of one function. It is the ONE shared transfer
 * ([FlowTransfer]) over [SummaryFact]s — the reporting engine's transfer and
 * this one are the same function; the summary's own work is in the
 * host callbacks: parameter seeds at entry, escape recording at sinks,
 * returns, field writes and invokes, and callee summary application.
 */
internal class SummaryAnalysis(
    private val cf: CompiledFunction,
    private val table: Map<String, FunctionSummary>,
    private val callIndex: CallIndex,
    pack: ModelPack,
    private val options: TaintEngine.Options,
    /** The origin this tier's summaries carry (`computed`, or `bytecode` for the `--deps` tier). */
    private val originLabel: String = SummaryOrigin.COMPUTED,
    /** The `--deps` tier, for call sites whose callee lives in a jar. */
    private val deps: TaintEngine.DepsTier? = null,
    /** Path widening for this analysis: the option, or the SCC's adaptive switch (see Summarizer). */
    private val widen: Boolean = options.pathWidening,
    /** What static fields carry into this function (see [StaticSeeds]). */
    private val staticSeeds: StaticSeeds = StaticSeeds.NONE,
) : TransferHost<SummaryFact, Boolean> {

    override fun staticSeedsAt(base: String, suffix: String): List<Pair<String, String>> =
        staticSeeds.birthsAt(base, suffix)

    /**
     * True once a key in THIS analysis passed [EXPLOSION_KEY_FACTS] facts
     * (atom-tools#95: http4k's ChaosTriggers held 1,034,543 on one key, a
     * `Function1.invoke` dispatch joining every lambda's field paths). From
     * then on this visit widens as if `--dataflow-path-widening` were on, and
     * the summary it publishes is path-widened; counted as
     * `summary-fact-explosion`. No fixture comes near the threshold.
     */
    var exploded = false
        private set

    /** Facts derived through callee summaries in this visit; see [EXPLOSION_DERIVATIONS]. */
    private var derivations = 0L
    private fun noteDerivations(n: Int) {
        derivations += n
        if (!exploded && derivations > EXPLOSION_DERIVATIONS) exploded = true
    }

    /** Callee summaries in widened form, once this visit widens (identity: summaries are immutable). */
    private val widenedSummaries = java.util.IdentityHashMap<FunctionSummary, FunctionSummary>()
    override val ops = SummaryFactOps { widen || exploded }

    /**
     * The largest fact set one key reached while callee summaries were
     * applied: the adaptive widening's explosion signal. Measured at the
     * application, not at the end of the visit, because a strong update
     * later in the body overwrites the key that exploded.
     */
    private var peakKeyFacts = 0

    /** `KOSI_TRACE_FN` diagnostics: callee -> [nanos, applications, max result facts]. */
    val traceCosts = LinkedHashMap<String, LongArray>()
    fun maxKeyFacts(): Int = maxOf(peakKeyFacts, state.map.values.maxOfOrNull { it.size } ?: 0)

    /** Facts [SummaryPaths] widened in this analysis; published as `summary-path-widening`. */
    var pathWidenings: Int = 0
        private set

    /** Callee summary paths this visit applied in widened form (counted once per summary). */
    var calleeWidenings = 0
        private set
    /**
     * Each set's size after its last normalisation, by identity: a set is
     * normalised again only once it has DOUBLED since, so the grouping pass
     * is amortised over insertions instead of rerun on every one (it was
     * the next hot frame on http4k once widening engaged). Deterministic:
     * the same insertions reach the same sizes in the same order.
     */
    private val normalizedAt = java.util.IdentityHashMap<java.util.TreeSet<SummaryFact>, Int>()

    override val normalizer: ((java.util.TreeSet<SummaryFact>) -> Unit)? = normalize@{ set ->
        if (!widen && !exploded) {
            if (set.size <= EXPLOSION_KEY_FACTS) return@normalize
            exploded = true
        }
        val last = normalizedAt[set]
        if (last != null && set.size < last * 2) return@normalize
        pathWidenings += SummaryPaths.normalize(set)
        normalizedAt[set] = maxOf(set.size, NORMALIZE_AT)
    }
    override val pack = pack
    override val unknownCallPropagate = options.unknownCallPropagate
    override val fieldSensitive = options.accessPathDepth > 0
    override fun aliasClass(register: String): Set<String> = aliases.aliasClass(register)
    override fun lambdaTargets(register: String): List<String> = aliases.lambdaTargets(register)

    /**
     * One summary lookup for a call site: the dispatch targets' summaries
     * joined per effect is the CALLER's job; here a single named summary is
     * enough for the alias feed (constructor field writes, param returns).
     * Constructors resolve by `<init>` name — the call site's descriptor is
     * the constructor-CALL shape, which no declared `<init>` matches.
     */
    /**
     * The joined summary per callee, for this visit. The table does not
     * change while one body is analysed, and a call inside a loop is applied
     * on every fixpoint iteration: re-joining a wide dispatch's summaries
     * each time (http4k's bridge `into` reads an InputStream in a loop, over
     * every `read` in the tree) cost 88 s in one visit. The first lookup
     * records the dependencies, exactly as before.
     */
    private val summaryForCallMemo = HashMap<Triple<String, String?, io.cdxgen.kosi.kir.CallKind>, FunctionSummary?>()

    private fun summaryForCall(ins: KirCall): FunctionSummary? {
        val key = Triple(ins.callee.fqn, ins.callee.descriptor, ins.callee.kind)
        if (summaryForCallMemo.containsKey(key)) return summaryForCallMemo[key]
        return computeSummaryForCall(ins).also { summaryForCallMemo[key] = it }
    }

    private fun computeSummaryForCall(ins: KirCall): FunctionSummary? {
        if (ins.callee.kind == io.cdxgen.kosi.kir.CallKind.CONSTRUCTOR) {
            val name = ins.callee.fqn + ".<init>"
            val overloads = (table as? OverloadIndex)?.keysNamed(name)
                ?: table.keys.filter { it.substringBefore('\u0000') == name }
            // May-union across the class's constructor overloads: the site
            // cannot narrow by descriptor, so every overload's writes hold.
            var joined: FunctionSummary? = null
            for (k in overloads.sorted()) {
                val s = table[k] ?: continue
                joined = if (joined == null) s else joined.join(s)
            }
            return joined
        }
        val targets = callIndex.targets(ins.callee.fqn, ins.callee.descriptor, ins.callee.kind)
        var joined: FunctionSummary? = null
        for (target in targets) {
            val s = table[functionKey(target)] ?: continue
            joined = if (joined == null) s else joined.join(s)
        }
        return joined
    }

    private val chain = HashMap<ChainKey<SummaryFact>, Move>()
    private val state = FlowState<SummaryFact>().also { it.normalize = normalizer }

    /** Upstream paths for facts born at summary applications inside this body. */
    private val upstream = HashMap<SummaryFact, List<Int>>()

    // ---- recorded escapes (the summary's content) --------------------------

    private val paramToReturn = sortedSetOf<Int>()
    private val paramToParam = HashMap<Int, MutableSet<Int>>()
    private val paramFieldWrites = HashMap<Int, MutableMap<Int, MutableSet<String>>>()
    private val receiverWrites = HashMap<Int, MutableSet<String>>()

    /** Records param i's taint stored into param [toParam]'s object at [suffix]. */
    private fun recordFieldWrite(fromParam: Int, toParam: Int, suffix: String) {
        paramFieldWrites.getOrPut(fromParam) { LinkedHashMap() }.getOrPut(toParam) { sortedSetOf() }.add(suffix)
        val receiverIndex = cf.function.params.indexOfFirst { it.receiver }
        if (toParam == receiverIndex) {
            receiverWrites.getOrPut(fromParam) { sortedSetOf() }.add(suffix)
        }
    }
    private val sinkEffects = LinkedHashMap<SummarySinkEffect, SummarySinkEffect>()

    /** Witness paths for returning parameters (the callee's hops). */
    private val paramToReturnPaths = HashMap<Int, MutableList<List<Int>>>()

    /** Parameter-object FIELDS reaching the return's same field. */
    private val paramToReturnFields = HashMap<Int, MutableSet<String>>()

    /** Witness paths for the field channel, keyed `param\u0000suffix`. */
    private val paramToReturnFieldPaths = HashMap<String, MutableList<List<Int>>>()

    /** Source-born field writes into parameters' objects. */
    private val sourceFieldWrites = HashMap<String, MutableList<SourceFieldWrite>>()

    /** Source-born taint reaching the RETURN's fields. */
    private val sourceReturnFields = HashMap<String, MutableSet<String>>()

    /** Witness path per source-return field, keyed `category\u0000suffix`. */
    private val sourceReturnFieldPaths = HashMap<String, MutableList<List<Int>>>()

    /** Parameter i's FIELD reaching the return value. */
    private val paramFieldToReturn = HashMap<Int, MutableSet<String>>()

    /** Witness path per field-to-return channel, keyed `param\u0000suffix`. */
    private val paramFieldToReturnPaths = HashMap<String, MutableList<List<Int>>>()

    /** Parameter i's FIELD reaching a FIELD of the return. */
    private val paramPathToReturnPath = HashMap<Int, MutableSet<String>>()

    /** What the body passes when it invokes function-valued parameters. */
    private val invokedBinds = LinkedHashMap<String, InvokeBind>()

    /**
     * The function's alias classes — computed once per analysis from
     * the CFG and the CURRENT summary table (the table's paramToReturn feeds
     * it; each iterate's aliases are therefore deterministic in the
     * iterate).
     */
    private val aliases: AliasAnalysis by lazy {
        AliasAnalysis(cf) { ins -> summaryForCall(ins) }.also { it.run() }
    }

    /**
     * One witness per (param, sink site, category, argument, access path):
     * a recursive body produces a witness per unrolling, and publishing all
     * of them is N slices for ONE flow. The shortest path wins — the most
     * direct trace, and the value that STABILIZES under path truncation.
     *
     * bounds, both applied before the map grows:
     * 1. A composed `paramPath` deeper than [paramPathCap] — the deepest
     *    path the LOWERING can put on a fact key — is DROPPED, exactly. At
     *    application time the caller looks up
     *    `TaintKey(register, effect.paramPath)`, so an effect whose path no
     *    key can spell never matches a fact, in either engine. This was the
     *    fuel of the explosion: composing
     *    FragmentManagerImpl's recursive cluster appended another
     *    `.mActive.mChildFragmentManager...` segment per iteration
     *    (depth 8 -> 15 while the cap is 6), every deeper join a NEW map
     *    key, 8k entries -> 68M in one function.
     * 2. The map itself is budgeted like the state: past
     *    [TaintEngine.Options.maxSummarySinkEffects] entries the summary is
     *    marked over-budget and dropped WHOLE by the Summarizer — callers
     *    fall to the labelled unknown default; a partial escape set is
     *    never published.
     */
    private fun recordEffect(effect: SummarySinkEffect) {
        if (paramPathDepth(effect.paramPath) > paramPathCap) {
            // The drop is EXACT (an effect deeper than the deepest
            // fact-key path can never match one), but until now it was also
            // invisible — a degradation nobody could count. The run publishes
            // the per-run total as `composed-path-depth` in
            // stats.truncations, so the cap's cost is a number every report
            // carries, not an assumption.
            composedPathDrops++
            return
        }
        if (sinkEffects.size >= options.maxSummarySinkEffects) {
            stateOverBudget = true
            overBudgetLabel = "summary-effect-budget"
            return
        }
        val canonical = effect.copy(path = emptyList(), paramPath = effect.paramPath)
        val existing = sinkEffects[canonical]
        if (existing == null || effect.path.size < existing.path.size) {
            sinkEffects[canonical] = effect
        }
    }

    /**
     * The deepest path a FACT KEY can carry, which is what an effect's
     * `paramPath` is looked up against. It is set by the LOWERING, not by
     * `Options.accessPathDepth` (which only switches field sensitivity on
     * and off — nothing truncates a key to it): every key path renders one
     * [AccessPath], and `AccessPath.of` keeps at most
     * [AccessPath.DEFAULT_DEPTH] elements and appends `*` when it cuts. So
     * `job.a.b.c.d.e.f` is the key `a.b.c.d.e.*` — SIX segments, formable
     * on both sides of a call — and capping at the option's 5 dropped that
     * escape and lost the flow with it (pinned by
     * `aCollapsedAccessPathEscapeStillFiresAcrossTheBoundary`). Deeper than
     * this is unformable, so dropping it is exact; composition only ever
     * makes a path longer, so dropping early is monotone-safe.
     */
    private val paramPathCap: Int = AccessPath.DEFAULT_DEPTH + 1

    private fun paramPathDepth(path: String): Int = if (path.isEmpty()) 0 else path.count { it == '.' } + 1

    /** Caps a composed path at the trace budget, keeping the SINK end: the source side is re-anchored at slice build. */
    private fun stabilize(path: List<Int>): Pair<List<Int>, Boolean> =
        if (path.size > options.maxTraceNodes) path.takeLast(options.maxTraceNodes) to true else path to false
    private val sourceReturns = HashMap<String, MutableList<List<Int>>>()
    private val sanitizes = sortedSetOf<String>()
    private val invokedParams = sortedSetOf<Int>()

    private var capHit = false

    /**
     * True when the analysis state (registers x facts) blew past
     * [TaintEngine.Options.maxSummaryStateEntries], or the escape set past
     * [TaintEngine.Options.maxSummarySinkEffects]: real-repo functions can
     * push either into gigabytes, and an OOM crash is the one degradation
     * worse than a missing summary. The summary is then dropped entirely
     * (callers fall to the labelled default), never partially published.
     */
    var stateOverBudget: Boolean = false
        private set

    /** Which budget tripped — the skipped-count label the run publishes. */
    var overBudgetLabel: String = "summary-state-budget"
        private set

    /** Composed param paths dropped by [paramPathCap] in this analysis. */
    var composedPathDrops: Int = 0
        private set

    /** v-register -> parameter index, from the entry parameter stores. */
    private val paramAliases: Map<String, Int> = buildMap {
        val entryBlock = cf.blocks.firstOrNull() ?: return@buildMap
        for (ins in entryBlock.instructions) {
            if (ins !is KirStore) continue
            val paramIndex = cf.function.params.indexOfFirst { it.register == ins.value }
            if (paramIndex >= 0) put(ins.target, paramIndex)
        }
    }

    /** Register -> the parameter index it aliases through entry stores and assigns. */
    private fun paramIndexOf(register: String, depth: Int = 0): Int? {
        paramAliases[register]?.let { return it }
        cf.function.params.indexOfFirst { it.register == register }.takeIf { it >= 0 }?.let { return it }
        if (depth >= 3) return null
        // Follow one hop of assigns in program order.
        for (block in cf.blocks) {
            for (ins in block.instructions) {
                if (ins is io.cdxgen.kosi.kir.KirAssign && ins.result == register) {
                    return paramIndexOf(ins.source, depth + 1)
                }
            }
        }
        return null
    }

    fun run() {
        val transfer = FlowTransfer(this, chain)
        val fixpoint = transfer.runFixpoint(cf.blocks, cf.sitesByBlock, cf.successors, cf.predecessors)
        if (fixpoint == null) {
            stateOverBudget = true
            return
        }
        capHit = fixpoint.capHit
        // Final sweep at fixpoint: record every escape.
        for (block in cf.blocks) {
            val input = transfer.inputForBlock(block.id, fixpoint.outStates, cf.predecessors)
            transfer.transfer(cf.sitesByBlock.getValue(block.id), input, collect = true)
        }
    }

    companion object {
        /** The synthetic site of a parameter's birth move (filtered from paths). */
        const val ENTRY_SITE = -1
    }

    // ---- the TransferHost implementation ------------------------------------

    override fun birthFact(site: Int, category: String): SummaryFact = SummaryFact(null, site, category)

    override fun packMoveOrigin(): String? = null

    override fun onSourceApplied(fqn: String, site: Int, fact: SummaryFact, resultKey: TaintKey, collect: Boolean?) {}

    override fun onSanitizerCleared(fqn: String, cleared: List<String>, collect: Boolean?) {
        if (collect != true) return
        for (category in cleared) sanitizes.add(category)
    }

    override fun onPackPassthroughApplied(fqn: String, collect: Boolean?) {}

    override fun onSinkMatched(collect: Boolean?) {}

    /** The interface-declared sink, seen from the summary side. */
    override fun interfaceSink(ins: KirCall): io.cdxgen.kosi.models.SinkPattern? =
        InterfaceSinks.sinkPatternFor(callIndex, pack, ins)

    override fun onResolvedCall(ins: KirCall, site: Int, collect: Boolean?) {
        // An invoke of a function-valued PARAMETER (`block(x)` lowers to
        // Function1.invoke with the value on the receiver) is a fact about
        // this summary regardless of what the pack says about Function1.
        if (collect != true) return
        val receiver = ins.receiver
        if (ins.callee.fqn.endsWith(".invoke") && receiver != null) {
            paramIndexOf(receiver)?.let { invokedParams.add(it) }
        }
    }

    override fun onSinkRead(
        sink: io.cdxgen.kosi.models.SinkPattern,
        fqn: String,
        site: Int,
        argIndex: Int,
        argKey: TaintKey,
        facts: Set<SummaryFact>,
        collect: Boolean?,
    ) {
        // Recorded in the collect sweep only: mid-fixpoint chains are
        // partial, and a summary must describe the converged body, not an
        // iterate.
        if (collect != true) return
        for (fact in facts) {
            if (fact.param == null) continue // a source-born fact at a sink is intraprocedural
            val raw = upstream[fact].orEmpty() + walkBack(fact, argKey)
            val (path, cut) = stabilize(raw)
            recordEffect(
                SummarySinkEffect(
                    paramIndex = fact.param,
                    paramPath = fact.path,
                    sinkSite = site,
                    sinkCalleeFqn = fqn,
                    sinkCategory = sink.category,
                    sinkSeverity = sink.severity,
                    sinkArgumentIndex = argIndex,
                    sinkAccessPath = argKey.render(),
                    path = path,
                    elided = cut,
                ),
            )
        }
    }

    override fun onEffectWritten(
        fqn: String,
        valueReg: String,
        receiverKey: TaintKey,
        facts: Set<SummaryFact>,
        site: Int,
        collect: Boolean?,
    ) {
        if (collect != true) return
        val toParam = paramIndexOf(receiverKey.base)
        for (fact in facts) {
            val from = fact.param ?: continue
            if (toParam != null) {
                recordFieldWrite(from, toParam, "[]")
            }
        }
    }

    override fun onFieldWriteEscape(
        receiver: String,
        valueReg: String,
        suffix: String,
        facts: Set<SummaryFact>,
        collect: Boolean?,
    ) {
        // A write into a PARAMETER's object is a summary ESCAPE: after the
        // call, the caller's argument object carries the written field's
        // taint. The receiver case (a member storing into `this`) is the
        // to-param = receiver index.
        if (collect != true) return
        val toParam = paramIndexOf(receiver) ?: return
        val fromParam = paramIndexOf(valueReg)
        for (fact in facts) {
            when {
                fact.param != null -> {
                    if (fromParam != null) {
                        recordFieldWrite(fromParam, toParam, suffix)
                    }
                }

                // Taint born at a SOURCE inside me, stored into a
                // parameter's object — the caller's argument carries the
                // write after the call. Before this arm the fact was
                // skipped (`fact.param ?: continue`), which is exactly the
                // shape the probe's case 9 missed.
                fact.site != null -> {
                    val path = upstream[fact].orEmpty() + walkBack(fact, TaintKey(valueReg, ""))
                    sourceFieldWrites.getOrPut(fact.category) { mutableListOf() }
                        .add(SourceFieldWrite(toParam, suffix, path))
                }
            }
        }
    }

    override fun onReturn(ins: KirReturn, site: Int, state: FlowState<SummaryFact>, collect: Boolean?) {
        if (collect != true) return
        if (ins.value != null) {
            // A fact sitting on a FIELD of the returned object is a
            // field-channel return: the caller's argument's field reaches
            // the result's field. The bare-key probe below cannot see it,
            // and the scan is ALIAS-AWARE — the object may be named by any
            // register of its class (`val second = first; return second`).
            val returnBases = aliases.aliasClass(ins.value!!)
            for ((key, facts) in state.map) {
                if (key.base !in returnBases || key.path.isEmpty()) continue
                for (fact in facts) {
                    if (fact.param != null) {
                        if (fact.path.isEmpty()) {
                            paramToReturnFields.getOrPut(fact.param!!) { sortedSetOf() }.add(key.path)
                            val walk = upstream[fact].orEmpty() + walkBack(fact, key) + listOf(site)
                            paramToReturnFieldPaths.getOrPut("${fact.param}\u0000${key.path}") { mutableListOf() }.add(walk)
                        } else {
                            // BOTH sides carry a path — the
                            // mapper shape (`Cmd(r.customerName, r.note)`).
                            // Recording it in the bare-param channel claimed
                            // the WHOLE argument reached the field, and the
                            // caller's bare-key probe then found nothing
                            // anyway: wrong and inert at the same time.
                            paramPathToReturnPath.getOrPut(fact.param!!) { sortedSetOf() }
                                .add("${fact.path}\u0000${key.path}")
                        }
                    }
                    // A SOURCE born in this body, stored into a field of the
                    // returned object. The param half of this scan existed;
                    // the source half did not, and the constructor synthesis
                    // moved exactly these facts off the bare key — silently
                    // emptying the summary's return channel for every factory-
                    // shaped callee.
                    if (fact.site != null) {
                        sourceReturnFields.getOrPut(fact.category) { sortedSetOf() }.add(key.path)
                        val walk = upstream[fact].orEmpty() + walkBack(fact, key) + listOf(site)
                        sourceReturnFieldPaths.getOrPut("${fact.category}\u0000${key.path}") { mutableListOf() }.add(walk)
                    }
                }
            }
            val valueKey = TaintKey(ins.value!!, "")
            for (fact in state.factsOf(valueKey)) {
                val up = upstream[fact].orEmpty()
                val path = up + walkBack(fact, valueKey)
                when {
                    // The fact reached the return through a
                    // FIELD READ of the parameter (`get() = raw` derives
                    // (param 0, "raw") and returns it). Recording it as a
                    // bare paramToReturn threw the path away, and the
                    // caller then probed the argument's bare key — where an
                    // object carrying taint in a field has nothing. The
                    // split is also a PRECISION gain: a getter no longer
                    // claims the whole parameter reaches the return.
                    fact.param != null && fact.path.isNotEmpty() -> {
                        paramFieldToReturn.getOrPut(fact.param!!) { sortedSetOf() }.add(fact.path)
                        paramFieldToReturnPaths.getOrPut("${fact.param}\u0000${fact.path}") { mutableListOf() }
                            .add(path + listOf(site))
                    }

                    fact.param != null -> {
                        paramToReturn.add(fact.param!!)
                        // The witness path, ending at the RETURN
                        // instruction — the hop a boundary move splices in,
                        // and the only producer of a `return` frame.
                        paramToReturnPaths.getOrPut(fact.param!!) { mutableListOf() }
                            .add(path + listOf(site))
                    }

                    fact.site != null -> sourceReturns.getOrPut(fact.category) { mutableListOf() }.add(path)
                }
            }
        }
        recordParamWrites(state)
    }

    override fun onDynamicCall(ins: KirDynamicCall, site: Int, collect: Boolean?) {
        // An invocation of a function-valued parameter is a fact about this
        // summary regardless of resolution.
        if (collect != true) return
        ins.receiver?.let { recv -> paramIndexOf(recv)?.let { invokedParams.add(it) } }
    }

    override fun onUnknownPropagation(collect: Boolean?) {}

    override fun entryBindings(): List<Pair<String, SummaryFact>> =
        cf.function.params.mapIndexed { index, param -> param.register to SummaryFact(index, null, "") }

    override fun entryBlockId(): String? = cf.blocks.firstOrNull()?.id

    override fun stateOverBudget(state: FlowState<SummaryFact>): Boolean =
        state.entryCount() > options.maxSummaryStateEntries

    /** Walks the provenance chain from [key] back to a birth move; forward site list. */
    private fun walkBack(fact: SummaryFact, key: TaintKey): List<Int> {
        val visited = HashSet<ChainKey<SummaryFact>>()
        val moves = mutableListOf<Move>()
        var current = key
        while (true) {
            if (!visited.add(ChainKey(fact, current))) {
                break
            }
            val move = chain[ChainKey(fact, current)] ?: break
            moves.add(move)
            if (move.prevKey == null) break
            current = move.prevKey
        }
        // The walk's site list; an effect with a cut path is still published,
        // and the SLICE built from it carries the elided marker and a
        // guaranteed source endpoint. Boundary moves splice their
        // callee-internal witness sites in, so composed paths (a chain of
        // paramToReturn applications) name every level's hops.
        return moves.reversed()
            .flatMap { it.viaSites + listOf(it.site) }
            .filter { it >= 0 }
    }

    private fun moveChain(
        state: FlowState<SummaryFact>,
        chain: HashMap<ChainKey<SummaryFact>, Move>,
        from: TaintKey,
        to: TaintKey,
        site: Int,
        kind: String,
        origin: String?,
    ): Boolean = moveChainVia(state, chain, from, to, site, kind, origin, emptyList())

    private fun moveChainVia(
        state: FlowState<SummaryFact>,
        chain: HashMap<ChainKey<SummaryFact>, Move>,
        from: TaintKey,
        to: TaintKey,
        site: Int,
        kind: String,
        origin: String?,
        via: List<Int>,
    ): Boolean {
        val facts = state.factsOf(from)
        if (facts.isEmpty()) return false
        state.addFacts(to, facts)
        for (fact in facts) chain[ChainKey(fact, to)] = Move(site, from, kind, origin, via)
        return true
    }

    override fun applyCalleeSummaries(
        ins: KirCall,
        site: Int,
        state: FlowState<SummaryFact>,
        chain: HashMap<ChainKey<SummaryFact>, Move>,
        collect: Boolean?,
    ): Boolean {
        val fqn = ins.callee.fqn

        // A call THROUGH a function value whose target this body
        // knows — a lambda defined here (`val f = { .. }; f(x)`) or captured
        // from an enclosing one. The function value is an abstract object
        // whose target is known at its allocation site; the invoke applies
        // that body's summary with the invoke's arguments bound to its
        // value parameters and its captures to the allocation-site
        // registers.
        if (ins.callee.fqn.endsWith(".invoke") && ins.receiver != null) {
            val applied = applyLambdaInvoke(ins, site, state, chain, collect)
            if (applied) return true
        }

        // A constructor call applies the class's `<init>` summary
        // with the NEW OBJECT as the receiver — the constructor is a
        // function that writes the object's fields, and its parameter field
        // writes are what make `Job(tainted)` taint `job.command`.
        if (ins.callee.kind == io.cdxgen.kosi.kir.CallKind.CONSTRUCTOR) {
            val ctor = summaryForCall(ins)
            if (ctor != null) {
                applySummary(ctor, ins.result, ins.args, ins.result, site, ctor.origin, state, chain)
                return true
            }
            return false
        }

        val targets = callIndex.targets(fqn, ins.callee.descriptor, ins.callee.kind)
        // Keyed by FUNCTION, not name: a descriptor-narrowed call site must
        // meet its own overload's summary, never a namesake's.
        val applicable = targets.mapNotNull { target -> table[functionKey(target)] }
        if (applicable.isEmpty()) {
            // An invoke of a function-valued PARAMETER records what
            // this body PASSES — the channel the caller completes by binding
            // the lambda it passed. Without it, `block(raw)` inside me is a
            // fact about `block` only, and the lambda body's sinks can never
            // fire on taint that never leaves me.
            if (collect == true && ins.callee.fqn.endsWith(".invoke") && ins.receiver != null) {
                recordInvokeBinds(ins, site, state)
            }
            // No WORKSPACE summary applies here — the same condition the
            // taint host uses before it consults the tier, so a call site
            // that reaches a jar in one engine reaches it in the other. A
            // constructor callee simply misses: the lowerer never emits
            // `<init>` into the tier, so no carve-out is needed for it.
            // A workspace function whose body passes taint THROUGH a
            // dependency method must record the composed effect in its own
            // summary, exactly as it does for a workspace callee.
            val dep = deps?.summaries(ins.callee.fqn)
            if (dep != null) {
                applySummary(dep, ins.receiver, ins.args, ins.result, site, dep.origin, state, chain)
                return true
            }
            // With no dispatch target either, the shared unknown default runs.
            return targets.isNotEmpty()
        }
        if (collect == true && ins.callee.fqn.endsWith(".invoke") && ins.receiver != null) {
            recordInvokeBinds(ins, site, state)
        }
        for (summary in applicable) {
            applySummary(summary, ins.receiver, ins.args, ins.result, site, summary.origin, state, chain)
        }
        return true
    }

    /**
     * Records [InvokeBind]s for an invoke of a function-valued parameter:
     * for each argument carrying facts, WHERE the taint came from (one of my
     * parameters, or a source born in me) and the walk to the invoke site.
     */
    private fun recordInvokeBinds(ins: KirCall, site: Int, state: FlowState<SummaryFact>) {
        val receiver = ins.receiver ?: return
        val invokedParam = paramIndexOf(receiver) ?: return
        invokedParams.add(invokedParam)
        for ((argIndex, arg) in ins.args.withIndex()) {
            for (fact in state.factsOf(TaintKey(arg, ""))) {
                val path = upstream[fact].orEmpty() + walkBack(fact, TaintKey(arg, ""))
                val bind = when {
                    fact.param != null -> InvokeBind(
                        invokedParam = invokedParam,
                        argIndex = argIndex,
                        fromParam = fact.param,
                        fromParamPath = fact.path,
                        category = null,
                        sourceSite = null,
                        path = path + listOf(site),
                    )

                    fact.site != null -> InvokeBind(
                        invokedParam = invokedParam,
                        argIndex = argIndex,
                        fromParam = null,
                        fromParamPath = "",
                        category = fact.category,
                        sourceSite = fact.site,
                        path = path + listOf(site),
                    )

                    else -> null
                } ?: continue
                val canonical = "${bind.invokedParam}\u0000${bind.argIndex}\u0000" +
                    "${bind.fromParam ?: -(bind.sourceSite ?: -1)}"
                val existing = invokedBinds[canonical]
                if (existing == null || bind.path.size < existing.path.size) {
                    invokedBinds[canonical] = bind
                }
            }
        }
    }

    /**
     * A call through a function value with a KNOWN target: applies the
     * lambda body's summary here. Returns false when the receiver holds no
     * known lambda (an invoke on a parameter keeps its summary channel).
     */
    private fun applyLambdaInvoke(
        ins: KirCall,
        site: Int,
        state: FlowState<SummaryFact>,
        chain: HashMap<ChainKey<SummaryFact>, Move>,
        collect: Boolean?,
    ): Boolean {
        val targets = aliases.lambdaTargets(ins.receiver!!)
        if (targets.isEmpty()) return false
        var applied = false
        for (canonical in targets) {
            val lambdaSummary = table[functionKeyByName(canonical)] ?: continue
            val captured = lambdaCaptures(cf, canonical)
            // The extracted body's parameters are its captures followed by
            // its value parameters; the invoke's arguments bind the latter.
            fun binding(index: Int): String? =
                if (index < captured.size) captured[index] else ins.args.getOrNull(index - captured.size)
            applySummaryWith(lambdaSummary, ::binding, ins.result, site, lambdaSummary.origin, state, chain)
            applied = true
        }
        return applied
    }

    /**
     * Applies one callee summary in this body's context: parameter taint
     * moving to the result, to other parameters, into the receiver, reaching
     * sinks deeper down, and source-born taint returned. `thisReceiver` maps
     * a receiver-less call's implicit this to the analysed function's own
     * receiver so member-to-member effects compose.
     */
    private fun applySummary(
        summary: FunctionSummary,
        receiver: String?,
        args: List<String>,
        result: String?,
        site: Int,
        origin: String,
        state: FlowState<SummaryFact>,
        chain: HashMap<ChainKey<SummaryFact>, Move>,
    ) {
        val params = summary.function.params
        val receiverIndex = params.indexOfFirst { it.receiver }
        fun mapping(index: Int): String? = when {
            receiverIndex >= 0 && index == 0 -> receiver ?: thisReceiver()
            receiverIndex >= 0 -> args.getOrNull(index - 1)
            else -> args.getOrNull(index)
        }
        applySummaryWith(summary, ::mapping, result, site, origin, state, chain)
    }

    /**
     * The shared application over an explicit PARAMETER BINDING — the
     * call-site mapping, or the captures-plus-arguments mapping of an invoke
     * through a known lambda.
     */
    private fun applySummaryWith(
        summary: FunctionSummary,
        binding: (Int) -> String?,
        result: String?,
        site: Int,
        origin: String,
        state: FlowState<SummaryFact>,
        chain: HashMap<ChainKey<SummaryFact>, Move>,
    ) {
        fun reg(register: String): TaintKey = TaintKey(register, "")
        // Once this visit has exploded, callees apply in their path-widened
        // form: the exact summary's channels are what made the visit explode.
        val applied = if (widen || exploded) {
            widenedSummaries.getOrPut(summary) { summary.widenPaths().also { calleeWidenings += summary.widenedPathCount(it) } }
        } else {
            summary
        }
        val traced = TRACE_FN != null && TRACE_FN in cf.function.canonicalName
        val started = if (traced) System.nanoTime() else 0L
        try {
            applySummaryChannels(applied, binding, result, site, origin, state, chain)
        } finally {
            if (traced) {
                val key = summary.function.canonicalName
                val cost = traceCosts.getOrPut(key) { longArrayOf(0, 0, 0) }
                cost[0] += System.nanoTime() - started
                cost[1] += 1
                cost[2] = maxOf(cost[2], (result?.let { state.factsOf(reg(it)).size } ?: 0).toLong())
            }
            if (result != null) {
                val n = state.factsOf(reg(result)).size
                if (n > peakKeyFacts) peakKeyFacts = n
            }
        }
    }

    private fun applySummaryChannels(
        summary: FunctionSummary,
        binding: (Int) -> String?,
        result: String?,
        site: Int,
        origin: String,
        state: FlowState<SummaryFact>,
        chain: HashMap<ChainKey<SummaryFact>, Move>,
    ) {
        fun reg(register: String): TaintKey = TaintKey(register, "")

        if (result != null) {
            val resultKey = reg(result)
            for (param in summary.paramToReturn.sorted()) {
                val from = binding(param) ?: continue
                val fromKey = TaintKey(from, "")
                val facts = state.factsOf(fromKey)
                if (facts.isEmpty()) continue
                state.addFacts(resultKey, facts)
                // The callee-internal witness splices into the
                // boundary move, so the frame list names the hops the value
                // took inside the callee — and the return.
                val via = summary.paramToReturnPaths[param].orEmpty()
                for (fact in facts) {
                    chain[ChainKey(fact, resultKey)] = Move(site, fromKey, "summary", origin, via)
                }
            }
            // The argument's FIELD becomes the result — the
            // getter channel. Read the argument at the recorded suffix, not
            // at its bare key.
            // The mapper channel — a FIELD of the argument
            // becomes a FIELD of the result. Paths live on the FACT here,
            // so the read derives and the write lands on the result's key.
            for ((param, moves) in summary.paramPathToReturnPath) {
                val from = binding(param) ?: continue
                for (move in moves.sorted()) {
                    val fromPath = move.substringBefore('\u0000')
                    val toPath = move.substringAfter('\u0000')
                    val (fromKey, derived) = readAtPath(state, from, fromPath, aliases.aliasClass(from), ops)
                    noteDerivations(derived.size)
                    if (derived.isEmpty()) continue
                    val toKey = TaintKey(result, toPath)
                    state.addFacts(toKey, derived)
                    for (fact in derived) {
                        chain[ChainKey(fact, toKey)] = Move(site, fromKey, "summary", origin)
                    }
                }
            }
            for ((param, suffixes) in summary.paramFieldToReturn) {
                val from = binding(param) ?: continue
                for (suffix in suffixes.sorted()) {
                    val (fromKey, derived) = readAtPath(state, from, suffix, aliases.aliasClass(from), ops)
                    noteDerivations(derived.size)
                    if (derived.isEmpty()) continue
                    state.addFacts(resultKey, derived)
                    val via = summary.paramFieldToReturnPaths["$param\u0000$suffix"].orEmpty()
                    for (fact in derived) {
                        chain[ChainKey(fact, resultKey)] = Move(site, fromKey, "summary", origin, via)
                    }
                }
            }
            for ((category, path) in summary.sourceReturns) {
                val fact = SummaryFact(null, site, category)
                upstream[fact] = listOf(site) + path
                state.addFacts(resultKey, listOf(fact))
                chain[ChainKey(fact, resultKey)] = Move(site, null, "source-return", origin)
            }
            // The source-return FIELD channel — the source was
            // born in the callee and stored into the returned object's field,
            // so the caller's result carries it at that access path (a field
            // read of it finds the fact; a getter call through a delegation
            // still needs the delegation getter lowered — the list).
            for ((category, suffixes) in summary.sourceReturnFields) {
                for (suffix in suffixes.sorted()) {
                    val fact = SummaryFact(null, site, category)
                    upstream[fact] = listOf(site)
                    val key = TaintKey(result, suffix)
                    state.addFacts(key, listOf(fact))
                    chain[ChainKey(fact, key)] = Move(site, null, "source-return-field", origin)
                }
            }
            // The field channel — the callee stored param i's
            // VALUE into the returned object's field (`Session(token =
            // raw)`), so the argument's BASE taint reaches the result's
            // FIELD.
            for ((param, suffixes) in summary.paramToReturnFields) {
                val from = binding(param) ?: continue
                for (suffix in suffixes.sorted()) {
                    val via = summary.paramToReturnFieldPaths["$param\u0000$suffix"].orEmpty()
                    moveChainVia(state, chain, TaintKey(from, ""), TaintKey(result, suffix), site, "summary", origin, via)
                }
            }
        }

        // Source-born FIELD WRITES — taint born inside the callee
        // and stored into parameter i's object lands on my argument's field.
        for ((category, writes) in summary.sourceFieldWrites) {
            for (write in writes.sortedWith(compareBy({ it.paramIndex }, { it.suffix }))) {
                val toReg = binding(write.paramIndex) ?: continue
                for (base in aliases.aliasClass(toReg).sorted()) {
                    val fact = SummaryFact(null, site, category)
                    upstream[fact] = listOf(site) + write.path
                    state.addFacts(TaintKey(base, write.suffix), listOf(fact))
                    chain[ChainKey(fact, TaintKey(base, write.suffix))] = Move(site, null, "source-field-write", origin)
                }
            }
        }

        if (summary.sinkEffects.isNotEmpty()) {
            recordComposedSinkEffects(summary, binding, site, state)
            recordInvokedArgSinks(summary, binding, site)
        }
        for ((from, tos) in summary.paramToParam) {
            val fromReg = binding(from) ?: continue
            for (to in tos.sorted()) {
                val toReg = binding(to) ?: continue
                moveChain(state, chain, reg(fromReg), reg(toReg), site, "summary", null)
            }
        }
        for ((param, suffixes) in summary.receiverWrites) {
            val fromReg = binding(param) ?: continue
            // The write lands on the RECEIVER's object — under every name
            // the caller gave it (the alias fan-out). The receiver is
            // the summary's parameter 0 when it declares one; a receiver-less
            // summary has no receiverWrites to apply.
            val receiverReg = if (summary.function.params.any { it.receiver }) binding(0) else null
            val targetBases = receiverReg?.let { aliases.aliasClass(it) } ?: emptySet()
            for (suffix in suffixes.sorted()) {
                for (base in targetBases.sorted()) {
                    moveChain(state, chain, reg(fromReg), TaintKey(base, suffix), site, "summary", null)
                }
            }
        }

        // The callee invokes a function-valued parameter and my
        // body supplied the function value: compose — if the invoked
        // parameter binds to one of MY parameters, the bind becomes mine
        // (what I pass when I invoke MY parameter); a source-born bind
        // composes its path through the call site.
        for (bind in summary.invokedBinds) {
            val invokedReg = binding(bind.invokedParam) ?: continue
            val myInvokedParam = paramIndexOf(invokedReg) ?: continue
            invokedParams.add(myInvokedParam)
            when {
                bind.fromParam != null -> {
                    val sourceReg = binding(bind.fromParam) ?: continue
                    val mySourceParam = paramIndexOf(sourceReg) ?: continue
                    recordBind(
                        InvokeBind(
                            invokedParam = myInvokedParam,
                            argIndex = bind.argIndex,
                            fromParam = mySourceParam,
                            fromParamPath = bind.fromParamPath,
                            category = null,
                            sourceSite = null,
                            path = listOf(site) + bind.path,
                        ),
                    )
                }

                bind.category != null -> recordBind(
                    InvokeBind(
                        invokedParam = myInvokedParam,
                        argIndex = bind.argIndex,
                        fromParam = null,
                        fromParamPath = "",
                        category = bind.category,
                        sourceSite = bind.sourceSite,
                        path = listOf(site) + bind.path,
                    ),
                )
            }
        }

        // The same composition for the invoked-arg SINKS: a callee that
        // reaches a sink with an argument it handed to ITS invoked
        // parameter becomes, in me, a sink reached with the argument I hand
        // to the same function value when MY caller supplies it — the
        // argument position carries through unchanged, because the object
        // the callee sunk is the one it received at its own invoke.
        for (sink in summary.invokedArgSinks) {
            val invokedReg = binding(sink.invokedParam) ?: continue
            val myInvokedParam = paramIndexOf(invokedReg) ?: continue
            invokedParams.add(myInvokedParam)
            recordInvokedArgSink(
                InvokedArgSink(
                    invokedParam = myInvokedParam,
                    argIndex = sink.argIndex,
                    effect = sink.effect.copy(path = listOf(site) + sink.effect.path),
                ),
            )
        }
    }

    private fun recordBind(bind: InvokeBind) {
        val canonical = "${bind.invokedParam}\u0000${bind.argIndex}\u0000" +
            "${bind.fromParam ?: -(bind.sourceSite ?: -1)}"
        val existing = invokedBinds[canonical]
        if (existing == null || bind.path.size < existing.path.size) {
            invokedBinds[canonical] = bind
        }
    }



    private fun recordComposedSinkEffects(
        summary: FunctionSummary,
        binding: (Int) -> String?,
        site: Int,
        state: FlowState<SummaryFact>,
    ) {
        for (effect in summary.sinkEffects.sortedWith(compareBy({ it.paramIndex }, { it.sinkSite }))) {
            val fromReg = binding(effect.paramIndex) ?: continue
            val fromKey = TaintKey(fromReg, "")
            for (fact in state.factsOf(fromKey)) {
                if (fact.param == null) continue
                val raw = upstream[fact].orEmpty() + walkBack(fact, fromKey) + listOf(site) + effect.path
                val (path, cut) = stabilize(raw)
                recordEffect(
                    SummarySinkEffect(
                        paramIndex = fact.param,
                        paramPath = joinPath(fact.path, effect.paramPath),
                        sinkSite = effect.sinkSite,
                        sinkCalleeFqn = effect.sinkCalleeFqn,
                        sinkCategory = effect.sinkCategory,
                        sinkSeverity = effect.sinkSeverity,
                        sinkArgumentIndex = effect.sinkArgumentIndex,
                        sinkAccessPath = effect.sinkAccessPath,
                        path = path,
                        elided = effect.elided || cut,
                    ),
                )
            }
        }
    }

    /** The `this` register of the analysed function, when it has one. */
    private fun thisReceiver(): String? {
        val receiverParam = cf.function.params.firstOrNull { it.receiver } ?: return null
        return paramAliases.entries
            .firstOrNull { cf.function.params.getOrNull(it.value)?.receiver == true }?.key
            ?: receiverParam.register
    }

    /**
     * Arguments this body hands to invokes of its FUNCTION-VALUED
     * parameters: register -> (invoked param, argument index, invoke site).
     * A static pre-pass over the body, not a flow fact — the DSL channel's
     * parametric half must be recorded even when the argument carries no
     * taint here, because the taint arrives through the caller's lambda
     * capture, a value this body cannot name. Deterministic: one entry per
     * (register, param, argIndex, invoke site) — EVERY invoke site, not one
     * witness per key, because [invokeReachesSink] then selects among them
     * and the lowest id is not always the one that reaches the sink.
     */
    private val invokeArgOrigins: Map<String, List<Triple<Int, Int, Int>>> by lazy {
        val origins = HashMap<String, MutableList<Triple<Int, Int, Int>>>()
        for (sites in cf.sitesByBlock.values) {
            for (invokeSite in sites) {
                val ins = invokeSite.ins as? KirCall ?: continue
                if (!ins.callee.fqn.endsWith(".invoke")) continue
                val recv = ins.receiver ?: continue
                val param = paramIndexOf(recv) ?: continue
                for ((argIndex, arg) in ins.args.withIndex()) {
                    origins.getOrPut(arg) { mutableListOf() }.add(Triple(param, argIndex, invokeSite.id))
                }
            }
        }
        origins.mapValues { (_, o) -> o.sortedWith(compareBy({ it.first }, { it.second }, { it.third })) }
    }

    /**
     * Can the invoke of the function value REACH the site that sinks the
     * argument? The channel is otherwise flow-INSENSITIVE, and a builder
     * that consumes before it configures — `b.go(); b.block()` — would
     * publish a sink the block's write can never reach, a false positive of
     * the engine. Reachability rather than site order, so a loop body
     * (`for (..) { b.go(); b.block() }`, where the block DOES write before
     * the next iteration's sink) still counts: the back edge makes the
     * invoke reach the sink.
     */
    private val blockReach: Map<String, Set<String>> by lazy {
        cf.blocks.associate { block ->
            val seen = HashSet<String>()
            val work = ArrayDeque(cf.successors[block.id].orEmpty())
            while (work.isNotEmpty()) {
                val next = work.removeFirst()
                if (!seen.add(next)) continue
                work.addAll(cf.successors[next].orEmpty())
            }
            block.id to seen
        }
    }

    private fun invokeReachesSink(invokeSiteId: Int, sinkSiteId: Int): Boolean {
        val from = cf.siteById[invokeSiteId] ?: return true
        val to = cf.siteById[sinkSiteId] ?: return true
        if (from.blockId == to.blockId && from.indexInBlock <= to.indexInBlock) return true
        return to.blockId in blockReach[from.blockId].orEmpty()
    }

    /** One witness per canonical invoked-arg sink, the invokedBinds discipline. */
    private val invokedArgSinks = LinkedHashMap<Triple<Int, Int, SummarySinkEffect>, InvokedArgSink>()

    private fun recordInvokedArgSink(sink: InvokedArgSink) {
        if (invokedArgSinks.size >= options.maxSummarySinkEffects) {
            stateOverBudget = true
            overBudgetLabel = "summary-effect-budget"
            return
        }
        val canonical = Triple(sink.invokedParam, sink.argIndex, sink.effect.copy(path = emptyList()))
        val existing = invokedArgSinks[canonical]
        if (existing == null || sink.effect.path.size < existing.effect.path.size) {
            invokedArgSinks[canonical] = sink
        }
    }

    /**
     * The DSL builder's parametric half: a callee summary's sink effect
     * whose from-register is an argument this body passed to an invoked
     * function-valued parameter. `b.block(); b.go()` — `go`'s receiver IS
     * the invoke's argument 0 — records "argument 0 of the lambda, read at
     * this path, reaches that sink", and the caller completes it with the
     * lambda's own `paramFieldWrites` (a write into that argument position
     * at a covering suffix, from a capture carrying facts).
     */
    private fun recordInvokedArgSinks(summary: FunctionSummary, binding: (Int) -> String?, site: Int) {
        for (effect in summary.sinkEffects.sortedWith(compareBy({ it.paramIndex }, { it.sinkSite }))) {
            // A bare paramPath reads the argument's WHOLE object; a lambda
            // body writes through a FIELD (a fieldset on its receiver or a
            // captured object), which a bare read never sees
            // field-sensitively — no caller-side match is possible, so none
            // is recorded.
            if (effect.paramPath.isEmpty()) continue
            val fromReg = binding(effect.paramIndex) ?: continue
            for ((param, argIndex, invokeSite) in invokeArgOrigins[fromReg].orEmpty()) {
                if (!invokeReachesSink(invokeSite, site)) continue
                val raw = listOf(invokeSite, site) + effect.path
                val (path, cut) = stabilize(raw)
                recordInvokedArgSink(
                    InvokedArgSink(
                        invokedParam = param,
                        argIndex = argIndex,
                        effect = effect.copy(path = path, elided = effect.elided || cut),
                    ),
                )
            }
        }
    }

    /**
     * A parameter's fact sitting on a DIFFERENT parameter's register at an
     * exit is a WRITE EFFECT the caller must see: after the call, argument
     * j carries argument i's taint (`paramToParam`).
     */
    private fun recordParamWrites(state: FlowState<SummaryFact>) {
        for ((alias, paramIndex) in paramAliases) {
            for ((key, facts) in state.map) {
                if (key.base != alias) continue
                for (fact in facts) {
                    val from = fact.param ?: continue
                    if (from != paramIndex) {
                        paramToParam.getOrPut(from) { sortedSetOf() }.add(paramIndex)
                    }
                }
            }
        }
    }

    fun toSummary(): FunctionSummary = FunctionSummary(
        function = cf.function,
        paramToReturn = paramToReturn.toSet(),
        paramFieldToReturn = paramFieldToReturn.mapValues { (_, v) -> v.toSet() }.filterValues { it.isNotEmpty() },
        paramPathToReturnPath = paramPathToReturnPath.mapValues { (_, v) -> v.toSet() }.filterValues { it.isNotEmpty() },
        paramFieldToReturnPaths = paramFieldToReturnPaths.mapValues { (_, paths) ->
            paths.minWithOrNull(compareBy({ it.size }, { it.joinToString(",") })) ?: emptyList()
        }.filterValues { it.isNotEmpty() },
        paramToParam = paramToParam.mapValues { it.value.toSet() },
        paramFieldWrites = paramFieldWrites.mapValues { (_, tos) -> tos.mapValues { it.value.toSet() } },
        receiverWrites = receiverWrites.mapValues { it.value.toSet() },
        // The elided-trace fixture caught this: the dedup map's KEYS
        // are the path-STRIPPED canonicals, so publishing `.keys` discarded
        // every composed site path at the publish boundary — an
        // interprocedural slice's callee-internal trace was structurally
        // empty, `stabilize` could never cut (paths restarted empty at
        // every level), and a composed trace longer than the trace cap was
        // unrepresentable: the measured `partial` population of zero was
        // this defect, not shallowness. Publish the VALUES — one
        // shortest-path witness per canonical — under a comparator that
        // covers every field, so the order stays total and deterministic.
        sinkEffects = sinkEffects.values.sortedWith(
            compareBy(
                { it.paramIndex },
                { it.sinkSite },
                { it.sinkCategory },
                { it.paramPath },
                { it.sinkArgumentIndex },
                { it.sinkAccessPath },
                { it.path.joinToString(",") },
                { it.elided },
            ),
        ),
        // Several witnesses per category can exist; the summary keeps the
        // shortest (deterministic tie-break: lexicographic) — the most
        // direct source-to-return trace.
        sourceReturns = sourceReturns.mapValues { (_, paths) ->
            paths.minWithOrNull(compareBy({ it.size }, { it.joinToString(",") })) ?: emptyList()
        }.filterValues { it.isNotEmpty() },
        sanitizes = sanitizes.toSet(),
        invokedParams = invokedParams.toSet(),
        paramToReturnPaths = paramToReturnPaths.mapValues { (_, paths) ->
            paths.minWithOrNull(compareBy({ it.size }, { it.joinToString(",") })) ?: emptyList()
        }.filterValues { it.isNotEmpty() },
        paramToReturnFields = paramToReturnFields.mapValues { (_, v) -> v.toSet() },
        paramToReturnFieldPaths = paramToReturnFieldPaths.mapValues { (_, paths) ->
            paths.minWithOrNull(compareBy({ it.size }, { it.joinToString(",") })) ?: emptyList()
        }.filterValues { it.isNotEmpty() },
        sourceFieldWrites = sourceFieldWrites.mapValues { (_, writes) ->
            writes.distinctBy { it.paramIndex to it.suffix }
                .sortedWith(compareBy({ it.paramIndex }, { it.suffix }))
        }.filterValues { it.isNotEmpty() },
        invokedBinds = invokedBinds.values.sortedWith(
            compareBy({ it.invokedParam }, { it.argIndex }, { it.fromParam ?: -1 }, { it.sourceSite ?: -1 }),
        ),
        invokedArgSinks = invokedArgSinks.values.sortedWith(
            compareBy({ it.invokedParam }, { it.argIndex }, { it.effect.sinkSite }, { it.effect.paramPath }),
        ),
        sourceReturnFields = sourceReturnFields.mapValues { (_, v) -> v.toSet() }.filterValues { it.isNotEmpty() },
        sourceReturnFieldPaths = sourceReturnFieldPaths.mapValues { (_, paths) ->
            paths.minWithOrNull(compareBy({ it.size }, { it.joinToString(",") })) ?: emptyList()
        }.filterValues { it.isNotEmpty() },
        origin = if (capHit && originLabel == SummaryOrigin.COMPUTED) SummaryOrigin.RECURSIVE_APPROX else originLabel,
    )
}

/**
 * Per-function register -> KirLambda definitions, used to resolve a
 * lambda-valued argument at a call site to the extracted body the summary
 * engine applies. Assignment copies are followed so `val f = { .. }; g(f)`
 * resolves too.
 */
internal fun lambdaDefsOf(cf: CompiledFunction): Map<String, String> {
    val defs = HashMap<String, String>()
    val assigns = HashMap<String, String>()
    for (block in cf.blocks) {
        for (ins in block.instructions) {
            when (ins) {
                is KirLambda -> defs[ins.result] = ins.function
                is io.cdxgen.kosi.kir.KirAssign -> assigns[ins.result] = ins.source
                else -> {}
            }
        }
    }
    val resolved = HashMap<String, String>()
    for ((reg, lambda) in defs) {
        resolved[reg] = lambda
        // Transitively name everything assignable to this lambda within a
        // small chain budget.
        var frontier = listOf(reg)
        var depth = 0
        while (frontier.isNotEmpty() && depth < 3) {
            depth++
            val next = mutableListOf<String>()
            for ((target, source) in assigns) {
                if (source in frontier && target !in resolved) {
                    resolved[target] = lambda
                    next.add(target)
                }
            }
            frontier = next
        }
    }
    return resolved
}

/** The lambda-capture binding of one extracted lambda at its creation site. */
internal fun lambdaCaptures(cf: CompiledFunction, functionCanonical: String): List<String> {
    for (block in cf.blocks) {
        for (ins in block.instructions) {
            if (ins is KirLambda && ins.function == functionCanonical) return ins.captures
        }
    }
    return emptyList()
}
