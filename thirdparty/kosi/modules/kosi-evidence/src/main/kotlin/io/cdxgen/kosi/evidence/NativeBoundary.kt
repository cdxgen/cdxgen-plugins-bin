package io.cdxgen.kosi.evidence

import io.cdxgen.kosi.kir.AccessPath
import io.cdxgen.kosi.kir.CallKind
import io.cdxgen.kosi.kir.KirCall
import io.cdxgen.kosi.kir.KirConstant
import io.cdxgen.kosi.kir.KirDynamicCall
import io.cdxgen.kosi.kir.KirFieldGet
import io.cdxgen.kosi.kir.KirFieldSet
import io.cdxgen.kosi.kir.KirFunction
import io.cdxgen.kosi.kir.KirIns
import io.cdxgen.kosi.kir.KirLoad
import io.cdxgen.kosi.kir.KirModule
import io.cdxgen.kosi.kir.KirNew
import io.cdxgen.kosi.kir.KirReturn
import io.cdxgen.kosi.kir.defs
import io.cdxgen.kosi.kir.uses
import io.cdxgen.kosi.models.ModelPacks
import io.cdxgen.kosi.models.PatternMatcher
import io.cdxgen.kosi.schema.MemorySafetyFinding
import io.cdxgen.kosi.schema.MemorySafetyFlowStep
import io.cdxgen.kosi.schema.MemorySafetyRuleRegistry
import io.cdxgen.kosi.schema.Position
import io.cdxgen.kosi.schema.SecuritySignal
import java.nio.file.Path
import java.util.BitSet

/**
 * The native-boundary memory-safety inventory (the kosi plan's fact passes):
 * every boundary site the JVM crosses into code that trusts the managed side:
 * Java `native` and Kotlin `external` methods, `sun.misc.Unsafe`, the FFM
 * restricted methods, JNA's `Pointer`, the Kotlin/Native `kotlinx.cinterop`
 * markers, and direct-`ByteBuffer` address extraction. The ten KOSI-MS rules
 * the plan registers are evaluated over those facts.
 *
 * The rules are FACT rules: they read what the lowered KIR proves about a
 * call site (the provenance of its argument registers, the extents the code
 * itself established) and stay silent when a fact is unknown, because a
 * guess here is a false positive a user switches off. The untrusted arm
 * reuses the taint pack's existing sources: an argument whose definition
 * chain roots at a call matching a `security-pack-v0.json` source pattern is
 * untrusted, the same population the flow engine seeds.
 *
 * Every boundary site a rule did NOT flag is reported as an `unsafe-interop`
 * security signal, so the inventory stays visible on the report even where
 * nothing is wrong.
 */
object NativeBoundary {

    /** The signal code for boundary sites no rule flagged (reserved until now). */
    const val CODE = "unsafe-interop"

    /** A Java `native` or Kotlin `external` method the inventory reports on. */
    data class NativeMethod(val canonicalName: String, val paramTypes: List<String>)

    data class Result(
        val findings: List<MemorySafetyFinding>,
        val signals: List<SecuritySignal>,
    )

    /** One native allocation the function's lifecycle state tracks. */
    private data class Alloc(val register: String, val api: String, val line: Int, val index: Int)

    // ---- inventory -----------------------------------------------------------

    internal data class Api(
        val name: String,
        val path: String,
        val kind: String,
        val family: String,
        val roles: Map<String, Int>,
    )

    internal class Inventory(private val apis: List<Api>) {

        /** Longest path first: `nativeHeap.alloc` over a bare `alloc`. */
        private val byPath = apis.sortedByDescending { it.path.length }

        fun apisByPath(): List<Api> = byPath

        fun match(fqn: String): Api? = byPath.firstOrNull { PatternMatcher.matches(it.path, fqn) }

        /**
         * A Kotlin/Native call the JVM tier left unresolved: matched through
         * the FQNs the call names via its file's imports. Member calls with
         * no import of their own (`dispose`, a `nativeHeap.free`) trace
         * through their receiver instead.
         */
        fun matchDynamic(call: KirDynamicCall): Api? = byPath.firstOrNull { api ->
            call.importedCallees.any { PatternMatcher.matches(api.path, it) }
        }
    }

    internal val inventory: Inventory by lazy {
        val text = NativeBoundary::class.java.getResourceAsStream("/memsafe-apis.json")
            ?.bufferedReader(Charsets.UTF_8)?.use { it.readText() }
            ?: error("the native-boundary inventory memsafe-apis.json is missing from the build")
        val root = io.cdxgen.kosi.schema.JsonReader(text).read().asObject()
        Inventory(
            root.arr("apis")?.objects().orEmpty().map { entry ->
                Api(
                    name = entry.str("name") ?: "",
                    path = entry.str("path") ?: "",
                    kind = entry.str("kind") ?: "",
                    family = entry.str("family") ?: "",
                    roles = entry.obj("roles")?.members?.mapValues { (_, v) -> v.asLong().toInt() } ?: emptyMap(),
                )
            },
        )
    }

    internal val sourcePatterns: List<String> by lazy {
        ModelPacks.loadBuiltin().sources.map { it.pattern }
    }

    // ---- provenance ------------------------------------------------------------

    internal const val TRACE_DEPTH_CAP = 12
    internal const val ADDRESS_FIELD = "address"

    /** Operator name heads whose result is arithmetic over their operands. */
    internal val OPERATORS = listOf("plus", "minus", "times", "div", "rem")

    internal val EXTENT_FIELD_NAMES = setOf("size", "length")
    internal val EXTENT_CALL_NAMES = setOf("size", "length", "remaining", "capacity", "byteSize", "limit")

    /**
     * What the function proves about one register: where its value came
     * from. Every collection lists the roots the definition chain reaches;
     * an empty collection means the fact is unknown, and the rules stay
     * silent on unknown. A result that [trace] returns is kept and shared, so
     * nothing may change it.
     */
    internal class Provenance {
        /** The registers on the chain, by their [FunctionFacts.numberOf]. */
        val registers = BitSet()

        /**
         * The integer constants on the chain. The rules only ask for the one
         * constant of a value, so a third one is not added.
         */
        val constants = mutableSetOf<Long>()

        /** The chain reaches the string that names the address field. */
        var namesAddressField = false

        /** Registers whose `size`/`capacity`/`byteSize`-shaped read produced this value, by their number. */
        val extentOf = BitSet()

        /** Taint-pack source APIs the chain roots at, with their call sites. */
        val sources = mutableMapOf<String, Int>()

        /** Allocator APIs the chain roots at, with their call sites. */
        val allocs = mutableMapOf<String, Int>()

        /** Constructed types the chain roots at (`ByteArray`, `byte[]`). */
        val news = mutableSetOf<String>()
        val paramTypes = mutableSetOf<String>()

        /** Address-family APIs (downcall, lookup, ofAddress) the chain roots at. */
        val addressApis = mutableMapOf<String, Int>()

        /** The chain passes through arithmetic over a non-constant operand. */
        var arithmetic = false

        /** The chain roots at an arena that outlives any scope. */
        var arenaGlobal = false

        /** The chain roots at a scope-bound arena. */
        var arenaScoped = false

        /** The chain roots at a `getDeclaredField("address")` reflection read. */
        var addressFieldRef = false

        /** The value is a raw address read out of a direct ByteBuffer. */
        var rawAddress = false
        var rawAddressSite = 0

        fun addConstant(value: Long) {
            if (constants.size < 2) constants.add(value)
        }
    }

    internal class FunctionFacts(val function: KirFunction) {
        val defs = HashMap<String, MutableList<Pair<Int, KirIns>>>()
        val instructions = mutableListOf<Pair<Int, KirIns>>()

        private val numbers = HashMap<String, Int>()

        /** The results of [trace] for each register, by depth. They last as long as the facts of this function. */
        val traced = HashMap<String, Array<Provenance?>>()

        /** How many definitions [trace] has followed. */
        var tracedDefinitions = 0

        /** The registers that a field write or a return takes out of the function, see [shallowRegisters]. */
        val escaping: Set<String> by lazy {
            shallowRegisters(
                this,
                instructions.mapNotNull { (_, ins) ->
                    when (ins) {
                        is KirFieldSet -> ins.value
                        is KirReturn -> ins.value
                        else -> null
                    }
                },
            )
        }

        fun addDef(register: String, index: Int, ins: KirIns) {
            defs.getOrPut(register) { mutableListOf() }.add(index to ins)
        }

        fun numberOf(register: String): Int = numbers.getOrPut(register) { numbers.size }
    }

    internal fun factsOf(function: KirFunction): FunctionFacts {
        val facts = FunctionFacts(function)
        var index = 0
        val body = function.body ?: return facts
        for (block in body.blocks) {
            for (ins in block.instructions) {
                val at = index++
                facts.instructions.add(at to ins)
                for (def in ins.defs) facts.addDef(def, at, ins)
            }
        }
        return facts
    }

    /**
     * Where the value of [register] comes from, at most [TRACE_DEPTH_CAP]
     * steps back. The answer depends on the register and the depth alone, and
     * not on the way that led there, so each is found once per function. A
     * loop such as `sum += next(sum)` with many writes would otherwise be
     * followed anew from every write at every depth.
     */
    internal fun trace(facts: FunctionFacts, register: String, depth: Int = 0): Provenance {
        val byDepth = facts.traced.getOrPut(register) { arrayOfNulls(TRACE_DEPTH_CAP + 1) }
        return byDepth[depth] ?: traceDefinitions(facts, register, depth).also { byDepth[depth] = it }
    }

    private fun traceDefinitions(facts: FunctionFacts, register: String, depth: Int): Provenance {
        val out = Provenance()
        out.registers.set(facts.numberOf(register))
        if (depth >= TRACE_DEPTH_CAP) return out
        val defs = facts.defs[register].orEmpty()
        if (defs.isEmpty()) {
            facts.function.params.firstOrNull { it.register == register }?.type?.let { out.paramTypes.add(it) }
            return out
        }
        for ((_, ins) in defs) {
            facts.tracedDefinitions++
            merge(out, traceIns(facts, ins, depth, mutableSetOf(register)))
        }
        return out
    }

    private fun merge(out: Provenance, from: Provenance) {
        out.registers.or(from.registers)
        from.constants.forEach(out::addConstant)
        if (from.namesAddressField) out.namesAddressField = true
        out.extentOf.or(from.extentOf)
        for ((api, line) in from.sources) out.sources.putIfAbsent(api, line)
        for ((api, line) in from.allocs) out.allocs.putIfAbsent(api, line)
        out.news.addAll(from.news)
        out.paramTypes.addAll(from.paramTypes)
        for ((api, line) in from.addressApis) out.addressApis.putIfAbsent(api, line)
        if (from.arithmetic) out.arithmetic = true
        if (from.arenaGlobal) out.arenaGlobal = true
        if (from.arenaScoped) out.arenaScoped = true
        if (from.addressFieldRef) out.addressFieldRef = true
        if (from.rawAddress) {
            out.rawAddress = true
            if (out.rawAddressSite == 0 || from.rawAddressSite in 1 until out.rawAddressSite) {
                out.rawAddressSite = from.rawAddressSite
            }
        }
    }

    /**
     * Traces one DEFINING instruction. Each recognized shape contributes its
     * own fact and deliberately NOT the operand provenance: the result of
     * `buf.remaining()` is the extent, not whatever the buffer's own origin
     * was, and merging operands there would dress an extent read up as a
     * constant. Ordinary calls and operators propagate their operands, which
     * is how a source survives `request.getParameter(..).toByteArray()`.
     */
    private fun traceIns(facts: FunctionFacts, ins: KirIns, depth: Int, seen: MutableSet<String>): Provenance {
        val out = Provenance()
        if (depth >= TRACE_DEPTH_CAP) return out
        fun deeper(register: String): Provenance {
            if (register in seen) return Provenance()
            seen.add(register)
            return trace(facts, register, depth + 1)
        }
        when (ins) {
            is KirLoad -> when (val constant = ins.constant) {
                is KirConstant.IntConst -> out.addConstant(constant.value)
                is KirConstant.Str -> if (constant.value.trim('"') == ADDRESS_FIELD) out.namesAddressField = true
                else -> {}
            }

            is KirFieldGet -> {
                val first = ins.path.elements.firstOrNull()
                if (first is AccessPath.Element.Field && first.name in EXTENT_FIELD_NAMES) {
                    out.extentOf.set(facts.numberOf(ins.receiver))
                } else {
                    merge(out, deeper(ins.receiver))
                }
            }

            is KirCall -> {
                val api = inventory.match(ins.callee.fqn)
                when (api?.kind) {
                    "extent" -> {
                        val receiver: String? = ins.receiver
                        if (receiver != null && ins.callee.fqn.substringAfterLast('.') in EXTENT_CALL_NAMES) {
                            out.extentOf.set(facts.numberOf(receiver))
                        } else if (receiver != null) {
                            merge(out, deeper(receiver))
                        }
                    }

                    "arena-global" -> out.arenaGlobal = true
                    "arena-scoped" -> out.arenaScoped = true
                    "address-family" -> out.addressApis[api.name] = ins.line

                    "buffer-alloc", "alloc" -> {
                        out.allocs[api.name] = ins.line
                        if (api.kind == "buffer-alloc") out.news.add(api.name)
                        val lenIndex = api.roles["len"]?.minus(1)
                        if (lenIndex != null) {
                            val arg = ins.args.getOrNull(lenIndex)
                            if (arg != null) deeper(arg).constants.forEach(out::addConstant)
                        }
                    }

                    "field-declare" -> {
                        // `getDeclaredField("address")` on a Buffer class is
                        // the reflection route to a direct buffer's address;
                        // a constant argument names the field. The lowered
                        // string constants carry their quotes.
                        if (ins.args.any { deeper(it).namesAddressField }) {
                            out.addressFieldRef = true
                        }
                    }

                    "field-offset" -> {
                        if (ins.args.any { deeper(it).addressFieldRef }) out.addressFieldRef = true
                    }

                    "field-read" -> {
                        // `field.getLong(bb)` reads the field's VALUE, the
                        // raw address itself, when the field is the address.
                        val receiver: String? = ins.receiver
                        if (receiver != null && deeper(receiver).addressFieldRef) {
                            out.rawAddress = true
                            out.rawAddressSite = ins.line
                        }
                    }

                    else -> {
                        // An ordinary call, an operator, or a source: the
                        // operands flow through, so the merged state already
                        // carries every argument's facts.
                        for (use in ins.uses) merge(out, deeper(use))
                        when {
                            ins.callee.kind == CallKind.OPERATOR &&
                                OPERATORS.any { ins.callee.fqn.substringAfterLast('.').startsWith(it) } ->
                                out.arithmetic = true

                            sourcePatterns.any { PatternMatcher.matches(it, ins.callee.fqn) } ->
                                out.sources[ins.callee.fqn] = ins.line
                        }
                        // `unsafe.getX(bb, offset)` with the reflected field
                        // offset reads the buffer's address value out.
                        if (api?.kind == "read" && ins.args.size >= 2 && out.isBufferLike() && out.addressFieldRef) {
                            out.rawAddress = true
                            out.rawAddressSite = ins.line
                        }
                    }
                }
            }

            is KirDynamicCall -> {
                val api = inventory.matchDynamic(ins)
                when (api?.kind) {
                    "kn-alloc", "kn-stable-create" -> out.allocs[api.name] = ins.line
                    "address-family" -> out.addressApis[api.name] = ins.line
                    else -> for (use in ins.uses) merge(out, deeper(use))
                }
            }

            is KirNew -> {
                out.news.add(ins.type)
                for (use in ins.uses) merge(out, deeper(use))
            }

            else -> for (use in ins.uses) merge(out, deeper(use))
        }
        return out
    }

    private fun Provenance.isBufferLike(): Boolean =
        paramTypes.any { isBufferType(it) } ||
            news.any { isBufferType(it) || it.startsWith("ByteBuffer.") }

    /** The receiver of a left-unresolved `reinterpret` that is still a segment. */
    private fun Provenance.isMemoryLike(): Boolean =
        paramTypes.any { it.substringAfterLast('.').startsWith("MemorySegment") } ||
            news.any { it.substringAfterLast('.').startsWith("MemorySegment") } ||
            allocs.keys.any { it.startsWith("Arena.") }

    // ---- type roles ---------------------------------------------------------------

    private fun isBufferType(type: String?): Boolean {
        if (type == null) return false
        val t = type.substringBefore('<').lowercase().substringAfterLast('.')
        return t in setOf(
            "bytearray", "byte[]", "bytebuffer", "charbuffer", "longbuffer", "shortbuffer", "intbuffer",
            "floatbuffer", "doublebuffer", "memorysegment", "pointer", "memory", "carray", "cvaluesref",
            "cpointer", "array",
        )
    }

    private fun isIntType(type: String?): Boolean {
        if (type == null) return false
        val t = type.substringBefore('<').lowercase().substringAfterLast('.')
        return t in setOf(
            "int", "long", "short", "integer", "uint", "ulong", "size_t", "sizet", "int32", "int64", "jint", "jlong",
        )
    }

    /** The flow role an argument carries, from its declared type. */
    private fun roleOf(type: String?): String = when {
        isIntType(type) -> "length"
        isBufferType(type) -> "address"
        else -> "offset"
    }

    /** The read width a JNA accessor names; zero when it carries none. */
    private fun pointerWidth(api: Api): Int = when (api.name.substringAfterLast('.')) {
        "getByte", "setByte" -> 1
        "getShort", "setShort", "getChar", "setChar" -> 2
        "getInt", "setInt", "getFloat", "setFloat" -> 4
        "getLong", "setLong", "getDouble", "setDouble", "getPointer", "setPointer" -> 8
        else -> 0
    }

    /** The families whose allocators the lifecycle state tracks by hand. */
    private val LIFECYCLE_FAMILIES = setOf("unsafe", "jna")

    /** The cinterop prefix whose allocators no scope frees for the caller. */
    private const val NATIVE_HEAP = "kotlinx.cinterop.nativeHeap"

    // ---- collection -----------------------------------------------------------------

    fun collect(
        root: Path,
        module: KirModule,
        javaNativeMethods: List<NativeMethod>,
        attribution: NativeInterop.Attribution,
        registry: MemorySafetyRuleRegistry = MemorySafetyRuleRegistry.builtin,
    ): Result {
        val findings = mutableListOf<MemorySafetyFinding>()
        val signals = mutableListOf<SecuritySignal>()
        val flagged = HashSet<String>()

        // The workspace's own external functions carry their parameter types
        // in the KIR; the Java natives arrive from the resolved declarations.
        val nativeMethods = HashMap<String, NativeMethod>()
        for (function in module.functions) {
            if ("external" in function.modifiers) {
                nativeMethods[function.canonicalName] =
                    NativeMethod(function.canonicalName, function.params.filter { !it.receiver }.map { it.type ?: "" })
            }
        }
        for (method in javaNativeMethods) nativeMethods[method.canonicalName] = method

        for (function in module.functions) {
            val (filePath, modulePath) = attribution.byAbsoluteFilePath[function.file] ?: continue
            val purl = attribution.purlByModulePath[modulePath]?.takeUnless { it.isNullOrEmpty() }
            val facts = factsOf(function)
            if (facts.instructions.isEmpty()) continue

            // Per-function lifecycle state (the plan's NativeAllocationState
            // pass): the allocations, the frees that took them, and the
            // StableRef creations with their disposes.
            val allocations = mutableListOf<Alloc>()
            val stableCreates = mutableListOf<Alloc>()
            val freedAt = HashMap<String, Pair<Int, String>>()
            val useAfterFree = HashSet<String>()
            val disposedAt = HashMap<String, Int>()
            val stableUseAfterDispose = HashSet<String>()

            fun flagFinding(finding: MemorySafetyFinding?, siteKey: String) {
                if (finding != null) {
                    findings.add(finding)
                    flagged.add(siteKey)
                }
            }
            val emit: (MemorySafetyFinding?, String) -> Unit = ::flagFinding

            // The USE pass runs before the rule pass at each instruction, so
            // a free never reads as the first use-after-free of its own
            // register: the state a use sees is the state BEFORE this
            // instruction ran.
            fun usePass(ins: KirIns, siteKey: String) {
                if (isFreeSite(ins)) return
                // A return is the escape state, not a use: the address
                // leaves the function and the caller owns it from there.
                if (ins is KirReturn) return
                for (reg in ins.uses) {
                    val free = freedAt[reg] ?: continue
                    if (reg in useAfterFree) continue
                    val apiName = when (ins) {
                        is KirCall -> inventory.match(ins.callee.fqn)?.name ?: ins.callee.fqn.substringAfterLast('.')
                        is KirDynamicCall -> ins.name
                        else -> "value"
                    }
                    registry.buildFinding(
                        "KOSI-MS-UNSAFE-002", 416, free.second, function.canonicalName, filePath,
                        instructionLine(ins).coerceAtLeast(1), 1,
                        listOf(
                            MemorySafetyFlowStep(filePath, free.first, 1, "free", free.second),
                            MemorySafetyFlowStep(filePath, instructionLine(ins).coerceAtLeast(1), 1, "use-after-free", apiName),
                        ),
                        purl,
                    )?.let {
                        useAfterFree.add(reg)
                        flagFinding(it, siteKey)
                    }
                }
            }

            for ((index, ins) in facts.instructions) {
                val siteKey = "${function.canonicalName}#$index"
                usePass(ins, siteKey)
                when (ins) {
                    is KirCall -> {
                        val native = nativeMethods[ins.callee.fqn]
                        val api = inventory.match(ins.callee.fqn)
                        when {
                            native != null -> jniRules(registry, facts, function, ins, native, filePath, purl, siteKey, emit)

                            api?.kind == "free" -> {
                                val reg = ins.args.getOrNull(api.roles["addr"]?.minus(1) ?: 0)
                                if (reg != null) {
                                    val earlier = freedAt[reg]
                                    if (earlier != null) {
                                        registry.buildFinding(
                                            "KOSI-MS-UNSAFE-002", 415, api.name, function.canonicalName, filePath,
                                            ins.line.coerceAtLeast(1), 1,
                                            listOf(
                                                MemorySafetyFlowStep(filePath, earlier.first, 1, "free", earlier.second),
                                                MemorySafetyFlowStep(filePath, ins.line.coerceAtLeast(1), 1, "free", api.name),
                                            ),
                                            purl,
                                        )?.let { flagFinding(it, siteKey) }
                                    } else {
                                        freedAt[reg] = ins.line.coerceAtLeast(1) to api.name
                                    }
                                }
                            }

                            api?.kind == "alloc" -> {
                                if (api.family in LIFECYCLE_FAMILIES) {
                                    ins.result?.let { allocations.add(Alloc(it, api.name, ins.line.coerceAtLeast(1), index)) }
                                }
                                allocLenRule(registry, facts, function, ins, api, filePath, purl, siteKey, emit)
                            }

                            api != null -> inventoryRules(registry, facts, function, ins, api, filePath, purl, siteKey, emit)

                            else -> {}
                        }
                    }

                    is KirDynamicCall -> {
                        val api = inventory.matchDynamic(ins)
                        when (api?.kind) {
                            "kn-alloc" -> {
                                if (api.path.startsWith(NATIVE_HEAP)) {
                                    ins.result?.let {
                                        allocations.add(Alloc(it, api.name, ins.line.coerceAtLeast(1), index))
                                    }
                                }
                                knEscapeRule(registry, facts, function, ins, api, filePath, purl, siteKey, emit)
                            }

                            "kn-stable-create" -> ins.result?.let {
                                stableCreates.add(Alloc(it, api.name, ins.line.coerceAtLeast(1), index))
                            }

                            "free" -> {
                                val reg = ins.args.getOrNull(api.roles["addr"]?.minus(1) ?: 0)
                                if (reg != null) {
                                    val earlier = freedAt[reg]
                                    if (earlier != null) {
                                        registry.buildFinding(
                                            "KOSI-MS-UNSAFE-002", 415, api.name, function.canonicalName, filePath,
                                            ins.line.coerceAtLeast(1), 1,
                                            listOf(
                                                MemorySafetyFlowStep(filePath, earlier.first, 1, "free", earlier.second),
                                                MemorySafetyFlowStep(
                                                    filePath,
                                                    ins.line.coerceAtLeast(1),
                                                    1,
                                                    "free",
                                                    api.name,
                                                ),
                                            ),
                                            purl,
                                        )?.let { flagFinding(it, siteKey) }
                                    } else {
                                        freedAt[reg] = ins.line.coerceAtLeast(1) to api.name
                                    }
                                }
                            }

                            else -> {}
                        }
                        // A JNA `Pointer(address)` built from a taint-pack
                        // source: the raw address comes from data the
                        // process did not vet.
                        if (api?.kind == "pointer-ctor" && ins.args.isNotEmpty()) {
                            val addrProv = trace(facts, ins.args.first())
                            val sourceApi = addrProv.sources.entries.minByOrNull { it.value }
                            if (sourceApi != null) {
                                registry.buildFinding(
                                    "KOSI-MS-JNA-001", 787, api.name, function.canonicalName, filePath,
                                    ins.line.coerceAtLeast(1), 1,
                                    listOf(
                                        MemorySafetyFlowStep(
                                            filePath,
                                            sourceApi.value.coerceAtLeast(1),
                                            1,
                                            "untrusted-call",
                                            sourceApi.key,
                                        ),
                                        MemorySafetyFlowStep(filePath, ins.line.coerceAtLeast(1), 1, "address", api.name),
                                    ),
                                    purl,
                                )?.let { flagFinding(it, siteKey) }
                            }
                        }

                        // A JNA Pointer access the JVM tier left
                        // unresolved (a classpathless run reading com.sun.jna
                        // through imports) carries the same offset rule.
                        if (api?.kind == "pointer-read" || api?.kind == "pointer-write") {
                            jnaOffsetRule(
                                registry, facts, function, api,
                                ins.receiver,
                                ins.args.getOrNull(api.roles["off"]?.minus(1) ?: 0),
                                ins.line.coerceAtLeast(1), filePath, purl, siteKey, emit,
                            )
                        }

                        if (ins.name == "reinterpret" && (ins.receiver?.let { receiver ->
                                val prov = trace(facts, receiver)
                                prov.addressApis.isNotEmpty() || prov.isMemoryLike()
                            } == true)
                        ) {
                            reinterpretRules(
                                registry, facts, function, ins, "MemorySegment.reinterpret", ins.receiver,
                                ins.args.getOrNull(0), ins.args.getOrNull(1), ins.line.coerceAtLeast(1),
                                filePath, purl, siteKey, emit,
                            )
                        }

                        // A member call on a StableRef the function created:
                        // `dispose` frees it, any other call is a use.
                        val receiver = ins.receiver
                        val created = receiver?.let { value ->
                            stableCreates.firstOrNull { trace(facts, value).registers[facts.numberOf(it.register)] }
                        }
                        if (created != null) {
                            if (ins.name == "dispose") {
                                disposedAt[created.register] = ins.line.coerceAtLeast(1)
                                flagged.add(siteKey)
                            } else {
                                val disposeLine = disposedAt[created.register]
                                if (disposeLine != null && created.register !in stableUseAfterDispose) {
                                    registry.buildFinding(
                                        "KOSI-MS-KN-002", 416, created.api, function.canonicalName, filePath,
                                        ins.line.coerceAtLeast(1), 1,
                                        listOf(
                                            MemorySafetyFlowStep(filePath, disposeLine, 1, "free", created.api),
                                            MemorySafetyFlowStep(
                                                filePath,
                                                ins.line.coerceAtLeast(1),
                                                1,
                                                "use-after-free",
                                                ins.name,
                                            ),
                                        ),
                                        purl,
                                    )?.let {
                                        stableUseAfterDispose.add(created.register)
                                        flagFinding(it, siteKey)
                                    }
                                }
                            }
                        }
                    }

                    else -> {}
                }

                // BUF-001: a raw buffer address passed on to another call.
                bufRule(registry, facts, function, ins, filePath, purl, siteKey, emit)
            }

            // End-of-function lifecycle: a native allocation with no free and
            // no escape is the leak arm of UNSAFE-002 (CWE-401, low), and a
            // StableRef never disposed is KN-002's other arm.
            for (alloc in allocations) {
                val freed = freedAt.keys.any { key -> trace(facts, key).registers[facts.numberOf(alloc.register)] }
                if (freed) continue
                if (escapes(facts, alloc.register)) continue
                registry.buildFinding(
                    "KOSI-MS-UNSAFE-002", 401, alloc.api, function.canonicalName, filePath, alloc.line, 1,
                    listOf(MemorySafetyFlowStep(filePath, alloc.line, 1, "alloc", alloc.api)),
                    purl,
                )?.let { flagFinding(it, "${function.canonicalName}#${alloc.index}") }
            }
            for (create in stableCreates) {
                val disposed = disposedAt.keys.any { key -> trace(facts, key).registers[facts.numberOf(create.register)] }
                if (disposed) continue
                if (escapes(facts, create.register)) continue
                registry.buildFinding(
                    "KOSI-MS-KN-002", 401, create.api, function.canonicalName, filePath, create.line, 1,
                    listOf(MemorySafetyFlowStep(filePath, create.line, 1, "alloc", create.api)),
                    purl,
                )?.let { flagFinding(it, "${function.canonicalName}#${create.index}") }
            }

            // The inventory stays visible: every boundary site this function
            // carries that no rule flagged is an unsafe-interop signal.
            for ((index, ins) in facts.instructions) {
                if ("${function.canonicalName}#$index" in flagged) continue
                val api = when (ins) {
                    is KirCall ->
                        nativeMethods[ins.callee.fqn]?.let {
                            Api(it.canonicalName, it.canonicalName, "boundary", "jni", emptyMap())
                        } ?: inventory.match(ins.callee.fqn)

                    is KirDynamicCall -> inventory.matchDynamic(ins)
                    else -> null
                } ?: continue
                if (api.kind in SUPPORT_SITES) continue
                signals.add(
                    SecuritySignal(
                        code = CODE,
                        message = "`${function.canonicalName}` crosses the native boundary through ${api.name}; " +
                            "the memory-safety rules found nothing to flag here",
                        modulePath = purl ?: "",
                        purl = purl ?: function.purl,
                        filePath = filePath,
                        position = Position(filePath, instructionLine(ins).coerceAtLeast(1), 1),
                        symbol = function.canonicalName,
                    ),
                )
            }
        }

        return Result(
            findings.distinctBy { listOf(it.ruleId, it.file, it.line, it.column, it.cwe, it.function) }
                .sortedWith(MemorySafetyFinding.COMPARATOR),
            signals.distinctBy { Triple(it.code, it.filePath, it.position.line) }
                .sortedWith(SecuritySignal.COMPARATOR),
        )
    }

    /**
     * True for the instructions the lifecycle state itself records: a free
     * call, or a StableRef dispose. The use-after-free pass skips them, so
     * a double free reports 415 once instead of a 415 and a 416 on the
     * same line.
     */
    private fun isFreeSite(ins: KirIns): Boolean = when (ins) {
        is KirCall -> inventory.match(ins.callee.fqn)?.kind == "free"
        is KirDynamicCall -> ins.name == "dispose" || ins.importedCallees.any { imported ->
            inventory.apisByPath().any { it.kind == "free" && io.cdxgen.kosi.models.PatternMatcher.matches(it.path, imported) }
        }

        else -> false
    }

    /** Inventory kinds that support a boundary site instead of being one. */
    private val SUPPORT_SITES = setOf("extent", "field-declare", "field-offset", "field-read", "free")

    private fun instructionLine(ins: KirIns): Int = when (ins) {
        is KirCall -> ins.line
        is KirDynamicCall -> ins.line
        is KirNew -> ins.line
        else -> 0
    }

    /**
     * True when the register ITSELF reaches a field write or the return:
     * the escape the scoped-allocation rules report. The walk follows store
     * and assignment chains only, never through a call result, so
     * returning `holder.size` (a copy of an int) is not an escape while
     * returning `holder` is. The field-write and return instructions carry
     * no line of their own, so the finding's escape step points at the
     * enclosing function.
     */
    private fun escapes(facts: FunctionFacts, register: String): Boolean = register in facts.escaping

    /** The [registers] and whatever reaches them through stores and assignments alone. */
    private fun shallowRegisters(facts: FunctionFacts, registers: List<String>): Set<String> {
        val out = registers.toMutableSet()
        val queue = ArrayDeque(out)
        while (queue.isNotEmpty()) {
            for ((_, ins) in facts.defs[queue.removeFirst()].orEmpty()) {
                val source = when (ins) {
                    is io.cdxgen.kosi.kir.KirAssign -> ins.source
                    is io.cdxgen.kosi.kir.KirStore -> ins.value
                    else -> null
                } ?: continue
                if (out.add(source)) queue.add(source)
            }
        }
        return out
    }

    // ---- the JNI rules ------------------------------------------------------------

    /**
     * JNI-001 and JNI-002 at one call into a native method. The argument
     * roles come from the method's declared types: a buffer type carries the
     * address, an integer type the length. A length that is not an extent
     * read of that same buffer, and not a constant the buffer's known extent
     * covers, is the mismatch JNI-001 reports; an argument whose chain roots
     * at a taint-pack source is the untrusted data JNI-002 reports.
     */
    private fun jniRules(
        registry: MemorySafetyRuleRegistry,
        facts: FunctionFacts,
        function: KirFunction,
        call: KirCall,
        method: NativeMethod,
        filePath: String,
        purl: String?,
        siteKey: String,
        emit: (MemorySafetyFinding?, String) -> Unit,
    ) {
        val line = call.line.coerceAtLeast(1)
        val bufferIndexes = method.paramTypes.indices.filter { isBufferType(method.paramTypes.getOrNull(it)) }
        val intIndexes = method.paramTypes.indices.filter { isIntType(method.paramTypes.getOrNull(it)) }

        // JNI-002 first: the untrusted arm owns the site it matches, so one
        // call never reports both rules.
        for (i in call.args.indices) {
            if (i >= method.paramTypes.size) continue
            val prov = trace(facts, call.args[i])
            val sourceApi = prov.sources.entries.minByOrNull { it.value } ?: continue
            emit(
                registry.buildFinding(
                    "KOSI-MS-JNI-002", 20, method.canonicalName.substringAfterLast('.'), function.canonicalName,
                    filePath, line, 1,
                    listOf(
                        MemorySafetyFlowStep(filePath, sourceApi.value.coerceAtLeast(1), 1, "untrusted-call", sourceApi.key),
                        MemorySafetyFlowStep(filePath, line, 1, roleOf(method.paramTypes[i]), method.canonicalName),
                    ),
                    purl,
                ),
                siteKey,
            )
            return
        }

        for (b in bufferIndexes) {
            val bufferReg = call.args.getOrNull(b) ?: continue
            for (i in intIndexes) {
                val lengthReg = call.args.getOrNull(i) ?: continue
                val prov = trace(facts, lengthReg)
                if (prov.extentOf[facts.numberOf(bufferReg)] && !prov.arithmetic) continue
                val constant = prov.constants.singleOrNull()
                val knownExtent = trace(facts, bufferReg).constants.singleOrNull()
                val fires = when {
                    prov.arithmetic -> true
                    constant == null -> false
                    knownExtent == null -> true
                    else -> constant > knownExtent
                }
                if (!fires) continue
                emit(
                    registry.buildFinding(
                        "KOSI-MS-JNI-001", 130, method.canonicalName, function.canonicalName, filePath, line, 1,
                        listOf(
                            MemorySafetyFlowStep(filePath, line, 1, "length", method.canonicalName),
                            MemorySafetyFlowStep(filePath, line, 1, "guard-missing", "extent"),
                        ),
                        purl,
                    ),
                    siteKey,
                )
                return
            }
        }
    }

    // ---- the inventory rules ---------------------------------------------------------

    /** The untrusted-size arm of UNSAFE-001 on an allocator's length. */
    private fun allocLenRule(
        registry: MemorySafetyRuleRegistry,
        facts: FunctionFacts,
        function: KirFunction,
        call: KirCall,
        api: Api,
        filePath: String,
        purl: String?,
        siteKey: String,
        emit: (MemorySafetyFinding?, String) -> Unit,
    ) {
        val lenIndex = api.roles["len"]?.minus(1) ?: return
        val prov = trace(facts, call.args.getOrNull(lenIndex) ?: return)
        val sourceApi = prov.sources.entries.minByOrNull { it.value } ?: return
        val line = call.line.coerceAtLeast(1)
        emit(
            registry.buildFinding(
                "KOSI-MS-UNSAFE-001", 787, api.name, function.canonicalName, filePath, line, 1,
                listOf(
                    MemorySafetyFlowStep(filePath, sourceApi.value.coerceAtLeast(1), 1, "untrusted-call", sourceApi.key),
                    MemorySafetyFlowStep(filePath, line, 1, "length", api.name),
                ),
                purl,
            ),
            siteKey,
        )
    }

    /**
     * FFM-001 and FFM-002 on one `reinterpret` call, resolved or left
     * unresolved by the JVM tier: a size that is untrusted or arithmetic
     * over the segment's own `byteSize` is the unbounded reinterpret, and a
     * two-argument reinterpret into an arena that outlives any scope, of a
     * segment that came from a downcall or an address, is the
     * outlives-its-owner arm.
     */
    private fun reinterpretRules(
        registry: MemorySafetyRuleRegistry,
        facts: FunctionFacts,
        function: KirFunction,
        call: KirIns,
        apiName: String,
        receiverReg: String?,
        sizeReg: String?,
        arenaReg: String?,
        line: Int,
        filePath: String,
        purl: String?,
        siteKey: String,
        emit: (MemorySafetyFinding?, String) -> Unit,
    ) {
        fun emitRule(ruleId: String, cwe: Int, steps: List<MemorySafetyFlowStep>) {
            emit(registry.buildFinding(ruleId, cwe, apiName, function.canonicalName, filePath, line, 1, steps, purl), siteKey)
        }
        if (sizeReg != null && receiverReg != null) {
            val provSize = trace(facts, sizeReg)
            val sourceApi = provSize.sources.entries.minByOrNull { it.value }
            when {
                sourceApi != null -> emitRule(
                    "KOSI-MS-FFM-001",
                    125,
                    listOf(
                        MemorySafetyFlowStep(filePath, sourceApi.value.coerceAtLeast(1), 1, "untrusted-call", sourceApi.key),
                        MemorySafetyFlowStep(filePath, line, 1, "length", apiName),
                    ),
                )

                provSize.arithmetic -> emitRule(
                    "KOSI-MS-FFM-001",
                    125,
                    listOf(
                        MemorySafetyFlowStep(filePath, line, 1, "length", apiName),
                        MemorySafetyFlowStep(filePath, line, 1, "breaks-invariant", "byteSize"),
                    ),
                )

                else -> {
                    val size = provSize.constants.singleOrNull()
                    val extent = trace(facts, receiverReg).constants.singleOrNull()
                    if (size != null && extent != null && size > extent) {
                        emitRule(
                            "KOSI-MS-FFM-001",
                            125,
                            listOf(
                                MemorySafetyFlowStep(filePath, line, 1, "length", apiName),
                                MemorySafetyFlowStep(filePath, line, 1, "guard-missing", "byteSize"),
                            ),
                        )
                    }
                }
            }
        }
        if (arenaReg != null && receiverReg != null) {
            val provArena = trace(facts, arenaReg)
            val provSegment = trace(facts, receiverReg)
            if (provArena.arenaGlobal && provSegment.addressApis.isNotEmpty()) {
                emitRule(
                    "KOSI-MS-FFM-002",
                    416,
                    listOf(
                        MemorySafetyFlowStep(filePath, line, 1, "address", provSegment.addressApis.keys.first()),
                        MemorySafetyFlowStep(filePath, line, 1, "escape", "Arena.global"),
                    ),
                )
            }
        }
    }
    
    private fun inventoryRules(
        registry: MemorySafetyRuleRegistry,
        facts: FunctionFacts,
        function: KirFunction,
        call: KirCall,
        api: Api,
        filePath: String,
        purl: String?,
        siteKey: String,
        emit: (MemorySafetyFinding?, String) -> Unit,
    ) {
        val line = call.line.coerceAtLeast(1)
        fun emitRule(ruleId: String, cwe: Int, steps: List<MemorySafetyFlowStep>) {
            emit(registry.buildFinding(ruleId, cwe, api.name, function.canonicalName, filePath, line, 1, steps, purl), siteKey)
        }
        fun offsetCwe(kind: String) = if (kind == "write" || kind == "pointer-write") 787 else 125

        when (api.kind) {
            "read", "write" -> {
                // One argument is the absolute address form; the relative
                // forms name a base and then the offset (copy and set name
                // their offsets through the roles).
                val offsetIndexes = if (call.args.size == 1) {
                    listOf(0)
                } else {
                    api.roles.entries
                        .filter { it.key == "off" || it.key.endsWith("Off") }
                        .map { it.value - 1 }
                        .filter { it in call.args.indices }
                        .ifEmpty { listOf(0) }
                }
                for (offsetIndex in offsetIndexes) {
                    val reg = call.args.getOrNull(offsetIndex) ?: continue
                    val prov = trace(facts, reg)
                    val sourceApi = prov.sources.entries.minByOrNull { it.value }
                    when {
                        sourceApi != null -> emitRule(
                            "KOSI-MS-UNSAFE-001",
                            offsetCwe(api.kind),
                            listOf(
                                MemorySafetyFlowStep(filePath, sourceApi.value.coerceAtLeast(1), 1, "untrusted-call", sourceApi.key),
                                MemorySafetyFlowStep(filePath, line, 1, "offset", api.name),
                            ),
                        )

                        prov.arithmetic -> emitRule(
                            "KOSI-MS-UNSAFE-001",
                            offsetCwe(api.kind),
                            listOf(
                                MemorySafetyFlowStep(filePath, line, 1, "offset", api.name),
                                MemorySafetyFlowStep(filePath, line, 1, "guard-missing", "extent"),
                            ),
                        )

                        else -> {
                            val offset = prov.constants.singleOrNull() ?: break
                            // The base sits one position before the offset in
                            // the relative forms; the absolute form has no
                            // extent to bound anything.
                            val extent = call.args.getOrNull(offsetIndex - 1)
                                ?.let { trace(facts, it).constants.singleOrNull() }
                                ?: break
                            if (offset >= extent) {
                                emitRule(
                                    "KOSI-MS-UNSAFE-001",
                                    offsetCwe(api.kind),
                                    listOf(
                                        MemorySafetyFlowStep(filePath, line, 1, "offset", api.name),
                                        MemorySafetyFlowStep(filePath, line, 1, "guard-missing", "extent"),
                                    ),
                                )
                            }
                        }
                    }
                    return
                }
            }

            "reinterpret" -> reinterpretRules(
                registry, facts, function, call, api.name, call.receiver,
                call.args.getOrNull(api.roles["size"]?.minus(1) ?: 0),
                api.roles["arena"]?.minus(1)?.let { call.args.getOrNull(it) },
                line, filePath, purl, siteKey, emit,
            )

            "pointer-read", "pointer-write" -> jnaOffsetRule(
                registry, facts, function, api,
                call.receiver,
                call.args.getOrNull(api.roles["off"]?.minus(1) ?: 0),
                line, filePath, purl, siteKey, emit,
            )
        }
    }

    /**
     * JNA-001 on one Pointer access, resolved or left unresolved by the
     * JVM tier: an offset from a taint-pack source, arithmetic over an
     * extent, or a constant that carries the accessor's width past the
     * extent the Memory itself fixed.
     */
    private fun jnaOffsetRule(
        registry: MemorySafetyRuleRegistry,
        facts: FunctionFacts,
        function: KirFunction,
        api: Api,
        receiverReg: String?,
        offReg: String?,
        line: Int,
        filePath: String,
        purl: String?,
        siteKey: String,
        emit: (MemorySafetyFinding?, String) -> Unit,
    ) {
        val reg = offReg ?: return
        val prov = trace(facts, reg)
        val cwe = if (api.kind == "pointer-write") 787 else 125
        fun emitRule(steps: List<MemorySafetyFlowStep>) {
            emit(registry.buildFinding("KOSI-MS-JNA-001", cwe, api.name, function.canonicalName, filePath, line, 1, steps, purl), siteKey)
        }
        val sourceApi = prov.sources.entries.minByOrNull { it.value }
        when {
            sourceApi != null -> emitRule(
                listOf(
                    MemorySafetyFlowStep(filePath, sourceApi.value.coerceAtLeast(1), 1, "untrusted-call", sourceApi.key),
                    MemorySafetyFlowStep(filePath, line, 1, "offset", api.name),
                ),
            )

            prov.arithmetic -> emitRule(
                listOf(
                    MemorySafetyFlowStep(filePath, line, 1, "offset", api.name),
                    MemorySafetyFlowStep(filePath, line, 1, "guard-missing", "extent"),
                ),
            )

            else -> {
                val offset = prov.constants.singleOrNull() ?: return
                val extent = receiverReg?.let { trace(facts, it).constants.singleOrNull() } ?: return
                if (offset + pointerWidth(api) > extent) {
                    emitRule(
                        listOf(
                            MemorySafetyFlowStep(filePath, line, 1, "offset", api.name),
                            MemorySafetyFlowStep(filePath, line, 1, "guard-missing", "extent"),
                        ),
                    )
                }
            }
        }
    }

    /**
     * KN-001: a `memScoped`-family allocation (`alloc`, `allocArray`, `pin`)
     * whose value reaches a field write or the return has escaped its scope.
     */
    private fun knEscapeRule(
        registry: MemorySafetyRuleRegistry,
        facts: FunctionFacts,
        function: KirFunction,
        call: KirDynamicCall,
        api: Api,
        filePath: String,
        purl: String?,
        siteKey: String,
        emit: (MemorySafetyFinding?, String) -> Unit,
    ) {
        val reg = call.result ?: return
        if (!escapes(facts, reg)) return
        val line = call.line.coerceAtLeast(1)
        val escapeLine = function.line.coerceAtLeast(1)
        emit(
            registry.buildFinding(
                "KOSI-MS-KN-001", 562, api.name, function.canonicalName, filePath, line, 1,
                listOf(
                    MemorySafetyFlowStep(filePath, line, 1, "alloc", api.name),
                    MemorySafetyFlowStep(filePath, escapeLine, 1, "escape", api.name),
                ),
                purl,
            ),
            siteKey,
        )
    }

    /**
     * BUF-001: the raw address of a direct ByteBuffer, read through the
     * reflected `address` field or the offset Unsafe gives on it, passed on
     * to another call. The extraction alone is inventory; passing the value
     * on is what the rule reports.
     */
    private fun bufRule(
        registry: MemorySafetyRuleRegistry,
        facts: FunctionFacts,
        function: KirFunction,
        ins: KirIns,
        filePath: String,
        purl: String?,
        siteKey: String,
        emit: (MemorySafetyFinding?, String) -> Unit,
    ) {
        if (ins !is KirCall) return
        val candidates = listOfNotNull(ins.receiver) + ins.args
        var extractionLine = 0
        for (reg in candidates) {
            val prov = trace(facts, reg)
            if (prov.rawAddress) {
                extractionLine = prov.rawAddressSite
                break
            }
        }
        if (extractionLine <= 0) return
        val line = ins.line.coerceAtLeast(1)
        val consuming = inventory.match(ins.callee.fqn)?.name ?: ins.callee.fqn.substringAfterLast('.')
        emit(
            registry.buildFinding(
                "KOSI-MS-BUF-001", 119, "Buffer.address", function.canonicalName, filePath, line, 1,
                listOf(
                    MemorySafetyFlowStep(filePath, extractionLine, 1, "address", "Buffer.address"),
                    MemorySafetyFlowStep(filePath, line, 1, "escape", consuming),
                ),
                purl,
            ),
            siteKey,
        )
    }
}
