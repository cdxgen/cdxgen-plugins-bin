package io.cdxgen.kosi.crypto

import io.cdxgen.kosi.kir.AccessPath
import io.cdxgen.kosi.kir.CallKind
import io.cdxgen.kosi.kir.KirAssign
import io.cdxgen.kosi.kir.KirBlock
import io.cdxgen.kosi.kir.KirBranch
import io.cdxgen.kosi.kir.KirCall
import io.cdxgen.kosi.kir.KirCast
import io.cdxgen.kosi.kir.KirConstant
import io.cdxgen.kosi.kir.KirDynamicCall
import io.cdxgen.kosi.kir.KirElvis
import io.cdxgen.kosi.kir.KirFieldGet
import io.cdxgen.kosi.kir.KirFieldSet
import io.cdxgen.kosi.kir.KirFunction
import io.cdxgen.kosi.kir.KirIns
import io.cdxgen.kosi.kir.KirLoad
import io.cdxgen.kosi.kir.KirModule
import io.cdxgen.kosi.kir.KirPhi
import io.cdxgen.kosi.kir.KirReturn
import io.cdxgen.kosi.kir.KirStore
import io.cdxgen.kosi.kir.KirThrow
import io.cdxgen.kosi.kir.KirValueFolder
import io.cdxgen.kosi.kir.defs
import java.util.IdentityHashMap

/**
 * What one `initialize`/`init` call states about the key to be generated.
 * Every field is null when the call proves nothing about it: a key size that
 * is not constant is not guessed.
 */
internal data class Sizing(
    val keySizeBits: Int? = null,
    /** The name a parameter spec gives: a curve, or a parameter set such as `ML-KEM-768`. */
    val specName: String? = null,
)

/** A parameter spec object, with the constructor call that made it (null for a constant). */
private data class SpecValue(val sizing: Sizing, val constructor: KirCall?)

private sealed interface Value {
    data class Generator(val site: KirCall) : Value
    data class Spec(val spec: SpecValue) : Value
}

/**
 * Follows each generator and parameter spec from the call that makes it to
 * the `initialize`/`init` calls made on it, so a size belongs to the
 * generator it was given to and to no other. Values are followed through
 * locals, branches, `apply`/`also`, casts, and fields of the same class
 * (including property and field initializers).
 *
 * A generator passed as an argument, returned from a function or captured by
 * a lambda is not followed; its asset then carries no size.
 */
internal class GeneratorTracking private constructor(
    private val sizings: IdentityHashMap<KirCall, LinkedHashSet<Pair<Sizing, KirCall?>>>,
    private val configureLines: IdentityHashMap<KirCall, MutableMap<String, MutableSet<Int>>>,
) {

    /** The distinct sizings given to the generator [site] made, each with its spec's constructor. */
    fun sizingsOf(site: KirCall): List<Pair<Sizing, KirCall?>> = sizings[site]?.toList().orEmpty()

    /**
     * The lines of the `initialize`/`init` calls that gave [site] the parameter
     * set [specName] from a spec no constructor call made.
     */
    fun configuredAt(site: KirCall, specName: String): Set<Int> = configureLines[site]?.get(specName).orEmpty()

    companion object {
        fun of(
            module: KirModule,
            functions: List<KirFunction>,
            folder: KirValueFolder,
            algorithmOf: (KirFunction, KirBlock, Int, KirCall) -> String?,
        ): GeneratorTracking = Builder(module, functions, folder, algorithmOf).build()
    }

    private class Builder(
        module: KirModule,
        private val functions: List<KirFunction>,
        private val folder: KirValueFolder,
        private val algorithmOf: (KirFunction, KirBlock, Int, KirCall) -> String?,
    ) {
        private val byName = module.functions.groupBy { it.canonicalName }
        private val fields = HashMap<String, Set<Value>>()
        private val specs = IdentityHashMap<KirCall, SpecValue>()
        private val algorithms = IdentityHashMap<KirCall, String>()
        private val sizings = IdentityHashMap<KirCall, LinkedHashSet<Pair<Sizing, KirCall?>>>()

        private val relevant = functions.filter { fn ->
            fn.body?.blocks.orEmpty().any { block ->
                block.instructions.any { it is KirCall && (isGenerator(it) || isSpec(it)) }
            }
        }

        private val configureLines = IdentityHashMap<KirCall, MutableMap<String, MutableSet<Int>>>()

        fun build(): GeneratorTracking {
            if (relevant.none { fn -> fn.body!!.blocks.any { b -> b.instructions.any { it is KirCall && isGenerator(it) } } }) {
                return GeneratorTracking(sizings, configureLines)
            }
            // Fields first, to a fixpoint: a field filled in one function is
            // configured in another. Only the functions that make a value can
            // add to a field on the first round; the later rounds cover
            // copies from field to field.
            var scope = relevant
            for (round in 0 until FIELD_ROUNDS) {
                val before = HashMap(fields)
                for (fn in scope) walk(fn, record = false)
                if (fields == before) break
                scope = functions
            }
            for (fn in functions) walk(fn, record = true)
            return GeneratorTracking(sizings, configureLines)
        }

        private fun isGenerator(call: KirCall): Boolean = JcaService.ofGetInstance(call.callee.fqn)?.configure != null

        private fun isSpec(call: KirCall): Boolean {
            val fqn = call.callee.fqn
            if (call.callee.kind != CallKind.CONSTRUCTOR) return false
            return fqn == DH_GEN_SPEC ||
                fqn.startsWith("java.security.spec.") && fqn.substringAfterLast('.') in SPEC_CLASSES
        }

        private fun walk(fn: KirFunction, record: Boolean) {
            val blocks = fn.body?.blocks ?: return
            if (blocks.isEmpty()) return
            val predecessors = predecessors(blocks)
            val out = HashMap<String, Map<String, Set<Value>>>()
            var changed = true
            var rounds = 0
            while (changed && rounds++ <= blocks.size + 1) {
                changed = false
                for (block in blocks) {
                    val state = entryState(block, predecessors, out)
                    block.instructions.forEachIndexed { index, ins -> transfer(fn, block, index, ins, state) }
                    if (out[block.id] != state) {
                        out[block.id] = state
                        changed = true
                    }
                }
            }
            for (block in blocks) {
                val state = entryState(block, predecessors, out)
                block.instructions.forEachIndexed { index, ins ->
                    if (record) recordSizing(fn, block, index, ins, state)
                    if (ins is KirReturn && !record && fn.params.all { it.receiver }) {
                        // A property or field initializer returns its value.
                        ins.value?.let { state[it] }?.let { addToField(fn.canonicalName, it) }
                    }
                    transfer(fn, block, index, ins, state)
                }
            }
        }

        private fun entryState(
            block: KirBlock,
            predecessors: Map<String, List<String>>,
            out: Map<String, Map<String, Set<Value>>>,
        ): HashMap<String, Set<Value>> {
            val state = HashMap<String, Set<Value>>()
            for (predecessor in predecessors[block.id].orEmpty()) {
                for ((register, values) in out[predecessor].orEmpty()) {
                    state.merge(register, values) { a, b -> a + b }
                }
            }
            return state
        }

        private fun predecessors(blocks: List<KirBlock>): Map<String, List<String>> {
            val predecessors = HashMap<String, MutableList<String>>()
            blocks.forEachIndexed { i, block ->
                var terminates = false
                for (ins in block.instructions) {
                    when (ins) {
                        is KirBranch -> {
                            predecessors.getOrPut(ins.thenBlock) { mutableListOf() }.add(block.id)
                            predecessors.getOrPut(ins.elseBlock) { mutableListOf() }.add(block.id)
                            terminates = true
                        }

                        is KirReturn, is KirThrow -> terminates = true
                        else -> {}
                    }
                }
                if (!terminates) {
                    blocks.getOrNull(i + 1)?.let { predecessors.getOrPut(it.id) { mutableListOf() }.add(block.id) }
                }
            }
            return predecessors
        }

        private fun transfer(
            fn: KirFunction,
            block: KirBlock,
            index: Int,
            ins: KirIns,
            state: HashMap<String, Set<Value>>,
        ) {
            fun set(register: String, values: Set<Value>) {
                if (values.isEmpty()) state.remove(register) else state[register] = values
            }
            fun get(register: String?): Set<Value> = register?.let { state[it] }.orEmpty()
            when (ins) {
                is KirStore -> set(ins.target, get(ins.value))
                is KirAssign -> set(ins.result, get(ins.source))
                is KirCast -> set(ins.result, get(ins.value))
                is KirElvis -> set(ins.result, get(ins.value) + get(ins.fallback))
                is KirPhi -> set(ins.result, ins.inputs.values.flatMapTo(LinkedHashSet()) { get(it) })
                is KirFieldSet -> fieldKey(fn, ins.receiver, ins.path)?.let { addToField(it, get(ins.value)) }
                is KirFieldGet -> {
                    val constant = namedParameterConstant(ins)
                    set(
                        ins.result,
                        if (constant != null) {
                            setOf(Value.Spec(SpecValue(constant, null)))
                        } else {
                            fieldKey(fn, ins.receiver, ins.path)?.let { fields[it] }.orEmpty()
                        },
                    )
                }

                is KirCall -> {
                    val result = ins.result ?: return
                    val values: Set<Value> = when {
                        isGenerator(ins) -> setOf(Value.Generator(ins))
                        isSpec(ins) -> setOf(Value.Spec(specOf(fn, block, index, ins)))
                        // `apply` and `also` return their receiver.
                        ins.callee.fqn == "kotlin.apply" || ins.callee.fqn == "kotlin.also" -> get(ins.receiver)
                        else -> emptySet()
                    }
                    set(result, values)
                }

                else -> for (register in ins.defs) state.remove(register)
            }
        }

        private fun addToField(key: String, values: Set<Value>) {
            if (values.isNotEmpty()) fields.merge(key, values) { a, b -> a + b }
        }

        private fun fieldKey(fn: KirFunction, receiver: String, path: AccessPath): String? {
            val name = (path.elements.singleOrNull() as? AccessPath.Element.Field)?.name ?: return null
            val owner = when {
                receiver.startsWith(STATIC_PREFIX) -> receiver.removePrefix(STATIC_PREFIX).replace('/', '.')
                receiver == "vthis" -> fn.canonicalName.substringBeforeLast('.')
                else -> return null
            }
            return "$owner.$name"
        }

        private fun namedParameterConstant(ins: KirFieldGet): Sizing? {
            if (ins.receiver != "${STATIC_PREFIX}java/security/spec/NamedParameterSpec") return null
            val name = (ins.path.elements.lastOrNull() as? AccessPath.Element.Field)?.name ?: return null
            return Sizing(specName = name.replace('_', '-'))
        }

        private fun specOf(fn: KirFunction, block: KirBlock, index: Int, ins: KirCall): SpecValue =
            specs.getOrPut(ins) {
                val first = ins.args.firstOrNull()
                val sizing = when (ins.callee.fqn.substringAfterLast('.')) {
                    "ECGenParameterSpec", "NamedParameterSpec" ->
                        Sizing(specName = first?.let { folder.valueAt(fn, block, index, it)?.value })
                    // RSAKeyGenParameterSpec(keysize, e), DSAGenParameterSpec(primePLen, ..),
                    // DHGenParameterSpec(primeSize, exponentSize).
                    else -> Sizing(keySizeBits = first?.let { intValue(fn, block, index, it) })
                }
                SpecValue(sizing, ins)
            }

        private fun recordSizing(
            fn: KirFunction,
            block: KirBlock,
            index: Int,
            ins: KirIns,
            state: Map<String, Set<Value>>,
        ) {
            val receiver: String?
            val args: List<String>
            val service: JcaService?
            val descriptor: String?
            when (ins) {
                is KirCall -> {
                    service = JcaService.ofConfigure(ins.callee.fqn) ?: return
                    receiver = ins.receiver
                    args = ins.args
                    descriptor = ins.callee.descriptor
                }

                // A parameter the attached JDK does not know (a newer
                // constant) leaves the call unresolved.
                is KirDynamicCall -> {
                    if (ins.name != "initialize" && ins.name != "init") return
                    service = null
                    receiver = ins.receiver
                    args = ins.args
                    descriptor = null
                }

                else -> return
            }
            val generators = receiver?.let { state[it] }.orEmpty()
                .filterIsInstance<Value.Generator>()
                .map { it.site }
                .filter { service == null || JcaService.ofGetInstance(it.callee.fqn) == service }
            if (generators.isEmpty()) return
            // A receiver that may be either of two algorithms gives no size to either.
            if (generators.map { algorithmFor(it) }.distinct().size > 1) return
            val argument = args.firstOrNull() ?: return
            val specValues = state[argument].orEmpty().filterIsInstance<Value.Spec>().map { it.spec }
            val found = when {
                specValues.isNotEmpty() -> specValues.map { it.sizing to it.constructor }
                descriptor == null || descriptor.startsWith("(I") ->
                    listOf(Sizing(keySizeBits = intValue(fn, block, index, argument)) to null)

                else -> listOf(Sizing() to null)
            }
            for (site in generators) sizings.getOrPut(site) { LinkedHashSet() }.addAll(found)
            val line = (ins as? KirCall)?.line ?: (ins as? KirDynamicCall)?.line ?: return
            for ((sizing, constructor) in found) {
                val specName = sizing.specName ?: continue
                if (constructor != null) continue
                for (site in generators) {
                    configureLines.getOrPut(site) { HashMap() }.getOrPut(specName) { HashSet() }.add(line)
                }
            }
        }

        private fun algorithmFor(site: KirCall): String? {
            if (algorithms.isEmpty()) {
                for (fn in relevant) {
                    for (block in fn.body!!.blocks) {
                        block.instructions.forEachIndexed { index, ins ->
                            if (ins is KirCall && isGenerator(ins)) {
                                algorithmOf(fn, block, index, ins)?.let { algorithms[ins] = it }
                            }
                        }
                    }
                }
            }
            return algorithms[site]
        }

        /** A constant int: a literal, a local holding one, or a `const`/`static final` field. */
        private fun intValue(fn: KirFunction, block: KirBlock, index: Int, register: String): Int? {
            folder.valueAt(fn, block, index, register)?.value?.toIntOrNull()?.let { return it }
            var wanted = register
            for (i in index - 1 downTo 0) {
                val ins = block.instructions[i]
                if (wanted !in ins.defs) continue
                wanted = when (ins) {
                    is KirStore -> ins.value
                    is KirAssign -> ins.source
                    is KirFieldGet -> return fieldKey(fn, ins.receiver, ins.path)?.let(::constantOfField)
                    else -> return null
                }
            }
            return null
        }

        /** The int a field's initializer returns, when it is one literal. */
        private fun constantOfField(key: String): Int? {
            val body = byName[key]?.singleOrNull()?.body?.blocks?.singleOrNull()?.instructions ?: return null
            val load = body.getOrNull(0) as? KirLoad ?: return null
            val returned = body.getOrNull(1) as? KirReturn ?: return null
            if (body.size != 2 || returned.value != load.result) return null
            return (load.constant as? KirConstant.IntConst)?.value?.toInt()
        }
    }
}

private const val STATIC_PREFIX = "vstatic:"
private const val FIELD_ROUNDS = 3
private const val DH_GEN_SPEC = "javax.crypto.spec.DHGenParameterSpec"
private val SPEC_CLASSES = setOf(
    "ECGenParameterSpec",
    "NamedParameterSpec",
    "RSAKeyGenParameterSpec",
    "DSAGenParameterSpec",
)
