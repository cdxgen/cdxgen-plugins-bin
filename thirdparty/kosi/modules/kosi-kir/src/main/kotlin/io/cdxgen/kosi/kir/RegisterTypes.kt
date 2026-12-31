package io.cdxgen.kosi.kir

/**
 * VTA's exact-type pre-pass: the registers that can only hold objects made in
 * the same function (a `new` or a constructor call), followed through copies,
 * stores, casts, phis and elvis joins. A register that also gets a value from
 * anywhere else, such as a parameter, a field, the result of a call or an
 * assignment in a lambda, is not in the result, and its sites keep the RTA
 * candidate set: one unknown value is enough to rule nothing out.
 */
object RegisterTypes {

    /** Functions of the standard library that return the value they are called on. */
    private val RETURN_RECEIVER = setOf("kotlin.apply", "kotlin.also", "kotlin.takeIf", "kotlin.takeUnless")

    /** What gives a register its value. */
    private sealed interface Source {
        data class New(val type: String) : Source
        data class Copy(val register: String) : Source
        data object Unknown : Source
    }

    /** The registers that lambdas, local functions and the members of local classes assign, by the file and the function around them. */
    fun assignedInNestedCode(functions: List<KirFunction>): (KirFunction) -> Set<String> {
        val byFile = functions.groupBy { it.file }.mapValues { (_, all) ->
            all.filter { NESTED.containsMatchIn(it.canonicalName) || it.visibility == "local" }.associateWith { assigned(it) }
        }
        return { function ->
            byFile[function.file].orEmpty().filterKeys { nested ->
                nested !== function && ('$' !in nested.canonicalName || nested.canonicalName.startsWith(function.canonicalName.substringBefore('$')))
            }.values.flatMapTo(HashSet()) { it }
        }
    }

    private val NESTED = Regex("[$]|<object@|@[0-9]+:")

    private fun assigned(function: KirFunction): Set<String> =
        function.body?.blocks.orEmpty().flatMap { it.instructions }.mapNotNullTo(HashSet()) { (it as? KirStore)?.target }

    fun of(
        function: KirFunction,
        assignedElsewhere: (KirFunction) -> Set<String>,
        blocks: List<KirBlock> = function.body?.blocks.orEmpty(),
    ): Map<String, Set<String>> {
        val sources = HashMap<String, MutableSet<Source>>()
        fun add(register: String, source: Source) = sources.getOrPut(register) { linkedSetOf() }.add(source)
        for (parameter in function.params) add(parameter.register, Source.Unknown)
        for (register in assignedElsewhere(function)) add(register, Source.Unknown)
        for (ins in blocks.flatMap { it.instructions }) when (ins) {
            is KirNew -> add(ins.result, Source.New(ins.type))
            is KirCall -> ins.result?.let { result ->
                val receiver = ins.receiver
                add(
                    result,
                    when {
                        ins.callee.kind == CallKind.CONSTRUCTOR -> Source.New(ins.callee.fqn)
                        receiver != null && ins.callee.fqn in RETURN_RECEIVER -> Source.Copy(receiver)
                        else -> Source.Unknown
                    },
                )
            }
            is KirAssign -> add(ins.result, Source.Copy(ins.source))
            is KirStore -> add(ins.target, Source.Copy(ins.value))
            is KirCast -> add(ins.result, Source.Copy(ins.value))
            is KirPhi -> for (source in ins.inputs.values) add(ins.result, Source.Copy(source))
            is KirElvis -> for (source in listOf(ins.value, ins.fallback)) add(ins.result, Source.Copy(source))
            else -> for (register in ins.defs) add(register, Source.Unknown)
        }
        return sources.keys.associateWith { typesOf(it, sources) }.filterValues { it.isNotEmpty() }
    }

    /** The classes of the objects [register] can hold, or none when one of its values is not known. */
    private fun typesOf(register: String, sources: Map<String, Set<Source>>): Set<String> {
        val types = sortedSetOf<String>()
        val seen = hashSetOf(register)
        val queue = ArrayDeque(seen)
        while (queue.isNotEmpty()) for (source in sources[queue.removeFirst()] ?: return emptySet()) when (source) {
            is Source.New -> types.add(source.type)
            is Source.Copy -> if (seen.add(source.register)) queue.add(source.register)
            Source.Unknown -> return emptySet()
        }
        return types
    }
}
