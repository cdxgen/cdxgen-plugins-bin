package io.cdxgen.kosi.graph

import io.cdxgen.kosi.kir.KirFunction
import io.cdxgen.kosi.kir.KirHandedValue

/**
 * Finds the functions that library code can call on the objects it is given.
 * A library knows only its own types. So it can call the functions of a
 * workspace class that override or implement a member of a library type, and
 * no others.
 */
internal class LibraryCallbacks(
    functions: List<KirFunction>,
    private val index: DispatchIndex,
    private val attribution: CallGraphBuilder.Attribution,
) {
    /** A function and the library type with the member that it implements. */
    private data class Member(val function: KirFunction, val libraryType: String, val name: String)

    private val ancestors = HashMap<String, Set<String>>()

    private fun isGenerated(function: KirFunction): Boolean = function.syntheticCause in WRITTEN_BY_COMPILER && nameOf(function) in OBJECT_MEMBERS

    /** Whether a function that the compiler writes calls one of the source for a property of the class. Most call none, and an edge to them says nothing. */
    private fun runsWrittenCode(function: KirFunction): Boolean {
        val seen = hashSetOf(function)
        val queue = ArrayDeque(seen)
        while (queue.isNotEmpty()) for (call in queue.removeFirst().implicitCalls) {
            val targets = call.receiverType?.let { index.membersOf(it, call.fqn.substringAfterLast('.')) } ?: index.byCanonical[call.fqn].orEmpty()
            if (targets.any { !isGenerated(it) }) return true
            for (target in targets) if (seen.add(target)) queue.add(target)
        }
        return false
    }

    /** The enum of each entry. An entry with a body is a class of its own, and the source names no class that it extends. */
    private val enumOfEntry: Map<String, String> =
        functions.filter { "enum" in it.ownerFlags && it.initializes?.endsWith(".<clinit>") == true }.associate { it.canonicalName to it.initializes!!.removeSuffix(".<clinit>") }

    /** The direct supertypes of the workspace classes. */
    private val supertypes: Map<String, Set<String>> = HashMap<String, MutableSet<String>>().apply {
        for ((name, parents) in attribution.supertypes) getOrPut(name) { sortedSetOf() }.addAll(parents)
        for (f in functions) if (f.enclosingClass != null) getOrPut(ownerOf(f)) { sortedSetOf() }.addAll(f.supertypes + listOfNotNull(enumOfEntry[ownerOf(f)]))
    }

    /** The members of library types that the functions of a class implement, by the full name of the class. */
    private val membersByOwner: Map<String, List<Member>> =
        index.libraryMembers { attribution.isWorkspace(it) }.filter { (_, function) -> function.enclosingClass != null && index.isConcrete(function) }
            .map { (member, function) -> Member(function, member.substringBeforeLast('.'), member.substringAfterLast('.')) }
            .plus(functions.filter { isGenerated(it) && runsWrittenCode(it) }.map { Member(it, "kotlin.Any", nameOf(it)) })
            .groupBy { ownerOf(it.function) }

    /** The classes whose own objects a library can call something on, by each workspace or library type above them. */
    private val classesByType: Map<String, List<String>> = HashMap<String, MutableList<String>>().apply {
        for (name in supertypes.keys.sorted()) {
            // Only a class that extends an abstract one has objects.
            val flags = index.canonicalize(name)?.let { index.classFlags[it] }.orEmpty()
            if (flags.any { it == "abstract" || it == "sealed" || it == "interface" }) continue
            val above = ancestorsOf(name)
            if (above.none { it in membersByOwner }) continue
            for (type in above + above.flatMap { attribution.librarySupertypes[it].orEmpty() }) getOrPut(type) { mutableListOf() }.add(name)
        }
    }.mapValues { (_, names) -> names.distinct() }

    /** The values that each function gives to a library and that the library can call something on, by the key of the function. */
    fun valuesBySource(functions: List<KirFunction>, nodes: GraphNodes): Map<String, List<KirHandedValue>> =
        functions.filter { it.handedValues.isNotEmpty() }.mapNotNull { function ->
            val key = nodes.keyOf(function) ?: return@mapNotNull null
            key to function.handedValues.filter { value -> classesOf(value).any { membersOf(it, value).isNotEmpty() } }
        }.filter { it.second.isNotEmpty() }.toMap()

    /** The workspace classes, by their full names, whose objects [value] can be. */
    fun classesOf(value: KirHandedValue): List<String> =
        classesByType[value.type].orEmpty().filter { !value.isExact || it == value.type }

    /** The class that has an instance as soon as [klass] has one, in the notation of [KirFunction.enclosingClass]. */
    fun instanceOf(klass: String): String? = index.canonicalize(enumOfEntry[klass] ?: klass)

    private val members = HashMap<Pair<String, String?>, List<KirFunction>>()

    /** The functions that a library can run on [value] when it is an object of [klass]. */
    fun membersOf(klass: String, value: KirHandedValue): List<KirFunction> {
        val found = membersOf(klass, value.seenAs)
        return if (value.called != null && found.any { nameOf(it) == value.called }) emptyList() else found
    }

    /**
     * The functions that a library which knows an object of [klass] as the
     * library type [seenAs] can run on it. The other members of the library
     * types that extend [seenAs] are among them, because the code of those
     * types calls them: the `iterator` of `java.util.AbstractList` calls the
     * `get` that the class implements.
     */
    private fun membersOf(klass: String, seenAs: String?): List<KirFunction> = members.getOrPut(klass to seenAs) {
        val above = ancestorsOf(klass)
        val libraryTypes = above.mapNotNull { attribution.librarySupertypes[it] }.filter { seenAs == null || seenAs in it }
        val visible = libraryTypes.flatMapTo(HashSet()) { it }
        val candidates = above.flatMap { membersByOwner[it].orEmpty() }.filter { member ->
            (if (seenAs == null) member.libraryType in ROOT_TYPES || member.libraryType in visible else member.libraryType in visible)
        }
        // A class runs its own function and not the one it overrides.
        candidates.filter { member ->
            candidates.none { it.name == member.name && it.libraryType == member.libraryType && overrides(it.function, member.function) }
        }.map { it.function }.distinct()
    }

    private fun overrides(function: KirFunction, other: KirFunction): Boolean =
        ownerOf(function) != ownerOf(other) && ownerOf(other) in ancestorsOf(ownerOf(function)) &&
            function.params.size == other.params.size

    /** [klass] and the classes and interfaces above it, those of the workspace at any depth. */
    private fun ancestorsOf(klass: String): Set<String> = ancestors.getOrPut(klass) {
        val seen = linkedSetOf(klass)
        val queue = ArrayDeque(seen)
        while (queue.isNotEmpty()) for (parent in supertypes[queue.removeFirst()].orEmpty()) if (seen.add(parent)) queue.add(parent)
        seen
    }

    private fun nameOf(function: KirFunction): String = function.canonicalName.substringAfterLast('.')

    private fun ownerOf(function: KirFunction): String = function.canonicalName.substringBeforeLast('.')

    companion object {
        /** The call type of an edge to a function that a library runs on an object it was given. */
        const val CALL_TYPE = "library-callback"

        /** Every object is known by these types. */
        private val ROOT_TYPES = setOf("kotlin.Any", "java.lang.Object")

        /** The kinds of a class whose `equals`, `hashCode` and `toString` the compiler writes. */
        private val WRITTEN_BY_COMPILER = setOf("data-class", "record")
        private val OBJECT_MEMBERS = setOf("equals", "hashCode", "toString")
    }
}
