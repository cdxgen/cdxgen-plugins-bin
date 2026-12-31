package io.cdxgen.kosi.graph

import io.cdxgen.kosi.kir.KirFunction

/**
 * Dispatch resolution over the lowered facts (02-ARCHITECTURE.md §5). The
 * candidate model is built ONLY from what the KIR records — overrides named
 * by workspace functions, enclosing-class flags and supertypes — so a sealed
 * hierarchy narrows to its closed target set, an exact target (final /
 * private / object / companion / enum / top-level) collapses to one, and
 * everything else falls back to the open-hierarchy candidate set. Missing
 * facts narrow toward MORE candidates, never fewer: a function whose symbol
 * facts were unavailable has empty `overrides`, which can only ADD
 * candidates, and `unknown` visibility never reads as exact.
 */
internal class DispatchIndex(
    functions: List<KirFunction>,
    /** The direct supertypes of the workspace classes by full name. A class without functions of its own is only known from here. */
    declaredSupertypes: Map<String, Set<String>> = emptyMap(),
    private val moduleOf: (String) -> String? = { null },
) {

    /** The direct supertypes of each workspace class. The classes here have their full names, as [KirFunction.ownerClass] gives them. */
    private val parents: Map<String, Set<String>> = HashMap<String, java.util.TreeSet<String>>().apply {
        for ((name, supertypes) in declaredSupertypes) getOrPut(name) { sortedSetOf() }.addAll(supertypes)
        for (f in functions) f.ownerClass?.let { getOrPut(it) { sortedSetOf() }.addAll(f.supertypes) }
    }

    private val ancestors = HashMap<String, Set<String>>()

    /** [name] and the types above it at any depth, as far as the workspace declares them. */
    private fun ancestorsOf(name: String): Set<String> = ancestors.getOrPut(name) {
        val seen = linkedSetOf(name)
        val queue = ArrayDeque(seen)
        while (queue.isNotEmpty()) for (parent in parents[queue.removeFirst()].orEmpty()) if (seen.add(parent)) queue.add(parent)
        seen
    }

    /** Canonical name of an overridden symbol -> workspace functions overriding it. */
    private val overriders: Map<String, List<KirFunction>> =
        (functions.flatMap { f -> f.overrides.map { it to f } } + inheritedImplementations(functions)).distinct()
            .groupBy({ it.first }, { it.second })
            .mapValues { (_, fs) -> fs.sortedBy { it.canonicalName } }

    /** Functions by canonical name (overloads share it; descriptors disambiguate). */
    val byCanonical: Map<String, List<KirFunction>> =
        functions.groupBy { it.canonicalName }.mapValues { (_, fs) -> fs.sortedBy { it.jvmDescriptor ?: "" } }

    /** What each initialization runs, by the name [KirFunction.initializes] gives it. */
    val initializers: Map<String, List<KirFunction>> =
        functions.filter { it.initializes != null }.groupBy { it.initializes!! }

    /** The companion objects with something to initialize, by the name of the class around them. */
    val companions: Map<String, String> =
        initializers.filterValues { runs -> runs.any { "companion" in it.ownerFlags } }.keys.associateBy { it.substringBeforeLast('.') }

    /** The computed default values of a function that another one may override or implement, by the name of that function. */
    val defaultValues: Map<String, List<KirFunction>> =
        functions.filter { DEFAULT_VALUE in it.canonicalName }.groupBy { it.canonicalName.substringBefore(DEFAULT_VALUE) }

    /**
     * The flags that the members of each workspace class recorded, by the
     * full name of the class.
     */
    val classFlags: Map<String, Set<String>> =
        functions.filter { it.enclosingClass != null }
            .groupBy({ it.ownerClass!! }) { it.ownerFlags }
            .mapValues { (_, sets) -> sets.fold(emptySet()) { acc, s -> acc + s } }

    /** The workspace classes above [klass] at any depth, with the class itself. */
    fun superclassesOf(klass: String): Set<String> = superclasses.getOrPut(klass) {
        ancestorsOf(klass).filterTo(linkedSetOf()) { it == klass || it in parents }
    }

    private val superclasses = HashMap<String, Set<String>>()

    /**
     * Workspace classes a DEPENDENCY-INJECTION CONTAINER constructs.
     *
     * In a Spring, Micronaut, Dagger/Hilt or Jakarta application the
     * implementation behind an interface is never constructed by user code —
     * the container does it from an annotation — so RTA, which keeps only
     * candidates whose owner is instantiated, dropped exactly the classes
     * that actually run. The taint died at the interface call and the report
     * said nothing, which is a false negative with no diagnostic. A
     * stereotype IS a construction site; it is just one the framework
     * performs.
     *
     * The same fact narrows: where an interface has several implementations
     * and only one carries a stereotype, the container's binding is the
     * dispatch evidence, and the site is labelled `di-binding` rather than
     * `interface-cha`.
     *
     * Matched on RESOLVED annotation FQNs by suffix segment (the rule
     * `Roots` already follows), never on short names.
     */
    val diManagedClasses: Set<String> = io.cdxgen.kosi.kir.DiStereotypes.managedClasses(functions, KirFunction::ownerClass)

    private val classesBySimpleName: Map<String, List<String>> = parents.keys.sorted().groupBy { it.substringAfterLast('.') }

    /**
     * The full name of the workspace class that [type] names, or null when
     * it is none. A name without its package is taken for the first class it
     * can mean.
     */
    fun canonicalize(type: String): String? =
        type.takeIf { it in parents } ?: classesBySimpleName[type.substringAfterLast('.')]?.firstOrNull { it.endsWith(".$type") }

    /** Whether the workspace class [klass] is [supertype] or extends it at any depth. */
    fun isSubtypeOf(klass: String, supertype: String): Boolean = (canonicalize(supertype) ?: supertype) in ancestorsOf(klass)

    /**
     * True when the workspace function can be the target of a virtual
     * dispatch: it has a body (abstract/expect declarations are dispatch
     * LANDMARKS, not executions) and nothing about it forces exact dispatch.
     */
    fun isConcrete(f: KirFunction): Boolean = f.body != null

    /**
     * Exact dispatch: no runtime target selection can take place. Requires
     * POSITIVE evidence — final or private member, an owner that cannot have
     * overriding subclasses, or no enclosing class at all (top-level
     * functions are statically dispatched by definition).
     */
    fun isExact(f: KirFunction): Boolean {
        if (f.enclosingClass == null) return true
        if ("final" in f.modifiers) return true
        if (f.visibility == "private") return true
        // An entry of an enum may have a body with functions of its own.
        if ("enum" in f.ownerFlags) return overriders[f.canonicalName].isNullOrEmpty()
        return f.ownerFlags.any { it == "final" || it == "object" || it == "companion" }
    }

    /** The dispatch site's hierarchy is closed (sealed class or enum owner). */
    fun isSealedSite(f: KirFunction): Boolean = f.ownerFlags.any { it == "sealed" || it == "enum" }

    /** The site dispatches through an interface (or fun interface). */
    fun isInterfaceSite(f: KirFunction): Boolean =
        f.ownerFlags.any { it == "interface" || it == "fun-interface" }

    /** Workspace functions whose canonical name is listed in [f].overrides, and those a class inherits in its place. */
    fun overriding(f: KirFunction): List<KirFunction> = overriders[f.canonicalName].orEmpty()

    /**
     * Workspace functions overriding a canonical name that is NOT itself a
     * workspace declaration — a library interface method (`java.lang.Runnable.run`)
     * a local class implements. Dispatch on such a receiver lands in the
     * workspace implementations, and missing them would strand the call on an
     * external leaf node.
     */
    fun overridingCanonical(canonical: String): List<KirFunction> = overriders[canonical].orEmpty()

    /** Each member of a library type that a workspace function implements, with that function. */
    fun libraryMembers(isWorkspace: (String) -> Boolean): List<Pair<String, KirFunction>> =
        overriders.filterKeys { it !in byCanonical && !isWorkspace(it) }.flatMap { (member, functions) -> functions.map { member to it } }

    /** The functions called [name] of the workspace class [klass] and of the classes that extend it. */
    fun membersOf(klass: String, name: String): List<KirFunction> {
        val named = objectMembers.getOrPut(name) {
            byCanonical.values.flatten().filter { it.enclosingClass != null && it.canonicalName.endsWith(".$name") && isObjectMember(it, name) }
        }
        return named.filter { isSubtypeOf(it.ownerClass!!, klass) }
    }

    private val objectMembers = HashMap<String, List<KirFunction>>()

    /** Tells `equals(Any?)`, `hashCode()` and `toString()` from other functions with these names. */
    private fun isObjectMember(function: KirFunction, name: String): Boolean =
        function.params.count { !it.receiver } == (if (name == "equals") 1 else 0)

    /**
     * The constructors written in the source that a construction of [klass]
     * runs. A primary constructor is part of the class initialization
     * instead. The parameters of the call name the one that runs. Those of a
     * Java constructor may differ in a generic type, and then every
     * constructor of the class is a candidate.
     */
    fun constructors(klass: String, descriptor: String?): List<KirFunction> {
        val declared = byCanonical["$klass.<init>"].orEmpty().filter { it.initializes == null }
        // The result of a call is the new object, that of a declaration is void.
        val exact = declared.filter { it.jvmDescriptor?.substringBefore(')') == descriptor?.substringBefore(')') }
        return exact.ifEmpty { declared.filter { descriptor == null || it.file.endsWith(".java") } }
    }

    /**
     * The workspace functions that a call of [fqn] from [caller] may name.
     * The descriptor picks one of several overloads, and without a matching
     * one the call may mean any of them. When two modules declare the name,
     * as two applications of one repository do with `demo.main`, a call means
     * the function of its own module when that has one. An `expect`
     * declaration has the name and the descriptor of its `actual`
     * functions, which are the ones that run.
     */
    fun workspaceCallees(fqn: String, descriptor: String?, caller: KirFunction?): List<KirFunction> {
        val declared = byCanonical[fqn] ?: return emptyList()
        if (declared.size == 1) return declared
        // Two files of a package can each have a private function of one name.
        val candidates = declared.filter { it.visibility != "private" || caller == null || it.file == caller.file }.ifEmpty { declared }
        val matching = candidates.filter { descriptor != null && it.jvmDescriptor == descriptor }.ifEmpty { candidates }
        val module = caller?.let { moduleOf(it.file) }
        // The compiler sees the source of all modules at once and may have picked the function of another one.
        val near = candidates.filter { module != null && moduleOf(it.file) == module }
        val named = when {
            near.isEmpty() || candidates.all { moduleOf(it.file) == module } -> matching
            else -> near.filter { it in matching }.ifEmpty { near }
        }
        val actual = candidates.filter { "actual" in it.modifiers && named.any { e -> "expect" in e.modifiers && e.jvmDescriptor == it.jvmDescriptor } }
        return actual.ifEmpty { named }
    }

    /**
     * The functions that implement a member of a supertype which their own
     * class does not extend: in `class C : Base(), Task` the `run` of `Base`
     * runs for `Task.run`. Each is given with the name of that member.
     */
    private fun inheritedImplementations(functions: List<KirFunction>): List<Pair<String, KirFunction>> {
        val members = HashMap<String, MutableMap<String, MutableList<KirFunction>>>()
        for (f in functions) {
            val owner = f.ownerClass ?: continue
            if (f.visibility == "private" || "static" in f.modifiers || f.initializes != null || f.canonicalName.endsWith(">")) continue
            members.getOrPut(owner) { sortedMapOf() }.getOrPut(f.canonicalName.substringAfterLast('.')) { mutableListOf() }.add(f)
        }
        fun arity(f: KirFunction) = f.params.count { !it.receiver }
        val found = LinkedHashSet<Pair<String, KirFunction>>()
        for ((_, supertypes) in parents.entries.filter { it.value.size > 1 }.sortedBy { it.key }) {
            for (from in supertypes) for (owner in ancestorsOf(from)) for ((name, implementations) in members[owner].orEmpty()) for (f in implementations) {
                if (f.body == null) continue
                for (other in supertypes) if (other != from) for (type in ancestorsOf(other)) {
                    if (type in ancestorsOf(owner) || owner in ancestorsOf(type)) continue
                    // The members of a library type and the abstract ones of a Java type are not known, so the name is enough for them.
                    if (members[type]?.get(name)?.any { arity(it) == arity(f) } != false) found.add("$type.$name" to f)
                }
            }
        }
        return found.toList()
    }

    private companion object {
        /** Between the name of a function and of its parameter in the name of a computed default value. */
        const val DEFAULT_VALUE = io.cdxgen.kosi.kir.KirModule.DEFAULT_VALUE
    }
}
