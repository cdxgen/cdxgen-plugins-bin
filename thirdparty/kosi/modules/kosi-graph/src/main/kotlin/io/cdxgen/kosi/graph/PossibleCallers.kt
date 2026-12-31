package io.cdxgen.kosi.graph

import io.cdxgen.kosi.kir.KirFunction
import io.cdxgen.kosi.schema.CallerReasons

/** What the source and the other files of the workspace say about callers that no call of the graph shows. */
data class CallerEvidence(
    /** The classes and objects of the workspace by their canonical name. */
    val classes: Map<String, ClassFacts>,
    /** Canonical names of functions and properties with an annotation that is not of Kotlin or Java itself. */
    val annotated: Set<String>,
    /** The names that did not resolve, with the root-relative files that have them. */
    val unresolvedNames: Map<String, Set<String>>,
    /** The classes and functions named by the text of a string. */
    val namedInText: Set<String>,
    /** The classes and functions named in a file that was not analysed. */
    val namedInUnreadFiles: Set<String>,
    /** True when a source file was not analysed. It may use an operator without its name. */
    val hasUnreadSources: Boolean,
    /** Classes written as a type, a class literal or a value outside themselves. */
    val mentionedClasses: Set<String>,
    /** Classes written as a class literal or as the type argument of a call. */
    val reflectedClasses: Set<String>,
    /** True when code looks up functions or classes whose names are not in the source, or loads native code. */
    val looksUpUnknownNames: Boolean,
    /** The functions, properties and classes that a function refers to: its position to their canonical names. */
    val references: List<Pair<io.cdxgen.kosi.schema.Position?, String>>,
    /** The functions and properties outside a class by root-relative file, and whether code elsewhere can use them. */
    val topLevel: Map<String, Map<String, Boolean>>,
) {
    data class ClassFacts(
        /** A class whose instances come from its constructor alone, unlike an object, an enum or an interface. */
        val isConstructed: Boolean,
        /** Code outside the workspace can use it. */
        val isVisible: Boolean,
        /** It or a member has an annotation that is not of Kotlin or Java itself. */
        val isAnnotated: Boolean,
        /** It extends a type of a library, or one that did not resolve. */
        val extendsLibrary: Boolean,
        /** The classes of the workspace it extends. */
        val supertypes: Set<String>,
    )
}

/**
 * Finds what may run the functions that no root reaches, for each of them.
 * [UnseenCallers] answers the narrower question which of them to leave
 * without an id. The answer here is a list of [CallerReasons], and an empty
 * list means that no code of the workspace runs the function and nothing
 * else can. Every doubt adds a reason.
 */
internal class PossibleCallers(
    private val index: DispatchIndex,
    private val attribution: CallGraphBuilder.Attribution,
    private val evidence: CallerEvidence,
    private val nodes: GraphNodes,
    sites: List<Site>,
) {
    private val local = nodes.list().filter { it.local && it.function != null }

    /** The classes that extend a class, at any depth, with the class itself. */
    private val family: Map<String, Set<String>> = HashMap<String, MutableSet<String>>().apply {
        for (name in evidence.classes.keys) for (parent in ancestors(name)) getOrPut(parent) { sortedSetOf() }.add(name)
    }

    /** The functions that create an instance of a class, by the class. */
    private val creators: Map<String, Set<String>> = HashMap<String, MutableSet<String>>().apply {
        for (site in sites) {
            if (site.isImplicit) continue
            val created = site.calleeFqn.takeIf { site.isConstructor } ?: site.calleeFqn.takeIf { it.endsWith(".<init>") }?.removeSuffix(".<init>") ?: continue
            // A constructor that calls another one, or that of its superclass, creates nothing by itself.
            val source = nodes.node(site.sourceKey)?.function
            if (source != null && (source.initializes ?: ownerOf(source)?.takeIf { source.canonicalName == "$it.<init>" })
                    ?.let { it == created || created in ancestors(it) } == true
            ) continue
            getOrPut(classNamed(created) ?: continue) { sortedSetOf() }.add(site.sourceKey)
        }
    }

    private val filesWithAnnotatedFunctions =
        local.filter { it.enclosingClass == null && it.canonicalName in evidence.annotated }.mapTo(HashSet()) { it.relativePath }

    /** The classes with a function that `--roots handlers` or `--roots android` starts from. */
    private val frameworkClasses = local.filter { isFrameworkRoot(it) }.mapNotNullTo(HashSet()) { ownerOf(it.function!!) }

    private val creationReasons = HashMap<String, Set<String>>()

    /** The reasons why a class that no code of the workspace creates may have an instance, by the class. */
    fun ofClasses(): Map<String, List<String>> = evidence.classes.filter { (name, facts) ->
        facts.isConstructed && family[name].orEmpty().singleOrNull() == name && name !in creators
    }.mapValues { (name, _) -> reasonsToCreate(name).sorted() }

    /**
     * The reasons by the keys of the functions with a body in [unreached].
     * [edges] are those of the graph, [edgesWith] adds those of more roots
     * and created classes.
     */
    fun ofFunctions(
        unreached: Set<String>,
        edges: List<InternalEdge>,
        edgesWith: (Set<String>, Set<String>) -> List<InternalEdge>,
    ): Map<String, List<String>> {
        val functions = local.filter { it.key in unreached }
        val own = functions.associate { it.key to reasonsToCall(it) }.filterValues { it.isNotEmpty() }
        val created = evidence.classes.keys.filterTo(sortedSetOf()) { isCreatedElsewhere(it) }
        val known = edges.mapTo(HashSet()) { it.sourceKey to it.targetKey }
        val all = edgesWith(own.keys, created) + edges
        val outgoing = (all + missedEdges(all, unreached)).groupBy { it.sourceKey }

        // Every function that may run, with the reasons collected on all ways to it.
        val reasons = HashMap<String, MutableSet<String>>()
        val queue = ArrayDeque<String>()
        fun add(key: String, more: Set<String>) {
            val existing = reasons[key]
            if (existing == null) reasons[key] = more.toSortedSet() else if (!existing.addAll(more)) return
            queue.add(key)
        }
        // Calls through a supertype run the function of a class only when that class has an instance.
        val dispatched = LinkedHashSet<InternalEdge>()
        fun follow(edge: InternalEdge) {
            if (edge.targetKey !in unreached) return
            val target = nodes.node(edge.targetKey) ?: return
            val more = when {
                edge.callType == MISSED -> setOf(CallerReasons.UNRESOLVED_CALL)
                edge.callType in DIRECT || (edge.sourceKey to edge.targetKey) in known -> emptySet()
                else -> {
                    dispatched.add(edge)
                    instanceReasons(target, reasons) ?: return
                }
            }
            add(edge.targetKey, reasons.getValue(edge.sourceKey) + more)
        }
        for (node in nodes.list()) if (node.local && node.key !in unreached) add(node.key, emptySet())
        do {
            while (queue.isNotEmpty()) outgoing[queue.removeFirst()].orEmpty().forEach(::follow)
            for ((key, why) in own) instanceReasons(nodes.node(key)!!, reasons)?.let { add(key, why + it) }
            dispatched.toList().forEach(::follow)
        } while (queue.isNotEmpty())

        return functions.filter { it.function!!.body != null && !it.synthetic && isTraceable(it) }.associate { node ->
            // A function that runs only through a call the graph gained has a reason, whichever it is.
            node.key to (reasons[node.key]?.ifEmpty { CallerReasons.ALL } ?: emptySet()).sorted()
        }
    }

    private val values = sites.filter { it.isLambdaValue }.mapTo(HashSet()) { it.calleeFqn }

    /** False for the body of a lambda when the graph does not know the code that holds it. */
    private fun isTraceable(node: GraphNodes.GNode): Boolean = "\$lambda" !in node.name || node.canonicalName in values

    /** The reasons for an instance of the class of [node] to exist, or null when there is none. */
    private fun instanceReasons(node: GraphNodes.GNode, active: Map<String, Set<String>>): Set<String>? {
        val function = node.function ?: return emptySet()
        val owner = ownerOf(function) ?: return emptySet()
        val isInstanceMember = function.initializes == null && node.name != "<init>" && "static" !in function.modifiers
        val facts = evidence.classes[owner]
        val isConstructed = facts?.isConstructed ?: ("<object@" in owner.substringAfterLast('.') && owner in creators)
        if (!isInstanceMember || !isConstructed) return emptySet()
        val classes = family[owner] ?: setOf(owner)
        val running = classes.flatMap { creators[it].orEmpty() }.mapNotNull { active[it] }
        if (running.any { it.isEmpty() }) return emptySet()
        val elsewhere = classes.filter { isCreatedElsewhere(it) }
        if (running.isEmpty() && elsewhere.isEmpty()) return null
        return elsewhere.flatMapTo(sortedSetOf()) { reasonsToCreate(it) } + running.flatten()
    }

    private fun isCreatedElsewhere(name: String): Boolean = evidence.classes[name]?.isConstructed == true && reasonsToCreate(name).isNotEmpty()

    /** Why something other than a call that the source writes may create an instance of [name], or initialize the object. */
    private fun reasonsToCreate(name: String): Set<String> = creationReasons.getOrPut(name) {
        val facts = evidence.classes[name] ?: return@getOrPut CallerReasons.ALL
        val parents = ancestors(name)
        val simpleName = name.removeSuffix(".Companion").substringAfterLast('.')
        buildSet {
            if (facts.isVisible) add(CallerReasons.PUBLIC_API)
            if (parents.any { evidence.classes[it]?.let { c -> c.isAnnotated || c.extendsLibrary } == true } || name in index.diManagedClasses ||
                parents.any { it in frameworkClasses } || name in attribution.manifestClasses
            ) add(CallerReasons.FRAMEWORK)
            if (simpleName in evidence.unresolvedNames) add(CallerReasons.UNRESOLVED_CALL)
            if (evidence.looksUpUnknownNames || simpleName in evidence.namedInText || (facts.isConstructed && name in evidence.mentionedClasses) ||
                parents.any { it in evidence.reflectedClasses }
            ) add(CallerReasons.REFLECTION)
            if (simpleName in evidence.namedInUnreadFiles) add(CallerReasons.UNREAD_FILE)
        }
    }

    /** Why something other than a call of the graph may call the function of [node]. */
    private fun reasonsToCall(node: GraphNodes.GNode): Set<String> {
        val function = node.function!!
        val owner = ownerOf(function)
        val initialized = function.initializes?.removeSuffix(".<clinit>") ?: owner?.takeIf { node.name == "<init>" }
        if (initialized != null) return if (initialized in evidence.classes) reasonsToCreate(initialized) else reasonsToLoad(node)
        if (UNNAMED.containsMatchIn(node.name)) return emptySet()
        val facts = owner?.let { evidence.classes[it] }
        val isPrivate = node.visibility == "private"
        val names = namesOf(node.name)
        val file = setOf(node.relativePath)
        return buildSet {
            val isOwnerVisible = owner == null || (facts?.isVisible ?: (node.ownerVisibility in VISIBLE))
            if (node.visibility in VISIBLE && isOwnerVisible) add(CallerReasons.PUBLIC_API)
            if (isCalledByLibrary(node, function, facts, isPrivate)) add(CallerReasons.FRAMEWORK)
            if (names.any { name -> evidence.unresolvedNames[name].orEmpty().any { !isPrivate || it in file || it.isEmpty() } }) add(CallerReasons.UNRESOLVED_CALL)
            if (evidence.looksUpUnknownNames || names.any { it in evidence.namedInText || !isPlain(it) } ||
                (!isPrivate && owner != null && ancestors(owner).any { it in evidence.reflectedClasses })
            ) add(CallerReasons.REFLECTION)
            if (names.any { it in evidence.namedInUnreadFiles } || ("operator" in function.modifiers && !isPrivate && evidence.hasUnreadSources)) add(CallerReasons.UNREAD_FILE)
        }
    }

    /** The top-level code of a file runs when anything uses a function or property of the file. */
    private fun reasonsToLoad(node: GraphNodes.GNode): Set<String> {
        val members = evidence.topLevel[node.relativePath] ?: return CallerReasons.ALL
        val facade = node.function!!.initializes!!.substringAfterLast('.')
        val names = members.keys.flatMapTo(hashSetOf(facade)) { namesOf(it) }
        return buildSet {
            if (members.values.any { it }) add(CallerReasons.PUBLIC_API)
            if (names.any { it in evidence.unresolvedNames }) add(CallerReasons.UNRESOLVED_CALL)
            if (evidence.looksUpUnknownNames || names.any { it in evidence.namedInText }) add(CallerReasons.REFLECTION)
            if (names.any { it in evidence.namedInUnreadFiles }) add(CallerReasons.UNREAD_FILE)
            if (node.relativePath in filesWithAnnotatedFunctions) add(CallerReasons.FRAMEWORK)
        }
    }

    private fun isCalledByLibrary(node: GraphNodes.GNode, function: KirFunction, facts: CallerEvidence.ClassFacts?, isPrivate: Boolean): Boolean {
        val owner = ownerOf(function)
        val isAccessor = ACCESSOR.containsMatchIn(node.name)
        return UnseenCallers.isCalledByLibrary(node, function, index, attribution) || isFrameworkRoot(node) ||
            namesOf(node.canonicalName.substringAfterLast('.')).any { node.canonicalName.removeSuffix(node.name) + it in evidence.annotated } ||
            node.name in CALLED_BY_THE_PLATFORM ||
            // A library that gets an object may read its properties, and it may call what it finds in a class made for it.
            (!isPrivate && owner != null && (isAccessor || facts == null && "<object@" !in owner || ancestors(owner).any { isMadeForLibrary(it) }))
    }

    private fun isFrameworkRoot(node: GraphNodes.GNode): Boolean =
        Roots.isFrameworkAnnotated(node.annotations) || Roots.isFrameworkAnnotated(node.ownerAnnotations) || Roots.isHandlerImplementation(node) ||
            Roots.isContainerCreation(node) || Roots.isAndroidComponent(node, attribution.manifestClasses)

    private fun isMadeForLibrary(name: String): Boolean =
        name.endsWith("MBean") || name.endsWith("MXBean") || evidence.classes[name]?.let { it.isAnnotated || it.extendsLibrary } == true

    /** An edge for each reference to a function that has none in the graph, because its lowering lost it. */
    private fun missedEdges(edges: List<InternalEdge>, unreached: Set<String>): List<InternalEdge> {
        val keyByPosition = local.associate { Triple(it.relativePath, it.line, it.column) to it.key }
        // Code outside every function counts as code that runs.
        val running = local.firstOrNull { it.key !in unreached }?.key ?: return emptyList()
        fun holderOf(key: String) = nodes.node(key)?.canonicalName?.substringBefore("$")
        val targets = edges.groupBy({ holderOf(it.sourceKey) }) { it.targetKey }.mapValues { it.value.toSet() }
        val targetsOfAny = edges.mapTo(HashSet()) { it.targetKey }
        return evidence.references.distinct().flatMap { (position, name) ->
            val source = position?.let { keyByPosition[Triple(it.filename, it.line, it.column)] }
            val declared = accessorsOf(name).flatMap { index.byCanonical[it].orEmpty() }
            val called = declared.flatMap { listOf(it) + index.overriding(it) }.mapNotNull { nodes.keyOf(it) }
            val found = if (source == null) targetsOfAny else targets[holderOf(source)].orEmpty()
            if (called.any { it in found }) emptyList() else called.map { InternalEdge(source ?: running, it, MISSED, 0, null, null) }
        }
    }

    /** The function called [name], and the accessors of the property called so. */
    private fun accessorsOf(name: String): List<String> {
        val property = name.substringAfterLast('.')
        val owner = name.removeSuffix(property)
        return listOf(name) + listOf("get", "set").map { owner + it + property.replaceFirstChar(Char::uppercaseChar) }
    }

    private fun ancestors(name: String): Set<String> {
        val seen = linkedSetOf(name)
        val queue = ArrayDeque(listOf(name))
        while (queue.isNotEmpty()) for (parent in evidence.classes[queue.removeFirst()]?.supertypes.orEmpty()) if (seen.add(parent)) queue.add(parent)
        return seen
    }

    private fun classNamed(type: String): String? =
        type.takeIf { it in evidence.classes || "<object@" in it } ?: type.substringBefore('<').takeIf { it in evidence.classes } ?: index.canonicalize(type)

    private fun ownerOf(function: KirFunction): String? =
        if (function.enclosingClass == null) null else function.canonicalName.substringBeforeLast('.')

    /** The names that lead to a function: its own, and that of the property an accessor belongs to. */
    private fun namesOf(name: String): Set<String> =
        ACCESSOR.find(name)?.let { setOf(name, name.substring(it.value.length - 1).replaceFirstChar(Char::lowercaseChar)) } ?: setOf(name)

    private fun isPlain(name: String): Boolean = name.all { Character.isJavaIdentifierPart(it) }

    companion object {
        /** The algorithms that connect a call to every function it may run. */
        val ALGORITHMS = setOf("cha", "sealed", "rta", "vta")

        private const val MISSED = "missed"
        private val VISIBLE = setOf("public", "protected", "unknown")

        /** The kinds of a call that names the function it runs. */
        private val DIRECT = setOf("static", "initializer", "lambda-value", "lambda-inlined")
        private val ACCESSOR = Regex("^(?:get|set|is)[A-Z]")

        /** The name of a lambda, an anonymous object or a computed default value. */
        private val UNNAMED = Regex("[$<]")

        /** Functions that the JVM or its serialization calls by their name. */
        private val CALLED_BY_THE_PLATFORM = setOf(
            "main", "premain", "agentmain", "readObject", "writeObject", "readObjectNoData", "readResolve", "writeReplace", "finalize",
        )
    }
}
