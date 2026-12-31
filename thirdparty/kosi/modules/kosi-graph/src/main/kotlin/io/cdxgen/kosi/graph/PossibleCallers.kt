package io.cdxgen.kosi.graph

import io.cdxgen.kosi.kir.Accessors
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
    /** True when a file or directory of the workspace could not be read, so that it may name anything. */
    val hasUnreadableFiles: Boolean,
    /** Classes written as a type, a class literal or a value outside themselves. */
    val mentionedClasses: Set<String>,
    /** Classes written as a class literal or as the type argument of a call, or given to a function that did not resolve. */
    val reflectedClasses: Set<String>,
    /** True when code looks up functions or classes whose names are not in the source, or loads native code. */
    val looksUpUnknownNames: Boolean,
    /** The functions, properties and classes that a function refers to: its position to their canonical names. */
    val references: List<Pair<io.cdxgen.kosi.schema.Position?, String>>,
    /** The functions and properties outside a class by root-relative file, and whether code elsewhere can use them. */
    val topLevel: Map<String, Map<String, Boolean>>,
    /**
     * The other names that the bytecode has for functions, accessors and
     * files, by the full name the graph gives them. `@JvmName` sets one.
     */
    val jvmNames: Map<String, Set<String>> = emptyMap(),
    /** The classes a module declaration names as providers of a service. */
    val providers: Set<String> = emptySet(),
) {
    data class ClassFacts(
        /** A class whose instances come from its constructor alone, unlike an object, an enum or an interface. */
        val isConstructed: Boolean,
        /** Code outside the workspace can use it. */
        val isVisible: Boolean,
        /** It extends a type of a library, or one that did not resolve. */
        val extendsLibrary: Boolean,
        /** The classes it extends, those of libraries too. */
        val supertypes: Set<String>,
    )
}

/**
 * Finds what may run the functions that no root reaches, for each of them.
 * [UnseenCallers] answers the narrower question which of them to leave
 * without an id. The answer here is a list of [CallerReasons] that explains
 * the function to a reader. An empty list means that no reason was found. It
 * is no proof that nothing runs the function.
 */
internal class PossibleCallers(
    private val index: DispatchIndex,
    private val attribution: CallGraphBuilder.Attribution,
    private val evidence: CallerEvidence,
    private val nodes: GraphNodes,
    sites: List<Site>,
) {
    private val local = nodes.list().filter { it.local && it.function != null }
    private val ancestorsByClass = HashMap<String, Set<String>>()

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
     * [edges] connect every call of the workspace, also those in code that no
     * root reaches, to every function it can run. A function that code which
     * runs may call has no entry when the call graph left that call out: what
     * runs it is then the workspace itself.
     */
    fun ofFunctions(unreached: Set<String>, edges: List<InternalEdge>): Map<String, List<String>> {
        val functions = local.filter { it.key in unreached }
        val own = functions.associate { it.key to reasonsToCall(it) }.filterValues { it.isNotEmpty() }
        val outgoing = (edges + missedEdges(edges, unreached)).groupBy { it.sourceKey }

        // Every function that may run, with the reasons collected on all ways to it. RUNS is among them when one of the
        // ways starts in code that runs and needs no other reason.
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
            if (edge.callType == Dispatch.SHARED_TARGETS) return add(edge.targetKey, reasons.getValue(edge.sourceKey))
            if (edge.targetKey !in unreached) return
            val target = nodes.node(edge.targetKey) ?: return
            val more = when {
                edge.callType == MISSED -> setOf(CallerReasons.UNRESOLVED_CALL)
                edge.callType in DIRECT -> emptySet()
                else -> {
                    dispatched.add(edge)
                    instanceReasons(target, reasons) ?: return
                }
            }
            val before = reasons.getValue(edge.sourceKey)
            add(edge.targetKey, if (more.isEmpty() || RUNS in more) before else before - RUNS + more)
        }
        for (node in nodes.list()) if (node.local && node.key !in unreached) add(node.key, setOf(RUNS))
        do {
            while (queue.isNotEmpty()) outgoing[queue.removeFirst()].orEmpty().forEach(::follow)
            for ((key, why) in own) instanceReasons(nodes.node(key)!!, reasons)?.let { add(key, why + it) }
            dispatched.toList().forEach(::follow)
        } while (queue.isNotEmpty())

        return functions.filter { it.function!!.body != null && !it.synthetic && isTraceable(it) && RUNS !in reasons[it.key].orEmpty() }
            .associate { it.key to reasons[it.key].orEmpty().toList() }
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
        if (running.any { RUNS in it }) return emptySet()
        val elsewhere = classes.filter { isCreatedElsewhere(it) }
        if (running.isEmpty() && elsewhere.isEmpty()) return null
        return elsewhere.flatMapTo(sortedSetOf()) { reasonsToCreate(it) } + running.flatten()
    }

    private fun isCreatedElsewhere(name: String): Boolean = evidence.classes[name]?.isConstructed == true && reasonsToCreate(name).isNotEmpty()

    /** Why something other than a call that the source writes may create an instance of [name], or initialize the object. */
    private fun reasonsToCreate(name: String): Set<String> = creationReasons.getOrPut(name) {
        val facts = evidence.classes[name] ?: return@getOrPut CallerReasons.ALL
        val parents = ancestors(name)
        val names = name.removeSuffix(".Companion").let { listOf(it.substringAfterLast('.')) + evidence.jvmNames[it].orEmpty() }
        buildSet {
            if (facts.isVisible) add(CallerReasons.PUBLIC_API)
            if (parents.any { it in evidence.annotated || evidence.classes[it]?.extendsLibrary == true } || name in index.diManagedClasses ||
                parents.any { it in frameworkClasses } || name in attribution.manifestClasses || name in evidence.providers
            ) add(CallerReasons.FRAMEWORK)
            if (names.any { it in evidence.unresolvedNames }) add(CallerReasons.UNRESOLVED_CALL)
            if (evidence.looksUpUnknownNames || names.any { it in evidence.namedInText } || name in evidence.mentionedClasses ||
                parents.any { it in evidence.reflectedClasses }
            ) add(CallerReasons.REFLECTION)
            if (isNamedInUnreadFile(names)) add(CallerReasons.UNREAD_FILE)
        }
    }

    /**
     * Why the initialization of [name] may run without a call that the source
     * writes. An instance of a class initializes the classes it extends, and
     * the first use of a class its companion object.
     */
    private fun reasonsToInitialize(name: String): Set<String> {
        val outer = name.substringBeforeLast('.').takeIf { index.companions[it] == name }
        return listOfNotNull(name, outer).flatMap { family[it] ?: setOf(it) }.flatMapTo(sortedSetOf()) { reasonsToCreate(it) }
    }

    private fun isNamedInUnreadFile(names: Collection<String>): Boolean = evidence.hasUnreadableFiles || names.any { it in evidence.namedInUnreadFiles }

    /** Why something other than a call of the graph may call the function of [node]. */
    private fun reasonsToCall(node: GraphNodes.GNode): Set<String> {
        val function = node.function!!
        val owner = ownerOf(function)
        val initialized = function.initializes?.removeSuffix(".<clinit>") ?: owner?.takeIf { node.name == "<init>" }
        if (initialized != null) return when {
            initialized in evidence.classes -> reasonsToInitialize(initialized)
            owner == null -> reasonsToLoad(node)
            // A local or anonymous class: only the code around it can name it.
            evidence.looksUpUnknownNames -> setOf(CallerReasons.REFLECTION)
            else -> emptySet()
        }
        if (UNNAMED.containsMatchIn(node.name)) return emptySet()
        val facts = owner?.let { evidence.classes[it] }
        val isPrivate = node.visibility == "private"
        val names = namesOf(node.canonicalName)
        val file = setOf(node.relativePath)
        return buildSet {
            val isOwnerVisible = owner == null || (facts?.isVisible ?: (node.ownerVisibility in VISIBLE))
            if (node.visibility in VISIBLE && isOwnerVisible) add(CallerReasons.PUBLIC_API)
            if (isCalledByLibrary(node, function, facts, isPrivate)) add(CallerReasons.FRAMEWORK)
            if (names.any { name -> evidence.unresolvedNames[name].orEmpty().any { !isPrivate || it in file || it.isEmpty() } }) add(CallerReasons.UNRESOLVED_CALL)
            if (evidence.looksUpUnknownNames || names.any { it in evidence.namedInText || !isPlain(it) } ||
                (!isPrivate && owner != null && ancestors(owner).any { it in evidence.reflectedClasses })
            ) add(CallerReasons.REFLECTION)
            if (isNamedInUnreadFile(names) || ("operator" in function.modifiers && !isPrivate && evidence.hasUnreadSources)) add(CallerReasons.UNREAD_FILE)
        }
    }

    /** The top-level code of a file runs when anything uses a function or property of the file. */
    private fun reasonsToLoad(node: GraphNodes.GNode): Set<String> {
        val members = evidence.topLevel[node.relativePath] ?: return CallerReasons.ALL
        val facade = node.function!!.initializes!!
        val names = members.keys.flatMapTo(namesOf(facade).toHashSet()) { member -> Accessors.functionsNamed(facade.substringBeforeLast('.', "") + ".$member").flatMap { namesOf(it.removePrefix(".")) } }
        return buildSet {
            if (members.values.any { it }) add(CallerReasons.PUBLIC_API)
            if (names.any { it in evidence.unresolvedNames }) add(CallerReasons.UNRESOLVED_CALL)
            if (evidence.looksUpUnknownNames || names.any { it in evidence.namedInText }) add(CallerReasons.REFLECTION)
            if (isNamedInUnreadFile(names)) add(CallerReasons.UNREAD_FILE)
            if (node.relativePath in filesWithAnnotatedFunctions) add(CallerReasons.FRAMEWORK)
        }
    }

    private fun isCalledByLibrary(node: GraphNodes.GNode, function: KirFunction, facts: CallerEvidence.ClassFacts?, isPrivate: Boolean): Boolean {
        val owner = ownerOf(function)
        val isAccessor = Accessors.isAccessor(node.name)
        return UnseenCallers.isCalledByLibrary(node, function, index, attribution) || isFrameworkRoot(node) ||
            Accessors.allNames(node.name).any { node.canonicalName.removeSuffix(node.name) + it in evidence.annotated } ||
            node.name in CALLED_BY_THE_PLATFORM || (node.name == "provider" && owner in evidence.providers) || (!isPrivate && owner != null && isInheritedForLibrary(owner)) ||
            // A library that gets an object may read its properties, and it may call what it finds in a class made for it.
            (!isPrivate && owner != null && (isAccessor || facts == null && "<object@" !in owner || ancestors(owner).any { isMadeForLibrary(it) }))
    }

    private fun isFrameworkRoot(node: GraphNodes.GNode): Boolean =
        Roots.isFrameworkAnnotated(node.annotations) || Roots.isFrameworkAnnotated(node.ownerAnnotations) || Roots.isHandlerImplementation(node) ||
            Roots.isContainerCreation(node) || Roots.isAndroidComponent(node, attribution.manifestClasses)

    /** True when a class that extends [owner] also extends a type of a library, which then calls the functions of [owner] by its own names for them. */
    private fun isInheritedForLibrary(owner: String): Boolean = inheritedForLibrary.getOrPut(owner) {
        val own = ancestors(owner)
        family[owner].orEmpty().any { heir -> ancestors(heir).any { it !in own && it !in evidence.classes && it !in ROOT_TYPES } }
    }

    private val inheritedForLibrary = HashMap<String, Boolean>()

    private fun isMadeForLibrary(name: String): Boolean =
        name.endsWith("MBean") || name.endsWith("MXBean") || name in evidence.annotated || evidence.classes[name]?.extendsLibrary == true

    /** An edge for each reference to a function that has none in the graph, because its lowering lost it. */
    private fun missedEdges(edges: List<InternalEdge>, unreached: Set<String>): List<InternalEdge> {
        val keyByPosition = local.associate { Triple(it.relativePath, it.line, it.column) to it.key }
        // Code outside every function counts as code that runs.
        val running = local.firstOrNull { it.key !in unreached }?.key ?: return emptyList()
        fun holderOf(key: String) = nodes.node(key)?.canonicalName?.substringBefore("$")
        val shared = edges.filter { it.sourceKey.startsWith(Dispatch.SHARED_TARGETS) }.groupBy({ it.sourceKey }) { it.targetKey }.mapValues { it.value.toSet() }
        val targets = edges.groupBy({ holderOf(it.sourceKey) }) { it.targetKey }.mapValues { it.value.toSet() }
        val targetsOfAny = edges.mapTo(HashSet()) { it.targetKey }
        return evidence.references.distinct().flatMap { (position, name) ->
            val source = position?.let { keyByPosition[Triple(it.filename, it.line, it.column)] }
            val declared = Accessors.functionsNamed(name).flatMap { index.byCanonical[it].orEmpty() }
            val called = declared.flatMap { listOf(it) + index.overriding(it) }.mapNotNull { nodes.keyOf(it) }
            val found = if (source == null) targetsOfAny else targets[holderOf(source)].orEmpty()
            if (called.any { it in found } || found.any { called.any(shared[it].orEmpty()::contains) }) emptyList() else called.map { InternalEdge(source ?: running, it, MISSED, 0, null, null) }
        }
    }

    private fun ancestors(name: String): Set<String> = ancestorsByClass.getOrPut(name) {
        val seen = linkedSetOf(name)
        val queue = ArrayDeque(listOf(name))
        while (queue.isNotEmpty()) for (parent in evidence.classes[queue.removeFirst()]?.supertypes.orEmpty()) if (seen.add(parent)) queue.add(parent)
        seen
    }

    private fun classNamed(type: String): String? =
        type.takeIf { it in evidence.classes || "<object@" in it } ?: type.substringBefore('<').takeIf { it in evidence.classes } ?: index.canonicalize(type)

    private fun ownerOf(function: KirFunction): String? =
        if (function.enclosingClass == null) null else function.canonicalName.substringBeforeLast('.')

    /** The names that lead to the function or file [canonicalName]: its own, those it has on the JVM, and that of the property an accessor belongs to. */
    private fun namesOf(canonicalName: String): Set<String> =
        Accessors.allNames(canonicalName.substringAfterLast('.')) + evidence.jvmNames[canonicalName].orEmpty()

    private fun isPlain(name: String): Boolean = name.all { Character.isJavaIdentifierPart(it) }

    companion object {
        /** The algorithms that connect a call to every function it may run. */
        val ALGORITHMS = setOf("cha", "sealed", "rta", "vta")

        private const val MISSED = "missed"

        /** Stands for a way from code that runs. No report has it, because a function with it has no entry. */
        private const val RUNS = ""
        private val VISIBLE = setOf("public", "protected", "unknown")

        /** The kinds of a call that names the function it runs. */
        private val DIRECT = setOf("static", "initializer", "lambda-value", "lambda-inlined")

        private val ROOT_TYPES = setOf("kotlin.Any", "java.lang.Object")

        /** The name of a lambda, an anonymous object or a computed default value. */
        private val UNNAMED = Regex("<|[$](?:lambda|default[$])")

        /** Functions that the JVM or its serialization calls by their name. */
        private val CALLED_BY_THE_PLATFORM = setOf(
            "main", "premain", "agentmain", "readObject", "writeObject", "readObjectNoData", "readResolve", "writeReplace", "finalize",
        )
    }
}
