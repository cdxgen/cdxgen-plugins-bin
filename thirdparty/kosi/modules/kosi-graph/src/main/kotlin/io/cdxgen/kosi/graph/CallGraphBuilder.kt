package io.cdxgen.kosi.graph

import io.cdxgen.kosi.kir.CallKind
import io.cdxgen.kosi.kir.KirFunction
import io.cdxgen.kosi.kir.KirHandedValue
import io.cdxgen.kosi.kir.KirImplicitCall
import io.cdxgen.kosi.kir.KirModule
import io.cdxgen.kosi.kir.RegisterTypes
import io.cdxgen.kosi.schema.CallGraph
import io.cdxgen.kosi.schema.CallGraphMode
import io.cdxgen.kosi.schema.Diagnostic
import io.cdxgen.kosi.schema.DiagnosticCodes
import io.cdxgen.kosi.schema.Position
import io.cdxgen.kosi.schema.Severity

/**
 * The call graph builder (02-ARCHITECTURE.md §5). Input: the lowered
 * [KirModule] and the run's [GraphOptions]. Reachability is computed on the
 * COMPLETE graph afterwards, so the stdlib/dependency view re-shapes what is
 * EMITTED without redefining what is REACHABLE, and a path a view filter
 * cuts survives as a `collapsed` edge.
 *
 * Determinism contract: every emitted collection is sorted at construction,
 * ids are assigned after a canonical sort, and iteration never consults hash
 * order. Two runs on one input produce byte-identical graphs.
 */
object CallGraphBuilder {

    /** File path -> (relativePath, modulePath), plus the module purl lookup. */
    data class Attribution(
        val byAbsoluteFilePath: Map<String, Pair<String, String>>,
        val purlByModulePath: Map<String, String>,
        /**
         * The purl of the library that holds a callee: empty when a library
         * holds it but its purl is not certain, null when no library does.
         */
        val libraryPurl: (String) -> String? = { null },
        /** The same for the type that a library function with this name and descriptor extends, null when it is no extension. */
        val receiverPurl: (String, String?) -> String? = { _, _ -> null },
        /** The names of the operator functions that calls without a known function may mean. */
        val unresolvedOperators: Set<String> = emptySet(),
        /** The classes that Android manifests name as components. */
        val manifestClasses: Set<String> = emptySet(),
        /** Canonical names the workspace declares: classes, functions and properties. */
        val workspaceNames: Set<String> = emptySet(),
        /** The properties and fields among them. */
        val workspaceProperties: Set<String> = emptySet(),
        /** The direct supertypes of the workspace classes by full name. */
        val supertypes: Map<String, Set<String>> = emptyMap(),
        /**
         * Each library type that a workspace class extends, with the types
         * above it at any depth. The type itself is among them, and a type
         * that Kotlin and Java name differently has both names.
         */
        val librarySupertypes: Map<String, Set<String>> = emptyMap(),
        /** The objects, companion objects and enums of the workspace by full name: their instances exist without a constructor call. */
        val objects: Set<String> = emptySet(),
        /** Without it, the graph does not say what may run the functions that no root reaches. */
        val callers: CallerEvidence? = null,
    ) {
        /** True for a workspace declaration, a member of one, or a name the lowering made up (`<object@1:2>`). */
        fun isWorkspace(fqn: String): Boolean =
            '<' in fqn || generateSequence(fqn) { it.substringBeforeLast('.', "").ifEmpty { null } }.any { it in workspaceNames }

        companion object {
            val NONE = Attribution(emptyMap(), emptyMap())
        }
    }

    class Result(
        val callGraph: CallGraph,
        val algorithmUsed: String,
        val unresolvedCalls: Int,
        val collapsedEdgeCount: Int,
        /**
         * Ids of the unreached nodes that may run all the same, because
         * something the graph does not see can call them ([UnseenCallers]).
         */
        val possiblyLiveNodeIds: Set<String>,
        /** Classes that no code of the workspace creates an instance of, with what else may do so ([PossibleCallers]). */
        val possibleCreators: Map<String, List<String>> = emptyMap(),
    )

    fun build(module: KirModule, options: GraphOptions, attribution: Attribution): Result {
        val functions = module.functions.sortedWith(
            compareBy({ it.canonicalName }, { it.jvmDescriptor ?: "" }, { it.file }, { it.line }, { it.column }),
        )
        val index = DispatchIndex(functions, attribution.supertypes) { attribution.byAbsoluteFilePath[it]?.second }
        val nodes = GraphNodes(attribution)

        // Every lowered function is a node, edges or not: the exported-reach
        // denominator and the breakdown both read the whole node set.
        for (f in functions) nodes.localNode(f)

        // ---- walk bodies: call sites + constructor evidence ------------------
        val sites = mutableListOf<Site>()
        var unresolvedCalls = 0
        val unresolvedNames = HashSet(attribution.unresolvedOperators)
        for (f in functions) {
            val sourceKey = nodes.keyOf(f) ?: continue
            for (call in f.implicitCalls) sites.add(Site.implicit(sourceKey, call))
            val body = f.body ?: continue
            for (block in body.blocks) {
                for (ins in block.instructions) {
                    when (ins) {
                        is io.cdxgen.kosi.kir.KirNew ->
                            sites.add(Site.constructor(sourceKey, ins.type, ins.line))

                        // A lambda BODY is a node of its own, and
                        // before this nothing pointed at it — 72 lambda nodes
                        // in AndroGoat, zero with an incoming edge. The body
                        // does not run where it is written, so there is no
                        // CALL to it; it is installed as a value
                        // (`setOnClickListener { ... }`) and the framework
                        // runs it later.
                        //
                        // For REACHABILITY that distinction does not matter:
                        // if the enclosing function runs, the lambda is
                        // installed, and a handler that is installed may run.
                        // Without the edge, `--dataflow reachable` — whose
                        // whole job is to intersect findings with the reached
                        // set — dropped 16 of AndroGoat's 17 findings, every
                        // one of them a click handler. The edge is labelled
                        // so a reader can tell it from a call.
                        is io.cdxgen.kosi.kir.KirLambda ->
                            if (ins.function.endsWith(".<init>")) {
                                // `::Task` makes an object when something calls it.
                                sites.add(Site.constructor(sourceKey, ins.function.removeSuffix(".<init>"), io.cdxgen.kosi.kir.KIR_NO_LINE).copy(isLambdaValue = true))
                            } else sites.add(
                                Site.call(
                                    sourceKey = sourceKey,
                                    calleeFqn = ins.function,
                                    descriptor = null,
                                    kind = CallKind.STATIC,
                                    line = io.cdxgen.kosi.kir.KIR_NO_LINE,
                                    receiver = null,
                                    scopeFunction = false,
                                    method = null,
                                    lambdaValue = true,
                                ),
                            )

                        is io.cdxgen.kosi.kir.KirDynamicCall -> {
                            unresolvedCalls++
                            unresolvedNames.add(ins.name.substringBefore('(').substringAfterLast('.'))
                        }

                        is io.cdxgen.kosi.kir.KirCall ->
                            if (ins.callee.kind == CallKind.CONSTRUCTOR || ins.callee.fqn.endsWith(".<init>")) {
                                // `this(...)` and a superclass constructor
                                // call name the constructor on `this`.
                                val type = ins.callee.fqn.removeSuffix(".<init>")
                                sites.add(Site.constructor(sourceKey, type, ins.line, ins.callee.descriptor))
                            } else {
                                sites.add(
                                    Site.call(
                                        sourceKey = sourceKey,
                                        calleeFqn = ins.callee.fqn,
                                        descriptor = ins.callee.descriptor,
                                        // `super.f()` runs the function it names, never an override.
                                        kind = if (ins.receiver in CallKind.SUPER_REGISTERS) CallKind.STATIC else ins.callee.kind,
                                        line = ins.line,
                                        receiver = ins.receiver,
                                        scopeFunction = ins.callee.fqn in SCOPE_FUNCTION_EDGES,
                                        method = ins.callee.fqn.substringAfterLast('.'),
                                    ),
                                )
                            }

                        else -> {}
                    }
                }
            }
        }

        val callbacks = LibraryCallbacks(functions, index, attribution)
        val handed = callbacks.valuesBySource(functions, nodes)

        // ---- roots (they also seed RTA: a root runs on a live receiver) ------
        val (rootsByScope, rootDiagnostics) = Roots.select(options.roots, nodes.list(), attribution.manifestClasses)
        val flatRoots = rootsByScope.values.flatten().toSortedSet()
        val rootClasses = sortedSetOf<String>()
        for (key in flatRoots) nodes.node(key)?.enclosingClass?.let { rootClasses.add(it) }

        // ---- dispatch ---------------------------------------------------------
        val dispatch = Dispatch(index, nodes, sites + constructionOfRoots(flatRoots, nodes), rootClasses, attribution.objects, flatRoots, options, callbacks, handed)
        val edges = dispatch.edges

        // ---- reachability on the COMPLETE graph -------------------------------
        val allKeys = nodes.keysSorted()
        val adjacency = edges.groupBy({ it.sourceKey }, { it.targetKey })
            .mapValues { (_, targets) -> targets.distinct().sorted() }
        val distance = Reachability.bfsDistances(flatRoots, adjacency, allKeys)
        val scopeMembership: Map<String, Set<String>> = rootsByScope.entries
            .sortedBy { it.key.id }
            .associate { (scope, roots) -> scope.id to Reachability.reachableFrom(roots, adjacency) }

        // ---- the view ----------------------------------------------------------
        val view = ViewFilter.apply(nodes, edges, options, distance)
        val scopeNames: (String) -> List<String> = { key ->
            scopeMembership.entries.filter { key in it.value }.map { it.key }.sorted()
        }
        fun dispatchWith(entries: Set<String>): Dispatch {
            val roots = flatRoots + entries
            return Dispatch(index, nodes, sites + constructionOfRoots(roots, nodes), rootClasses + entries.mapNotNull { nodes.node(it)?.enclosingClass }, attribution.objects, roots, options, callbacks, handed)
        }
        val possible = attribution.callers?.let { PossibleCallers(index, attribution, it, nodes, sites) }
        var isOverBudget = false
        val possibleCallers = if (possible == null || flatRoots.isEmpty() || nodes.list().none { it.local && (distance[it.key] ?: -1) < 0 } || dispatch.algorithmUsed !in PossibleCallers.ALGORITHMS) {
            emptyMap()
        } else {
            // The graph may leave out a target that the type of a value rules out. Whether nothing runs a function is
            // decided over every target the class hierarchy allows.
            val all = Dispatch(index, nodes, sites, rootClasses, attribution.objects, flatRoots, options, callbacks, handed, isUpperBound = true)
            isOverBudget = dispatch.fallbackMessages.isNotEmpty() || all.fallbackMessages.isNotEmpty()
            // Code that no root reaches may be all that constructs a class, and then the initialization has its node only now.
            val unreached = nodes.list().filter { it.local && (distance[it.key] ?: -1) < 0 }.mapTo(HashSet()) { it.key }
            if (isOverBudget) emptyMap() else possible.ofFunctions(unreached, edges + all.edges)
        }
        val diagnostics = buildList {
            addAll(rootDiagnostics)
            if (unresolvedCalls > 0) {
                add(
                    Diagnostic(
                        code = DiagnosticCodes.CALLGRAPH_UNRESOLVED_CALLS,
                        severity = Severity.WARNING,
                        message = "$unresolvedCalls call site(s) resolved to no callee and emit no edge; " +
                            "they are counted, never silently absent",
                        position = Position(".", 1, 1),
                        count = unresolvedCalls,
                    ),
                )
            }
            val omitted = "possibleCallers is left out: the call graph it needs exceeds the work budget from --callgraph-timeout=${options.timeoutSeconds}s"
            for (message in dispatch.fallbackMessages + listOf(omitted).filter { isOverBudget }) {
                add(
                    Diagnostic(
                        code = DiagnosticCodes.CALLGRAPH_TIMEOUT,
                        severity = Severity.WARNING,
                        message = message,
                        position = Position(".", 1, 1),
                        count = 1,
                    ),
                )
            }
        }.sortedWith(Diagnostic.COMPARATOR)

        val callGraph = CallGraph(
            mode = options.mode.id,
            algorithmUsed = dispatch.algorithmUsed,
            nodes = view.nodes,
            edges = view.edges,
            reachability = view.reachability(scopeNames, possibleCallers),
            stats = view.breakdown(),
            diagnostics = diagnostics,
        )
        val unseen = UnseenCallers(index, attribution, unresolvedNames, usedNames(sites, nodes))
        val possiblyLive = unseen.possiblyLive(flatRoots, distance, nodes) { entries ->
            dispatchWith(entries).edges
        }
        val idByKey = view.keyToId()
        return Result(
            callGraph = callGraph,
            algorithmUsed = dispatch.algorithmUsed,
            unresolvedCalls = unresolvedCalls,
            collapsedEdgeCount = view.collapsedEdgeCount,
            possiblyLiveNodeIds = possiblyLive.mapNotNullTo(HashSet()) { idByKey[it] },
            possibleCreators = possible?.ofClasses().orEmpty(),
        )
    }

    /**
     * A root that is a member of a class runs on an instance, so whoever
     * calls the root has constructed the class before.
     */
    private fun constructionOfRoots(roots: Set<String>, nodes: GraphNodes): List<Site> = roots.sorted().mapNotNull { key ->
        val function = nodes.functionOf(key)
        val klass = nodes.node(key)?.let { ownerOf(it) }
        if (function == null || klass == null || function.initializes != null || "static" in function.modifiers) {
            null
        } else {
            Site.implicit(key, KirImplicitCall(klass, null, CallKind.CONSTRUCTOR, function.line))
        }
    }

    private fun ownerOf(node: GraphNodes.GNode): String? =
        node.canonicalName.removeSuffix(".${node.name}").takeIf { node.enclosingClass != null }

    /**
     * Every function, class and property the source calls, constructs or
     * reads. A class that only its own members construct is not among them.
     */
    private fun usedNames(sites: List<Site>, nodes: GraphNodes): Set<String> =
        sites.filterNot { site -> site.isConstructor && nodes.node(site.sourceKey)?.let { ownerOf(it) } == site.calleeFqn }
            .mapTo(HashSet()) { it.calleeFqn }

    /** The retained scope-function evidence edges (§4's inlined lambda bodies). */
    val SCOPE_FUNCTION_EDGES = setOf(
        "kotlin.let", "kotlin.run", "kotlin.apply", "kotlin.also", "kotlin.with", "kotlin.use",
    )
}

/**
 * One walked call site, before dispatch. Constructor-shaped sites (`KirNew`
 * and CONSTRUCTOR-kind calls) both instantiate their class when reached.
 */
internal data class Site(
    val sourceKey: String,
    val calleeFqn: String,
    val descriptor: String?,
    val kind: CallKind,
    val line: Int,
    val receiver: String?,
    val isConstructor: Boolean,
    val isScopeFunction: Boolean,
    val method: String?,
    /**
     * The "call" is a lambda BODY being installed as a value rather than
     * invoked. It carries a reachability edge (an installed handler may
     * run) under its own `callType`, never `static`.
     */
    val isLambdaValue: Boolean = false,
    /**
     * A [KirImplicitCall]: the name may turn out to stand for no function, as
     * for a property that only stores its value, and then there is no edge.
     */
    val isImplicit: Boolean = false,
    /** [KirImplicitCall.receiverType]. */
    val receiverType: String? = null,
) {
    companion object {
        fun constructor(sourceKey: String, type: String, line: Int, descriptor: String? = null) =
            Site(sourceKey, type, descriptor, CallKind.CONSTRUCTOR, line, null, true, false, null)

        fun implicit(sourceKey: String, call: KirImplicitCall): Site {
            val initializes = call.kind == CallKind.CONSTRUCTOR
            val method = if (initializes) null else call.fqn.substringAfterLast('.')
            return Site(
                sourceKey, call.fqn, call.descriptor, call.kind, call.line, null, initializes, false, method,
                isImplicit = true,
                receiverType = call.receiverType,
            )
        }

        fun call(
            sourceKey: String,
            calleeFqn: String,
            descriptor: String?,
            kind: CallKind,
            line: Int,
            receiver: String?,
            scopeFunction: Boolean,
            method: String?,
            lambdaValue: Boolean = false,
        ) = Site(
            sourceKey, calleeFqn, descriptor, kind, line, receiver, false, scopeFunction, method,
            lambdaValue,
        )
    }
}

/**
 * The complete-graph edge, pre-id. A real call edge and a collapsed bridge
 * may share endpoints; the real edge wins the dedup, a bridge is emitted
 * only when no direct edge exists.
 */
internal data class InternalEdge(
    val sourceKey: String,
    val targetKey: String,
    val callType: String,
    val line: Int,
    val method: String?,
    val candidateCount: Int?,
    val collapsedHops: Int? = null,
    val collapsedPackages: List<String>? = null,
) : Comparable<InternalEdge> {
    override fun compareTo(other: InternalEdge): Int = compareValuesBy(
        this, other,
        { it.sourceKey }, { it.targetKey }, { it.callType }, { it.line },
        { it.collapsedHops ?: -1 },
    )

    val isCollapsed: Boolean get() = collapsedHops != null

    companion object {
        private fun rank(edge: InternalEdge): Int = if (edge.isCollapsed) 1 else 0

        fun dedup(edges: List<InternalEdge>): List<InternalEdge> {
            val out = LinkedHashMap<Pair<String, String>, InternalEdge>()
            for (edge in edges.sorted()) {
                val key = edge.sourceKey to edge.targetKey
                val existing = out[key]
                if (existing == null || rank(edge) < rank(existing)) out[key] = edge
            }
            return out.values.sorted()
        }
    }
}

/**
 * Dispatch resolution per mode (02-ARCHITECTURE.md §5's mode table).
 *
 * `static` connects dispatch-free sites only (top-level/private/final/
 * object/companion/enum targets, constructors, operators, extensions).
 * `cha` adds the open-hierarchy candidate set. `sealed` is CHA plus the
 * closed-set narrowing and the `sealed-exact`/`sealed-bounded` call types.
 * `rta` and `vta` are reachability-driven: work starts from the roots, a
 * constructor site instantiates its class only once its body is reached, and
 * a virtual site's candidates connect only after their owner class is
 * instantiated — classes and methods grow to a monotone fixpoint, so the
 * emitted edges are exactly the ones reachability can justify. The fixpoint
 * result does not depend on processing order (the edge set is monotone), so
 * determinism costs nothing.
 *
 * The work budget counts deterministic units (evaluations + edge emissions);
 * only `auto` falls back on exceeding it (vta -> rta -> sealed, recorded as
 * `callgraph-timeout`), so an explicitly requested mode always produces its
 * full graph and byte-identical output never hinges on machine speed.
 */
internal class Dispatch(
    private val index: DispatchIndex,
    private val nodes: GraphNodes,
    sites: List<Site>,
    private val rootSeeds: Set<String>,
    private val objects: Set<String>,
    private val roots: Set<String>,
    private val options: GraphOptions,
    private val callbacks: LibraryCallbacks? = null,
    /** The objects that each function gives to a library, by the key of the function. */
    private val handed: Map<String, List<KirHandedValue>> = emptyMap(),
    /**
     * Connects every call to every function it can run, also those of code
     * that no root reaches. The calls of one member share their targets
     * through a source of its own, because each of a thousand
     * implementations may call the interface again.
     */
    private val isUpperBound: Boolean = false,
) {
    var algorithmUsed: String = "none"
        private set
    var edges: List<InternalEdge> = emptyList()
        private set
    var fallbackMessages: List<String> = emptyList()
        private set

    /** Sites grouped by the function that contains them, in walk order. */
    private val sitesBySource: Map<String, List<Site>> = sites.groupBy { it.sourceKey }

    private val rtaInstantiated = sortedSetOf<String>()
    private val out = LinkedHashMap<String, LinkedHashMap<String, InternalEdge>>()
    private var work = 0L
    private var currentBudget = Long.MAX_VALUE

    /** The initializations whose node has its edges already. */
    private val connectedInitializations = HashSet<String>()

    /** The members whose targets have their edges already, see [isUpperBound]. */
    private val connectedMembers = HashSet<String>()

    private val usesRta: Boolean
        get() = algorithmUsed == "rta" || algorithmUsed == "vta"

    // VTA's exact-type pre-pass: once per function, call-site-local,
    // independent of reachability.
    private val registerTypes: Map<String, Map<String, Set<String>>> by lazy {
        if (algorithmUsed != "vta") {
            emptyMap()
        } else {
            val assignedElsewhere = RegisterTypes.assignedInNestedCode(sitesBySource.keys.mapNotNull { nodes.functionOf(it) })
            sitesBySource.keys.associateWith { key -> nodes.functionOf(key)?.let { RegisterTypes.of(it, assignedElsewhere) }.orEmpty() }
        }
    }

    init {
        val requested = options.mode
        val budget = options.timeoutSeconds.toLong() * GraphOptions.WORK_UNITS_PER_SECOND
        if (isUpperBound) {
            algorithmUsed = "cha"
            if (run(budget)) fallbackMessages = listOf("the class hierarchy has more targets than the work budget allows")
        } else if (requested == CallGraphMode.AUTO) {
            seedRta()
            val chain = listOf("vta", "rta", "sealed")
            val messages = mutableListOf<String>()
            for ((i, algorithm) in chain.withIndex()) {
                algorithmUsed = algorithm
                reset()
                if (!run(budget)) break
                val next = chain.getOrNull(i + 1)
                messages.add(
                    "callgraph algorithm $algorithm exceeded the deterministic work budget " +
                        "($budget units from --callgraph-timeout=${options.timeoutSeconds}s); " +
                        if (next == null) "calls are missing from the graph, so a function without reached may run" else "fell back to $next",
                )
            }
            fallbackMessages = messages.takeLast(1)
        } else {
            algorithmUsed = when (requested) {
                CallGraphMode.STATIC -> "static"
                CallGraphMode.CHA -> "cha"
                CallGraphMode.SEALED -> "sealed"
                CallGraphMode.RTA -> "rta"
                CallGraphMode.VTA -> "vta"
                CallGraphMode.NONE -> "none"
            }
            if (usesRta) seedRta()
            run(Long.MAX_VALUE)
        }
        connectLibraryCalls()
        edges = InternalEdge.dedup(out.values.flatMap { it.values })
    }

    /**
     * Every call from project code to a library has an edge to the library
     * function it names, also when the calling function is not reached from a
     * root and when a workspace class implements the called interface. The
     * edges end in a leaf, so they add no reachable project code.
     */
    private fun connectLibraryCalls() {
        for (site in sitesBySource.values.flatten()) {
            if (site.calleeFqn in index.byCanonical || namesNoCall(site)) continue
            val target = libraryLeaf(site) ?: continue
            val callType = when {
                site.isLambdaValue -> "lambda-value"
                site.isScopeFunction -> "lambda-inlined"
                site.kind == CallKind.VIRTUAL -> "receiver-typed"
                site.isImplicit && site.isConstructor -> "initializer"
                else -> "static"
            }
            out.getOrPut(site.sourceKey) { LinkedHashMap() }
                .putIfAbsent(target, InternalEdge(site.sourceKey, target, callType, site.line, site.method, null))
        }
    }

    /** True for an implicit call that is no call into a library: an initialization of workspace code, or a stored workspace property. */
    private fun namesNoCall(site: Site): Boolean =
        site.receiverType != null || site.isImplicit && (nodes.isWorkspaceName(site.calleeFqn) || site.isConstructor && !nodes.isLibrary(site.calleeFqn))

    /** The constructor of the library object whose instance the source uses. */
    private fun libraryObject(site: Site): String? = if (namesNoCall(site)) null else libraryLeaf(site)

    /**
     * The edges of a construction or of the use of an object, file or static
     * member: to the constructor the source calls, and to what the
     * initialization of the class runs. [emit] adds an edge from a node to
     * another with its call type.
     */
    private fun connectInitialization(site: Site, emit: (String, String, String) -> Unit) {
        val called = if (site.isImplicit) emptyList() else index.constructors(site.calleeFqn, site.descriptor).mapNotNull { nodes.keyOf(it) }
        val callType = if (site.isLambdaValue) "lambda-value" else null
        for (constructor in called) emit(site.sourceKey, constructor, callType ?: "static")
        if (nodes.functionOf(site.sourceKey)?.initializes == site.calleeFqn) return
        initialization(site.calleeFqn, emit)?.takeIf { it !in called }?.let { emit(site.sourceKey, it, callType ?: "initializer") }
    }

    /**
     * The node that stands for the initialization [name]: the function it
     * runs when there is only one, otherwise a node of its own with an edge
     * to each. The first instance of a class also runs its static members and
     * its companion object. Null when there is nothing to run.
     */
    private fun initialization(name: String, emit: (String, String, String) -> Unit): String? {
        val members = index.initializers[name].orEmpty()
        val static = listOfNotNull("$name.<clinit>", index.companions[name.removeSuffix(".<clinit>")]).filter { part ->
            // The entries of an enum are its instances, so nothing is left to run before one is created.
            index.initializers[part].orEmpty().let { runs -> runs.isNotEmpty() && runs.none { "enum" in it.ownerFlags } }
        }
        if (members.isEmpty() && static.size <= 1) return static.firstOrNull()?.let { initialization(it, emit) }
        if (members.size == 1 && static.isEmpty()) return nodes.keyOf(members.single())
        val node = nodes.initializationNode(name, members)
        if (connectedInitializations.add(name)) {
            for (target in members.mapNotNull { nodes.keyOf(it) } + static.mapNotNull { initialization(it, emit) }) {
                emit(node, target, "initializer")
            }
        }
        return node
    }

    /** The edge to the class a construction names. A reference to a constructor has one only when a library holds the class. */
    private fun constructorLeaf(site: Site): InternalEdge? =
        libraryLeaf(site)?.let { InternalEdge(site.sourceKey, it, if (site.isLambdaValue) "lambda-value" else "static", site.line, null, null) }

    /** The default values a call may evaluate that are not part of the function which runs. */
    private fun defaultValues(site: Site): List<String> = index.defaultValues[site.calleeFqn].orEmpty().mapNotNull { nodes.keyOf(it) }

    /**
     * The external node a site's callee names. A function value whose target
     * no library holds has none: it is the source text of a reference the
     * lowering could not resolve, or a lambda body it did not extract.
     */
    private fun libraryLeaf(site: Site): String? = when {
        site.isLambdaValue && !nodes.isLibrary(site.calleeFqn) -> null
        site.isConstructor -> nodes.externalNode(site.calleeFqn, null, kind = "constructor")
        !site.isLambdaValue -> nodes.externalNode(site.calleeFqn, site.descriptor)
        else -> nodes.externalNode(site.calleeFqn, null)
    }

    /** Classes alive without user code constructing them, plus root receivers. */
    private fun seedRta() {
        for ((klass, flags) in index.classFlags) {
            if (flags.any { it == "object" || it == "companion" || it == "enum" }) rtaInstantiated.addAll(index.superclassesOf(klass))
        }
        // An object that only inherits functions has none that says what it is.
        for (name in objects) index.canonicalize(name)?.let { rtaInstantiated.addAll(index.superclassesOf(it)) }
        for (klass in rootSeeds) rtaInstantiated.addAll(index.superclassesOf(klass))
        // A DI stereotype is a construction site the FRAMEWORK
        // performs. Without this, the implementation behind an injected
        // interface — which user code never constructs, that being the whole
        // point of a container — is a class RTA is "still waiting on", so
        // the interface call resolves to nothing and the taint dies with no
        // diagnostic. Every Spring, Micronaut, Hilt and CDI service has this
        // shape at its service boundary.
        for (klass in index.diManagedClasses) rtaInstantiated.addAll(index.superclassesOf(klass))
    }

    private fun reset() {
        out.clear()
        connectedInitializations.clear()
        work = 0
    }

    private fun spend(units: Int = 1): Boolean {
        work += units
        return work <= currentBudget
    }

    /** Returns true when the budget was EXCEEDED (the run is incomplete). */
    private fun run(budget: Long): Boolean {
        currentBudget = budget
        if (!usesRta) {
            for (sourceKey in sitesBySource.keys.sorted()) {
                for (site in sitesBySource.getValue(sourceKey)) {
                    if (!connectSimple(site)) return true
                }
            }
            for (sourceKey in handed.keys.sorted()) {
                if (!connectCallbacks(sourceKey)) return true
            }
            return work > currentBudget
        }
        // Reachability-driven fixpoint: bodies to process, and classes whose
        // instantiation re-opens deferred virtual sites.
        val deferredByClass = HashMap<String, MutableSet<String>>() // class -> source keys waiting
        val bodiesProcessed = mutableSetOf<String>()
        // The objects given to a library that can be of a class without an instance so far, with the function that gives them.
        val handedByClass = HashMap<String, MutableList<Triple<String, KirHandedValue, String>>>()
        val handedProcessed = HashSet<String>()
        val bodyQueue = ArrayDeque<String>()
        val classQueue = ArrayDeque<String>()

        fun enqueueBody(key: String) {
            if (key in bodiesProcessed) return
            val function = nodes.functionOf(key) ?: return
            if (function.body == null) return
            bodiesProcessed.add(key)
            bodyQueue.addLast(key)
        }

        fun instantiate(klass: String) {
            for (type in index.superclassesOf(klass)) if (rtaInstantiated.add(type)) classQueue.addLast(type)
        }

        fun emitCallEdge(site: Site, target: String, callType: String, candidateCount: Int?) {
            addEdge(InternalEdge(site.sourceKey, target, callType, site.line, site.method, candidateCount))
            enqueueBody(target)
            // The edge proves the receiver class is live at run time: a call
            // that executes has a real instance under it.
            nodes.node(target)?.enclosingClass?.let { instantiate(it) }
        }

        /**
         * Connects one site. `null` result = budget exhausted; empty wait set
         * = connected (or connected-partially under RTA, whose remaining
         * candidates arrive with the fixpoint); non-empty = deferred on
         * classes that are not instantiated yet, registered by the caller.
         */
        fun connect(site: Site): Pair<Boolean, Set<String>>? {
            if (!spend()) return null
            for (target in defaultValues(site)) emitCallEdge(site, target, "static", null)
            return when {
                site.isConstructor -> {
                    connectInitialization(site) { source, target, callType ->
                        emitCallEdge(site.copy(sourceKey = source), target, callType, null)
                    }
                    if (site.isImplicit) {
                        libraryObject(site)?.let { emitCallEdge(site, it, "initializer", null) }
                        // A lambda has no class of its own, and still the functions its interface has with a body run on it.
                        site.receiverType?.let { type -> (index.canonicalize(type) ?: type).let(::instantiate) }
                        return Pair(true, emptySet())
                    }
                    constructorLeaf(site)?.let { addEdge(it) }
                    instantiate(site.calleeFqn)
                    index.canonicalize(site.calleeFqn)?.let { instantiate(it) }
                    Pair(true, emptySet())
                }

                site.kind == CallKind.VIRTUAL -> {
                    val (targets, callType, waitingOn, libraryLeaf) = virtualTargets(site)
                    if (!spend(1 + targets.size)) return null
                    if (libraryLeaf) {
                        if (namesNoCall(site)) return Pair(true, emptySet())
                        // Dispatch into code with no workspace declaration and
                        // no workspace implementation: one receiver-typed edge
                        // to the resolved callee, an external leaf.
                        val target = nodes.externalNode(site.calleeFqn, site.descriptor)
                        emitCallEdge(site, target, "receiver-typed", null)
                        return Pair(true, emptySet())
                    }
                    val candidateCount = targets.size.takeIf { it > 1 }
                    for (target in targets) emitCallEdge(site, target, callType, candidateCount)
                    Pair(true, waitingOn)
                }

                else -> {
                    for ((target, callType) in namedTargets(site)) emitCallEdge(site, target, callType, null)
                    val overrides = referencedOverrides(site)
                    if (!spend(overrides.targets.size)) return null
                    for (target in overrides.targets) emitCallEdge(site, target, overrides.callType, null)
                    Pair(true, overrides.waitingOn)
                }
            }
        }

        fun emitCallbacks(sourceKey: String, value: KirHandedValue, klass: String) {
            for (function in callbacks!!.membersOf(klass, value)) {
                val target = nodes.keyOf(function) ?: continue
                addCallback(sourceKey, target, value)
                enqueueBody(target)
            }
        }

        fun connectHanded(sourceKey: String): Boolean {
            if (!handedProcessed.add(sourceKey)) return true
            for (value in handed[sourceKey].orEmpty()) for (klass in callbacks!!.classesOf(value)) {
                if (!spend()) return false
                val name = callbacks.instanceOf(klass) ?: continue
                if (name in rtaInstantiated) emitCallbacks(sourceKey, value, klass) else handedByClass.getOrPut(name) { mutableListOf() }.add(Triple(sourceKey, value, klass))
            }
            return true
        }

        fun processBody(sourceKey: String): Boolean {
            for (site in sitesBySource[sourceKey].orEmpty()) {
                val outcome = connect(site) ?: return false
                for (klass in outcome.second) {
                    deferredByClass.getOrPut(klass) { sortedSetOf() }.add(sourceKey)
                }
            }
            return connectHanded(sourceKey)
        }

        for (key in roots.sorted()) enqueueBody(key)
        for (klass in rtaInstantiated.sorted()) classQueue.addLast(klass)

        while (true) {
            if (bodyQueue.isNotEmpty()) {
                val key = bodyQueue.removeFirst()
                if (!processBody(key)) return true
                continue
            }
            if (classQueue.isEmpty()) break
            val klass = classQueue.removeFirst()
            for ((sourceKey, value, name) in handedByClass.remove(klass).orEmpty()) emitCallbacks(sourceKey, value, name)
            val waiting = deferredByClass[klass] ?: continue
            val sources = waiting.sorted().toList()
            waiting.clear()
            for (sourceKey in sources) {
                // The body already went through processBody once; re-running
                // it re-evaluates the deferred virtual sites against the now
                // larger instantiated set. Idempotent: the edge map
                // deduplicates, and re-connection cannot double-emit.
                bodiesProcessed.remove(sourceKey)
                enqueueBody(sourceKey)
            }
        }
        return work > currentBudget
    }

    /** Non-dispatched sites, used by the complete-graph algorithms. */
    private fun connectSimple(site: Site): Boolean {
        if (!spend()) return false
        for (target in defaultValues(site)) {
            addEdge(InternalEdge(site.sourceKey, target, "static", site.line, site.method, null))
        }
        when {
            site.isConstructor -> {
                connectInitialization(site) { source, target, callType ->
                    addEdge(InternalEdge(source, target, callType, site.line, null, null))
                }
                if (site.isImplicit) {
                    libraryObject(site)?.let { addEdge(InternalEdge(site.sourceKey, it, "initializer", site.line, null, null)) }
                    return true
                }
                constructorLeaf(site)?.let { addEdge(it) }
            }

            site.kind == CallKind.VIRTUAL && isUpperBound -> {
                val shared = SHARED_TARGETS + (calleesOf(site).mapNotNull { nodes.keyOf(it) }.ifEmpty { listOf(site.receiverType.orEmpty(), site.calleeFqn) }).joinToString("\u0001")
                if (connectedMembers.add(shared)) {
                    val (targets, callType) = virtualTargets(site)
                    for (target in targets) addEdge(InternalEdge(shared, target, callType, site.line, site.method, null))
                }
                addEdge(InternalEdge(site.sourceKey, shared, SHARED_TARGETS, site.line, site.method, null))
            }

            site.kind == CallKind.VIRTUAL -> {
                val (targets, callType, _, libraryLeaf) = virtualTargets(site)
                if (libraryLeaf) {
                    if (namesNoCall(site)) return true
                    // A call into code with no workspace declaration is still
                    // direct evidence: one receiver-typed edge to the callee.
                    val target = nodes.externalNode(site.calleeFqn, site.descriptor)
                    addEdge(InternalEdge(site.sourceKey, target, "receiver-typed", site.line, site.method, null))
                } else {
                    val candidateCount = targets.size.takeIf { it > 1 }
                    for (target in targets) {
                        addEdge(InternalEdge(site.sourceKey, target, callType, site.line, site.method, candidateCount))
                    }
                }
            }

            else -> {
                val overrides = referencedOverrides(site)
                for ((target, callType) in namedTargets(site) + overrides.targets.map { it to overrides.callType }) {
                    addEdge(InternalEdge(site.sourceKey, target, callType, site.line, site.method, null))
                }
            }
        }
        return true
    }

    private fun calleesOf(site: Site): List<KirFunction> = index.workspaceCallees(site.calleeFqn, site.descriptor, nodes.functionOf(site.sourceKey))

    /** What a call or a function value without dispatch names, with the call type of the edge. */
    private fun namedTargets(site: Site): List<Pair<String, String>> {
        val callType = when {
            // Installed, not invoked: the edge carries reachability and says so.
            site.isLambdaValue -> "lambda-value"
            site.isScopeFunction -> "lambda-inlined"
            else -> "static"
        }
        val workspace = calleesOf(site)
        return when {
            workspace.isNotEmpty() -> workspace.map { nodes.keyOf(it) ?: nodes.externalNode(site.calleeFqn, site.descriptor) }
            // A lambda body the lowering did not extract is not an external
            // symbol; inventing a leaf for it would put a fictional node in
            // the graph.
            site.isLambdaValue || namesNoCall(site) -> emptyList()
            else -> listOf(nodes.externalNode(site.calleeFqn, site.descriptor))
        }.map { it to callType }
    }

    /** The functions a reference such as `Codec::decode` may run because they override the one it names. */
    private fun referencedOverrides(site: Site): Quad {
        if (!site.isLambdaValue || algorithmUsed == "static") return Quad(emptyList(), "", emptySet())
        val found = virtualTargets(site)
        return if (found.libraryLeaf) Quad(emptyList(), "", emptySet()) else found.copy(callType = "lambda-value")
    }

    /**
     * Connects a function to all functions that a library can run on the
     * objects it is given, whether or not their classes have an instance.
     */
    private fun connectCallbacks(sourceKey: String): Boolean {
        if (algorithmUsed == "static") return true
        for (value in handed.getValue(sourceKey)) {
            val shared = "$SHARED_TARGETS\u0001${value.type}\u0001${value.isExact}\u0001${value.seenAs}\u0001${value.called}"
            val source = if (isUpperBound) shared else sourceKey
            if (!isUpperBound || connectedMembers.add(shared)) for (klass in callbacks!!.classesOf(value)) {
                if (!spend()) return false
                for (target in callbacks.membersOf(klass, value).mapNotNull { nodes.keyOf(it) }) addCallback(source, target, value)
            }
            if (isUpperBound) addEdge(InternalEdge(sourceKey, shared, SHARED_TARGETS, value.line, null, null))
        }
        return true
    }

    /** Adds the edge to a function that a library can run, unless the source also calls it. */
    private fun addCallback(sourceKey: String, targetKey: String, value: KirHandedValue) {
        if (out[sourceKey]?.containsKey(targetKey) == true) return
        addEdge(InternalEdge(sourceKey, targetKey, LibraryCallbacks.CALL_TYPE, value.line, nodes.node(targetKey)?.name, null))
    }

    private fun addEdge(edge: InternalEdge) {
        if (!spend()) return
        out.getOrPut(edge.sourceKey) { LinkedHashMap() }.put(edge.targetKey, edge)
    }

    /**
     * Candidate targets for a virtual site under the current algorithm:
     * exact sites collapse to their declaration; sealed sites carry the
     * closed set with `sealed-exact`/`sealed-bounded` call types; RTA keeps
     * only targets whose owner is instantiated, reporting the classes it
     * still waits for; VTA narrows by known receiver types when the evidence
     * is positive.
     */
    private fun virtualTargets(site: Site): Quad {
        val callees = calleesOf(site)
        if (callees.isEmpty()) {
            // No workspace declaration for the callee. If local classes
            // implement it (a library interface method), dispatch lands
            // there; otherwise it is a receiver-typed external leaf.
            val impls = (site.receiverType?.let { index.membersOf(it, site.calleeFqn.substringAfterLast('.')) } ?: index.overridingCanonical(site.calleeFqn))
                .filter { index.isConcrete(it) }
            if (impls.isEmpty()) {
                return Quad(emptyList(), "receiver-typed", emptySet(), libraryLeaf = true)
            }
            // Open dispatch through a library interface is still open
            // dispatch: static mode declines it exactly as it declines a
            // workspace open hierarchy.
            if (algorithmUsed == "static") return Quad(emptyList(), "", emptySet())
            // The owner's modality is unknown for a library type: open by
            // definition, so the label is the interface one however far RTA
            // narrows the live targets — a smaller set is an instantiation
            // fact, not a closed hierarchy.
            return gateRtaVta(site, impls.sortedWith(compareBy({ it.canonicalName }, { it.jvmDescriptor ?: "" })))
                .copy(callType = "interface-cha")
        }
        val declared = callees.firstOrNull { !index.isExact(it) }
            ?: return Quad(callees.filter { index.isConcrete(it) }.mapNotNull { nodes.keyOf(it) }, "static", emptySet())
        // `static` stops here: an open dispatch site is exactly what the mode
        // declines to model (the candidate machinery below is cha and above).
        if (algorithmUsed == "static") return Quad(emptyList(), "", emptySet())
        val candidates = callees.flatMap { index.overriding(it) + it }.filter { index.isConcrete(it) }
            .distinctBy { nodes.keyOf(it) }
            .sortedWith(compareBy({ it.canonicalName }, { it.jvmDescriptor ?: "" }))
        if (candidates.isEmpty()) return Quad(emptyList(), "", emptySet())
        val gated = gateRtaVta(site, candidates)
        // The label names what the RUNTIME target set is after narrowing: a
        // sealed site with one live target is exact, with more it is bounded.
        val callType = when {
            index.isSealedSite(declared) && gated.targets.size == 1 -> "sealed-exact"
            index.isSealedSite(declared) -> "sealed-bounded"
            // The container's binding decided this site (gateRtaVta
            // says so); it outranks the interface label because it names the
            // EVIDENCE, and `interface-cha` would claim the site was never
            // narrowed at all.
            gated.callType == "di-binding" -> "di-binding"
            index.isInterfaceSite(declared) -> "interface-cha"
            else -> "receiver-typed"
        }
        return gated.copy(callType = callType)
    }

    /**
     * RTA keeps only candidates whose owner is instantiated, reporting the
     * classes it still waits for; VTA narrows by known receiver types when
     * the evidence is positive.
     */
    private fun gateRtaVta(site: Site, candidates: List<KirFunction>): Quad {
        var effective = candidates
        var waitingOn: Set<String> = emptySet()
        var diDecided = false
        if (usesRta) {
            val ready = candidates.filter { it.enclosingClass == null || it.enclosingClass in rtaInstantiated }
            waitingOn = candidates.mapNotNull { it.enclosingClass }.filter { it !in rtaInstantiated }.toSortedSet()
            if (ready.isEmpty()) return Quad(emptyList(), callType = "", waitingOn = waitingOn)
            // The container's binding is what decided this site when
            // the survivors are DI-managed, something was dropped, and no
            // survivor was constructed by user code. Labelled so a reader
            // can tell a narrowing that rests on an annotation from one that
            // rests on a `new` — they are different evidence and a wrong
            // binding is a different bug from a wrong type.
            diDecided = ready.size < candidates.size &&
                ready.all { it.enclosingClass != null && it.enclosingClass in index.diManagedClasses }
            effective = ready
        }
        if (algorithmUsed == "vta") {
            val knownTypes = site.receiver
                ?.let { registerTypes[site.sourceKey]?.get(it) }
                .orEmpty()
                .mapNotNull { index.canonicalize(it) }
            if (knownTypes.isNotEmpty()) {
                val narrowed = knownTypes.flatMap { implementationsIn(it, effective) }.distinct()
                // Narrow only on positive evidence: an empty intersection
                // means the type facts disagree with the override index, and
                // the override index (the sound superset) wins.
                if (narrowed.isNotEmpty()) effective = narrowed
            }
        }
        return Quad(effective.mapNotNull { nodes.keyOf(it) }, if (diDecided) "di-binding" else "", waitingOn)
    }

    /** Those of [candidates] that an object of exactly the class [klass] runs: its own function or the one it inherits. */
    private fun implementationsIn(klass: String, candidates: List<KirFunction>): List<KirFunction> {
        val inherited = candidates.filter { it.enclosingClass in index.superclassesOf(klass) }
        return inherited.filter { f -> inherited.none { it.enclosingClass != f.enclosingClass && f.enclosingClass!! in index.superclassesOf(it.enclosingClass!!) } }
    }

    companion object {
        /** The call type of an edge to the source that the calls of one member share, and the start of its key. */
        const val SHARED_TARGETS = "\u0000shared"
    }
}

/**
 * The dispatch decision for one site: target node keys, the call type to
 * label them with, the classes RTA is still waiting on, and whether the site
 * falls back to a receiver-typed external leaf (no workspace declaration and
 * no workspace implementation).
 */
internal data class Quad(
    val targets: List<String>,
    val callType: String,
    val waitingOn: Set<String>,
    val libraryLeaf: Boolean = false,
)
