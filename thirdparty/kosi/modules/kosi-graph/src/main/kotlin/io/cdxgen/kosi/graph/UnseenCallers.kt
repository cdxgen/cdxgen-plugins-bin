package io.cdxgen.kosi.graph

import io.cdxgen.kosi.kir.KirFunction

/**
 * Tells unreached functions that nothing calls from unreached functions whose
 * callers the graph cannot see. A framework calls annotated functions and
 * overrides of its own types, creates classes and reads properties that the
 * source never uses, and a call that did not resolve may be a call to any
 * function of that name. All of these, and what they call, may run.
 */
internal class UnseenCallers(
    private val index: DispatchIndex,
    private val attribution: CallGraphBuilder.Attribution,
    /** The names of the calls that did not resolve. */
    private val unresolvedNames: Set<String>,
    /** Canonical names of the functions, classes and properties the source uses. */
    private val usedNames: Set<String>,
) {

    /**
     * Keys of the unreached local nodes that may run. [edgesWith] builds the
     * edges of the graph with more roots. When no root was found, reachability
     * says nothing at all and every local node may run.
     */
    fun possiblyLive(
        roots: Set<String>,
        distance: Map<String, Int>,
        nodes: GraphNodes,
        edgesWith: (Set<String>) -> List<InternalEdge>,
    ): Set<String> {
        val unreached = nodes.list().filter { it.local && (distance[it.key] ?: -1) < 0 }
        if (roots.isEmpty()) return unreached.mapTo(HashSet()) { it.key }
        val entries = unreached.filter { mayBeCalledUnseen(it) }.mapTo(sortedSetOf()) { it.key }
        if (entries.isEmpty()) return emptySet()
        val adjacency = edgesWith(entries).groupBy({ it.sourceKey }, { it.targetKey })
        val reached = Reachability.reachableFrom(roots + entries, adjacency)
        return unreached.mapNotNullTo(HashSet()) { node -> node.key.takeIf { it in reached } }
    }

    private fun mayBeCalledUnseen(node: GraphNodes.GNode): Boolean {
        val function = node.function ?: return false
        return isCreatedUnseen(node, function) || isReadUnseen(node, function) ||
            node.name in unresolvedNames || isCalledByLibrary(node, function, index, attribution)
    }

    /** A constructor or initializer of a class that the source never creates, or that a framework creates too. */
    private fun isCreatedUnseen(node: GraphNodes.GNode, function: KirFunction): Boolean {
        val owner = function.initializes ?: node.canonicalName.removeSuffix(".<init>").takeIf { it != node.canonicalName } ?: return false
        if (node.ownerAnnotations.any { isForeign(it) } || Roots.isAndroidComponent(node, attribution.manifestClasses)) return true
        // The first instance of a class runs its static members and its companion object.
        return listOf(owner, owner.removeSuffix(".<clinit>"), owner.removeSuffix(".Companion")).none { it in usedNames }
    }

    /** An accessor of a property that the source never uses. */
    private fun isReadUnseen(node: GraphNodes.GNode, function: KirFunction): Boolean {
        val property = accessedProperty(node)?.takeIf { it in attribution.workspaceProperties } ?: return false
        return (function.overrides + property + node.canonicalName).none { it in usedNames }
    }

    /** The property an accessor belongs to: `a.B.url` for `a.B.getUrl`. */
    private fun accessedProperty(node: GraphNodes.GNode): String? {
        if (!node.name.startsWith("get") && !node.name.startsWith("set")) return null
        return node.canonicalName.removeSuffix(node.name) + node.name.drop(3).replaceFirstChar { it.lowercaseChar() }
    }

    companion object {
        /** True for a function with a foreign annotation, one that overrides a library function, and a click handler of Android. */
        fun isCalledByLibrary(node: GraphNodes.GNode, function: KirFunction, index: DispatchIndex, attribution: CallGraphBuilder.Attribution): Boolean =
            node.annotations.any { isForeign(it) } ||
                function.overrides.any { it !in index.byCanonical && !attribution.isWorkspace(it) } ||
                // The type that declares the function is not on the class path.
                (function.overrides.isEmpty() && "override" in function.modifiers) ||
                isClickHandler(function)

        /** An Android layout names such a function in the `onClick` attribute of a view. */
        private fun isClickHandler(function: KirFunction): Boolean =
            function.params.filterNot { it.receiver }.singleOrNull()?.let { (it.resolvedType ?: it.type)?.removeSuffix("?") } in setOf("View", "android.view.View")

        private fun isForeign(annotation: String): Boolean = !annotation.startsWith("kotlin.") && !annotation.startsWith("java.lang.")
    }
}
