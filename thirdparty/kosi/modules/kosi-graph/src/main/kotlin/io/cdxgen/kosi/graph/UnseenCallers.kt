package io.cdxgen.kosi.graph

/**
 * Tells unreached functions that nothing calls from unreached functions whose
 * callers the graph cannot see. Constructors, initializers and accessors have
 * no incoming edges, a framework calls annotated functions and overrides of
 * its own types, and a call that did not resolve may be a call to any function
 * of that name. All of these, and what they call, may run.
 */
internal object UnseenCallers {

    /**
     * Keys of the unreached local nodes that may run. [edgesWith] builds the
     * edges of the graph with more roots. When no root was found, reachability
     * says nothing at all and every local node may run.
     */
    fun possiblyLive(
        roots: Set<String>,
        distance: Map<String, Int>,
        nodes: GraphNodes,
        index: DispatchIndex,
        attribution: CallGraphBuilder.Attribution,
        unresolvedNames: Set<String>,
        edgesWith: (Set<String>) -> List<InternalEdge>,
    ): Set<String> {
        val unreached = nodes.list().filter { it.local && (distance[it.key] ?: -1) < 0 }
        if (roots.isEmpty()) return unreached.mapTo(HashSet()) { it.key }
        val entries = unreached.filter { mayBeCalledUnseen(it, index, attribution, unresolvedNames) }.mapTo(sortedSetOf()) { it.key }
        if (entries.isEmpty()) return emptySet()
        val adjacency = edgesWith(entries).groupBy({ it.sourceKey }, { it.targetKey })
        val reached = Reachability.reachableFrom(roots + entries, adjacency)
        return unreached.mapNotNullTo(HashSet()) { node -> node.key.takeIf { it in reached } }
    }

    private fun mayBeCalledUnseen(
        node: GraphNodes.GNode,
        index: DispatchIndex,
        attribution: CallGraphBuilder.Attribution,
        unresolvedNames: Set<String>,
    ): Boolean {
        val function = node.function ?: return false
        return node.name.startsWith("<init>") || node.name.startsWith("<clinit>") ||
            node.canonicalName in attribution.workspaceProperties ||
            accessedProperty(node) in attribution.workspaceProperties ||
            "operator" in function.modifiers ||
            node.name in unresolvedNames ||
            node.annotations.any { !it.startsWith("kotlin.") } ||
            function.overrides.any { it !in index.byCanonical } ||
            // The annotations of Java methods are not part of the lowered module.
            function.file.endsWith(".java")
    }

    /** The property an accessor belongs to: `a.B.url` for `a.B.getUrl`. */
    private fun accessedProperty(node: GraphNodes.GNode): String? {
        if (!node.name.startsWith("get") && !node.name.startsWith("set")) return null
        return node.canonicalName.removeSuffix(node.name) + node.name.drop(3).replaceFirstChar { it.lowercaseChar() }
    }
}
