#!/usr/bin/env python3
"""Compare the data flow and call graph of two rusi reports.

Written for `--deps --dataflow security-deps`, where the dependency bodies a
report holds changed from "every function" to "the functions the workspace
reaches". The comparison splits what changed in two groups.

Group (a) is the slices whose source and sink both sit in workspace code, a
node whose position carries a path relative to the report's root. Those must
be identical between the reports, including the nodes the path passes through
in dependency functions. Any difference in group (a) is a regression.

Group (b) is every other change: slices with a dependency source or sink that
one report has and the other does not, the call graph's edges, and the
functions that have a data-flow summary. Each slice only the first report
holds is classified by whether the functions at its ends have a body in the
second report, which is the question that says why it went away.

    python3 scripts/eval/compare_slices.py BASE.json NEW.json [--json OUT]
                                           [--show N]

The exit status is 1 when group (a) differs, 2 for a usage error.
"""

import argparse
import json
import os
import sys
from collections import Counter


def is_workspace_position(position):
    """A path the report root made relative is the workspace's own code."""
    filename = (position or {}).get("filename") or ""
    return bool(filename) and not os.path.isabs(filename) and not filename.startswith("/")


def node_signature(node):
    position = node.get("position") or {}
    return (
        node.get("kind"),
        node.get("name"),
        node.get("function"),
        node.get("category"),
        position.get("filename"),
        position.get("line"),
        position.get("column"),
    )


def slice_signature(sl, nodes):
    """A slice by content: its ends, its categories and the nodes of its path."""
    path = tuple(node_signature(nodes[node_id]) for node_id in sl.get("node_ids", []) if node_id in nodes)
    return (
        sl.get("source_category"),
        sl.get("sink_category"),
        sl.get("rule_name"),
        sl.get("path_length"),
        path,
    )


def load(path):
    with open(path, "r", encoding="utf-8") as handle:
        return json.load(handle)


def digest_report(report):
    """The parts of a report the comparison reads, so the report can be freed."""
    data_flow = report.get("data_flow") or {}
    nodes = {node["id"]: node for node in data_flow.get("nodes", [])}
    slices = {}
    for sl in data_flow.get("slices", []):
        source = nodes.get(sl.get("source_id"))
        sink = nodes.get(sl.get("sink_id"))
        if source is None or sink is None:
            continue
        slices[slice_signature(sl, nodes)] = {
            "source_function": sl.get("source_function"),
            "sink_function": sl.get("sink_function"),
            "source_category": sl.get("source_category"),
            "sink_category": sl.get("sink_category"),
            "workspace_ends": is_workspace_position(source.get("position"))
            and is_workspace_position(sink.get("position")),
            "source_workspace": is_workspace_position(source.get("position")),
            "sink_workspace": is_workspace_position(sink.get("position")),
            "path_functions": sorted({nodes[i].get("function") for i in sl.get("node_ids", []) if i in nodes}),
        }
    summary_functions = {summary.get("function") for summary in data_flow.get("summaries", [])}
    graph = report.get("call_graph") or {}
    graph_nodes = {node["id"]: node for node in graph.get("nodes", [])}
    workspace_nodes = {
        node_id
        for node_id, node in graph_nodes.items()
        if node.get("local") and node.get("file_path") and not os.path.isabs(node["file_path"])
    }
    workspace_edges = set()
    dependency_edge_count = 0
    edge_count = 0
    for edge in graph.get("edges", []):
        edge_count += 1
        if edge.get("source_id") in workspace_nodes:
            workspace_edges.add(edge.get("id"))
        else:
            dependency_edge_count += 1
    return {
        "slices": slices,
        "summary_functions": summary_functions,
        "summary_count": len(summary_functions),
        "graph_node_ids": set(graph_nodes),
        "workspace_edge_ids": workspace_edges,
        "dependency_edge_count": dependency_edge_count,
        "edge_count": edge_count,
        "slice_count": len(slices),
    }


def classify_removed(info, new_functions):
    """Why a slice the first report holds is absent from the second."""
    if info["workspace_ends"]:
        return "workspace-ends"
    source_has_body = info["source_function"] in new_functions
    sink_has_body = info["sink_function"] in new_functions
    on_path = [function for function in info["path_functions"] if function not in new_functions]
    if not source_has_body and not sink_has_body:
        return "source and sink in functions with no body"
    if not source_has_body:
        return "source in a function with no body"
    if not sink_has_body:
        return "sink in a function with no body"
    if on_path:
        return "a function on the path has no body"
    return "all functions have a body (unexplained)"


def main(argv):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("base")
    parser.add_argument("new")
    parser.add_argument("--json", help="write the comparison to this file")
    parser.add_argument("--show", type=int, default=5, help="slices to list per difference (default 5)")
    args = parser.parse_args(argv)

    base = digest_report(load(args.base))
    new = digest_report(load(args.new))

    base_a = {sig for sig, info in base["slices"].items() if info["workspace_ends"]}
    new_a = {sig for sig, info in new["slices"].items() if info["workspace_ends"]}
    missing_a = base_a - new_a
    extra_a = new_a - base_a

    removed = [sig for sig in base["slices"] if sig not in new["slices"] and sig not in missing_a]
    added = [sig for sig in new["slices"] if sig not in base["slices"] and sig not in extra_a]
    reasons = Counter(classify_removed(base["slices"][sig], new["summary_functions"]) for sig in removed)
    ends = Counter(
        (
            "workspace" if base["slices"][sig]["source_workspace"] else "dependency",
            "workspace" if base["slices"][sig]["sink_workspace"] else "dependency",
        )
        for sig in removed
    )

    result = {
        "group_a": {
            "base": len(base_a),
            "new": len(new_a),
            "identical": len(base_a & new_a),
            "only_in_base": len(missing_a),
            "only_in_new": len(extra_a),
        },
        "group_b": {
            "slices_base": base["slice_count"],
            "slices_new": new["slice_count"],
            "slices_only_in_base": len(removed),
            "slices_only_in_new": len(added),
            "removed_by_reason": dict(sorted(reasons.items())),
            "removed_by_ends_source_sink": {f"{a}->{b}": count for (a, b), count in sorted(ends.items())},
            "summaries_base": base["summary_count"],
            "summaries_new": new["summary_count"],
            "call_graph_nodes_base": len(base["graph_node_ids"]),
            "call_graph_nodes_new": len(new["graph_node_ids"]),
            "call_graph_nodes_only_in_base": len(base["graph_node_ids"] - new["graph_node_ids"]),
            "call_graph_nodes_only_in_new": len(new["graph_node_ids"] - base["graph_node_ids"]),
            "call_graph_edges_base": base["edge_count"],
            "call_graph_edges_new": new["edge_count"],
            "workspace_edges_base": len(base["workspace_edge_ids"]),
            "workspace_edges_new": len(new["workspace_edge_ids"]),
            "workspace_edges_only_in_base": len(base["workspace_edge_ids"] - new["workspace_edge_ids"]),
            "workspace_edges_only_in_new": len(new["workspace_edge_ids"] - base["workspace_edge_ids"]),
            "dependency_edges_base": base["dependency_edge_count"],
            "dependency_edges_new": new["dependency_edge_count"],
        },
    }

    def describe(sig, info):
        return (
            f"{info['source_category']} -> {info['sink_category']}: "
            f"{info['source_function']} => {info['sink_function']} "
            f"(path of {len(sig[4])} nodes)"
        )

    print(f"group (a): slices with a workspace source and sink")
    print(
        f"  base {result['group_a']['base']}, new {result['group_a']['new']}, "
        f"identical {result['group_a']['identical']}, "
        f"only in base {len(missing_a)}, only in new {len(extra_a)}"
    )
    for sig in sorted(missing_a, key=repr)[: args.show]:
        print("  only in base:", describe(sig, base["slices"][sig]))
    for sig in sorted(extra_a, key=repr)[: args.show]:
        print("  only in new: ", describe(sig, new["slices"][sig]))
    print("group (b): every other change")
    group_b = result["group_b"]
    print(
        f"  slices: base {group_b['slices_base']}, new {group_b['slices_new']}; "
        f"only in base {group_b['slices_only_in_base']}, only in new {group_b['slices_only_in_new']}"
    )
    for reason, count in sorted(reasons.items()):
        print(f"    removed, {reason}: {count}")
    for (source, sink), count in sorted(ends.items()):
        print(f"    removed, {source} source and {sink} sink: {count}")
    for sig in added[: args.show]:
        print("    added:", describe(sig, new["slices"][sig]))
    unexplained = [
        sig
        for sig in removed
        if classify_removed(base["slices"][sig], new["summary_functions"]).endswith("(unexplained)")
    ]
    for sig in unexplained[: args.show]:
        print("    unexplained:", describe(sig, base["slices"][sig]))
    print(f"  summaries: base {group_b['summaries_base']}, new {group_b['summaries_new']}")
    print(
        f"  call graph nodes: base {group_b['call_graph_nodes_base']}, new {group_b['call_graph_nodes_new']} "
        f"(only in base {group_b['call_graph_nodes_only_in_base']}, "
        f"only in new {group_b['call_graph_nodes_only_in_new']})"
    )
    print(
        f"  call graph edges: base {group_b['call_graph_edges_base']}, new {group_b['call_graph_edges_new']}; "
        f"from workspace functions: base {group_b['workspace_edges_base']}, new {group_b['workspace_edges_new']} "
        f"(only in base {group_b['workspace_edges_only_in_base']}, "
        f"only in new {group_b['workspace_edges_only_in_new']}); "
        f"from dependency functions: base {group_b['dependency_edges_base']}, "
        f"new {group_b['dependency_edges_new']}"
    )
    if args.json:
        with open(args.json, "w", encoding="utf-8") as handle:
            json.dump(result, handle, indent=2, sort_keys=True)
            handle.write("\n")
    return 1 if missing_a or extra_a else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
