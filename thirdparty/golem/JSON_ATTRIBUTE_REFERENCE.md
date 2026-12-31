# Golem JSON Attribute Reference

This document explains the JSON report emitted by Golem with a focus on call graph, data-flow, and crypto evidence. It is designed for engineering teams that consume Golem output in automation, dashboards, and triage workflows.

The canonical schema lives in `internal/model/model.go`.

## Scope and option behavior

Golem always emits a report envelope and core source evidence. Call graph and data-flow sections are optional. Crypto evidence is always collected from parsed source and type information.

| Invocation option          | Allowed values                                                                                              | JSON sections affected                    | What changes in output                                                                                                                                      |
| -------------------------- | ----------------------------------------------------------------------------------------------------------- | ----------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `--callgraph`              | `none`, `static`, `cha`, `rta`, `vta`                                                                       | `callGraph`, `stats.callGraph*`           | When not `none`, `callGraph` contains graph nodes, edges, diagnostics, and stats.                                                                           |
| `--dataflow`               | `none`, `security`, `crypto`, `all`                                                                         | `dataFlow`, `stats.dataFlow*`             | When not `none`, `dataFlow` contains taint slices, nodes, edges, summaries, diagnostics, and stats.                                                         |
| `--dataflow-callgraph`     | `none`, `static`, `cha`, `rta`, `vta`                                                                       | `dataFlow.diagnostics`, slice quality     | Controls dynamic summary replay for data-flow interprocedural propagation.                                                                                  |
| `--taint-engine`           | `seam` (default), `legacy`                                                                                  | `dataFlow.engine`                         | Selects the taint engine. `seam` is the default structured-model SCC-fixpoint engine; `legacy` is the older engine, kept as an escape hatch.                |
| `--dataflow-pattern-packs` | `all`, `base`, `http`, `frameworks`, `data`, `filesystem`, `process`, `crypto`, `native`, `config`, `cloud` | `dataFlow.patterns` and downstream slices | Changes which sources, sinks, passthroughs, and sanitizers can match.                                                                                       |
| `--include-stdlib`         | boolean                                                                                                     | `callGraph`, `dataFlow`, core usages      | Includes standard library nodes/usages when enabled.                                                                                                        |
| `--include-local`          | boolean                                                                                                     | `callGraph`, `dataFlow`, core usages      | Controls whether local module symbols are included.                                                                                                         |
| `--include-all-flows`      | boolean                                                                                                     | `callGraph`, `dataFlow`                   | Alias for `--dependency-detail=full`.                                                                                                                       |
| `--dependency-detail`      | `drop`, `collapse`, `full`                                                                                  | `callGraph`, `dataFlow`                   | How much dependency interior to show. `collapse` (default) replaces interior chains with one annotated edge; the boundary into a dependency is always kept. |
| `--roots`                  | `main`, `init`, `exported`, `tests`, `handlers`, `all`, `symbol:<regex>`                                    | `callGraph.roots`, `callGraph`            | Entry points for reachability. Defaults to `main`/`init` plus framework registrations.                                                                      |
| `--reachable-symbols`      | file path                                                                                                   | `callGraph.reachability.paths`            | Emit shortest witness paths for the listed symbols.                                                                                                         |

## Report envelope

The top-level `Report` carries metadata plus optional analysis sections.

The report carries no schema version. Its shape is not final, so a consumer reads the fields that are present and treats a missing field as absent; `tool.version` names the golem build that wrote it.

| JSON path                                                | Type                       | Purpose                                         | Typical use case                                 |
| -------------------------------------------------------- | -------------------------- | ----------------------------------------------- | ------------------------------------------------ |
| `tool.name`                                              | string                     | Producer tool name.                             | Multi-tool provenance in merged evidence.        |
| `tool.version`                                           | string                     | Producer version string.                        | Drift analysis and reproducibility.              |
| `runtime.*`                                              | object                     | Host/runtime context used during analysis.      | Explain platform-specific evidence differences.  |
| `runtime.goExperiment`                                   | string, optional           | Effective `GOEXPERIMENT` the load ran under, resolved with `go env` in the load environment (for example `simd`). | Know whether experiment-gated packages (`simd`) were part of the analysis. |
| `runtime.targetGoos`                                     | string, optional           | Effective `GOOS` the packages were loaded for, from the same `go env` call. Unlike `runtime.goos` — golem's own platform — this names the load target and differs when `GOOS` was set for the analysis. | Cross-architecture analysis review; explaining arch-specific file inclusion. |
| `runtime.targetGoarch`                                   | string, optional           | Effective `GOARCH` the packages were loaded for; same relationship to `runtime.goarch` as `targetGoos` has to `goos`. | Confirming which architecture's code was actually analysed (e.g. amd64-only SIMD). |
| `runtime.networkMode`                                    | string, optional           | `offline` when the load ran with `--offline`, `default` when it used the environment's go settings. Absent in reports from builds without the flag. | Confirming that a run could not download modules. |
| `runtime.modFlag`                                        | string, optional           | Value of `--mod` (`vendor`, `readonly` or `mod`). | Knowing how the go command resolved modules. |
| `runtime.overlay`                                        | string, optional           | The `--overlay` file: its path relative to the analysis directory when it lies inside, else its base name. Overlaid files are reported under the path they replace, with the line numbers of the replacement. | Explaining line numbers that differ from the file on disk. |
| `runtime.buildSettings`                                  | boolean, optional          | True when `--overlay`, `--mod`, `--tags` or `--goexperiment` was given; absent otherwise. | Telling a load of the described build from a default load. |
| `runtime.modulesComplete`                                | boolean                    | True when every load was answered without an error, a missing module or a package that could not be loaded. Absent in reports from older builds. | A module absent from `modules` is not in the analysed build when this is true; when it is false or absent, nothing follows. |
| `runtime.cgoEnabled`                                     | boolean                    | Effective `CGO_ENABLED` of the load. | Telling whether the report describes a build with cgo. |
| `runtime.cgoOnlyImports`                                 | string[], optional         | For a load without cgo: import paths outside the standard library that the same build contains when cgo is on and that are not loaded, dependencies included. Absent when empty. | A release built with cgo can contain the modules of these packages although they are absent from `modules`. |
| `options.*`                                              | object                     | Effective analysis options persisted in report. | Auditing and replay of analysis behavior.        |
| `packages`, `files`, `imports`, `declarations`, `usages` | arrays                     | Core source and symbol evidence.                | Occurrence evidence and code ownership mapping.  |
| `securitySignals`                                        | array                      | Uses of security-relevant APIs: calls, and values built, converted (`template.HTML(text)`) or written. A type in a signature, a constant or an error of such a package is none; every name of `unsafe` is one. | Lightweight risk surfacing before taint review.  |
| `memorySafetyFindings`                                   | array, optional            | Memory-safety findings when `--memory-safety` ran. | Unsafe, cgo and mmap rule findings with evidence flows; see the memory-safety reference below. |
| `crypto`                                                 | object, optional           | Crypto-focused evidence extracted from source.  | CBOM-like enrichment and crypto policy checks.   |
| `callGraph`                                              | object, optional           | Call graph section when enabled.                | Reachability and blast radius analysis.          |
| `dataFlow`                                               | object, optional           | Data-flow section when enabled.                 | Source-to-sink triage and exploitability review. |
| `apiEndpoints[]`                                         | array of `APIEndpoint`     | HTTP/RPC routes registered in the source.       | OpenAPI generation and attack-surface mapping.   |
| `services[]`                                             | array of `ServiceEvidence` | Server-side services rolled up per framework.   | Group endpoints by owning service for review.    |
| `externalUrls[]`                                         | array of `ExternalURL`     | Literal URLs referenced by source code.         | Egress inventory and third-party dependency map. |
| `diagnostics`                                            | array                      | Global diagnostic messages. With `--offline`, a diagnostic of kind `missing-module` names each `path@version` that was needed and is not in the module cache. | Handling partial analysis gracefully. |
| `nativeBoundary[]`                                       | array of `NativeCall`      | cgo Go↔C boundary records.                      | Hybrid-project boundary auditing.                |
| `buildShapeDeltas[]`                                     | array of `BuildShapeDelta` | Files excluded by build constraints.            | Diagnose CGO_ENABLED skew.                       |
| `stats`                                                  | object                     | Aggregate counters across evidence sections.    | Dashboards, trend baselining, quality checks.    |

## `options` object details

`options` is useful when reports are stored long-term and reviewed out of band.

| JSON path                       | Type    | Purpose                                    | Typical use case                                     |
| ------------------------------- | ------- | ------------------------------------------ | ---------------------------------------------------- |
| `options.directory`             | string  | Absolute analysis root used by Golem.      | Correlate evidence paths to source checkout.         |
| `options.patterns[]`            | string  | `go/packages` patterns analyzed.           | Explain missing packages due to narrowed scope.      |
| `options.buildTags[]`           | string  | Build tags applied at load time.           | Compare prod versus test build surfaces.             |
| `options.tests`                 | boolean | Test variants included or not.             | Separate runtime evidence from test-only evidence.   |
| `options.noRecurse`             | boolean | True when `--no-recurse` was given.        | Multi-module repository behavior auditing.           |
| `options.includeAllFlows`       | boolean | External-only flow filtering control.      | Keep or suppress third-party-only call/flow paths.   |
| `options.callGraphMode`         | string  | Effective call graph mode.                 | Precision versus performance tuning.                 |
| `options.dataFlowMode`          | string  | Effective data-flow mode.                  | Security-only or broad taint modeling.               |
| `options.dataFlowCallGraphMode` | string  | Dynamic summary replay mode for data-flow. | Improve interprocedural coverage in large codebases. |
| `options.dataFlowPacks[]`       | string  | Active pattern packs.                      | Validate expected source and sink coverage.          |

`options.noRecurse` and `options.includeAllFlows` are always emitted, including `false`, so downstream tooling can reliably audit effective defaults.

## Call graph JSON reference

The `callGraph` section exists only when `--callgraph` is not `none`.

### `callGraph` section

| JSON path                   | Type                     | Purpose                              | Typical use case                              |
| --------------------------- | ------------------------ | ------------------------------------ | --------------------------------------------- |
| `callGraph.mode`            | string                   | Requested mode.                      | Verify requested algorithm path.              |
| `callGraph.algorithm`       | string                   | Effective algorithm used internally. | Debug mode coercions or fallback behavior.    |
| `callGraph.nodes[]`         | array of `CallGraphNode` | Function-level graph vertices.       | API fan-in and fan-out exploration.           |
| `callGraph.edges[]`         | array of `CallGraphEdge` | Caller to callee relations.          | Reachability and impact tracing.              |
| `callGraph.roots[]`         | array of `CallGraphRoot` | Resolved analysis entry points.      | Explain why a symbol is or is not reachable.  |
| `callGraph.reachability`    | object, optional         | Per-node reachability and witnesses. | Reachability triage without re-walking edges. |
| `callGraph.diagnostics[]`   | array                    | Call graph construction issues.      | Explain graph sparsity or unsupported shapes. |
| `callGraph.stats.nodeCount` | integer                  | Number of graph nodes emitted.       | Sanity checks and trend monitoring.           |
| `callGraph.stats.edgeCount` | integer                  | Number of graph edges emitted.       | Graph density checks over time.               |

### `callGraph.nodes[]` fields

| Field           | Type    | Purpose                                          | Typical use case                            |
| --------------- | ------- | ------------------------------------------------ | ------------------------------------------- |
| `id`            | string  | Stable node id, generally SSA function identity. | Join key for edge processing.               |
| `name`          | string  | Function short name.                             | Human-readable graph labels.                |
| `label`         | string  | Expanded function label.                         | Disambiguate overload-like patterns.        |
| `kind`          | string  | Node kind, usually `function`.                   | Future compatibility checks.                |
| `packagePath`   | string  | Go package path.                                 | Package-level aggregation and ownership.    |
| `packageName`   | string  | Package short name.                              | UI grouping convenience.                    |
| `module`        | object  | Module metadata for this node.                   | Internal versus external module decisions.  |
| `purl`          | string  | Package URL for dependency mapping.              | Component evidence linking in SBOM.         |
| `standard`      | boolean | Standard library classification.                 | Filter stdlib-heavy fan-outs.               |
| `local`         | boolean | Local module classification.                     | Focus on first-party execution paths.       |
| `external`      | boolean | External dependency classification.              | Third-party reachability insights.          |
| `synthetic`     | boolean | Synthetic SSA function indicator.                | Exclude compiler-generated nodes in UX.     |
| `syntheticKind` | string  | Kind of synthetic function, from SSA.            | Distinguish thunks from generic wrappers.   |
| `visibility`    | string  | `local`, `dependency`, `stdlib`, or `synthetic`. | Scope filtering without re-deriving origin. |
| `signature`     | string  | Function signature text.                         | Method shape and call-compatibility review. |
| `receiver`      | string  | Receiver type for methods.                       | OO-like method dispatch analysis.           |
| `position.*`    | object  | Source location for function definition.         | Jump-to-code from graph nodes.              |

### `callGraph.edges[]` fields

| Field           | Type         | Purpose                                          | Typical use case                                  |
| --------------- | ------------ | ------------------------------------------------ | ------------------------------------------------- |
| `id`            | string       | Stable edge id.                                  | De-duplication and graph diffs.                   |
| `sourceId`      | string       | Caller node id.                                  | Upstream traversal.                               |
| `targetId`      | string       | Callee node id.                                  | Downstream traversal.                             |
| `sourceName`    | string       | Caller function text.                            | Fast context in logs/UI.                          |
| `targetName`    | string       | Callee function text.                            | Fast context in logs/UI.                          |
| `sourcePurl`    | string       | Caller package URL.                              | Component-level stack evidence.                   |
| `sinkPurl`      | string       | Callee package URL.                              | Component-level stack evidence.                   |
| `purls[]`       | string array | Combined purls seen on edge.                     | Dependency evidence enrichment.                   |
| `callType`      | string       | Dispatch kind, see below.                        | Confidence scoring and triage order.              |
| `static`        | boolean      | Static callsite marker.                          | Precision-oriented filtering.                     |
| `collapsed`     | boolean      | Edge stands in for a path through omitted nodes. | Distinguish a direct call from a summarised path. |
| `collapsedHops` | integer      | Hops folded into a collapsed edge.               | Judge how indirect a collapsed path is.           |
| `via[]`         | string array | Packages traversed by a collapsed edge.          | Show what a collapsed path went through.          |
| `position.*`    | object       | Source location of callsite.                     | File and line call stack rendering.               |
| `description`   | string       | Optional edge description.                       | Custom narratives in future exporters.            |
| `properties`    | object       | Optional edge metadata map.                      | Extended analytics without schema churn.          |

`callType` is one of `static`, `interface`, `func-value`, `bound method wrapper`,
`generic wrapper`, `defer`, `go`, `reflect`, `cgo`, or `synthetic-root`. The
`static` boolean remains true only for statically resolved calls, so existing
consumers keep their previous meaning.

### `callGraph.roots[]` fields

| Field        | Type   | Purpose                             | Typical use case                                                                                          |
| ------------ | ------ | ----------------------------------- | --------------------------------------------------------------------------------------------------------- |
| `id`         | string | Root node id.                       | Join to `callGraph.nodes[]`.                                                                              |
| `function`   | string | Root function text.                 | Human-readable entry point list.                                                                          |
| `rootReason` | string | Why the function was chosen a root. | Distinguish `main` from `exported`, and either from `escaped-func-value`, which is an over-approximation. |

### `callGraph.reachability` fields

| JSON path                                 | Type         | Purpose                                | Typical use case                            |
| ----------------------------------------- | ------------ | -------------------------------------- | ------------------------------------------- |
| `reachability.nodes[].nodeId`             | string       | Node the entry describes.              | Join to `callGraph.nodes[]`.                |
| `reachability.nodes[].reachableFromRoots` | boolean      | Whether any root reaches the node.     | Drop findings in unreachable code.          |
| `reachability.nodes[].minDepth`           | integer      | Shortest distance from a root.         | Rank findings by how directly they are hit. |
| `reachability.nodes[].rootIds[]`          | string array | Roots that reach the node.             | Explain reachability per entry point.       |
| `reachability.paths[].symbol`             | string       | Symbol the witness path targets.       | Requested via `--reachable-symbols`.        |
| `reachability.paths[].nodeIds[]`          | string array | Nodes along the shortest witness path. | Render a call stack for a reachable symbol. |
| `reachability.paths[].edgeIds[]`          | string array | Edges along the witness path.          | Attribute each hop to a call site.          |
| `reachability.paths[].depth`              | integer      | Length of the witness path.            | Sort witnesses shortest-first.              |

Reachability is computed on the complete graph, before any view filtering, so a
node omitted from `callGraph.nodes[]` never leaves a dangling reference behind:
entries and witness paths referring to omitted nodes are removed with it.

## Data-flow JSON reference

The `dataFlow` section exists only when `--dataflow` is not `none`.

### `dataFlow` section

| JSON path                | Type                     | Purpose                                                                                                                                                                                                                        | Typical use case                                                        |
| ------------------------ | ------------------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ | ----------------------------------------------------------------------- |
| `dataFlow.engine`        | string                   | Producing taint engine: `seam` (default) or `legacy`. Tells a consumer which engine produced a report, so the `known-fail` ratchet, the model set in force, and the precision/recall expectations can be attributed correctly. | Differential triage; consumer-side gating on engine-specific behaviour. |
| `dataFlow.mode`          | string                   | Effective data-flow mode.                                                                                                                                                                                                      | Confirm security versus all-mode operation.                             |
| `dataFlow.nodes[]`       | array of `DataFlowNode`  | Taint graph nodes.                                                                                                                                                                                                             | Interactive path inspection.                                            |
| `dataFlow.edges[]`       | array of `DataFlowEdge`  | Taint transitions between nodes.                                                                                                                                                                                               | Explain propagation hops.                                               |
| `dataFlow.slices[]`      | array of `DataFlowSlice` | Source-to-sink traces selected for output.                                                                                                                                                                                     | Triage and evidence export.                                             |
| `dataFlow.patterns`      | `DataFlowPatternSet`     | Active source/sink/sanitizer patterns.                                                                                                                                                                                         | Explain why a flow was or was not matched.                              |
| `dataFlow.summaries[]`   | `DataFlowMethodSummary`  | Interprocedural summary models.                                                                                                                                                                                                | Debug summary replay quality.                                           |
| `dataFlow.diagnostics[]` | array                    | Data-flow analysis diagnostics.                                                                                                                                                                                                | Understand truncation and skipped coverage.                             |
| `dataFlow.stats.*`       | object                   | Counts, performance, and quality metrics.                                                                                                                                                                                      | Capacity planning and confidence scoring.                               |

### `dataFlow.patterns` fields

| Field            | Type                       | Purpose                        | Typical use case                        |
| ---------------- | -------------------------- | ------------------------------ | --------------------------------------- |
| `sources[]`      | array of `DataFlowPattern` | Source match rules.            | Validate ingress coverage for APIs.     |
| `sinks[]`        | array of `DataFlowPattern` | Sink match rules.              | Validate dangerous boundary coverage.   |
| `passthroughs[]` | array of `DataFlowPattern` | Propagation helpers.           | Reduce false negatives in wrappers.     |
| `sanitizers[]`   | array of `DataFlowPattern` | Taint reduction or stop rules. | Suppress known-safe transformed flows.  |
| `packs[]`        | string array               | Enabled pattern packs.         | Confirm profile-level policy selection. |

### `DataFlowPattern` fields

| Field                   | Type            | Purpose                                                     | Typical use case                              |
| ----------------------- | --------------- | ----------------------------------------------------------- | --------------------------------------------- |
| `target`                | string          | Pattern target class: source, sink, passthrough, sanitizer. | Rule routing and UI labeling.                 |
| `kind`                  | string          | Match domain such as function, package, type, parameter.    | Fine-grained matching behavior.               |
| `match`                 | string          | Match operator: contains, exact, prefix, suffix, regex.     | Rule precision tuning.                        |
| `pattern`               | string          | Pattern value.                                              | Library and symbol matching.                  |
| `category`              | string          | Security/flow category.                                     | Severity and policy mapping.                  |
| `purl`                  | string          | Optional purl override for rule.                            | Explicit dependency attribution.              |
| `description`           | string          | Human rule description.                                     | Reviewer context and documentation.           |
| `taintKinds[]`          | string array    | Taint labels to propagate.                                  | Data classification and policy filtering.     |
| `removesTaintKinds[]`   | string array    | Taint kinds removed by sanitizer.                           | Safe-transform modeling.                      |
| `sanitizesCategories[]` | string array    | Sink categories suppressed after sanitization.              | Category-aware sink suppression.              |
| `relevantArguments[]`   | integer array   | Sink argument indexes to inspect.                           | Accurate sink targeting for APIs.             |
| `receiverRelevant`      | boolean         | Whether method receiver is sink-relevant.                   | Receiver-side taint checks.                   |
| `argumentLiterals[]`    | string array    | Header names a literal-constrained source accepts at its first argument. | Distinguish forwarded-header reads from generic ones. |
| `ruleId`, `ruleName`    | strings         | Rule metadata attached to slices.                           | Findings normalization and suppression logic. |
| `severity`, `riskScore` | string, integer | Priority metadata for matched sink rules.                   | Sort and threshold in triage queues.          |
| `confidence`            | string          | Confidence hint for pattern evidence.                       | Review prioritization.                        |

### `dataFlow.nodes[]` fields

| Field                    | Type         | Purpose                                                 | Typical use case                         |
| ------------------------ | ------------ | ------------------------------------------------------- | ---------------------------------------- |
| `id`                     | string       | Stable node id.                                         | Joining nodes, edges, and slices.        |
| `kind`                   | string       | Node role such as source, sink, call, store, sanitizer. | Visual graph styling and filtering.      |
| `name`, `symbol`, `type` | strings      | Symbolic detail for node.                               | Analyst-readable path details.           |
| `packagePath`            | string       | Node package path.                                      | Package ownership mapping.               |
| `module`                 | object       | Module metadata at node level.                          | Internal versus external filtering.      |
| `purl`                   | string       | Dependency mapping anchor.                              | SBOM evidence linking.                   |
| `functionId`, `function` | strings      | Function context.                                       | Grouping and call-path explanation.      |
| `position.*`             | object       | Source location of node event.                          | Code navigation from findings.           |
| `source`                 | boolean      | Marks source node.                                      | Ingress counts and source filtering.     |
| `sink`                   | boolean      | Marks sink node.                                        | Egress counts and sink filtering.        |
| `category`               | string       | Node category, often sink/source type.                  | Policy and severity mapping.             |
| `taintKinds[]`           | string array | Active taint labels at node.                            | Security and data-classification checks. |
| `fieldPath`              | string       | Aggregate field/index context.                          | Struct and collection taint debugging.   |
| `confidence`             | string       | Node confidence hint.                                   | Prioritization in review tooling.        |
| `properties`             | object       | Extra metadata map.                                     | Rule and sanitizer metadata transport.   |

### `dataFlow.edges[]` fields

| Field                  | Type    | Purpose                                           | Typical use case                         |
| ---------------------- | ------- | ------------------------------------------------- | ---------------------------------------- |
| `id`                   | string  | Stable edge id.                                   | Graph diff and dedupe.                   |
| `sourceId`, `targetId` | strings | Node ids connected by transition.                 | Path traversal.                          |
| `kind`                 | string  | Transition kind such as call-return, store, sink. | Explain propagation mechanism.           |
| `label`                | string  | Optional edge label.                              | Parameter or channel context display.    |
| `position.*`           | object  | Location associated with transition.              | Trace review and auditing.               |
| `properties`           | object  | Optional extensible metadata.                     | Advanced telemetry without schema churn. |

### `dataFlow.slices[]` fields

A slice is the key triage record. It points to source and sink nodes and preserves ordered path identifiers.

| Field                                  | Type                     | Purpose                                        | Typical use case                        |
| -------------------------------------- | ------------------------ | ---------------------------------------------- | --------------------------------------- |
| `id`                                   | string                   | Stable slice id.                               | Deduplication and suppression keys.     |
| `sourceId`, `sinkId`                   | strings                  | Endpoint node ids for the trace.               | Fast source-to-sink joins.              |
| `flowKey`                              | string                   | Stable grouping key for similar flows.         | Duplicate group collapsing.             |
| `duplicateOf`, `duplicateIndex`        | string, integer          | Duplicate flow linkage.                        | UI compaction and de-noising.           |
| `nodeIds[]`, `edgeIds[]`               | string arrays            | Ordered path node and edge ids.                | Multi-hop call stack rendering.         |
| `edgeKinds[]`                          | string array             | Aggregated transition kinds in path.           | Quick path-shape filtering.             |
| `sanitizerNodeIds[]`                   | string array             | Sanitizer nodes on path.                       | Sanitized-flow review and policy logic. |
| `pathLength`                           | integer                  | Number of edges in path.                       | Complexity and confidence heuristics.   |
| `sourceCategory`, `sinkCategory`       | strings                  | Classified endpoints.                          | Rule routing and severity policy.       |
| `sourceName`, `sinkName`               | strings                  | Symbol short names.                            | Human-readable triage context.          |
| `sourceSymbol`, `sinkSymbol`           | strings                  | Symbol identities.                             | API-level sink/source mapping.          |
| `sourceFunction`, `sinkFunction`       | strings                  | Function-level endpoint context.               | Ownership and remediation routing.      |
| `sourcePackagePath`, `sinkPackagePath` | strings                  | Package-level endpoint context.                | Team-level routing.                     |
| `sourcePurl`, `sinkPurl`, `purls[]`    | strings and string array | Dependency attribution for endpoints and path. | SBOM evidence and dependency policy.    |
| `sinkArgument`, `sinkArgumentIndex`    | string, integer          | Sink argument context.                         | Precision remediation at callsite.      |
| `taintKinds[]`                         | string array             | Taint labels observed in path.                 | Data-class and policy checks.           |
| `fieldPaths[]`                         | string array             | Aggregate field-level path context.            | Object-graph taint debugging.           |
| `crossesDependency`                    | boolean                  | Taint left the module under analysis.          | Dependency risk and blast radius.       |
| `dependencyHops`                       | integer                  | Dependency boundaries the flow crossed.        | Ranking flows by distance from the app. |
| `reachableFromRoots`                   | boolean (optional)       | Whether a function on the path is reachable from the entry roots in an RTA call graph, whatever `--callgraph` is. Function-level: a reached function does not prove a caller passes tainted data. Absent means not computed (see `dataFlow.sliceReachability`), never "unreachable". | Separating application-driven flows from module-internal ones kept by `--include-all-flows`. |
| `ruleId`, `ruleName`                   | strings                  | Rule metadata from sink classification.        | Stable issue keys in ticketing systems. |
| `severity`, `riskScore`                | string, integer          | Priority metadata.                             | Sorting and threshold gating.           |
| `sourceScope`, `sinkScope`             | strings                  | Runtime/test/example scope context.            | Ignore test-only findings in CI.        |
| `sourceCriticality`, `sinkCriticality` | strings                  | Criticality hints by category.                 | Prioritized review queues.              |
| `confidence`                           | string                   | Slice confidence.                              | Automated triage ranking.               |
| `description`                          | string                   | Human explanation of flow.                     | Analyst-friendly finding summary.       |
| `properties`                           | object                   | Extensible metadata map.                       | Pipeline-specific enrichment.           |

### `dataFlow.summaries[]` fields

| Field                    | Type    | Purpose                                  | Typical use case                           |
| ------------------------ | ------- | ---------------------------------------- | ------------------------------------------ |
| `functionId`, `function` | strings | Function identity and label for summary. | Traceability for interprocedural behavior. |
| `packagePath`            | string  | Package context for summary.             | Grouping by ownership.                     |
| `paramToReturn[]`        | array   | Parameter-to-return taint propagation.   | Wrapper and adapter behavior modeling.     |
| `paramToSink[]`          | array   | Parameter-to-sink category propagation.  | Hidden sink exposure through wrappers.     |
| `receiverToReturn`       | boolean | Receiver-to-return passthrough flag.     | Fluent API taint modeling.                 |
| `passthrough`            | boolean | Generic passthrough marker.              | Fast-path propagation logic.               |
| `confidence`             | string  | Summary confidence hint.                 | Summary quality tracking.                  |
| `properties`             | object  | Extra summary metadata.                  | Debug and tuning metadata.                 |

### `dataFlow.stats` fields

| Field                                        | Type           | Purpose                                      | Typical use case                    |
| -------------------------------------------- | -------------- | -------------------------------------------- | ----------------------------------- |
| `sourceCount`, `sinkCount`, `sliceCount`     | integers       | Core flow counts.                            | Coverage and trend KPIs.            |
| `nodeCount`, `edgeCount`                     | integers       | Graph size.                                  | Capacity and complexity monitoring. |
| `summaryCount`                               | integer        | Number of inferred summaries.                | Interprocedural model footprint.    |
| `candidateFunctionCount`, `functionCount`    | integers       | Candidate and analyzed function counts.      | Understand analysis narrowing.      |
| `skippedFunctionCount`                       | integer        | Functions skipped by safeguards.             | Large-repo tradeoff visibility.     |
| `instructionCount`                           | integer        | Approximate SSA instruction workload.        | Capacity planning.                  |
| `workerCount`                                | integer        | Worker parallelism used.                     | Performance tuning.                 |
| `elapsedMillis`                              | integer        | End-to-end data-flow runtime.                | SLA and runtime budgeting.          |
| `truncated`                                  | boolean        | Slice truncation flag.                       | Warn when output is incomplete.     |
| `truncationReasons[]`                        | string array   | Human-readable truncation reasons.           | Automatic retry with higher limits. |
| `uniqueFlowCount`                            | integer        | Unique flow groups by `flowKey`.             | Noise ratio measurements.           |
| `duplicateSliceCount`, `duplicateGroupCount` | integers       | Duplicate metrics.                           | UI collapse and dedupe tuning.      |
| `maxPathLength`, `averagePathLength`         | integer, float | Path complexity metrics.                     | Risk heuristics and trend analysis. |
| `sanitizedSliceCount`                        | integer        | Number of slices with sanitizer involvement. | Sanitizer effectiveness reporting.  |

### `dataFlow.sliceReachability` fields

Present whenever data flow ran. The counts are always serialized, so zero rooted slices reads differently from "not computed".

| Field                                    | Type         | Purpose                                                                                                                          | Typical use case                                  |
| ---------------------------------------- | ------------ | -------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------- |
| `status` | string | `computed` (every slice has a verdict), `skipped` (none has), or `partial` (at least one module of a multi-module run has no verdict, so `reachablePackages` is incomplete). | Decide whether `reachableFromRoots` can be used. |
| `reason` | string | Why the verdict was withheld: `callgraph-unavailable`, or `no-entry-roots` when there is no main function and the exported API gives no basis either: a package has errors, a file that imports `C` was not loaded, the module has functions but exports nothing that runs (code used only by tests, or only `internal` packages), or `--roots` selected initializers only. | Explaining missing verdicts. |
| `algorithm`                              | string       | Graph the verdicts came from: `rta`, or `cha` when RTA panicked. Multi-module runs list distinct values comma-separated.          | Only act on `false` from a dispatch-aware graph.  |
| `rootKinds[]` | string array | Distinct reasons the roots were selected (`main`, `init`, `exported`, `handler`, `synthetic-registration`). Without `--roots`, `exported` means that a module without a main function was judged from its exported API: its exported functions and methods, and the methods and function values it hands to its caller, outside `internal` packages. These roots are not added to `callGraph.roots`. In a multi-module run, library packages that an application in the tree loads are judged by that application instead, unless it lies below the library's directory. | Judging what "reachable" was measured against. |
| `reachablePackages[]`                   | string array | Non-standard packages with a reached function other than an initializer, on the same graph. A blank-imported package appears only if the program dispatches into it (e.g. a registered `database/sql` driver). | Gating call-graph usage evidence without depending on `--callgraph`. |
| `reachableStandardPackages[]` | string array, optional | Packages of the standard library by the same rule. Only with `--include-stdlib`. Older releases do not write it, so its absence does not say that no standard package is reached. In a multi-module run it is the union over the modules that have a verdict. | A package in the list can run, also through an interface or a function value. This tells it from a package that is only compiled in. |
| `rootCount` | integer | Roots the verdict started from. | Sanity check. |
| `rootedSliceCount`, `unrootedSliceCount` | integers     | Slices whose `reachableFromRoots` is true / false.                                                                               | Application-driven share of flows.                |

## Forwarded-header vocabulary

`proxy-derived` is a source category for request values a client can choose
through the `Forwarded` and `X-Forwarded-*` headers. It appears on
`dataFlow.slices[].sourceCategory` (and on the source node's `category`) with
one of four taint kinds next to `user-input`:

| Taint kind         | Meaning                                                                     |
| ------------------ | --------------------------------------------------------------------------- |
| `client-ip`        | The address the application treats as the client's.                        |
| `host`             | The host the application sees.                                              |
| `scheme`           | The protocol the application sees.                                          |
| `forwarded-header` | A direct read of a forwarded header by literal name.                       |

The accessors tagged are `(*http.Request).RemoteAddr` and `(*http.Request).Host`
(rewritten by middleware such as chi `middleware.RealIP` and gorilla
`handlers.ProxyHeaders`), gin `(*Context).ClientIP`, echo `Context.RealIP` and
`Context.Scheme`, fiber `(*Ctx).IP`, `IPs`, `Hostname` and `Protocol` (fiber
trusts every peer's X-Forwarded-Host and -Proto unless
`EnableTrustedProxyCheck` is set), and a
`(*net/http.Header).Get` (or gin `(*Context).GetHeader`) call whose argument
literal is one of `forwarded`, `x-forwarded-for`, `x-forwarded-host`,
`x-forwarded-proto`, `x-forwarded-port`, `x-real-ip` or `client-ip`. The
lower-cased header name rides on the source node's `properties.header`.
`(*http.Request).TLS` and gin `(*Context).RemoteIP` are the socket view, which
no middleware rewrites, and are deliberately not tagged.

`trusted-proxy-config` is a security-signal category for the code that turns
forwarded-header handling on. Its properties carry `framework` and, where a
literal names it, `headers` (`forwarded`, `x-forwarded` or `all`). The rules
key on the framework's own resolved symbol: chi `middleware.RealIP`, gorilla
`handlers.ProxyHeaders`, gin `SetTrustedProxies`, the `ForwardedByClientIP` and
`RemoteIPHeaders` engine fields (set in a literal or by assignment), echo's
`ExtractIPFromXFFHeader` and `ExtractIPFromRealIPHeader` extractors, and fiber's
`ProxyHeader` config field. An explicitly empty value (`SetTrustedProxies(nil)`,
`ForwardedByClientIP = false`, an empty `ProxyHeader`) turns the signal off.
fiber's `EnableTrustedProxyCheck` is not a signal: it narrows which peers fiber
trusts rather than turning header handling on.

Neither category means a deployment is vulnerable. Static analysis can see
where the application reads proxy-derived values and where it turns on
forwarded-header handling; it cannot see whether the proxy in front strips or
overwrites the headers a client sends. Both are spoofable only behind a proxy
that passes them through.

## Crypto JSON reference

The `crypto` section is populated from core analysis and does not require `--dataflow`. Data-flow can still add crypto-relevant slices and metadata in `dataFlow`.

### `crypto` section

| JSON path             | Type                       | Purpose                                           | Typical use case                                |
| --------------------- | -------------------------- | ------------------------------------------------- | ----------------------------------------------- |
| `crypto.libraries[]`  | array of `CryptoLibrary`   | Crypto package/library imports and usage context. | Dependency-level crypto inventory.              |
| `crypto.assets[]`     | array of `CryptoAsset`     | Detected algorithms and certificates.             | Crypto primitive and asset classification.      |
| `crypto.operations[]` | array of `CryptoOperation` | Concrete crypto operation usage records.          | Encryption/signing/decryption pathway auditing. |
| `crypto.materials[]`  | array of `CryptoMaterial`  | Key and secret material indicators.               | Sensitive material handling governance.         |
| `crypto.protocols[]`  | array of `CryptoProtocol`  | Protocol usage like TLS.                          | Transport security posture analysis.            |
| `crypto.findings[]`   | array of `CryptoFinding`   | Rule-based crypto findings.                       | Policy violation reporting and gating.          |
| `crypto.properties`   | object                     | Optional extensible metadata.                     | Custom pipeline enrichment.                     |

### `CryptoLibrary` fields

| Field         | Type    | Purpose                       | Typical use case                              |
| ------------- | ------- | ----------------------------- | --------------------------------------------- |
| `id`          | string  | Stable record id.             | Deduplication and cross-run comparison.       |
| `path`        | string  | Import path.                  | Library policy checks and allowlists.         |
| `family`      | string  | Crypto family classification. | Portfolio-level cryptography mapping.         |
| `standard`    | boolean | Standard library indicator.   | Third-party crypto dependency identification. |
| `usageScope`  | string  | Runtime/test scope.           | Runtime-only security review.                 |
| `packagePath` | string  | Package where usage appears.  | Ownership mapping.                            |
| `range.*`     | object  | Source range of evidence.     | Jump-to-code review.                          |
| `properties`  | object  | Optional metadata.            | Extended analytics.                           |

### `CryptoAsset` fields

| Field                                 | Type    | Purpose                                       | Typical use case                             |
| ------------------------------------- | ------- | --------------------------------------------- | -------------------------------------------- |
| `id`                                  | string  | Stable asset id.                              | Joins with operations and findings.          |
| `name`                                | string  | Asset name, often algorithm name.             | Human-readable inventory.                    |
| `assetType`                           | string  | Asset class such as algorithm or certificate. | Category-based policy controls.              |
| `primitive`                           | string  | Primitive family when known.                  | Primitive governance and migration planning. |
| `strength`                            | string  | Strength indicator when inferable.            | Weak crypto tracking.                        |
| `standard`                            | string  | Referenced standard metadata.                 | Compliance reporting.                        |
| `oid`                                 | string  | Algorithm or certificate OID when available.  | Accurate cryptographic normalization.        |
| `packagePath`, `symbol`, `usageScope` | strings | Context metadata for source origin.           | Ownership and triage routing.                |
| `function`                            | string  | The function whose code holds the use, in the call graph's node-name form (see "Joining crypto uses to the call graph"); absent only inside a literal of a package-level initializer whose number cannot be derived. | Function-grain joins with the call graph. |
| `range.*`                             | object  | Source range.                                 | Code navigation from findings.               |
| `properties`                          | object  | Optional metadata map.                        | Context enrichment.                          |

### `CryptoOperation` fields

| Field                                 | Type    | Purpose                                         | Typical use case                      |
| ------------------------------------- | ------- | ----------------------------------------------- | ------------------------------------- |
| `id`                                  | string  | Stable operation id.                            | Change detection and diffing.         |
| `operationType`                       | string  | Operation class such as encrypt, decrypt, sign. | Operation-specific policy checks.     |
| `algorithm`                           | string  | Algorithm name if inferred.                     | Algorithm usage metrics.              |
| `assetId`                             | string  | Linked `CryptoAsset` id.                        | Graphing operation-to-asset relation. |
| `packagePath`, `symbol`, `usageScope` | strings | Code context metadata.                          | Team-level remediation routing.       |
| `function`                            | string  | The function whose code holds the use, in the call graph's node-name form (see "Joining crypto uses to the call graph"); absent only inside a literal of a package-level initializer whose number cannot be derived. | Function-grain joins with the call graph. |
| `range.*`                             | object  | Source range.                                   | Source inspection from reports.       |
| `properties`                          | object  | Optional metadata.                              | Pipeline-specific augmentation.       |

### `CryptoMaterial` fields

| Field                                 | Type    | Purpose                                   | Typical use case                  |
| ------------------------------------- | ------- | ----------------------------------------- | --------------------------------- |
| `id`                                  | string  | Stable material id.                       | Deduplication and trend analysis. |
| `type`                                | string  | Material type such as key, secret, nonce. | Sensitive data policy mapping.    |
| `name`                                | string  | Material identifier when available.       | Human triage context.             |
| `packagePath`, `symbol`, `usageScope` | strings | Source context.                           | Ownership and prioritization.     |
| `range.*`                             | object  | Source range.                             | Review navigation.                |
| `properties`                          | object  | Optional metadata.                        | Additional context transport.     |

### How an algorithm was chosen

`assets`, `operations`, `materials`, `findings` and the per-site `crypto/tls.Config` records of `protocols` can carry two fields about one use of an algorithm. Both are absent when the choice cannot be shown.

| Field                   | Meaning |
| ----------------------- | ------- |
| `algorithmArgumentKind` | `literal`, `constant`, `configuration`, `parameter` or `conditional`. |
| `algorithmArgumentKey`  | With `configuration` only: the name of the environment variable, viper property or command-line flag. The value read is never reported. |

A function that names its algorithm (`sha256.New`, `md5.Sum`, `ecdh.P256`, `mlkem.GenerateKey768`) is `literal`. Where the API fixes the algorithm and an argument selects the rest, the fields describe that argument:

| Call | Argument described |
| ---- | ------------------ |
| `rsa.GenerateKey`, `rsa.GenerateMultiPrimeKey` | the modulus length |
| `ecdsa.GenerateKey`, `ParseRawPrivateKey` and `ParseUncompressedPublicKey`, `hpke.DHKEM` | the curve |
| `GenerateKey`, `NewPrivateKey`, `NewPublicKey` of an `ecdh.Curve` | the receiver |
| `mldsa.GenerateKey`, `NewPrivateKey`, `NewPublicKey` | the parameter set |
| `hmac.New` | the hash |
| the functions and methods of `rsa` and `ecdsa` that sign, verify, encrypt or decrypt, `(*ecdh.PrivateKey).ECDH`, `mldsa.Sign`, `SignDeterministic` and `Verify`, the signer of `x509.CreateCertificate`, `CreateCertificateRequest`, `CreateRevocationList` and `Certificate.CreateCRL` | the key: a key parameter, or the size, curve or parameter set argument of the call that generated it |

PBKDF2, HKDF and HPKE records name no hash or suite, so their use is `literal`; each HPKE suite constructor has a record of its own.

- `literal`: written at the call, including the constants of `crypto` and `crypto/tls` and `crypto.SHA256.New`.
- `constant`: another named constant, or a variable that holds one constant value wherever the call can read it.
- `configuration`: read by `os.Getenv`, `os.LookupEnv`, `syscall.Getenv`, a viper getter or a `flag` pointer, directly or through `strconv` and `strings` parsing. Constant defaults beside the lookup keep it `configuration`. The key is absent when the name is not a constant, when two names can supply the value, or for a `*viper.Viper` that may be a sub tree.
- `parameter`: an unmodified parameter of the enclosing function, whatever its callers pass.
- `conditional`: several constants, all known, joined by branches or looked up in a map that is only written where it is made.

A value is followed through local variables, closures, fields of local structs and package variables that only their initializer writes. It is not followed into another function: a call result, a field of a parameter or receiver, arithmetic and a value that may be zero leave both fields absent. An asset is one record per algorithm per function and its `range` is the first use, which is the use its fields describe; each use has its own operation. A `crypto/tls.Config` record describes its `CurvePreferences` and `CipherSuites` lists when both are chosen the same way; a list held in a variable, and a site that sets only versions, carry nothing. The generic TLS and certificate records carry nothing.

### Sizes, curves and keys

Where the source proves them, a crypto record names the size, curve or parameter set of its algorithm. A value is proven through constants, named constants, local variables, struct fields, function results and the parameters of functions whose every caller is visible. Every value that can reach a call is reported, one record each; when one path to the call is unknown (a value from the environment, an exported function's parameter, a field written from outside), the record stays generic (`rsa`, `ecdsa`, `ECDH`, `ML-DSA`) and carries none of these keys.

| Property key    | Records                      | Meaning |
| --------------- | ---------------------------- | ------- |
| `keySize`       | assets, operations, materials | RSA modulus length in bits. The asset is named `RSA-<bits>` and carries the OID of `rsaEncryption`. |
| `curve`, `curveOid` | assets, operations, materials | `P-224`, `P-256`, `P-384`, `P-521` or `X25519` and its registered OID. The asset is named `ECDSA-P256`, `ECDH-P384` and so on; X25519 keeps the name `curveX25519`. An ECDSA asset carries the OID of its curve; an ECDH asset carries `id-ecDH` (1.3.132.1.12) and names its curve in `curveOid`, so a consumer does not take it for ECDSA. |
| `parameterSet`  | assets, operations, materials | ML-DSA parameter set, such as `ML-DSA-65`. |
| `algorithm`, `assetId` | materials              | The algorithm name and asset id the key belongs to. |
| `signerKeyType` | the signing algorithm of an issuing call | `rsa`, `ecdsa`, `ed25519` or `mldsa`. |
| `isCA`          | `crypto/x509.CreateCertificate` records | `true` or `false`, only when the template proves it. |
| `signatureAlgorithm` | operations and materials of `crypto/x509` `Certificate.CheckSignature`, `CreateCertificate`, `CreateCertificateRequest` and `CreateRevocationList`, and the signing algorithm of the two certificate calls | The Go names of the `x509.SignatureAlgorithm` constants the argument or the template states, such as `SHA1WithRSA`, sorted and comma separated. Absent when a value is unknown or left to the package. |
| `cipher`        | operations and materials of `crypto/x509.EncryptPEMBlock` | The Go names of the `x509.PEMCipher` constants, such as `PEMCipherDES`, in the same form. |

`x509.CreateCertificate` and `x509.CreateCertificateRequest` are uses of an X.509 certificate and its public key. When the signing key's type is known, the signing algorithm also gets an asset and an operation of type `issue-certificate` or `request-certificate`. No key material is recorded, and of the template only `isCA` and `signatureAlgorithm`.

A `certificate` asset is made only by calls that work on a certificate, and its `symbol` is the first such call in the function. Types, fields, constants, variables and errors of `crypto/x509` and `crypto/x509/pkix` give no record, and neither do functions that only compare, print or convert names and identifiers, nor `NewCertPool`, which returns an empty pool. The import stays in `libraries`.

| Functions and methods of `crypto/x509` | Asset | Operation | Material |
| -------------------------------------- | ----- | --------- | -------- |
| `ParseCertificate`, `ParseCertificates`, `CertPool.AppendCertsFromPEM` | `certificate` | `parse` | `public-key` |
| `CreateCertificate`, `CreateCertificateRequest` | `certificate` | see above | `public-key` |
| `Certificate.Verify`, `CheckSignature`, `CheckSignatureFrom` | `certificate` | `verify` | `public-key` |
| `Certificate.VerifyHostname` | `certificate` | `verify` | none |
| `CertPool.AddCert`, `AddCertWithConstraint`, `SystemCertPool`, `SetFallbackRoots` | `certificate` | `use` | `public-key` |
| `ParseCertificateRequest`, `CertificateRequest.CheckSignature` | `certificate` | `parse`, `verify` | `public-key` |
| `ParseRevocationList`, `ParseCRL`, `ParseDERCRL` | none | `parse` | none |
| `RevocationList.CheckSignatureFrom`, `Certificate.CheckCRLSignature` | `certificate`, of the issuer | `use`, and `verify` of the list | `public-key` |
| `CreateRevocationList`, `Certificate.CreateCRL` | `certificate`, of the issuer | `use`, and `sign` of the list | `public-key`, `private-key` |
| `ParsePKCS1PrivateKey`, `ParsePKCS8PrivateKey`, `ParseECPrivateKey` | none | `parse` | `private-key` |
| `ParsePKCS1PublicKey`, `ParsePKIXPublicKey` | none | `parse` | `public-key` |
| `MarshalPKCS1PrivateKey`, `MarshalPKCS8PrivateKey`, `MarshalECPrivateKey` | none | `use` | `private-key` |
| `MarshalPKCS1PublicKey`, `MarshalPKIXPublicKey` | none | `use` | `public-key` |
| `EncryptPEMBlock`, `DecryptPEMBlock` | none | `encrypt`, `decrypt` | `password` |

A call makes a `certificate` asset when it takes, returns or checks with a certificate, or with a request for one: the request states the subject and the public key of the certificate it asks for, and `CreateCertificateRequest` was always reported this way. A revocation list alone is no certificate, so parsing one makes no asset. The key that signs a list names the algorithm of the `sign` operation when its type is known, as it does for a certificate, and the operation then belongs to the asset of that algorithm.

The `algorithm` of an operation without an asset names the object: `X.509 revocation list`, `PKCS#8 private key`, `encrypted PEM block` and so on.

### Uses of TLS

A use of TLS is an operation with the algorithm `TLS`, and one protocol record without properties stands for all of them. Types in signatures, constants, errors, fields that are only read, and functions that name or list something (`VersionName`, `CipherSuites`, `String`) give no record. Neither do the methods of a connection that read its state or addresses, set deadlines or close it.

| Code | Operation | Properties |
| ---- | --------- | ---------- |
| `tls.Dial`, `DialWithDialer`, `Dialer.Dial`, `Dialer.DialContext`, `Client`, `QUICClient` | `use` | `role` is `client` |
| `tls.Listen`, `NewListener`, `Server`, `QUICServer`, and `ListenAndServeTLS` and `ServeTLS` of `net/http` | `use` | `role` is `server` |
| `Conn.Handshake`, `HandshakeContext`, `Read`, `Write`; `QUICConn.Start`, `HandleData`, `NextEvent`, `SetTransportParameters`, `SendSessionTicket`, `StoreSession`; `SessionState.Bytes`, `NewResumptionState`, `ClientSessionState.ResumptionState` | `use` | |
| `Conn.VerifyHostname` | `verify` | |
| `ParseSessionState`; `Config.EncryptTicket`; `Config.DecryptTicket` | `parse`; `encrypt`; `decrypt` | |
| `ConnectionState.ExportKeyingMaterial` | `key-derivation`, with a `key` | |
| `LoadX509KeyPair`, `X509KeyPair` | `load-certificate-key-pair` with a `private-key`, and `parse` of a `certificate` with its `public-key` | |
| `Config.SetSessionTicketKeys` | `configure`, with a `key` | |
| `Config.Clone`, `Config.BuildNameToCertificate`, `NewLRUClientSessionCache` | `configure` | |
| a literal, `new` or a declared variable of `tls.Config`, `tls.Dialer` or `tls.QUICConfig`, also with no field set | `configure` | `settings`, `clientAuth` |
| a literal of `tls.Certificate` or `tls.EncryptedClientHelloKey` that sets a field | `configure` | `settings` |
| an assignment to a field of one of these types | `configure` | `settings`, `clientAuth` |
| a `*tls.Config` given to a field or function of a library, such as `http.Server{TLSConfig: cfg}` or `credentials.NewTLS(cfg)` | `configure`; `symbol` names the field or function | |

`settings` lists the fields that are set, sorted and comma separated. `clientAuth` is the Go name of the `tls.ClientAuthType` constant. Versions, groups and cipher suites have their values in the `crypto/tls.Config` record of the same place, described under `CryptoProtocol`. A field that a literal sets to `nil`, or that is overwritten before anything reads it, is left out.

A key returned by `GenerateKey` is a `private-key` and the result of `(*ecdh.PrivateKey).ECDH` is a `shared-secret`. A curve constructor such as `ecdh.X25519()` names an algorithm, with the operation `parameter-set`, and holds no key. Reading bytes from `crypto/rand.Reader` through `io.ReadFull`, `io.ReadAtLeast`, `io.CopyN` or its `Read` method is a `random` operation like `rand.Read`; the reader given to a function that generates a key or signs is part of that use.

### `CryptoProtocol` fields

| Field                                 | Type    | Purpose                          | Typical use case               |
| ------------------------------------- | ------- | -------------------------------- | ------------------------------ |
| `id`                                  | string  | Stable protocol id.              | Diffs and historical tracking. |
| `name`                                | string  | Protocol name.                   | Inventory and policy checks.   |
| `type`                                | string  | Protocol category.               | Grouped compliance reporting.  |
| `version`                             | string  | Protocol version when inferable. | Legacy protocol detection.     |
| `packagePath`, `symbol`, `usageScope` | strings | Source context.                  | Ownership-aware remediation.   |
| `range.*`                             | object  | Source range.                    | Jump-to-source workflow.       |
| `properties`                          | object  | Optional metadata.               | Extended reporting.            |

A `crypto/tls.Config` literal, or a field assignment to one, also produces one TLS record per configuration site, whose `range` names the literal or the assignment (file and line) and whose `symbol` is `crypto/tls.Config`. Because the id includes the position, two sites are two records; the generic TLS record stays as it is. The properties carry what the site sets:

| Property key              | Meaning                                                                                                                                                                    |
| ------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `minVersion`              | Resolved minimum protocol version: `ssl3.0`, `1.0`, `1.1`, `1.2` or `1.3`. The key is absent when the field is unset; 0 is the package default and counts as unset.        |
| `minVersionSource`        | `constant` when a named constant resolved, `literal` when a plain numeric literal was given, `unknown` when the value is a runtime expression.                              |
| `maxVersion`              | Resolved maximum protocol version, same values as `minVersion`. Absent when unset.                                                                                         |
| `maxVersionSource`        | As `minVersionSource`.                                                                                                                                                     |
| `curvePreferences`        | The key-exchange groups the site configures, in order, comma separated. Names follow the spelling of cdxgen's own default-groups property (`secp256r1`, `secp384r1`, `secp521r1`, `x25519`, `X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`, and the IANA names `MLKEM512`, `MLKEM768`, `MLKEM1024`); a constant outside that list is reported as its decimal value and an expression that does not resolve as `unknown`. Absent when the field is unset or the list is empty. |
| `curvePreferencesSource`  | `constant`, `literal`, `mixed` (a list with both) or `unknown`.                                                                                                            |
| `cipherSuites`            | The configured cipher suites, in order, comma separated, named by their Go constants (the IANA names); a plain literal is reported as its decimal value, an unresolvable expression as `unknown`. Absent when unset. |
| `cipherSuitesSource`      | As `curvePreferencesSource`.                                                                                                                                               |

Values are read by their constant value through the type checker, so import aliases resolve and a same-named field on another type is never read. An unknown expression is reported as `unknown`, never guessed from a name.

### `CryptoFinding` fields

| Field                                  | Type    | Purpose                                | Typical use case                       |
| -------------------------------------- | ------- | -------------------------------------- | -------------------------------------- |
| `id`                                   | string  | Stable finding id.                     | Deduplication and suppression control. |
| `ruleId`                               | string  | Rule identifier.                       | Policy rule mapping.                   |
| `severity`                             | string  | Finding severity.                      | Prioritized triage queues.             |
| `confidence`                           | string  | Evidence confidence.                   | Auto-triage quality scoring.           |
| `summary`, `recommendation`            | strings | Human explanation and action guidance. | Developer-facing remediation output.   |
| `packagePath`, `usageScope`            | strings | Context metadata.                      | Runtime-only gating and ownership.     |
| `assetId`, `operationId`, `materialId` | strings | Links to crypto evidence records.      | Graph-based triage workflows.          |
| `range.*`                              | object  | Source range.                          | Editor jump links.                     |
| `properties`                           | object  | Optional metadata.                     | Extended pipeline integrations.        |

Crypto finding rule identifiers: `GOLEM-CRYPTO-WEAK-MD5`, `GOLEM-CRYPTO-WEAK-SHA1`, `GOLEM-CRYPTO-WEAK-DES`, `GOLEM-CRYPTO-WEAK-RC4`, `GOLEM-CRYPTO-LITERAL-MATERIAL`, `GOLEM-CRYPTO-TLS-INSECURE-SKIP-VERIFY`, and the trust-customisation set `GOLEM-CRYPTO-TLS-CUSTOM-ROOTS` (low), `GOLEM-CRYPTO-TLS-CUSTOM-VERIFY` (medium), `GOLEM-CRYPTO-TLS-VERIFY-REPLACED` (high), `GOLEM-CRYPTO-X509-EMBEDDED-POOL` (low), and `GOLEM-CRYPTO-TLS-LEGACY-VERSION` (high). The trust-customisation findings resolve `crypto/tls.Config` and `crypto/x509.VerifyOptions` composite literals, field assignments to them, and `(*crypto/x509.CertPool).AppendCertsFromPEM` calls through type information; `properties` carries `field`, `type`, or `variable` details, and `package` when the embedded variable is in another package. `GOLEM-CRYPTO-TLS-LEGACY-VERSION` fires once per field of a `crypto/tls.Config` site whose `MinVersion` or `MaxVersion` resolves below TLS 1.2 (SSL 3.0, TLS 1.0 or TLS 1.1, which RFC 8996 deprecates), and its `properties` carry `field` (`MinVersion` or `MaxVersion`), `type` (`crypto/tls.Config`) and `version`. A value that does not resolve raises nothing.

The crypto section's `properties` also carry the post-quantum TLS GODEBUG settings, which no configuration site owns and which apply to the whole program. `godebug:tlsmlkem` holds the value of `tlsmlkem` (Go 1.24 turns the hybrid `X25519MLKEM768` group on by default, and `tlsmlkem=0` turns it off), and `godebug:tlssecpmlkem` the value of `tlssecpmlkem` (Go 1.26 adds `SecP256r1MLKEM768` and `SecP384r1MLKEM1024` to the defaults, and `tlssecpmlkem=0` turns them off). They are read where Go reads them: the main module's go.mod `godebug` lines (single-line and block form, trailing comments ignored) and the `//go:debug` directives before the package clause of its main-package files. A dependency's go.mod `godebug` lines have no effect on the program and are not read. Each `godebug:<name>:sources` key lists the places that state the setting as `path:line`, semicolon separated and sorted, and distinct values are joined with a comma in sorted order. A program that sets neither adds no key, and a report with no crypto evidence stays without a crypto section.

### Function literals

The call graph, the static one in particular, holds no node for most function literals, so a function called only from a literal has no path to it. `callGraph.literalNodes[]` (`CallGraphNode`) and `callGraph.literalEdges[]` (`CallGraphEdge`) add the literals of the analysed modules and the static calls they make or receive, including a literal run at once, deferred or started with `go`. They are kept apart from `nodes` and `edges`, whose counts, reachability and data flow are unchanged. A literal that is only passed on as a value has no incoming edge; for HTTP handlers, `apiEndpoints[].handlerFunctions` names it.

### Joining crypto uses to the call graph

Assets and operations carry `function`, the function whose code holds the use, named the way the call graph names its nodes (the go/ssa function name), so a consumer joins a crypto use to reachability by string equality:

| Code holding the use | `function` |
| --- | --- |
| A function | `pkg/path.Name`; a generic function by its origin, `pkg/path.Name` |
| A method | `(pkg/path.Type).Method`, or `(*pkg/path.Type).Method` for a pointer receiver |
| A declared `init` function | `pkg/path.init#N`, numbered across the package's files in file order |
| A package-level variable initializer | `pkg/path.init`, the package initializer |
| A function literal | the holder's name with `$N`, counting the holder's literals in source order (`pkg/path.Name$1`, nested `pkg/path.Name$2$1`); a literal in a package-level initializer is `pkg/path.init$N`, numbered in the package's initialization order |
| The body of a range-over-func loop | numbered like a literal, because Go compiles the body into one |

The CHA and RTA call graphs carry a node for every reachable function, literals included. The static graph, which cdxgen asks for, carries only functions with a static call edge, so a literal that is called through a value (a callback, a handler, a range-over-func body) has no node there; dropping the trailing `$N` segments gives the declared function that holds it, which the static graph does carry. The RTA graph names generic functions by their instantiations (`pkg/path.Name[[]byte]`) rather than by their origin.

Because one algorithm can be used by several functions, an algorithm asset is one record per enclosing function: the record's `id` includes the function, and each record names the one function that uses it. A consumer that wants one component per algorithm merges the records (cdxgen does, by component reference); the operations stay one record per call site and carry the asset id of their function's record.

## API endpoint reference

Every HTTP or RPC route registration observed in the source lands in
`apiEndpoints[]`. Endpoints are grouped into a `services[]` roll-up per
framework so a consumer can render an inventory by owning service.

### `APIEndpoint` fields

| JSON path               | Type              | Purpose                                                                                                                                                        | Typical use case                                          |
| ----------------------- | ----------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------- | --------------------------------------------------------- |
| `id`                    | string            | Stable identifier composed from package, kind, method, path, handler, and source position.                                                                     | Join key across incremental scans.                        |
| `kind`                  | string            | `http-route`, `http-listener`, or `rpc-service`.                                                                                                               | Filter service-side records from listeners.               |
| `framework`             | string            | Detected framework: `gin`, `chi`, `echo`, `net/http`, `grpc`, `grpc-gateway`, `connectrpc`, `fiber`, `iris`, `beego`, `buffalo`, etc.                          | Group endpoints by owning framework.                      |
| `method`                | string            | Uppercase HTTP verb; `ANY`/`RPC`/`MIDDLEWARE` for non-verb registrations.                                                                                      | Route filtering per verb.                                 |
| `path`                  | string            | Fully-composed route path with any group / router-nest prefixes already merged in, including group-root registrations (`users.GET("", h)` → the group prefix). Framework-native placeholders (`:id`, `{id}`) are preserved. | OpenAPI path generation. |
| `host`, `scheme`, `url` | strings           | Address parts when the registration named an absolute URL.                                                                                                     | External-service inventory.                               |
| `handler`               | string            | Handler function's short name as written at the registration site.                                                                                             | Cross-reference against `declarations[]`.                 |
| `packagePath`           | string            | Go package that registered the route.                                                                                                                          | Ownership and blast radius.                               |
| `usageScope`            | string            | `runtime`, `test`, `benchmark`, or `example`, derived from the enclosing file.                                                                                 | Suppress non-runtime routes when gating deployments.      |
| `range.*`               | object            | Source range for the registration call.                                                                                                                        | Editor jump links.                                        |
| `parameters[]`          | array, optional   | Path and query parameters the handler reads through a recognized framework helper — `c.Param("id")`, `c.Query("name")`, `chi.URLParam(r, "name")`, `r.PathValue("id")`, `r.URL.Query().Get("q")`. Best-effort; absent when no helper is recognized. | OpenAPI parameter generation. |
| `handlerFunctions[]`    | array, optional   | The functions the registered handler values run, in the call graph's node-name form: function literals (`pkg.main$1`), what a factory or a middleware returns, method values, `ServeHTTP` methods and every handler of a variadic list. Absent when no function is proven. Walk the graph's edges together with `callGraph.literalEdges` from them. | Joining a route to the code it runs. |
| `requestBodyType`       | string, optional  | Named type of the value bound by `c.ShouldBindJSON(&x)`, `c.Bind(&x)`, `render.DecodeJSON(r.Body, &x)`, `json.NewDecoder(r.Body).Decode(&x)`, etc. Framework ad-hoc map aliases (`gin.H`, `echo.Map`) and plain maps collapse to `object`. | OpenAPI request-body schema. |
| `responseType`          | string, optional  | Named type of the value passed to the primary response emitter (`c.JSON(status, expr)`, `render.JSON(w, r, expr)`, `json.NewEncoder(w).Encode(expr)`). Slice multiplicity is preserved (`[]User`). | OpenAPI response-body schema. |
| `properties`            | object, optional  | Extension map for detector hints such as `{"listener": "true", "tls": "true"}` on `ListenAndServeTLS`. The enrichment extractor never writes scratch data here. | Downstream tooling extension without schema churn.        |

### `EndpointParameter` fields

| JSON path  | Type   | Purpose                                                            |
| ---------- | ------ | ------------------------------------------------------------------ |
| `name`     | string | Parameter name as written in the framework helper call.            |
| `location` | string | `path` or `query`.                                                 |
| `typeName` | string | Go type the handler binds the value to; `string` for the helper-based extractors today. |

### How handler signatures are extracted

Enrichment runs after route detection by walking each handler's body.
Helper calls are matched by **resolved package path and parameter type**
(via the type checker), not by identifier spelling, so import aliases and
renamed context parameters keep working. Package paths are compared after
stripping the major-version suffix, so the `github.com/go-chi/chi/v5` and
`github.com/labstack/echo/v4` modules real projects import match the same
rules as their unversioned spelling. Handlers may be named functions,
method expressions (`svc.Ping`), or inline func literals written directly
at the registration site.

Supported patterns per framework:

- **Gin** — `c.Param("name")` for path params; `c.Query("name")`,
  `c.DefaultQuery`, `c.GetQuery` for query params; `c.ShouldBindJSON(&x)`,
  `c.BindJSON(&x)`, `c.Bind(&x)`, `c.ShouldBind`, `c.ShouldBindWith`,
  `c.ShouldBindBodyWith`, and the XML/YAML variants for the request body;
  `c.JSON(status, expr)` and friends (`JSONP`, `IndentedJSON`, `SecureJSON`,
  `PureJSON`, `AsciiJSON`) for the response. `AbortWithStatusJSON` payloads
  are treated as error shapes, never as the primary response body.
  `c.ShouldBindQuery` is deliberately skipped: it reads no request body and
  its struct's `form:` tags are a separate extraction problem.
- **chi** (`github.com/go-chi/chi/v5`) — `chi.URLParam(r, "name")` for path
  params; `render.DecodeJSON(r.Body, &x)` and `render.Bind(r, &x)` for the
  request body; `render.JSON(w, r, expr)` / `render.Respond` for the
  response; plus the stdlib codec pair `json.NewDecoder(r.Body).Decode(&x)` /
  `json.NewEncoder(w).Encode(expr)`.
- **Echo** (`github.com/labstack/echo/v4`) — `c.Param("name")` for path
  params; `c.QueryParam("name")` for query params; `c.Bind(&x)` /
  `c.BindJSON(&x)` for the request body; `c.JSON(status, expr)` /
  `c.JSONPretty` for the response.
- **net/http** — `r.PathValue("id")` (Go 1.22+ wildcards) for path params;
  `r.URL.Query().Get("q")` for query params; `json.NewDecoder` /
  `json.NewEncoder` for the request and response bodies.

Error-status handling: when a handler's response emitter carries a 4xx/5xx
status (an integer literal or any integer constant the type checker
resolves, e.g. `http.StatusBadRequest`), that payload is remembered as the
error shape. It is only promoted to `responseType` when the handler never
emits a successful response — an error-only handler still gets a schema,
but an error path never displaces the happy-path payload.

Enrichment is deliberately best-effort:

- A short name declared more than once in the registering package — methods
  on different receiver types, or a method and a free function — is left
  unenriched: the registration string (`userRepo.Find`) carries no receiver
  type, so enriching would be a guess that risks one handler's schema
  being generated from another's body.
- Handlers defined in a different package than the one that registered the
  route, calls routed through package-level helper functions, closures
  captured through interfaces, and unrecognized binding APIs contribute no
  enriched fields; the endpoint still ships with its method / path /
  handler / framework as before.
- Schema names describe the source shape: generic instantiations surface as
  their bare name (`List[T]` → `List`) without inspecting type arguments,
  and fixed-size arrays surface as arrays without their length.
- A wrong parameter type is worse than a missing one, since downstream
  tools will happily generate the wrong schema — when a pattern cannot be
  matched with confidence, the field stays empty.

## Practical consumption patterns

### 1. Build a component call stack table

Use `dataFlow.slices[*].nodeIds` and `callGraph.edges[*].position` to collect ordered file and line entries by resolved purl. Favor slices first, then enrich with call graph edges for broader coverage.

### 2. Separate runtime and test evidence

Use `sourceScope`, `sinkScope`, and `usageScope` fields. For CI gate decisions, drop findings where both source and sink are test-like scopes.

### 3. Prioritize by confidence and impact

Sort slices by `severity`, `riskScore`, `confidence`, then `pathLength`. For crypto, combine `crypto.findings[*].severity` with linked `assetId` and operation context.

### 4. Detect incomplete runs

Check `dataFlow.stats.truncated`, `dataFlow.stats.truncationReasons`, and section diagnostics. If truncated, rerun with larger slice budget or narrower patterns.

## cgo build-input reference

The top-level `cgo` object summarises what crosses into C and what the build
inputs could do to the host that compiles them. It is collected by reading
source textually with `go/parser`; no C compiler runs in any mode.

`mode` is the `CGO_ENABLED` the load ran with: `disabled` unless the analyst
exported `CGO_ENABLED=1`. `toolchainVersion` and `toolchainPatched` name the
toolchain the `go env` probe answered and whether it carries the cgo flag
checks fixed in go1.26.11 and go1.27.4. `envOverrideNames[]` lists the NAMES of
`CGO_*_ALLOW` and `CGO_*FLAGS` variables present in the load environment; each
`_ALLOW` variable re-opens refused flags for every package in the build, and
the values are deliberately not reported.

`riskyFlags[]` and `riskCategories[]` are sorted and unique. The categories are
`refused-by-go1.27.4` (the patched toolchains refuse the input outright),
`path-escape` (a path argument that is absolute or climbs with `..`),
`module-path` (informational: a path argument inside the analysed module),
`cgo-directive-in-source` (a `//go:cgo_*` directive in hand-written source,
where the compiler only accepts them in cgo-generated files),
`invalid-object` (a `.syso` whose first bytes are not an ELF, Mach-O, PE/COFF
or archive header), `cgo-pointer-check-untyped` (a C call argument cgo checks
with no type information), `cgo-unpinned-reachable` (an argument whose
pointed-to structure C can walk past what the check covers), and
`cgocheck-disabled` / `cgocheck2-enabled` (the runtime pointer check turned
off, or the stronger experiment on). `unloadedPackageCount` counts packages
seen only textually because cgo was off and the loader never returned them.

### `cgo` object fields

| Field                        | Type    | Purpose                                                                     |
| ---------------------------- | ------- | --------------------------------------------------------------------------- |
| `mode`                       | string  | `enabled` or `disabled`; the `CGO_ENABLED` the load ran with.               |
| `toolchainVersion`           | string  | Toolchain version from the `go env` probe, e.g. `go1.27.4`.                 |
| `toolchainPatched`           | boolean | Whether that toolchain carries the go1.26.11/go1.27.4 cgo flag fixes.       |
| `envOverrideNames[]`         | array   | Names of `CGO_*_ALLOW` / `CGO_*FLAGS` variables in the load environment, plus `GODEBUG` when its value turns cgo checking off. |
| `packageCount`               | number  | Packages with cgo evidence, loaded or textual.                             |
| `fileCount`                  | number  | Files that import "C".                                                      |
| `directiveCount`             | number  | `#cgo` and `//go:cgo_*` directives found.                                   |
| `riskyFlagCount`             | number  | Distinct risky flag names.                                                  |
| `riskyFlags[]`               | array   | Sorted unique flag NAMES, e.g. `--sysroot`. Never values.                   |
| `riskCategories[]`           | array   | Sorted unique risk categories.                                              |
| `pkgConfigCount`             | number  | `#cgo pkg-config:` directives.                                              |
| `sysoCount`                  | number  | `.syso` inputs classified.                                                  |
| `sysoInvalidCount`           | number  | `.syso` inputs whose header is not an object or archive.                    |
| `unloadedPackageCount`       | number  | Packages seen only textually because cgo was off.                           |
| `packages[]`                 | array   | Per-package summaries, see below.                                           |
| `untypedPointerCheckCount`   | number  | C call arguments cgo checks with no type information, after C-owned memory was excluded. |
| `unpinnedReachableCount`     | number  | Arguments whose pointed-to structure is recursive or deeper than two pointer levels and was not pinned. |
| `callSites[]`                | array   | Per-call-site pointer-check records, see below.                             |
| `gocheckDisabled`            | boolean | cgo pointer checking is off somewhere the analysis saw it.                  |
| `gocheckEnvDisabled`         | boolean | The load environment carried `cgocheck=0` in `GODEBUG`.                     |
| `gocheckFileDisabledCount`   | number  | Configuration files that turn cgo checking off.                             |
| `gocheck2Enabled`            | boolean | `GOEXPERIMENT=cgocheck2` was seen; informational.                           |

### `cgo.callSites[]` fields

One record per C call the pointer-check analysis walked, ordered by position.
They carry how cgo's check sees each argument and whose memory the argument
points into; the findings themselves are the security signals.

| Field        | Type    | Purpose                                                                 |
| ------------ | ------- | ----------------------------------------------------------------------- |
| `id`         | string  | Stable identifier.                                                       |
| `packagePath`| string  | Owning package.                                                          |
| `symbol`     | string  | The C function, as `C.name`.                                             |
| `position`   | object  | Position of the call in the original source.                             |
| `confidence` | string  | `textual` in the default mode; `high` when the checks cgo emitted confirmed the record. |
| `arguments[]`| array   | One entry per argument, see below.                                       |

### `cgo.callSites[].arguments[]` fields

| Field      | Type    | Purpose                                                                                       |
| ---------- | ------- | --------------------------------------------------------------------------------------------- |
| `index`    | number  | Argument position.                                                                            |
| `shape`    | string  | `addr`, `index` or `slice` when cgo bounds the check to that memory; `untyped` when the runtime scans the whole heap object; `unchecked` when cgo emits no check. |
| `owner`    | string  | `go`, `c` or `unknown`: whose memory the argument points into.                                |
| `pinned`   | boolean | Every Go pointer stored in the memory the check covers was passed to `(*runtime.Pinner).Pin` earlier in the function: `Pin(E)` for an `&E` argument, `Pin(o.f)` for each pointer field of an object an untyped check scans. `Pin(&s.f)` pins `s`, not the target of `s.f`, and does not count (intraprocedural, path-insensitive). |
| `position` | object  | Position of the argument expression, the join key between the textual and compiled views.     |

### `cgo.packages[]` fields

| Field               | Type    | Purpose                                                                 |
| ------------------- | ------- | ----------------------------------------------------------------------- |
| `packagePath`       | string  | Go package path.                                                        |
| `modulePath`        | string  | Module that owns the package, so findings attach to the right component. |
| `loaded`            | boolean | Whether the loader returned the package (`false` when seen textually).   |
| `fileCount`         | number  | Files of the package that import "C".                                   |
| `directiveCount`    | number  | Directives of the package.                                              |
| `riskyFlags[]`      | array   | Flag names of this package (names only).                                |
| `riskCategories[]`  | array   | Categories observed in this package.                                    |
| `pkgConfigCount`    | number  | `pkg-config` directives of this package.                                |
| `sysoCount`         | number  | `.syso` files of the package.                                           |
| `sysoInvalidCount`  | number  | Invalid `.syso` files of the package.                                   |

The `cgo` kind of `buildDirectives[]` carries `variable` (CFLAGS, LDFLAGS,
pkg-config, ...), `constraint` (the build constraint scoping the line),
`flags[]` (flag names) and `categories[]`. It carries no `text`: the raw value
of a directive is where paths and values that must not reach a report live.
`//go:cgo_*` lines in hand-written source appear as kind `go-cgo` with the
directive name in `variable`. Evidence whose file lies under the build cache
never appears in the report.

## Native boundary reference

The `nativeBoundary[]` section records crossing points between Go and C, in both
directions: `_Cfunc_*` wrappers for calls into C, and `//export`ed Go functions
for calls out of it. Records are derived from source and SSA; no C compiler is
invoked.

`direction` is the direction data moves, not the direction of the call. That
matters for the conversion functions cgo generates for itself: `C.GoString` is
`c->go` even though Go calls it. Those functions carry `properties.cgoHelper`
and have no `cSymbol`, because there is no C declaration to point at - reporting
one named `GoString` would send a reader looking for something that does not
exist.

### `NativeCall` fields

| Field             | Type                          | Purpose                                                                                                              |
| ----------------- | ----------------------------- | -------------------------------------------------------------------------------------------------------------------- |
| `id`              | string                        | Stable record identifier.                                                                                            |
| `goSymbol`        | string                        | Go-side cgo wrapper symbol (`_Cfunc_*`).                                                                             |
| `cSymbol`         | string                        | Resolved C function name. Absent for cgo-generated conversions.                                                      |
| `direction`       | string                        | `go->c` or `c->go`.                                                                                                  |
| `headerFile`      | string                        | The preamble's `#include`, when the package has exactly one. Ambiguous preambles are left blank rather than guessed. |
| `libraries[]`     | string array                  | Linked libraries from `#cgo LDFLAGS`.                                                                                |
| `argumentRoles[]` | array of `NativeArgumentRole` | Per-argument role classification.                                                                                    |
| `position.*`      | object                        | Source location from SSA function.                                                                                   |
| `confidence`      | string                        | Evidence confidence.                                                                                                 |
| `evidence[]`      | string array                  | Raw `#cgo` directive text supporting the entry.                                                                      |
| `packagePath`     | string                        | Go package owning the cgo function.                                                                                  |
| `goFunctionId`    | string                        | SSA function identity.                                                                                               |
| `goFunctionName`  | string                        | Human-readable function qualified name.                                                                              |
| `properties`      | object                        | `cgoHelper` and `role` for cgo's own conversions.                                                                    |

### `NativeArgumentRole` fields

| Field      | Type    | Purpose                                          |
| ---------- | ------- | ------------------------------------------------ |
| `index`    | integer | Zero-based argument index.                       |
| `role`     | string  | Semantic role (e.g. pointer, c-string, integer). |
| `type`     | string  | Go type string of the argument.                  |
| `variadic` | boolean | True when this is a variadic argument.           |

## Build shape delta reference

The `buildShapeDeltas[]` section lists Go files present in the tree that took no
part in the analysis. A single `packages.Load` picks one build configuration, so
on a hybrid repository whole files - the `CGO_ENABLED=0` fallbacks, the other
platform's syscalls - are invisible; this section is what says so.

Note that a cgo package's `CompiledGoFiles` are generated files in the build
cache rather than its sources, so the check is made against `GoFiles` too.

### `BuildShapeDelta` fields

| Field        | Type   | Purpose                                                                                                                        |
| ------------ | ------ | ------------------------------------------------------------------------------------------------------------------------------ |
| `path`       | string | File system path to the excluded file.                                                                                         |
| `reason`     | string | `excluded-by-build-constraint`, `test-only`, `removed-by-overlay`, or `not-in-any-loaded-package`.                             |
| `constraint` | string | The file's parsed `//go:build` expression, or the constraint implied by its name (`GOOS=windows`). Empty when neither applies. |

## Memory-safety findings reference

The `memorySafetyFindings[]` section appears when the analysis ran with
`--memory-safety` (or `--format sarif` or `--sarif-out`, which imply it). The
shape is the one contract shared by the rusi, golem and kosi analyzers of this
repository; `scripts/memsafe/finding.schema.json` is the schema and
`scripts/memsafe/rules.json` the rule registry, and the SARIF rendering via
`--format sarif` or `--sarif-out <file>` equals the shared
`scripts/memsafe/golden-sarif.json` once the tool identity is normalised.

### `memorySafetyFindings[]` fields

| Field         | Type            | Purpose                                                                                                                |
| ------------- | --------------- | ---------------------------------------------------------------------------------------------------------------------- |
| `ruleId`      | string          | A `GOLEM-MS-*` entry of the shared registry: pointer roundtrips, unbounded offsets, reflect headers, unbounded `unsafe.Slice` and `unsafe.String` lengths, mutated string aliases, cgo leaks, double frees and Go pointers reaching C, use of unmapped memory, finalizer races, and reflect raw addresses in arithmetic. |
| `cwe`         | integer         | The one CWE this finding reports; a rule listing several picks the one the shape means (415 for a double free, 416 for a use after free). |
| `kind`        | string          | The rule's kind from the registry, what a consumer groups on when it does not care which analyzer found the shape.      |
| `severity`    | string          | `critical`, `high`, `medium` or `low`, the rule's default. In SARIF, critical and high map to `error`, medium to `warning`, low to `note`. |
| `confidence`  | string          | `high`, `medium` or `low`: the registry default, dropped one level for a finding in a `_test.go` file.                  |
| `message`     | string          | Names the API and the function. Never carries argument values, environment values or source text.                      |
| `file`        | string          | Relative to the analysed root, forward slashes.                                                                        |
| `line`        | integer         | 1-based.                                                                                                               |
| `column`      | integer         | 1-based.                                                                                                               |
| `function`    | string          | The canonical name of the enclosing function: package path, optional receiver type, function name.                     |
| `purl`        | string, optional| Present only on findings about a dependency; findings in the analysed project's own code carry none.                   |
| `flow[]`      | array           | Ordered evidence steps, each `{file, line, column, role, note}`: `alloc`, `free`, `double-free`, `use-after-free`, `escape`, `convert-back`, `guard-missing`, `offset`, `length`, `header`, `alias`, `write`, `go-pointer`, `mmap`, `munmap`, `finalizer`, `raw-pointer`, `pointer-arithmetic`. `note` names the API or fact, never source text. |
| `fingerprint` | string          | 16 lowercase hex characters, the first 16 of the SHA-256 of the rule id, function, file and the sorted lowercased flow notes. Line numbers are absent, so a finding survives unrelated edits and runs can be baselined. |

The `usageScopes` property of a SARIF result names the finding file's role
(`runtime` or `test`), so audit rules can prefer runtime code. It is not part
of the JSON finding, whose schema allows no additional properties.

The inventory reads the analysed module's own code. Hand-written files that
import "C" are parsed and type-checked separately in every mode, so a cgo
file's findings do not depend on `CGO_ENABLED`. The findings are intraprocedural:
values that cross a function boundary through a parameter and come back are a
recorded gap, and the corpus's negative controls pin the shapes the rules must
stay silent on.

## Notes on compatibility

Field names in JSON use lower camel case as defined in model tags. Any unknown fields should be ignored by consumers for forward compatibility.
