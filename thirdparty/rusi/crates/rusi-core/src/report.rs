use super::*;

pub(crate) fn enrich_graph_component_purls(report: &mut Report) {
    let package_purls = package_purl_index(&report.packages);

    for package in &mut report.packages {
        package.purl = resolve_package_purl(&package.package_path, &package_purls);
    }
    for file in &mut report.files {
        file.purl = resolve_package_purl(&file.package_path, &package_purls);
        // The flattened top-level collections below are the canonical, enriched
        // copies; drop the per-file duplicates so the report carries each item
        // exactly once (file association is preserved via each item's
        // `file_path`/`position.filename`).
        file.imports.clear();
        file.declarations.clear();
        file.usages.clear();
        file.security_signals.clear();
    }
    for import in &mut report.imports {
        import.purl = resolve_package_purl(&import.package_path, &package_purls);
    }
    for declaration in &mut report.declarations {
        declaration.purl = resolve_package_purl(&declaration.package_path, &package_purls);
    }
    for usage in &mut report.usages {
        // A macro-call usage whose target could not be named (more than one
        // `#[macro_use] extern crate` could supply the name) carries its
        // candidate list instead of a purl, so nothing attributes it to a
        // crate it may not belong to.
        if usage.kind == "macro-call" && usage.properties.contains_key("candidates") {
            continue;
        }
        usage.purl = resolve_package_purl(&usage.package_path, &package_purls);
    }
    for signal in &mut report.security_signals {
        signal.purl = resolve_package_purl(&signal.package_path, &package_purls);
    }

    if let Some(call_graph) = &mut report.call_graph {
        for node in &mut call_graph.nodes {
            node.purl = resolve_package_purl(&node.package_path, &package_purls);
            if node.purl.is_empty() {
                // A synthetic external node has no package of its own; infer the
                // owning crate from its qualified name so consumers can still
                // attribute the call.
                node.purl = resolve_package_purl(
                    &inferred_package_path(&node.qualified_name),
                    &package_purls,
                );
            }
        }
        // Edges deliberately carry no purls: both endpoints' purls live on the
        // nodes the edge references. A `macro` edge is the one exception: it
        // names a dependency crate's macro, and consumers attribute the call
        // from the edge itself, so the target's purl is repeated on the edge.
        let node_purls: HashMap<&str, &str> = call_graph
            .nodes
            .iter()
            .map(|node| (node.id.as_str(), node.purl.as_str()))
            .collect();
        for edge in &mut call_graph.edges {
            if edge.call_type == "macro"
                && edge.target_purl.is_empty()
                && let Some(purl) = node_purls.get(edge.target_id.as_str())
            {
                edge.target_purl = (*purl).to_string();
            }
        }
    }

    if let Some(data_flow) = &mut report.data_flow {
        for node in &mut data_flow.nodes {
            node.purl = resolve_package_purl(&node.package_path, &package_purls);
        }
        for summary in &mut data_flow.summaries {
            summary.purl = resolve_package_purl(&summary.package_path, &package_purls);
        }
        for slice in &mut data_flow.slices {
            slice.source_purl = resolve_package_purl(&slice.source_package_path, &package_purls);
            slice.target_purl = resolve_package_purl(&slice.sink_package_path, &package_purls);
            slice.purls = combined_purls(&slice.source_purl, &slice.target_purl);
        }
    }
}

pub(crate) fn package_purl_index(packages: &[PackageEvidence]) -> HashMap<String, String> {
    let mut index = HashMap::with_hasher(Default::default());
    for package in packages {
        let purl = build_cargo_purl(&package.name, Some(package.module.version.as_str()));
        for key in [
            package.package_path.clone(),
            package.name.clone(),
            package.name.replace('-', "_"),
            package.module.name.clone(),
            package.module.name.replace('-', "_"),
        ] {
            if !key.is_empty() {
                index.entry(key).or_insert_with(|| purl.clone());
            }
        }
    }
    index
}

pub(crate) fn resolve_package_purl(
    package_path: &str,
    package_purls: &HashMap<String, String>,
) -> String {
    let key = package_path
        .split("::")
        .next()
        .unwrap_or(package_path)
        .trim();
    // A qualified self (`<Type as Trait>` or `<impl Trait for Type>`) is not
    // a crate segment, and neither is a bare standard-library type whose
    // path lost its `std::` root (`String::from_utf8_lossy`). Both name no
    // crate this report can attribute, so they carry no purl rather than
    // `pkg:cargo/String` or the percent-encoded leftover of `<std`.
    if key.starts_with('<') || KNOWN_STD_TYPES.contains(&key) {
        return String::new();
    }
    if key.is_empty() {
        return String::new();
    }
    if let Some(purl) = package_purls.get(key) {
        return purl.clone();
    }
    let normalized = key.replace('_', "-");
    if matches!(
        normalized.as_str(),
        "std" | "core" | "alloc" | "proc-macro" | "proc_macro" | "test"
    ) {
        String::new()
    } else {
        build_cargo_purl(&normalized, None)
    }
}

pub(crate) fn build_cargo_purl(package_name: &str, version: Option<&str>) -> String {
    let encoded_name = percent_encode_purl_segment(package_name);
    match version.filter(|value| !value.is_empty()) {
        Some(version) => format!(
            "pkg:cargo/{encoded_name}@{}",
            percent_encode_purl_segment(version)
        ),
        None => format!("pkg:cargo/{encoded_name}"),
    }
}

pub(crate) fn percent_encode_purl_segment(value: &str) -> String {
    let mut encoded = String::with_capacity(value.len());
    for byte in value.bytes() {
        let ch = byte as char;
        if ch.is_ascii_alphanumeric() || matches!(ch, '.' | '-' | '_' | '~') {
            encoded.push(ch);
        } else {
            encoded.push('%');
            encoded.push_str(&format!("{byte:02X}"));
        }
    }
    encoded
}

pub(crate) fn combined_purls(source_purl: &str, target_purl: &str) -> Vec<String> {
    let mut purls = BTreeSet::new();
    if !source_purl.is_empty() {
        purls.insert(source_purl.to_string());
    }
    if !target_purl.is_empty() {
        purls.insert(target_purl.to_string());
    }
    purls.into_iter().collect()
}

pub(crate) fn normalize_report(report: &mut Report) {
    enrich_graph_component_purls(report);
    report
        .modules
        .sort_by(|left, right| left.name.cmp(&right.name));
    report
        .packages
        .sort_by(|left, right| left.id.cmp(&right.id));
    report
        .files
        .sort_by(|left, right| left.path.cmp(&right.path));
    report
        .imports
        .sort_by(|left, right| left.path.cmp(&right.path));
    report
        .declarations
        .sort_by(|left, right| left.id.cmp(&right.id));
    report.usages.sort_by(|left, right| left.id.cmp(&right.id));
    report
        .security_signals
        .sort_by(|left, right| left.id.cmp(&right.id));
    report
        .api_endpoints
        .sort_by(|left, right| left.id.cmp(&right.id));
    if let Some(crypto) = &mut report.crypto {
        crypto
            .libraries
            .sort_by(|left, right| left.id.cmp(&right.id));
        crypto
            .components
            .sort_by(|left, right| left.id.cmp(&right.id));
        crypto
            .materials
            .sort_by(|left, right| left.id.cmp(&right.id));
        crypto
            .findings
            .sort_by(|left, right| left.id.cmp(&right.id));
    }
    report
        .diagnostics
        .sort_by(|left, right| left.message.cmp(&right.message));
    if let Some(call_graph) = &mut report.call_graph {
        call_graph
            .nodes
            .sort_by(|left, right| left.id.cmp(&right.id));
        call_graph
            .edges
            .sort_by(|left, right| left.id.cmp(&right.id));
        call_graph
            .diagnostics
            .sort_by(|left, right| left.message.cmp(&right.message));
        call_graph.stats = GraphStats {
            node_count: call_graph.nodes.len(),
            edge_count: call_graph.edges.len(),
        };
    }
    if let Some(data_flow) = &mut report.data_flow {
        data_flow
            .nodes
            .sort_by(|left, right| left.id.cmp(&right.id));
        data_flow
            .edges
            .sort_by(|left, right| left.id.cmp(&right.id));
        data_flow
            .slices
            .sort_by(|left, right| left.id.cmp(&right.id));
        data_flow
            .summaries
            .sort_by(|left, right| left.function_id.cmp(&right.function_id));
        data_flow
            .diagnostics
            .sort_by(|left, right| left.message.cmp(&right.message));
        // Patterns (especially auto-discovered passthroughs) are collected via
        // hash-based sets; sort them so report output is byte-reproducible.
        sort_data_flow_patterns(&mut data_flow.patterns);
        data_flow.stats = DataFlowStats {
            source_count: data_flow.nodes.iter().filter(|node| node.source).count(),
            sink_count: data_flow.nodes.iter().filter(|node| node.sink).count(),
            slice_count: data_flow.slices.len(),
            node_count: data_flow.nodes.len(),
            edge_count: data_flow.edges.len(),
            summary_count: data_flow.summaries.len(),
        };
    }
}

/// Deterministically order a pattern set by (category, target, pattern,
/// relevant_arguments). Pattern collections include hash-derived,
/// auto-discovered entries whose insertion order varies between runs.
pub(crate) fn sort_data_flow_patterns(patterns: &mut DataFlowPatternSet) {
    let key = |pattern: &DataFlowPattern| {
        (
            pattern.category.clone(),
            pattern.target.clone(),
            pattern.pattern.clone(),
            pattern.relevant_arguments.clone(),
        )
    };
    patterns.sources.sort_by_key(&key);
    patterns.sinks.sort_by_key(&key);
    patterns.passthroughs.sort_by_key(&key);
}

pub(crate) fn compute_stats(report: &Report) -> Stats {
    Stats {
        package_count: report.packages.len(),
        file_count: report.files.len(),
        import_count: report.imports.len(),
        declaration_count: report.declarations.len(),
        usage_count: report.usages.len(),
        security_signal_count: report.security_signals.len(),
        crypto_library_count: report
            .crypto
            .as_ref()
            .map(|crypto| crypto.libraries.len())
            .unwrap_or(0),
        crypto_component_count: report
            .crypto
            .as_ref()
            .map(|crypto| crypto.components.len())
            .unwrap_or(0),
        crypto_material_count: report
            .crypto
            .as_ref()
            .map(|crypto| crypto.materials.len())
            .unwrap_or(0),
        crypto_finding_count: report
            .crypto
            .as_ref()
            .map(|crypto| crypto.findings.len())
            .unwrap_or(0),
        memory_safety_finding_count: report.memory_safety_findings.len(),
        call_graph_node_count: report
            .call_graph
            .as_ref()
            .map(|graph| graph.nodes.len())
            .unwrap_or(0),
        call_graph_edge_count: report
            .call_graph
            .as_ref()
            .map(|graph| graph.edges.len())
            .unwrap_or(0),
        data_flow_node_count: report
            .data_flow
            .as_ref()
            .map(|flow| flow.nodes.len())
            .unwrap_or(0),
        data_flow_edge_count: report
            .data_flow
            .as_ref()
            .map(|flow| flow.edges.len())
            .unwrap_or(0),
        data_flow_slice_count: report
            .data_flow
            .as_ref()
            .map(|flow| flow.slices.len())
            .unwrap_or(0),
        api_endpoint_count: report.api_endpoints.len(),
    }
}
