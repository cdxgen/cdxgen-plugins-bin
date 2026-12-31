use super::*;

/// Fills every purl of the report. `purls` says which crate a name stands for
/// in the package that uses it, and `style` how the call graph spells names.
pub(crate) fn enrich_graph_component_purls(
    report: &mut Report,
    purls: &CratePurls,
    style: NameStyle,
) {
    for package in &mut report.packages {
        package.purl = build_cargo_purl(&package.name, Some(package.module.version.as_str()));
    }
    for file in &mut report.files {
        file.purl = purls.owner(&file.package_path, &file.path);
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
        import.purl = purls.owner(&import.package_path, &import.position.filename);
    }
    for declaration in &mut report.declarations {
        declaration.purl = purls.owner(&declaration.package_path, &declaration.file_path);
    }
    for usage in &mut report.usages {
        // A macro-call usage whose target could not be named (more than one
        // `#[macro_use] extern crate` could supply the name) carries its
        // candidate list instead of a purl, so nothing attributes it to a
        // crate it may not belong to.
        if usage.kind == "macro-call" && usage.properties.contains_key("candidates") {
            continue;
        }
        usage.purl = purls.owner(&usage.package_path, &usage.position.filename);
        // The names of derives and attributes are read from the source with
        // either backend.
        let style = match usage.kind.as_str() {
            "macro-call" => style,
            "derive" | "attribute-macro" => NameStyle::Source,
            _ => continue,
        };
        usage.target_purl =
            purls.external(&usage.name, &usage.position.filename, style, &|_, _| false);
    }
    for signal in &mut report.security_signals {
        signal.purl = purls.owner(&signal.package_path, &signal.file_path);
    }

    if let Some(call_graph) = &mut report.call_graph {
        attribute_external_nodes(call_graph, &report.declarations, purls, style);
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
        let function_files: HashMap<&str, &str> = report
            .declarations
            .iter()
            .map(|declaration| (declaration.id.as_str(), declaration.file_path.as_str()))
            .collect();
        for node in &mut data_flow.nodes {
            node.purl = purls.owner(&node.package_path, &node.position.filename);
        }
        let node_files: HashMap<&str, &str> = data_flow
            .nodes
            .iter()
            .map(|node| (node.id.as_str(), node.position.filename.as_str()))
            .collect();
        let file_of = |id: &str| node_files.get(id).copied().unwrap_or_default();
        for summary in &mut data_flow.summaries {
            let file = function_files
                .get(summary.function_id.as_str())
                .copied()
                .unwrap_or_default();
            summary.purl = purls.owner(&summary.package_path, file);
        }
        for slice in &mut data_flow.slices {
            slice.source_purl = purls.owner(&slice.source_package_path, file_of(&slice.source_id));
            slice.target_purl = purls.owner(&slice.sink_package_path, file_of(&slice.sink_id));
            slice.purls = combined_purls(&slice.source_purl, &slice.target_purl);
        }
    }
}

/// Fills the purls of the call graph's nodes.
///
/// A function of the analyzed code belongs to the package of its file. A
/// function outside of it has only a name, and which crate the name stands for
/// depends on the package that calls it. When the callers of one node mean
/// different crates (two packages that use two versions of one), each crate
/// gets a node of its own and the edges point to the right one.
fn attribute_external_nodes(
    call_graph: &mut CallGraph,
    declarations: &[Declaration],
    purls: &CratePurls,
    style: NameStyle,
) {
    let declared: HashSet<(String, &str)> = declarations
        .iter()
        .filter_map(|declaration| {
            let mut segments = declaration.qualified_name.splitn(3, "::");
            let path = format!("{}::{}", segments.next()?, segments.next()?);
            Some((path, declaration.file_path.as_str()))
        })
        .collect();
    let declared: HashSet<(usize, String)> = declared
        .into_iter()
        .filter_map(|(path, file)| purls.package_of(file).map(|package| (package, path)))
        .collect();
    let declares = |package: usize, path: &str| declared.contains(&(package, path.to_string()));

    let mut external: HashMap<String, usize> = HashMap::with_hasher(Default::default());
    for (index, node) in call_graph.nodes.iter_mut().enumerate() {
        if node.local {
            node.purl = purls.owner(&node.package_path, &node.file_path);
        } else {
            external.insert(node.id.clone(), index);
        }
    }
    let caller_files: HashMap<&str, &str> = call_graph
        .nodes
        .iter()
        .map(|node| (node.id.as_str(), node.file_path.as_str()))
        .collect();
    // The purls the callers of each node mean, with the edges that mean them.
    let mut meant: BTreeMap<usize, BTreeMap<String, Vec<usize>>> = BTreeMap::new();
    let mut answers: HashMap<(usize, &str), String> = HashMap::with_hasher(Default::default());
    for (position, edge) in call_graph.edges.iter().enumerate() {
        let Some(&index) = external.get(&edge.target_id) else {
            continue;
        };
        let file = caller_files
            .get(edge.source_id.as_str())
            .copied()
            .unwrap_or_default();
        let purl = answers
            .entry((index, file))
            .or_insert_with(|| {
                let name = &call_graph.nodes[index].qualified_name;
                purls.external(name, file, style, &declares)
            })
            .clone();
        meant
            .entry(index)
            .or_default()
            .entry(purl)
            .or_default()
            .push(position);
    }
    for (index, by_purl) in meant {
        for (rank, (purl, edges)) in by_purl.into_iter().enumerate() {
            if rank == 0 {
                call_graph.nodes[index].purl = purl;
                continue;
            }
            let mut node = call_graph.nodes[index].clone();
            node.id = stable_id("cg-node", &["external", &node.qualified_name, &purl]);
            node.purl = purl;
            for edge in edges {
                call_graph.edges[edge].target_id = node.id.clone();
            }
            call_graph.nodes.push(node);
        }
    }
}

/// Marks the evidence whose code is in a file that no build holds: a `#[cfg]`
/// leaves it out on every target, or nothing names it. A flow is marked when any step of it is in such a
/// file, since no build then has the flow.
pub(crate) fn mark_cfg_disabled(report: &mut Report, files: &HashSet<String>) {
    if files.is_empty() {
        return;
    }
    for usage in &mut report.usages {
        usage.cfg_disabled = files.contains(&usage.position.filename);
    }
    if let Some(call_graph) = &mut report.call_graph {
        let sources: HashSet<&str> = call_graph
            .nodes
            .iter()
            .filter(|node| files.contains(&node.file_path))
            .map(|node| node.id.as_str())
            .collect();
        for edge in &mut call_graph.edges {
            edge.cfg_disabled = sources.contains(edge.source_id.as_str());
        }
    }
    if let Some(data_flow) = &mut report.data_flow {
        let steps: HashSet<&str> = data_flow
            .nodes
            .iter()
            .filter(|node| files.contains(&node.position.filename))
            .map(|node| node.id.as_str())
            .collect();
        for slice in &mut data_flow.slices {
            slice.cfg_disabled = slice
                .node_ids
                .iter()
                .chain([&slice.source_id, &slice.sink_id])
                .any(|id| steps.contains(id.as_str()));
        }
    }
}

/// The purl a name gets without a resolve graph: the package of that name in
/// `package_purls`, or the name itself as a purl without a version.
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

pub(crate) fn normalize_report(report: &mut Report, purls: &CratePurls, style: NameStyle) {
    enrich_graph_component_purls(report, purls, style);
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

/// How many packages the diagnostic about missing sources names.
const MAX_NAMED_PACKAGES: usize = 20;

/// Says once for a report which dependencies have no sources, those that the
/// workspace itself depends on first. With `platform` the report has the
/// dependencies of that platform only.
pub(crate) fn missing_sources_diagnostic(
    packages: &BTreeSet<String>,
    direct: &BTreeSet<String>,
    platform: Option<&str>,
) -> Option<Diagnostic> {
    if packages.is_empty() && platform.is_none() {
        return None;
    }
    let named: Vec<&str> = packages
        .intersection(direct)
        .chain(packages.difference(direct))
        .take(MAX_NAMED_PACKAGES)
        .map(String::as_str)
        .collect();
    let mut message = String::from(
        "the sources of some dependencies are not in the cargo home or a vendor directory",
    );
    if !packages.is_empty() {
        message.push_str(&format!(" ({}): {}", packages.len(), named.join(", ")));
    }
    if packages.len() > named.len() {
        message.push_str(&format!(" and {} more", packages.len() - named.len()));
    }
    message.push_str(". Calls that lead into them can miss their crate.");
    if let Some(platform) = platform {
        message.push_str(&format!(
            " Cargo cannot list the dependencies of every platform without them, so the report \
             has only those of {platform}."
        ));
    }
    message.push_str(" Run `cargo fetch` where the network is allowed.");
    Some(Diagnostic {
        kind: "missing-source".to_string(),
        message,
        package_path: None,
        file_path: None,
        position: None,
    })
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
        missing_source_count: 0,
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_sources_are_said_once_with_a_limited_list() {
        let packages: BTreeSet<String> = (10..40).map(|at| format!("p{at}@1.0.0")).collect();
        let direct = BTreeSet::from(["p39@1.0.0".to_string(), "other@1.0.0".to_string()]);
        let diagnostic = missing_sources_diagnostic(&packages, &direct, None).expect("one");
        assert_eq!(diagnostic.kind, "missing-source");
        assert!(diagnostic.message.contains("(30): p39@1.0.0, p10@1.0.0, "));
        assert!(diagnostic.message.contains("p28@1.0.0 and 10 more."));
        assert!(!diagnostic.message.contains("p29"));

        let few = BTreeSet::from(["a@1.0.0".to_string()]);
        let diagnostic = missing_sources_diagnostic(&few, &direct, None).expect("one");
        assert!(diagnostic.message.contains("(1): a@1.0.0."));
        assert_eq!(
            missing_sources_diagnostic(&BTreeSet::new(), &direct, None),
            None
        );
    }
}
