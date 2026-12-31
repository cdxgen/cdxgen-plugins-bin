use super::*;

pub(crate) fn debug_log(enabled: bool, args: std::fmt::Arguments<'_>) {
    if enabled {
        eprintln!("rusi debug: {args}");
    }
}

pub(crate) fn merge_file_evidence(target: &mut Vec<FileEvidence>, incoming: Vec<FileEvidence>) {
    let mut by_path: HashMap<String, usize> = HashMap::with_hasher(Default::default());
    for (index, file) in target.iter().enumerate() {
        by_path.entry(file.path.clone()).or_insert(index);
    }
    for file in incoming {
        if let Some(&index) = by_path.get(&file.path) {
            let existing = &mut target[index];
            extend_unique_imports(&mut existing.imports, file.imports);
            merge_compiler_declarations(&mut existing.declarations, file.declarations);
            drop_stable_macro_calls_the_compiler_recorded(&mut existing.usages, &file.usages);
            extend_unique_usages(&mut existing.usages, file.usages);
            drop_stable_signals_the_compiler_raised(
                &mut existing.security_signals,
                &file.security_signals,
            );
            extend_unique_security_signals(&mut existing.security_signals, file.security_signals);
            merge_crypto_evidence(&mut existing.crypto, file.crypto);
        } else {
            by_path.insert(file.path.clone(), target.len());
            target.push(file);
        }
    }
}

pub(crate) fn merge_crypto_evidence(
    target: &mut Option<CryptoEvidence>,
    incoming: Option<CryptoEvidence>,
) {
    let Some(mut incoming) = incoming else {
        return;
    };
    let existing = target.get_or_insert_with(CryptoEvidence::default);
    extend_unique_crypto_libraries(
        &mut existing.libraries,
        std::mem::take(&mut incoming.libraries),
    );
    extend_unique_crypto_components(
        &mut existing.components,
        std::mem::take(&mut incoming.components),
    );
    extend_unique_crypto_materials(
        &mut existing.materials,
        std::mem::take(&mut incoming.materials),
    );
    extend_unique_crypto_findings(
        &mut existing.findings,
        std::mem::take(&mut incoming.findings),
    );
    for (key, value) in incoming.properties {
        existing.properties.entry(key).or_insert(value);
    }
}

pub(crate) fn extend_unique_crypto_libraries(
    target: &mut Vec<CryptoLibrary>,
    incoming: Vec<CryptoLibrary>,
) {
    let mut seen: HashSet<String> = target.iter().map(|entry| entry.id.clone()).collect();
    for library in incoming {
        if seen.insert(library.id.clone()) {
            target.push(library);
        }
    }
}

pub(crate) fn extend_unique_crypto_components(
    target: &mut Vec<CryptoComponent>,
    incoming: Vec<CryptoComponent>,
) {
    let mut seen: HashSet<String> = target.iter().map(|entry| entry.id.clone()).collect();
    for component in incoming {
        if seen.insert(component.id.clone()) {
            target.push(component);
        }
    }
}

pub(crate) fn extend_unique_crypto_materials(
    target: &mut Vec<CryptoMaterial>,
    incoming: Vec<CryptoMaterial>,
) {
    let mut seen: HashSet<String> = target.iter().map(|entry| entry.id.clone()).collect();
    for material in incoming {
        if seen.insert(material.id.clone()) {
            target.push(material);
        }
    }
}

pub(crate) fn extend_unique_crypto_findings(
    target: &mut Vec<CryptoFinding>,
    incoming: Vec<CryptoFinding>,
) {
    let mut seen: HashSet<String> = target.iter().map(|entry| entry.id.clone()).collect();
    for finding in incoming {
        if seen.insert(finding.id.clone()) {
            target.push(finding);
        }
    }
}

pub(crate) fn extend_unique_imports(target: &mut Vec<ImportUsage>, incoming: Vec<ImportUsage>) {
    let import_key = |import: &ImportUsage| {
        (
            import.path.clone(),
            import.alias.clone(),
            import.package_path.clone(),
            import.position.filename.clone(),
            import.position.line,
            import.position.column,
        )
    };
    let mut seen: HashSet<_> = target.iter().map(import_key).collect();
    for import_usage in incoming {
        if seen.insert(import_key(&import_usage)) {
            target.push(import_usage);
        }
    }
}

/// Adds the compiler backend's declarations to the stable backend's, one
/// per item.
///
/// Both backends name an item alike, so a compiler declaration with the
/// package, file, canonical name and line of a stable one is the same item,
/// and it takes that one's place: in compiler mode the report carries the
/// compiler's call graph, whose nodes are named by the compiler's ids, and the
/// compiler knows the item's resolved signature. The stable declaration's cfg
/// gate carries over, since the compiler only sees code that survived cfg
/// expansion. Items only one backend saw are kept as they are.
pub(crate) fn merge_compiler_declarations(
    target: &mut Vec<Declaration>,
    incoming: Vec<Declaration>,
) {
    fn item_key(declaration: &Declaration) -> (String, String, String, usize) {
        (
            declaration.package_path.clone(),
            declaration.file_path.clone(),
            declaration.canonical_name.clone(),
            declaration.position.line,
        )
    }
    let stable = target.len();
    let mut replaced = vec![false; stable];
    let mut id_counts: HashMap<String, usize> = HashMap::with_hasher(Default::default());
    let mut twins: HashMap<(String, String, String, usize), std::collections::VecDeque<usize>> =
        HashMap::with_hasher(Default::default());
    for (index, declaration) in target.iter().enumerate() {
        *id_counts.entry(declaration.id.clone()).or_default() += 1;
        twins
            .entry(item_key(declaration))
            .or_default()
            .push_back(index);
    }
    for mut declaration in incoming {
        if id_counts.get(&declaration.id).copied().unwrap_or(0) > 0 {
            continue;
        }
        let key = item_key(&declaration);
        let twin = twins.get_mut(&key).and_then(|candidates| {
            while candidates.front().is_some_and(|&index| replaced[index]) {
                candidates.pop_front();
            }
            candidates.pop_front()
        });
        match twin {
            Some(index) => {
                if declaration.cfg_gate.is_none() {
                    declaration.cfg_gate = target[index].cfg_gate.take();
                }
                let old_id = target[index].id.clone();
                if let Some(count) = id_counts.get_mut(&old_id) {
                    *count = count.saturating_sub(1);
                }
                *id_counts.entry(declaration.id.clone()).or_default() += 1;
                replaced[index] = true;
                target[index] = declaration;
            }
            None => {
                *id_counts.entry(declaration.id.clone()).or_default() += 1;
                target.push(declaration);
            }
        }
    }
}

/// The compiler backend records every dependency macro invocation it walked
/// through as a `macro-call` usage at the call site the stable backend
/// recorded it from. The two backends id evidence by different schemes, so
/// the stable entry of an invocation the compiler also recorded is removed
/// before the compiler's, which carries the expansion's origin, is added.
pub(crate) fn drop_stable_macro_calls_the_compiler_recorded(
    target: &mut Vec<LibraryUsage>,
    compiler: &[LibraryUsage],
) {
    let site = |usage: &LibraryUsage| {
        (
            usage.name.clone(),
            usage.position.filename.clone(),
            usage.position.line,
            usage.position.column,
        )
    };
    let recorded: HashSet<_> = compiler
        .iter()
        .filter(|usage| usage.kind == "macro-call")
        .map(site)
        .collect();
    if recorded.is_empty() {
        return;
    }
    target.retain(|usage| !(usage.kind == "macro-call" && recorded.contains(&site(usage))));
}

/// The same unsafe block at one position arrives once from each backend
/// under different ids. The compiler's entry is the richer one, carrying the
/// expansion origin, so the stable entry of a signal the compiler also raised
/// is removed before the compiler's is added. Signals only one backend raised
/// are kept.
pub(crate) fn drop_stable_signals_the_compiler_raised(
    target: &mut Vec<SecuritySignal>,
    compiler: &[SecuritySignal],
) {
    let site = |signal: &SecuritySignal| {
        (
            signal.category.clone(),
            signal.description.clone(),
            signal.file_path.clone(),
            signal.position.line,
            signal.position.column,
        )
    };
    let raised: HashSet<_> = compiler.iter().map(site).collect();
    if raised.is_empty() {
        return;
    }
    target.retain(|signal| !raised.contains(&site(signal)));
}

pub(crate) fn extend_unique_usages(target: &mut Vec<LibraryUsage>, incoming: Vec<LibraryUsage>) {
    let mut seen: HashSet<String> = target.iter().map(|entry| entry.id.clone()).collect();
    for usage in incoming {
        if seen.insert(usage.id.clone()) {
            target.push(usage);
        }
    }
}

pub(crate) fn extend_unique_security_signals(
    target: &mut Vec<SecuritySignal>,
    incoming: Vec<SecuritySignal>,
) {
    let mut seen: HashSet<String> = target.iter().map(|entry| entry.id.clone()).collect();
    for signal in incoming {
        if seen.insert(signal.id.clone()) {
            target.push(signal);
        }
    }
}

pub(crate) fn merge_data_flow_evidence(
    primary: Option<DataFlowEvidence>,
    fallback: Option<DataFlowEvidence>,
) -> Option<DataFlowEvidence> {
    match (primary, fallback) {
        (None, None) => None,
        (Some(flow), None) | (None, Some(flow)) => Some(flow),
        (Some(mut primary), Some(mut fallback)) => {
            merge_pattern_sets(
                &mut primary.patterns,
                std::mem::take(&mut fallback.patterns),
            );
            let mut node_ids: HashSet<String> =
                primary.nodes.iter().map(|entry| entry.id.clone()).collect();
            for node in std::mem::take(&mut fallback.nodes) {
                if node_ids.insert(node.id.clone()) {
                    primary.nodes.push(node);
                }
            }
            let mut edge_ids: HashSet<String> =
                primary.edges.iter().map(|entry| entry.id.clone()).collect();
            for edge in std::mem::take(&mut fallback.edges) {
                if edge_ids.insert(edge.id.clone()) {
                    primary.edges.push(edge);
                }
            }
            let mut slice_ids: HashSet<String> = primary
                .slices
                .iter()
                .map(|entry| entry.id.clone())
                .collect();
            for slice in std::mem::take(&mut fallback.slices) {
                if slice_ids.insert(slice.id.clone()) {
                    primary.slices.push(slice);
                }
            }
            let mut summary_ids: HashSet<String> = primary
                .summaries
                .iter()
                .map(|entry| entry.function_id.clone())
                .collect();
            for summary in std::mem::take(&mut fallback.summaries) {
                if summary_ids.insert(summary.function_id.clone()) {
                    primary.summaries.push(summary);
                }
            }
            type DiagnosticKey = (
                String,
                String,
                Option<String>,
                Option<String>,
                Option<(String, usize, usize)>,
            );
            let diagnostic_key = |entry: &Diagnostic| -> DiagnosticKey {
                (
                    entry.kind.clone(),
                    entry.message.clone(),
                    entry.package_path.clone(),
                    entry.file_path.clone(),
                    entry.position.as_ref().map(|position| {
                        (position.filename.clone(), position.line, position.column)
                    }),
                )
            };
            let mut diagnostics: HashSet<DiagnosticKey> =
                primary.diagnostics.iter().map(diagnostic_key).collect();
            for diagnostic in fallback.diagnostics {
                if diagnostics.insert(diagnostic_key(&diagnostic)) {
                    primary.diagnostics.push(diagnostic);
                }
            }
            Some(primary)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::extend_unique_usages;
    use crate::LibraryUsage;
    use rusi_schema::Position;

    fn usages(count: usize) -> Vec<LibraryUsage> {
        (0..count)
            .map(|index| LibraryUsage {
                id: format!("usage-{index}"),
                kind: "call".to_string(),
                name: "std::fs::read".to_string(),
                package_path: "app".to_string(),
                purl: String::new(),
                enclosing_declaration: None,
                position: Position {
                    filename: "src/lib.rs".to_string(),
                    line: index + 1,
                    column: 1,
                },
                properties: Default::default(),
                expanded_from: None,
                cfg_disabled: false,
                target_purl: String::new(),
            })
            .collect()
    }

    fn elapsed_for(count: usize) -> std::time::Duration {
        let mut best = std::time::Duration::from_secs(u64::MAX);
        for _ in 0..3 {
            let mut target = usages(count / 2);
            let incoming = usages(count);
            let started = std::time::Instant::now();
            extend_unique_usages(&mut target, incoming);
            let elapsed = started.elapsed();
            assert_eq!(target.len(), count);
            best = best.min(elapsed);
        }
        best
    }

    #[test]
    fn merging_thousands_of_evidence_items_grows_linearly() {
        let small = elapsed_for(2000);
        let large = elapsed_for(8000);
        let ratio = large.as_secs_f64() / small.as_secs_f64().max(1e-9);
        assert!(
            ratio < 8.0,
            "merge time grew superlinearly: 2000 items {small:?}, 8000 items {large:?}, ratio {ratio:.2}"
        );
    }

    #[test]
    fn duplicate_evidence_keeps_first_seen_order() {
        let mut target = usages(5);
        let all = usages(6);
        let incoming = vec![all[2].clone(), all[5].clone()];
        extend_unique_usages(&mut target, incoming);
        let ids: Vec<&str> = target.iter().map(|usage| usage.id.as_str()).collect();
        assert_eq!(
            ids,
            [
                "usage-0", "usage-1", "usage-2", "usage-3", "usage-4", "usage-5"
            ]
        );
    }
}
