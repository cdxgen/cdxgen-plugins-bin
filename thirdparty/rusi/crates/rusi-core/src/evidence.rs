use super::*;

pub(crate) fn debug_log(enabled: bool, args: std::fmt::Arguments<'_>) {
    if enabled {
        eprintln!("rusi debug: {args}");
    }
}

pub(crate) fn merge_file_evidence(target: &mut Vec<FileEvidence>, incoming: Vec<FileEvidence>) {
    for file in incoming {
        if let Some(existing) = target.iter_mut().find(|entry| entry.path == file.path) {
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
    for library in incoming {
        if !target.iter().any(|existing| existing.id == library.id) {
            target.push(library);
        }
    }
}

pub(crate) fn extend_unique_crypto_components(
    target: &mut Vec<CryptoComponent>,
    incoming: Vec<CryptoComponent>,
) {
    for component in incoming {
        if !target.iter().any(|existing| existing.id == component.id) {
            target.push(component);
        }
    }
}

pub(crate) fn extend_unique_crypto_materials(
    target: &mut Vec<CryptoMaterial>,
    incoming: Vec<CryptoMaterial>,
) {
    for material in incoming {
        if !target.iter().any(|existing| existing.id == material.id) {
            target.push(material);
        }
    }
}

pub(crate) fn extend_unique_crypto_findings(
    target: &mut Vec<CryptoFinding>,
    incoming: Vec<CryptoFinding>,
) {
    for finding in incoming {
        if !target.iter().any(|existing| existing.id == finding.id) {
            target.push(finding);
        }
    }
}

pub(crate) fn extend_unique_imports(target: &mut Vec<ImportUsage>, incoming: Vec<ImportUsage>) {
    for import_usage in incoming {
        let exists = target.iter().any(|existing| {
            existing.path == import_usage.path
                && existing.alias == import_usage.alias
                && existing.package_path == import_usage.package_path
                && existing.position == import_usage.position
        });
        if !exists {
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
    fn same_item(left: &Declaration, right: &Declaration) -> bool {
        left.package_path == right.package_path
            && left.file_path == right.file_path
            && left.canonical_name == right.canonical_name
            && left.position.line == right.position.line
    }
    let stable = target.len();
    let mut replaced = vec![false; stable];
    for mut declaration in incoming {
        if target.iter().any(|existing| existing.id == declaration.id) {
            continue;
        }
        let twin =
            (0..stable).find(|&index| !replaced[index] && same_item(&target[index], &declaration));
        match twin {
            Some(index) => {
                if declaration.cfg_gate.is_none() {
                    declaration.cfg_gate = target[index].cfg_gate.take();
                }
                replaced[index] = true;
                target[index] = declaration;
            }
            None => target.push(declaration),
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
    for usage in incoming {
        if !target.iter().any(|existing| existing.id == usage.id) {
            target.push(usage);
        }
    }
}

pub(crate) fn extend_unique_security_signals(
    target: &mut Vec<SecuritySignal>,
    incoming: Vec<SecuritySignal>,
) {
    for signal in incoming {
        if !target.iter().any(|existing| existing.id == signal.id) {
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
            for node in std::mem::take(&mut fallback.nodes) {
                if !primary.nodes.iter().any(|entry| entry.id == node.id) {
                    primary.nodes.push(node);
                }
            }
            for edge in std::mem::take(&mut fallback.edges) {
                if !primary.edges.iter().any(|entry| entry.id == edge.id) {
                    primary.edges.push(edge);
                }
            }
            for slice in std::mem::take(&mut fallback.slices) {
                if !primary.slices.iter().any(|entry| entry.id == slice.id) {
                    primary.slices.push(slice);
                }
            }
            for summary in std::mem::take(&mut fallback.summaries) {
                if !primary
                    .summaries
                    .iter()
                    .any(|entry| entry.function_id == summary.function_id)
                {
                    primary.summaries.push(summary);
                }
            }
            for diagnostic in fallback.diagnostics {
                if !primary.diagnostics.iter().any(|entry| entry == &diagnostic) {
                    primary.diagnostics.push(diagnostic);
                }
            }
            Some(primary)
        }
    }
}
