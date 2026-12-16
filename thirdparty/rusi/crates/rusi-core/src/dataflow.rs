use super::*;

/// How the data-flow pass reads the records that have no body.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum BodilessRecords {
    /// They do not exist for the pass. A call to one stays unresolved, and no
    /// index counts it. This is what a dependency at the lighter tier means.
    Ignored,
    /// They are the dependency functions the body stage did not reach. The
    /// pass resolves names, return types and candidate ceilings over every
    /// record, as it does when every dependency has a body, and a call that
    /// lands on a record without a body stays unresolved, as at the lighter
    /// tier. The functions that have a body therefore see the same callees,
    /// and the same cut candidate lists, they would see in a run that lowered
    /// every dependency body.
    Declared,
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn build_data_flow(
    mode: &str,
    functions: Vec<FunctionRecord>,
    bodiless: BodilessRecords,
    static_initializers: &[StaticInitializer],
    patterns: DataFlowPatternSet,
    field_types: &HashMap<String, String>,
    field_element_types: &HashMap<String, String>,
    trait_index: &TraitImplIndex,
    max_call_candidates: usize,
) -> DataFlowEvidence {
    // Body-less records (a dependency at the lighter tier) are excluded: their
    // empty operation lists would summarize as "taint stops here" and delete
    // real flows through them. A call to one stays unresolved for data-flow
    // purposes, which is the conservative reading.
    let setup_started = std::time::Instant::now();
    let declared = (bodiless == BodilessRecords::Declared).then(|| {
        (
            build_local_function_index(&functions),
            ReturnTypeIndex::build(&functions),
            functions
                .iter()
                .enumerate()
                .map(|(index, function)| (function.declaration.id.clone(), index as u32))
                .collect::<HashMap<String, u32>>(),
        )
    });
    let functions: Vec<FunctionRecord> = functions
        .into_iter()
        .filter(|function| function.has_body)
        .collect();
    let functions = functions.as_slice();
    let (local_index, return_types, rank_owned) = match declared {
        Some((local_index, return_types, rank)) => (local_index, return_types, Some(rank)),
        None => (
            build_local_function_index(functions),
            ReturnTypeIndex::build(functions),
            None,
        ),
    };
    let rank: Option<HashMap<&str, u32>> = rank_owned.as_ref().map(|rank| {
        rank.iter()
            .map(|(id, index)| (id.as_str(), *index))
            .collect()
    });
    let function_map: HashMap<String, &FunctionRecord> = functions
        .iter()
        .map(|function| (function.declaration.id.clone(), function))
        .collect();
    stats::record_phase("dataflow_setup", setup_started.elapsed().as_micros() as u64);
    let indexes = TypeIndexes {
        field_types,
        field_element_types,
        return_types: &return_types,
    };
    let tables = stats::time_phase("dataflow_call_tables", || {
        CallTables::build(
            functions,
            static_initializers,
            &local_index,
            &patterns,
            trait_index,
            &indexes,
            rank.as_ref(),
            max_call_candidates,
        )
    });
    let summary_rows = stats::time_phase("summary_fixpoint", || {
        infer_summaries(functions, &tables, &indexes)
    });
    let static_source_seeds =
        infer_static_source_seeds(functions, static_initializers, &summary_rows, &tables);
    // Callers outside the fixpoint address summaries by declaration id, so
    // the rows return to the keyed map before the concrete pass reads them.
    let summaries: BTreeMap<String, FunctionSummary> = functions
        .iter()
        .zip(summary_rows)
        .map(|(function, summary)| (function.declaration.id.clone(), summary))
        .collect();
    let partials = stats::time_phase("concrete_pass", || {
        parallel_map_collect(functions, |function| {
            let mut builder = DataFlowBuilder::new(
                mode,
                &patterns,
                &summaries,
                &function_map,
                &indexes,
                &static_source_seeds,
                &tables,
            );
            builder.materialize_function(function);
            builder
        })
    });
    let mut builder = DataFlowBuilder::new(
        mode,
        &patterns,
        &summaries,
        &function_map,
        &indexes,
        &static_source_seeds,
        &tables,
    );
    for partial in partials {
        builder.merge_materialized(partial);
    }
    builder.finish()
}
