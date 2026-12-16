use std::collections::BTreeSet;

use syn::visit::Visit;

use super::{
    AbstractOrigin, CallTables, CfgEvaluator, FileContext, FunctionEnv, FunctionRecord, LoopNode,
    LoopRegion, Operation, ReturnTypeIndex, SimpleExpr, SourceCollector, TypeIndexes,
    build_local_function_index, built_in_dataflow_patterns, infer_summaries_counted,
    infer_type_bindings, join_abstract_env, join_abstract_env_dirty, loop_forest, run_operations,
};
use crate::HashMap;
use crate::macro_expand;

fn records_from(source: &str) -> Vec<FunctionRecord> {
    let syntax = syn::parse_file(source).expect("snippet parses");
    let file_ctx = FileContext {
        package_name: "probe".to_string(),
        package_path: "probe".to_string(),
        crate_path: "probe".to_string(),
        relative_file_path: "src/lib.rs".to_string(),
        module_path: Vec::new(),
    };
    let mut collector = SourceCollector::new(
        file_ctx,
        std::sync::Arc::new(CfgEvaluator::permissive()),
        true,
        std::sync::Arc::new(macro_expand::MacroScopeTable::default()),
        macro_expand::ExpansionScope::Workspace,
        std::sync::Arc::new(rusi_schema::memsafe::MemoryApiInventory::builtin()),
    );
    collector.visit_file(&syntax);
    collector.functions
}

fn record<'r>(records: &'r [FunctionRecord], name: &str) -> &'r FunctionRecord {
    records
        .iter()
        .find(|record| record.declaration.name == name)
        .unwrap_or_else(|| panic!("no record for {name}"))
}

/// The assignment targets inside a region, in order.
fn targets(record: &FunctionRecord, region: LoopRegion) -> Vec<String> {
    record.operations[region.start..region.end]
        .iter()
        .filter_map(|operation| match operation {
            Operation::Assign { target, .. } => Some(target.clone()),
            _ => None,
        })
        .collect()
}

#[test]
fn every_loop_kind_records_its_region() {
    let records = records_from(
        r#"
pub fn run(items: Vec<String>, rx: std::sync::mpsc::Receiver<String>) {
    let before = String::new();
    for item in items {
        let copied = item;
    }
    while let Ok(message) = rx.recv() {
        let seen = message;
    }
    loop {
        let spun = before.clone();
        break;
    }
    let after = before;
}
"#,
    );
    let run = record(&records, "run");
    let mut regions = run.loop_regions.clone();
    regions.sort();
    assert_eq!(regions.len(), 3, "{regions:?}");
    assert_eq!(targets(run, regions[0]), vec!["item", "copied"]);
    assert_eq!(targets(run, regions[1]), vec!["message", "seen"]);
    assert_eq!(targets(run, regions[2]), vec!["spun"]);
    // Nothing outside the loops is in a region.
    let inside: BTreeSet<usize> = regions
        .iter()
        .flat_map(|region| region.start..region.end)
        .collect();
    for (index, operation) in run.operations.iter().enumerate() {
        if let Operation::Assign { target, .. } = operation
            && (target == "before" || target == "after")
        {
            assert!(!inside.contains(&index), "{target} is outside every loop");
        }
    }
}

#[test]
fn nested_loops_nest_and_closures_keep_their_own_regions() {
    let records = records_from(
        r#"
pub fn run(rows: Vec<Vec<String>>) {
    for row in rows {
        let mut index = 0;
        while index < row.len() {
            let cell = row[index].clone();
            index += 1;
        }
        let each = |value: String| {
            for part in value.split(',') {
                let piece = part;
            }
        };
    }
}
"#,
    );
    let run = record(&records, "run");
    let forest = loop_forest(&run.loop_regions);
    assert_eq!(forest.len(), 1, "one outer loop");
    assert_eq!(forest[0].children.len(), 1, "the while inside the for");
    let closure = records
        .iter()
        .find(|record| record.declaration.qualified_name.contains("closure"))
        .expect("closure record");
    assert_eq!(closure.loop_regions.len(), 1, "the closure's own for");
    assert!(targets(closure, closure.loop_regions[0]).contains(&"piece".to_string()));
}

#[test]
fn loop_forest_nests_dedupes_and_clips() {
    let region = |start, end| LoopRegion { start, end };
    let forest = loop_forest(&[
        region(2, 4),
        region(0, 6),
        region(0, 6),
        region(7, 9),
        region(5, 8),
        region(3, 3),
    ]);
    let node = |index, start, end, children| LoopNode {
        index,
        start,
        end,
        children,
    };
    assert_eq!(
        forest,
        vec![
            node(
                0,
                0,
                6,
                vec![node(1, 2, 4, Vec::new()), node(2, 5, 6, Vec::new())]
            ),
            node(3, 7, 9, Vec::new()),
        ]
    );
}

/// `x0 = x1; x1 = x2; ...; x{n} = source()` inside one loop: the source
/// needs `n` trips to reach `x0`. The walk keeps going until a trip adds
/// nothing, then walks once more to emit, from the settled head.
#[test]
fn run_operations_iterates_a_loop_until_nothing_is_added() {
    let links = 12;
    let mut operations: Vec<Operation> = (0..links)
        .map(|link| Operation::Assign {
            target: format!("x{link}"),
            value: SimpleExpr::Var(format!("x{}", link + 1)),
        })
        .collect();
    operations.push(Operation::Assign {
        target: format!("x{links}"),
        value: SimpleExpr::Literal {
            text: String::new(),
        },
    });
    let loops = loop_forest(&[LoopRegion {
        start: 0,
        end: operations.len(),
    }]);
    // The test's own opaque category id; it never crosses a summary.
    let source = AbstractOrigin::Source(0);
    let mut env: FunctionEnv<BTreeSet<AbstractOrigin>> = FunctionEnv::new();
    let mut silent = 0;
    let mut emitted = 0;
    let mut emitted_untainted = 0;
    run_operations(
        &operations,
        &loops,
        &mut env,
        &mut |operation, env, emit| {
            let Operation::Assign { target, value } = operation else {
                return;
            };
            let origins = match value {
                SimpleExpr::Var(name) => env.get(name).cloned().unwrap_or_default(),
                _ => BTreeSet::from([source.clone()]),
            };
            if emit {
                emitted += 1;
                emitted_untainted += usize::from(!origins.contains(&source));
            } else {
                silent += 1;
            }
            env.insert(target.clone(), origins);
        },
        join_abstract_env,
        join_abstract_env_dirty,
        crate::stats::AnalysisPass::Summary,
    );
    assert!(env.get("x0").expect("the head holds x0").contains(&source));
    // The first trip reads the source into `x{links}`; one more trip per
    // link carries it down to `x0`, and a last one sees nothing change.
    assert_eq!(silent, operations.len() * (links + 2));
    // The emitting walk starts from the settled head, so every
    // assignment it sees already carries the source.
    assert_eq!(emitted, operations.len());
    assert_eq!(emitted_untainted, 0);
}

/// A random function body for [`dirty_joins_match_full_joins`]: straight
/// line assignments over a few names, with loops nested at random.
fn random_loop_program(seed: u64) -> (Vec<Operation>, Vec<LoopRegion>) {
    let mut state = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
    let mut next = move |bound: u64| {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state % bound
    };
    fn build(
        next: &mut dyn FnMut(u64) -> u64,
        depth: usize,
        operations: &mut Vec<Operation>,
        regions: &mut Vec<LoopRegion>,
    ) {
        let items = 1 + next(4);
        for _ in 0..items {
            if depth < 4 && next(3) == 0 {
                let start = operations.len();
                build(next, depth + 1, operations, regions);
                regions.push(LoopRegion {
                    start,
                    end: operations.len(),
                });
                continue;
            }
            let target = format!("v{}", next(4));
            let value = match next(4) {
                0 => SimpleExpr::Literal {
                    text: String::new(),
                },
                1 => SimpleExpr::Unknown,
                _ => SimpleExpr::Var(format!("v{}", next(4))),
            };
            if next(4) == 0 {
                operations.push(Operation::AssignField {
                    target,
                    field: format!("f{}", next(2)),
                    value,
                });
            } else {
                operations.push(Operation::Assign { target, value });
            }
        }
    }
    let mut operations = Vec::new();
    let mut regions = Vec::new();
    build(&mut next, 0, &mut operations, &mut regions);
    regions.sort_by_key(|region| (region.start, std::cmp::Reverse(region.end)));
    (operations, regions)
}

type SummaryEnv = FunctionEnv<BTreeSet<AbstractOrigin>>;

/// What each operation saw on its emitting visit, and the final state.
type WalkOutcome = (
    Vec<BTreeSet<AbstractOrigin>>,
    std::collections::BTreeMap<String, BTreeSet<AbstractOrigin>>,
);

/// Walks `operations` with the summary pass's joins, `join_dirty` as the
/// settling join. A literal is a source of its own (origin = operation
/// index), `Unknown` clears, a variable read sees the variable's field
/// paths, and a field write unions into `target.field` in place. Returns
/// what each operation saw on its emitting visit and the final state.
fn walk_random_program(
    operations: &[Operation],
    regions: &[LoopRegion],
    join_dirty: fn(&mut SummaryEnv, &SummaryEnv) -> bool,
) -> WalkOutcome {
    let loops = loop_forest(regions);
    let mut emitted = vec![BTreeSet::new(); operations.len()];
    let mut env: FunctionEnv<BTreeSet<AbstractOrigin>> = FunctionEnv::new();
    run_operations(
        operations,
        &loops,
        &mut env,
        &mut |operation, env, emit| {
            let index = operations
                .iter()
                .position(|candidate| std::ptr::eq(candidate, operation))
                .expect("an operation of this body");
            let value = match operation {
                Operation::Assign { value, .. } | Operation::AssignField { value, .. } => value,
                _ => return,
            };
            let origins: BTreeSet<AbstractOrigin> = match value {
                SimpleExpr::Literal { .. } => {
                    BTreeSet::from([AbstractOrigin::Source(index as u32)])
                }
                SimpleExpr::Var(name) => env.read_with_fields(name).flatten().cloned().collect(),
                _ => BTreeSet::new(),
            };
            if emit {
                emitted[index] = origins.clone();
            }
            match operation {
                Operation::AssignField { target, field, .. } => {
                    env.extend_origins(&format!("{target}.{field}"), origins)
                }
                Operation::Assign { target, .. } => env.insert(target.clone(), origins),
                _ => {}
            }
        },
        join_abstract_env,
        join_dirty,
        crate::stats::AnalysisPass::Summary,
    );
    let finals = env
        .iter()
        .map(|(key, value)| (key.clone(), value.clone()))
        .collect();
    (emitted, finals)
}

/// The settling join that folds only a trip's changed keys must reach
/// exactly what the join over every key reaches, however the loops nest:
/// a key that an inner loop's join grows in place is a change of the
/// enclosing trip too, and so is every key of a stored head that replaces
/// the trip's state.
#[test]
fn dirty_joins_match_full_joins() {
    for seed in 0..3000 {
        let (operations, regions) = random_loop_program(seed);
        let full = walk_random_program(&operations, &regions, join_abstract_env);
        let dirty = walk_random_program(&operations, &regions, join_abstract_env_dirty);
        assert_eq!(
            full, dirty,
            "seed {seed}: {operations:?} with loops {regions:?}"
        );
    }
}

/// The state the loop tests walk: the names that carry taint.
type Tainted = BTreeSet<String>;

fn join_tainted(head: &mut Tainted, body: &Tainted) -> bool {
    let before = head.len();
    head.extend(body.iter().cloned());
    head.len() != before
}

/// `target = name` copies taint, `target = <literal>` is a source and
/// `target = <unknown>` clears the name.
fn step_tainted(operation: &Operation, state: &mut Tainted) {
    let Operation::Assign { target, value } = operation else {
        return;
    };
    let tainted = match value {
        SimpleExpr::Var(name) => state.contains(name),
        SimpleExpr::Literal { .. } => true,
        _ => false,
    };
    if tainted {
        state.insert(target.clone());
    } else {
        state.remove(target);
    }
}

fn assign(target: &str, value: SimpleExpr) -> Operation {
    Operation::Assign {
        target: target.to_string(),
        value,
    }
}

/// `depth` loops nested in each other, each clearing `a` and `b` before
/// entering the next; the innermost runs `a = b; b = <source>`, which
/// takes two trips to reach `a`. Starting every inner loop over on each
/// trip of its parent walked the innermost body `3 * 2^(depth - 1)`
/// times; resuming from the settled heads walks it four times, three to
/// settle and one to emit, however deep the nest.
#[test]
fn nested_loops_cost_the_sum_of_their_fixpoints_not_the_product() {
    let depth = 16;
    let mut operations = Vec::new();
    let mut regions = Vec::new();
    let mut starts = Vec::new();
    for _ in 0..depth {
        starts.push(operations.len());
        operations.push(assign("a", SimpleExpr::Unknown));
        operations.push(assign("b", SimpleExpr::Unknown));
    }
    starts.push(operations.len());
    operations.push(assign("a", SimpleExpr::Var("b".to_string())));
    operations.push(assign(
        "b",
        SimpleExpr::Literal {
            text: String::new(),
        },
    ));
    let end = operations.len();
    for start in starts {
        regions.push(LoopRegion { start, end });
    }
    let loops = loop_forest(&regions);
    let innermost = end - 2;
    let mut visits = vec![(0usize, 0usize); end];
    let mut state = Tainted::new();
    run_operations(
        &operations,
        &loops,
        &mut state,
        &mut |operation, state, emit| {
            let index = operations
                .iter()
                .position(|candidate| std::ptr::eq(candidate, operation))
                .expect("an operation of this function");
            if emit {
                visits[index].1 += 1;
            } else {
                visits[index].0 += 1;
            }
            step_tainted(operation, state);
        },
        join_tainted,
        join_tainted,
        crate::stats::AnalysisPass::Concrete,
    );
    assert_eq!(state, Tainted::from(["a".to_string(), "b".to_string()]));
    assert_eq!(visits[innermost], (3, 1));
    for (index, &(silent, emitted)) in visits.iter().enumerate() {
        assert_eq!(emitted, 1, "operation {index} emits once");
        // Two names can reach every head, so no walk count passes the
        // documented bound of F + 2 with F = 2.
        assert!(
            silent + emitted <= 4,
            "operation {index}: {silent} + {emitted}"
        );
    }
}

/// A tiny deterministic generator, so a failing case can be replayed.
struct Lcg(u64);

impl Lcg {
    fn below(&mut self, bound: usize) -> usize {
        self.0 = self
            .0
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        ((self.0 >> 33) as usize) % bound
    }
}

/// Random straight-line code with loops nested up to three deep.
fn random_body(
    rng: &mut Lcg,
    depth: usize,
    operations: &mut Vec<Operation>,
    regions: &mut Vec<LoopRegion>,
) {
    let names = ["a", "b", "c", "d", "e"];
    for _ in 0..1 + rng.below(5) {
        if depth < 3 && rng.below(3) == 0 {
            let start = operations.len();
            random_body(rng, depth + 1, operations, regions);
            regions.push(LoopRegion {
                start,
                end: operations.len(),
            });
            continue;
        }
        let target = names[rng.below(names.len())];
        let value = match rng.below(6) {
            0 => SimpleExpr::Literal {
                text: String::new(),
            },
            1 => SimpleExpr::Unknown,
            _ => SimpleExpr::Var(names[rng.below(names.len())].to_string()),
        };
        operations.push(assign(target, value));
    }
}

/// The walk this module replaced: every loop starts over from its entry
/// on each trip of its parent, and every trip is visited alike.
fn restarting_walk(
    operations: &[Operation],
    start: usize,
    end: usize,
    loops: &[LoopNode],
    state: &mut Tainted,
    seen: &mut [Tainted],
) {
    fn visit(operation: &Operation, state: &mut Tainted, seen: &mut Tainted) {
        seen.extend(state.iter().cloned());
        step_tainted(operation, state);
    }
    let mut next = start;
    for node in loops {
        for index in next..node.start {
            visit(&operations[index], state, &mut seen[index]);
        }
        loop {
            let mut body = state.clone();
            restarting_walk(
                operations,
                node.start,
                node.end,
                &node.children,
                &mut body,
                seen,
            );
            if !join_tainted(state, &body) {
                break;
            }
        }
        next = node.end;
    }
    for index in next..end {
        visit(&operations[index], state, &mut seen[index]);
    }
}

/// On random nests, resuming loops from their settled heads ends in the
/// same state as starting them over, emits every operation exactly once,
/// and emits it in the state the old walk reached there last: the union
/// of every state it saw there, since states only grow toward the
/// fixpoint.
#[test]
fn resuming_loops_matches_restarting_them() {
    let mut rng = Lcg(0x5eed);
    for case in 0..400 {
        let mut operations = Vec::new();
        let mut regions = Vec::new();
        random_body(&mut rng, 0, &mut operations, &mut regions);
        let loops = loop_forest(&regions);

        let mut expected_state = Tainted::new();
        let mut expected_seen = vec![Tainted::new(); operations.len()];
        restarting_walk(
            &operations,
            0,
            operations.len(),
            &loops,
            &mut expected_state,
            &mut expected_seen,
        );

        let mut state = Tainted::new();
        let mut emitted: Vec<Vec<Tainted>> = vec![Vec::new(); operations.len()];
        let mut visits = vec![0usize; operations.len()];
        run_operations(
            &operations,
            &loops,
            &mut state,
            &mut |operation, state, emit| {
                let index = operations
                    .iter()
                    .position(|candidate| std::ptr::eq(candidate, operation))
                    .expect("an operation of this function");
                visits[index] += 1;
                if emit {
                    emitted[index].push(state.clone());
                }
                step_tainted(operation, state);
            },
            join_tainted,
            join_tainted,
            crate::stats::AnalysisPass::Concrete,
        );
        assert_eq!(state, expected_state, "case {case}: final state");
        for (index, states) in emitted.iter().enumerate() {
            assert_eq!(
                states,
                &vec![expected_seen[index].clone()],
                "case {case}: operation {index}"
            );
            // Five names, one origin: no operation is walked more than
            // F + 2 = 7 times.
            assert!(visits[index] <= 7, "case {case}: operation {index}");
        }
    }
}

/// `c` is typed only after four passes: each assignment reads a variable
/// the loop body only types further down. Three passes used to be all
/// the typing got.
#[test]
fn type_bindings_settle_chains_longer_than_three_passes() {
    let records = records_from(
        r#"
pub struct A;
pub struct B;
pub struct C;
pub struct D;
pub struct E;
impl A { pub fn new() -> A { A } pub fn step(&self) -> B { B } }
impl B { pub fn step(&self) -> C { C } }
impl C { pub fn step(&self) -> D { D } }
impl D { pub fn step(&self) -> E { E } }

pub fn run() {
    let a = A::new();
    loop {
        let e = d.step();
        let d = c.step();
        let c = b.step();
        let b = a.step();
    }
}
"#,
    );
    let return_types = ReturnTypeIndex::build(&records);
    let bindings = infer_type_bindings(
        record(&records, "run"),
        &HashMap::with_hasher(Default::default()),
        &HashMap::with_hasher(Default::default()),
        &return_types,
    );
    assert_eq!(bindings.get("b").map(String::as_str), Some("B"));
    assert_eq!(bindings.get("e").map(String::as_str), Some("E"));
}

#[test]
fn summaries_of_a_deep_chain_take_one_evaluation_per_function() {
    let depth = 24;
    let mut source = String::from("use std::process::Command;\n");
    for level in 0..depth {
        if level + 1 < depth {
            source.push_str(&format!(
                "pub fn f{level:02}(v: String) {{ f{:02}(v); }}\n",
                level + 1
            ));
        } else {
            source.push_str(&format!(
                "pub fn f{level:02}(v: String) {{ Command::new(v); }}\n"
            ));
        }
    }
    let records = records_from(&source);
    let local_index = build_local_function_index(&records);
    let patterns = built_in_dataflow_patterns();
    let return_types = ReturnTypeIndex::build(&records);
    let empty = HashMap::with_hasher(Default::default());
    let indexes = TypeIndexes {
        field_types: &empty,
        field_element_types: &empty,
        return_types: &return_types,
    };
    let trait_index = super::TraitImplIndex::default();
    let tables = CallTables::build(
        &records,
        &[],
        &local_index,
        &patterns,
        &trait_index,
        &indexes,
        None,
        0,
    );
    let (summaries, evaluations) = infer_summaries_counted(&records, &tables, &indexes);
    assert_eq!(evaluations, depth);
    let top = record(&records, "f00");
    let top_index = records
        .iter()
        .position(|candidate| candidate.declaration.id == top.declaration.id)
        .expect("the record is one of the analyzed functions");
    assert_eq!(
        summaries[top_index].param_to_sink.get("process-exec"),
        Some(&BTreeSet::from([0]))
    );
}
