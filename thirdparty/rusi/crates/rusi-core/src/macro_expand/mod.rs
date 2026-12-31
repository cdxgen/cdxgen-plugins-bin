//! Workspace `macro_rules!`: collection, scoping and expansion.
//!
//! The stable backend used to stop at macro invocations: a definition body
//! was skipped and an invocation's tokens were recovered as Rust only when
//! they happened to parse. This module gives it the two halves it was
//! missing:
//!
//! * [`scope`] collects every `macro_rules!` definition in the analysed
//!   crates together with how each is in scope, and resolves the macro path
//!   written at a position;
//! * [`matcher`], [`transcriber`] and [`hygiene`] expand an invocation
//!   against the collected rules, so declarations, calls and flows inside a
//!   workspace macro come out as if the code had been written by hand.
//!
//! Dependency macros are not expanded (their source is only read with
//! `--deps`); the scope table still resolves their invocations to the owning
//! crate so the caller can record usage and call-graph evidence for them.
//!
//! rusi analyses untrusted source, so nothing here may panic or run without
//! bound on input that compiles. The module avoids `unwrap`, `expect`,
//! direct identifier construction and unchecked indexing on data that comes from the source,
//! and every loop that the input can lengthen is covered by a bound below.

mod hygiene;
mod matcher;
mod scope;
mod transcriber;

pub use hygiene::SuffixStripWriter;
#[cfg(test)]
pub(crate) use hygiene::strip_suffixes;
use matcher::MatchError;
pub(crate) use scope::ExpansionLedgers;
pub(crate) use scope::{
    CratePrepass, InvocationTarget, MacroFilePrepass, MacroRef, MacroScopeTable, Pos, is_std_macro,
    prepass_from_parsed,
};
/// The members of [`MacroFilePrepass`] itself, for the tests that build one
/// by hand; the analysis reads them through the pre-pass value.
#[cfg(test)]
pub(crate) use scope::{ModDecl, PositionedUse};

use proc_macro2::{TokenStream, TokenTree};
use serde::{Deserialize, Serialize};

/// How deeply nested workspace macro invocations are expanded unless the
/// crate says otherwise: rustc's default `recursion_limit`. Token-tree
/// munchers that count or fold a list use one level per token, so a lower
/// value stops code that compiles. The token and step budgets, not this depth,
/// bound the work.
pub(crate) const DEFAULT_RECURSION_LIMIT: usize = 128;

/// The most a crate's `#![recursion_limit]` can raise the depth to. The
/// analysis thread has 16 MiB of stack, and 256 levels of nested expansion use
/// a small fraction of it.
pub(crate) const MAX_RECURSION_LIMIT: usize = 256;

/// Ceiling on the tokens one hand-written invocation may produce, summed
/// across every nested and sibling expansion. Depth alone does not bound a
/// macro that doubles its input per level. The largest invocation in the small
/// corpus and the fixture produces under 1,700 tokens, and expanding, parsing
/// and walking 50,000 tokens takes under 100 ms, so one invocation of a hostile
/// macro stays near that while real macros have a factor of 30 to spare. A
/// counting muncher over n tokens produces about n squared over 2 tokens in
/// all, so 50,000 also covers the 256 levels the deepest allowed recursion
/// limit permits.
pub(crate) const MAX_EXPANSION_TOKENS: usize = 50_000;

/// Ceiling on the expansion work in one source file, and ceilings on the
/// expansion work several files may spend together. Work is the tokens an
/// expansion produces plus a tenth of the matcher steps it used. A hostile
/// macro costs one invocation budget per copy, so the per-invocation bound
/// alone lets many copies add up to minutes. The whole small corpus and the
/// fixture together spend under 4,000 tokens and 700 steps, a counting
/// muncher at the deepest allowed recursion limit about 85,000, so the file
/// ceiling leaves real code a factor of several hundred over the corpus and
/// room for several of those.
///
/// The file ceiling is enforced while each file is analysed. The other
/// ceilings are applied in path order: the per-file pass claims files in
/// path order and records how much work each one needs, and the first file
/// whose running total crosses its budget marks the cut for that budget.
/// That file and everything after it in the budget's path order is analysed
/// again in a repair pass, the cut file keeping whatever work is left before
/// the line and the files after it expanding nothing, so which invocations
/// lose their expansions is a function of the input alone rather than of the
/// order the workers charge in. A run that stays under a budget expands
/// exactly what it would without one. Workers stop claiming files once every
/// budget has passed its ceiling, so the work spent past a ceiling is at most
/// one file ceiling per worker, the files in flight at that moment.
pub(crate) const MAX_FILE_EXPANSION_WORK: usize = 500_000;
/// The analyzed project's own files charge this ceiling. Dependency volume
/// cannot take the project's own expansions: the two sides sort apart in path
/// order (dependency files sit outside the analysis root and carry absolute
/// paths), so one shared run-wide ledger let a large dependency closure spend
/// the whole budget before the first workspace file was charged, which is
/// what issue #255 measured on axum and hyper. The workspace's own work stays
/// under 230,000 on every corpus project, so real projects are nowhere near
/// hostile here; a hostile workspace is still bounded at this ceiling.
pub(crate) const MAX_WORKSPACE_EXPANSION_WORK: usize = 2_000_000;
/// The expansion budget of one dependency package, whose files charge it in
/// path order within the package. A package's result then depends only on the
/// package and its macro sources, not on which other packages share the run,
/// which is what lets the dependency cache store every package that stayed
/// under its own budget (issue #255). The largest per-package total the
/// measurements in that issue produced was 1,253,033 units (rustix 1.1.3 in
/// the axum closure); 4,000,000 leaves real crates a factor of three over
/// that, while a counting muncher at the deepest allowed recursion limit
/// spends about 85,000 units per copy, so a hostile package of copies is cut
/// after roughly forty of them.
pub(crate) const MAX_PACKAGE_EXPANSION_WORK: usize = 4_000_000;
/// A run-wide guard over the dependency packages' files together, as the
/// last bound against a closure of many hostile packages: [`MAX_PACKAGE_EXPANSION_WORK`]
/// times 64 packages. A single package is already cut at its own budget, so
/// the guard only moves when dozens of hostile packages are analysed at
/// once; on real closures it never moves.
pub(crate) const MAX_DEPENDENCY_RUN_EXPANSION_WORK: usize = 64 * MAX_PACKAGE_EXPANSION_WORK;

/// How many iterations one repetition may take in a match. rustc has no such
/// cap; the matcher's work grows with every iteration, so a cap keeps an
/// absurd input from stretching an expansion, and a hand-written macro input
/// does not come near it.
pub(crate) const MAX_REPETITION_ITERATIONS: usize = 16_384;

/// The step budget of one expansion. Every thread advance, every epsilon move
/// and every fragment parse (weighted by the tokens it reads) costs steps, and
/// the budget is shared by all the rules of the invocation. The most any
/// macro in the small corpus and the fixture used was 178 steps, and a
/// repetition that runs to its iteration cap costs under 200,000, so 250,000
/// leaves a legitimate match its worst case while a matcher and input that
/// rustc would reject are stopped within tens of milliseconds.
pub(crate) const MAX_MATCH_STEPS: usize = 250_000;

/// Nesting of groups the module reads, in definitions and in invocations.
/// Source that compiles nests far less; the bound keeps recursive reads of
/// adversarial source from exhausting the stack.
pub(super) const MAX_NESTING: usize = 64;

/// One `macro_rules!` rule, kept as token text so the table can be shared
/// across the analysis threads (`proc_macro2` types are not `Send`) and so a
/// package's definitions can be serialized for the dependency cache. The
/// patterns are parsed per invocation, on the analysing thread.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub(super) struct MacroRule {
    pub(super) matcher: String,
    pub(super) transcriber: String,
}

/// One `macro_rules!` definition found by the pre-pass.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub(crate) struct MacroDefinition {
    pub(crate) name: String,
    /// Module path of the defining file, relative to its crate root.
    pub(crate) module_path: Vec<String>,
    pub(crate) file_path: String,
    /// 1-based line and 0-based column of the macro's name token.
    pub(crate) line: usize,
    pub(crate) column: usize,
    /// `#[macro_export]` puts the macro at its crate root.
    pub(crate) exported: bool,
    /// Whether `pat` accepts a top-level or-pattern (edition 2021 and later).
    pub(crate) edition_2021: bool,
    /// The innermost block that holds the definition, as start and end
    /// positions; `None` for a definition at module level.
    pub(crate) block: Option<(Pos, Pos)>,
    pub(super) rules: Vec<MacroRule>,
}

impl MacroDefinition {
    /// The path evidence names this macro by: the crate root for an exported
    /// macro, the defining module plus the name otherwise. It matches the
    /// `kind: "macro"` declaration's `qualified_name`, so a consumer can join
    /// `expanded_from.macro` to the declaration.
    pub(crate) fn canonical_path(&self, crate_name: &str) -> String {
        let mut segments = vec![crate_name.to_string()];
        if !self.exported {
            segments.extend(self.module_path.iter().cloned());
        }
        segments.push(self.name.clone());
        segments.join("::")
    }

    /// The declaration signature: `macro_rules! name`, prefixed with the
    /// attribute when the macro is exported.
    pub(crate) fn signature(&self) -> String {
        if self.exported {
            format!("#[macro_export] macro_rules! {}", self.name)
        } else {
            format!("macro_rules! {}", self.name)
        }
    }
}

/// Why an expansion did not happen.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ExpandError {
    /// No rule's matcher accepted the invocation tokens.
    NoRuleMatches,
    /// rustc's local ambiguity: more than one way to continue the match. rustc
    /// rejects such an invocation, so no crate that compiles has one.
    Ambiguous,
    /// The step budget of the expansion was spent.
    StepBudget,
    /// A repetition reached the iteration cap and no rule matched without it.
    IterationLimit,
    /// The definition could not be read as rules.
    Malformed(String),
    /// The invocation, or what it writes, nests deeper than rusi reads.
    TooDeep,
    /// A rule matched but could not be transcribed.
    Transcribe(String),
}

/// The result of an expansion.
#[derive(Debug)]
pub(crate) struct Expansion {
    pub(crate) tokens: TokenStream,
    /// Whether hygiene renamed any binding, so the report needs its suffixes
    /// removed.
    pub(crate) renamed: bool,
    /// Steps of the budget the expansion used.
    pub(crate) steps: usize,
}

/// Expands `input` against `definition`'s rules in order and returns the first
/// matching rule's transcription. `$crate` becomes `crate_name`, and bindings
/// the transcriber writes are renamed with a suffix made from `invocation` so
/// that they cannot alias the caller's.
pub(crate) fn expand(
    definition: &MacroDefinition,
    crate_name: &str,
    input: TokenStream,
    invocation: &str,
) -> Result<Expansion, ExpandError> {
    expand_with_budget(definition, crate_name, input, invocation, MAX_MATCH_STEPS)
}

pub(crate) fn expand_with_budget(
    definition: &MacroDefinition,
    crate_name: &str,
    input: TokenStream,
    invocation: &str,
    max_steps: usize,
) -> Result<Expansion, ExpandError> {
    let trees: Vec<TokenTree> = input.into_iter().collect();
    let flat = matcher::FlatInput::new(&trees).ok_or(ExpandError::TooDeep)?;
    let mut budget = matcher::Budget::new(max_steps);
    let mut iteration_cap = false;
    let mut malformed: Option<String> = None;
    for rule in &definition.rules {
        let pattern = match rule
            .matcher
            .parse::<TokenStream>()
            .map_err(|error| error.to_string())
            .and_then(|stream| matcher::parse_matcher(stream, definition.edition_2021))
        {
            Ok(pattern) => pattern,
            Err(reason) => {
                malformed = Some(reason);
                continue;
            }
        };
        let compiled = matcher::compile(&pattern);
        match matcher::run(&compiled, &flat, &mut budget) {
            Err(error) => {
                return Err(match error {
                    MatchError::Ambiguous => ExpandError::Ambiguous,
                    MatchError::StepBudget => ExpandError::StepBudget,
                });
            }
            Ok(matcher::Matched::No { iteration_cap: hit }) => iteration_cap |= hit,
            Ok(matcher::Matched::Yes(bindings)) => {
                let mut template = rule
                    .transcriber
                    .parse::<TokenStream>()
                    .map_err(|error| error.to_string())
                    .and_then(transcriber::parse_template)
                    .map_err(ExpandError::Malformed)?;
                let renamed = hygiene::apply(&mut template, invocation);
                let tokens = transcriber::transcribe(&template, &bindings, crate_name)
                    .map_err(ExpandError::Transcribe)?;
                if crate::nesting::are_too_deep(&tokens) {
                    return Err(ExpandError::TooDeep);
                }
                return Ok(Expansion {
                    tokens,
                    renamed,
                    steps: max_steps.saturating_sub(budget.remaining()),
                });
            }
        }
    }
    if iteration_cap {
        Err(ExpandError::IterationLimit)
    } else if let Some(reason) = malformed {
        Err(ExpandError::Malformed(reason))
    } else {
        Err(ExpandError::NoRuleMatches)
    }
}

#[cfg(test)]
mod proptest_tests;
#[cfg(test)]
mod scope_tests;
#[cfg(test)]
mod tests;

/// Which budgets a file charges its expansion work to: the analyzed
/// project's own, or the pair a dependency package charges, its own budget
/// and the run-wide guard over the dependency packages together.
///
/// Dependency files sit outside the analysis root and carry absolute paths,
/// so they sort apart from the workspace's relative paths, and one package's
/// files occupy one stretch of the dependency files' path order. Each
/// budget's cut is therefore a function of that budget's files alone.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ExpansionScope {
    /// The analyzed project's own files.
    Workspace,
    /// A dependency package's files. The slot indexes the per-package
    /// budgets of one run, and every file of the package carries the same
    /// slot.
    Dependency { package_slot: usize },
}

/// Which budget a charge ran against, for the diagnostic that names it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ExpansionBudget {
    /// The analyzed project's own ceiling.
    Workspace,
    /// One dependency package's ceiling.
    Package,
    /// The run-wide guard over the dependency packages.
    Guard,
}

impl ExpansionBudget {
    /// The ceiling the diagnostic names.
    pub(crate) fn ceiling(self) -> usize {
        match self {
            Self::Workspace => MAX_WORKSPACE_EXPANSION_WORK,
            Self::Package => MAX_PACKAGE_EXPANSION_WORK,
            Self::Guard => MAX_DEPENDENCY_RUN_EXPANSION_WORK,
        }
    }
}

/// The result of charging expansion work against a file's budgets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ExpansionCharge {
    /// Every budget the file charges still has room, so the expansion may be
    /// walked.
    Within,
    /// A budget was crossed, so the expansion stops. The flag says whether
    /// this caller is the first to see the crossing, so the diagnostic is
    /// emitted once.
    Exhausted {
        budget: ExpansionBudget,
        reported: bool,
    },
}

/// Expansion work spent so far in one analysis, shared by every thread that
/// analyses a file.
///
/// The per-file pass charges these ledgers in whatever order the workers
/// finish, so while it measures them they carry no ceiling and only tell the
/// workers when to stop claiming files: which invocations keep their
/// expansions is decided afterwards from the per-file work in path order
/// (see the budgets above). The repair pass builds ledgers that carry the
/// ceilings again, pre-charged with the work the files before a cut spent,
/// or closed outright for the files after it.
#[derive(Debug)]
pub(crate) struct WorkLedger {
    spent: std::sync::atomic::AtomicUsize,
    reported: std::sync::atomic::AtomicBool,
    ceiling: usize,
}

impl Clone for WorkLedger {
    fn clone(&self) -> Self {
        use std::sync::atomic::Ordering::Relaxed;
        Self {
            spent: std::sync::atomic::AtomicUsize::new(self.spent.load(Relaxed)),
            reported: std::sync::atomic::AtomicBool::new(self.reported.load(Relaxed)),
            ceiling: self.ceiling,
        }
    }
}

impl WorkLedger {
    /// A fresh ledger that carries `ceiling` and reports the crossing once.
    pub(crate) fn with_ceiling(ceiling: usize) -> Self {
        Self {
            spent: std::sync::atomic::AtomicUsize::new(0),
            reported: std::sync::atomic::AtomicBool::new(false),
            ceiling,
        }
    }

    /// The measurement ledger: every charge succeeds, so each file expands up
    /// to its own file ceiling and records the work it truly needs. The
    /// ceiling is never crossed during measurement, so nothing is reported.
    pub(crate) fn unbounded() -> Self {
        Self {
            spent: std::sync::atomic::AtomicUsize::new(0),
            reported: std::sync::atomic::AtomicBool::new(true),
            ceiling: usize::MAX,
        }
    }

    /// A ledger for the file at the deterministic cut: `spent` is the work the
    /// files before it spent, so this file's expansions stop exactly where
    /// `ceiling` is crossed, and `report_once` hands the crossing to the
    /// invocation that crosses it.
    pub(crate) fn pre_charged_with(spent: usize, ceiling: usize) -> Self {
        Self {
            spent: std::sync::atomic::AtomicUsize::new(spent),
            reported: std::sync::atomic::AtomicBool::new(false),
            ceiling,
        }
    }

    /// A ledger for the files after the cut: nothing may expand, nothing is
    /// reported.
    pub(crate) fn closed_with(ceiling: usize) -> Self {
        Self {
            spent: std::sync::atomic::AtomicUsize::new(ceiling + 1),
            reported: std::sync::atomic::AtomicBool::new(true),
            ceiling,
        }
    }

    pub(crate) fn exhausted(&self) -> bool {
        self.spent.load(std::sync::atomic::Ordering::Relaxed) > self.ceiling
    }

    /// Adds `work` and returns the part of it that fit under the ceiling:
    /// all of it while the ledger has room, the room that was left for the
    /// charge that crosses, and nothing after. Summed over any order of
    /// charges, the result is the smaller of the total and the ceiling.
    #[allow(dead_code)]
    pub(crate) fn charge_kept(&self, work: usize) -> usize {
        let before = self
            .spent
            .fetch_add(work, std::sync::atomic::Ordering::Relaxed);
        work.min(self.ceiling.saturating_sub(before))
    }

    /// Adds `work` and returns whether the analysis is still within its ceiling.
    pub(crate) fn charge(&self, work: usize) -> bool {
        let before = self
            .spent
            .fetch_add(work, std::sync::atomic::Ordering::Relaxed);
        before.saturating_add(work) <= self.ceiling
    }

    /// True for the first caller only, so the ceiling is reported once.
    pub(crate) fn report_once(&self) -> bool {
        !self
            .reported
            .swap(true, std::sync::atomic::Ordering::Relaxed)
    }
}

/// Fuzzing entry point: splits `input` into a rule body and an invocation at
/// a NUL byte, parses the rule and runs the matcher and transcriber without
/// catching panics.
pub(crate) fn fuzz_expand_macro(input: &str) {
    let Some((body, invocation)) = input.split_once('\0') else {
        return;
    };
    let source = format!("macro_rules! m {{ {body} }}");
    let Ok(item) = syn::parse_str::<syn::ItemMacro>(&source) else {
        return;
    };
    let Some(rules) = scope::parse_rules(&item.mac.tokens) else {
        return;
    };
    let definition = MacroDefinition {
        name: "m".to_string(),
        module_path: Vec::new(),
        file_path: "src/lib.rs".to_string(),
        line: 1,
        column: 0,
        exported: false,
        edition_2021: true,
        block: None,
        rules,
    };
    let Ok(tokens) = invocation.parse::<TokenStream>() else {
        return;
    };
    let _ = expand_with_budget(&definition, "krate", tokens, "fuzz", MAX_MATCH_STEPS);
}
