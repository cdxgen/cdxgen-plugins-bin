use std::fs;
use std::io::{BufWriter, Write};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use clap::{Args, Parser, Subcommand};
use rusi_core::multi::{
    CrateReport, common_root, discover_crate_dirs, merge_reports, root_relative_prefix,
};
use rusi_core::{
    AnalysisScope, AnalyzeOptionsInput, BACKEND_COMPILER, BACKEND_STABLE, SuffixStripWriter,
    analyze, analyze_with_optional_compiler,
};
use rusi_driver::{DriverOptions, run_driver};
use rusi_schema::Report;

mod export;
mod modeling;

use export::{EXPORT_FORMATS, write_call_graph_export, write_data_flow_export};
use modeling::{ModelingArgs, apply_modeling};

#[derive(Debug, Parser)]
#[command(name = "rusi", version, about = "Rust source analysis inspector")]
struct Cli {
    /// Make no network request: cargo runs with --offline, rustup installs
    /// nothing, and a missing crate or toolchain fails the run with its name.
    /// Cargo's CARGO_NET_OFFLINE and net.offline settings do the same
    #[arg(long, global = true)]
    offline: bool,
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    Analyze(AnalysisArgs),
    Cryptos(AnalysisArgs),
    /// Analyze the code that opts out of memory safety: unsafe blocks and
    /// functions, unsafe impl Send/Sync, calls into the unsafe API
    /// inventory, and the three misplaced-trust bug classes the plan
    /// describes. The default compiler backend runs the full rule set from
    /// MIR; `--backend stable` reports only low-confidence unsafe impl Send
    /// and Sync findings, from the syntax tree. Findings follow the shared
    /// contract in
    /// scripts/memsafe/README.md of the plugins repository.
    MemorySafety(MemorySafetyArgs),
    #[command(subcommand)]
    Cache(CacheCommand),
}

#[derive(Debug, Subcommand)]
enum CacheCommand {
    /// Show the dependency package cache's directory, entry count, size and
    /// last-use times.
    Stats(CacheStatsArgs),
    /// Remove entries from the dependency package cache now, by age and
    /// total size.
    Prune(CachePruneArgs),
}

#[derive(Debug, Args)]
struct CacheStatsArgs {
    #[arg(
        long,
        help = "Print a sorted JSON object to stdout instead of a short summary"
    )]
    json: bool,
}

#[derive(Debug, Args)]
struct CachePruneArgs {
    #[arg(long, help = "Remove every entry, leaving the directory empty")]
    all: bool,
    #[arg(
        long,
        help = "Prune the least recently used entries until the directory holds at most this                 many bytes (a K, M, G or T suffix is allowed). Defaults to RUSI_CACHE_MAX_SIZE                 or 2G"
    )]
    max_size: Option<String>,
    #[arg(
        long,
        help = "Also remove entries not used for this many seconds. Defaults to                 RUSI_CACHE_MAX_AGE or 30 days"
    )]
    max_age: Option<u64>,
}

#[derive(Debug, Clone, Args)]
struct AnalysisArgs {
    #[arg(
        long,
        default_value = ".",
        help = "Crate or workspace directory to analyze. Repeat the option to analyze several in one report; every path in that report is relative to --root"
    )]
    dir: Vec<PathBuf>,
    #[arg(
        long,
        help = "Directory that file paths in the report are relative to. Defaults to the one --dir given, or to the deepest directory containing all of them"
    )]
    root: Option<PathBuf>,
    #[arg(
        long,
        default_value_t = false,
        help = "Treat each --dir as a root and analyze every crate or workspace below it (a directory with a Cargo.toml is one unit; target/ and .git are skipped). The report root is the --dir given unless --root is set"
    )]
    discover: bool,
    #[arg(
        long,
        requires = "discover",
        help = "With --discover, skip directories whose path relative to the root matches this glob (anchored at the root; * stays in one segment, ** spans segments). Repeatable"
    )]
    exclude: Vec<String>,
    #[arg(long, default_value = BACKEND_STABLE, value_parser = [BACKEND_STABLE, BACKEND_COMPILER])]
    backend: String,
    #[arg(long, default_value = "auto")]
    toolchain: String,
    #[arg(long, default_value = "json")]
    format: String,
    #[arg(long, short = 'o', visible_alias = "output")]
    out: Option<PathBuf>,
    #[arg(long)]
    callgraph_out: Option<PathBuf>,
    #[arg(long, default_value = "json", requires = "callgraph_out", value_parser = EXPORT_FORMATS)]
    callgraph_export_format: String,
    #[arg(long)]
    dataflow_out: Option<PathBuf>,
    #[arg(long, default_value = "json", requires = "dataflow_out", value_parser = EXPORT_FORMATS)]
    dataflow_export_format: String,
    #[arg(long, default_value = "static", value_parser = ["static", "none"])]
    callgraph: String,
    // Validated rather than free-form: an unrecognized mode used to fall
    // through to plain `security` silently, so a typo in `security-deps`
    // produced a quietly narrower analysis instead of an error.
    #[arg(
        long,
        default_value = rusi_core::DATAFLOW_SECURITY,
        value_parser = [rusi_core::DATAFLOW_SECURITY, rusi_core::DATAFLOW_SECURITY_DEPS, "none"],
        help = "Data-flow mode: security, security-deps, or none. security-deps opts compiler mode into full dependency/external crate body analysis, and with --deps opts the stable backend into the bodies of the dependency functions the workspace reaches"
    )]
    dataflow: String,
    #[arg(
        long,
        default_value_t = false,
        help = "Include test sources/targets. In compiler mode this runs cargo check --all-targets; by default test targets are skipped"
    )]
    tests: bool,
    #[arg(
        long,
        default_value_t = rusi_core::DEFAULT_MAX_CALL_CANDIDATES,
        help = "Maximum call-graph edges emitted per ambiguous call site. An unresolved bare method name matches every same-named candidate in the workspace; capping the fan-out keeps the report and peak memory bounded. Capped edges carry candidateCount and candidatesTruncated. Use 0 for the full candidate set"
    )]
    max_call_candidates: usize,
    #[arg(
        long,
        default_value_t = rusi_core::DEFAULT_MAX_DEP_CALL_CANDIDATES,
        help = "Maximum call-graph edges emitted per ambiguous call site inside a dependency function body, which exists only under --deps --dataflow security-deps. Dependency bodies are lowered only for the functions the workspace reaches, and a smaller ceiling here keeps that set from growing through every over-approximated edge. Use 0 for the full candidate set"
    )]
    max_dep_call_candidates: usize,
    #[arg(
        long,
        default_value_t = false,
        help = "Also analyze the resolved dependency crates, so a call into a dependency resolves instead of being reported as merely external. Dependencies are analyzed at a lighter tier (library target only, no function bodies). With --dataflow security-deps, the bodies of the dependency functions the workspace reaches through the call graph are analyzed as well, so taint can flow through them; the rest of the closure stays at the lighter tier, because it is usually far larger than the workspace and mostly never called"
    )]
    deps: bool,
    #[arg(
        long,
        default_value_t = false,
        help = "Run without the dependency package cache: cached results are not read, nothing \
                is written, and no sweep runs. RUSI_NO_CACHE set to a non-empty value does the \
                same"
    )]
    no_cache: bool,
    #[arg(
        long,
        default_value_t = false,
        help = "Plan every platform's packages a --deps run resolves, not only the host's. By \
                default the run analyzes the packages the host build uses, which skips crates \
                other platforms pull in (windows-sys on macOS, say). The compiler backend \
                always builds for the host"
    )]
    all_platforms: bool,
    #[arg(
        long,
        default_value_t = false,
        help = "Print analysis progress to stderr"
    )]
    debug: bool,
    #[arg(
        long,
        default_value_t = false,
        help = "Pretty-print JSON output (report and exports). Off by default: output is minified to reduce file size"
    )]
    pretty: bool,
    #[arg(
        long,
        help = "Write the analysis work counters and phase times to this JSON file. The counts (fixpoint evaluations, loop walks, resolution and pattern lookups, environment scans, state clones) are deterministic across runs on unchanged input; the phase times are wall times and informational. The report itself is never affected"
    )]
    stats_json: Option<PathBuf>,
    #[command(flatten)]
    modeling: ModelingArgs,
}

fn main() {
    if let Err(error) = run() {
        eprintln!("{error:#}");
        // Exit codes follow the suite convention kosi documents: 0 success,
        // 2 usage error (clap's own), 3 runtime error. 1 is reserved for
        // expectations failures, which rusi has no gate of.
        std::process::exit(3);
    }
}

fn run() -> Result<()> {
    let cli = Cli::parse();
    if cli.offline {
        rusi_core::network::request_offline();
    }
    match cli.command {
        Command::Analyze(args) => run_analysis_command(args, AnalysisScope::Default),
        Command::Cryptos(args) => run_analysis_command(args, AnalysisScope::Cryptos),
        Command::MemorySafety(args) => run_memory_safety_command(args),
        Command::Cache(command) => run_cache_command(command),
    }
}

/// Formats a time as seconds since the Unix epoch, or `None` for a time no
/// system clock can produce.
fn unix_seconds(time: Option<std::time::SystemTime>) -> Option<u64> {
    time.and_then(|time| time.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|elapsed| elapsed.as_secs())
}

fn run_cache_command(command: CacheCommand) -> Result<()> {
    let (limits, warnings) = rusi_core::package_store::RetentionLimits::from_env();
    for warning in &warnings {
        eprintln!("warning: {warning}");
    }
    match command {
        CacheCommand::Stats(args) => {
            let mut stats = rusi_core::package_store::StoreStats::default();
            match rusi_core::package_store::PackageStore::resolve() {
                rusi_core::package_store::StoreState::Enabled(store) => {
                    stats = store.stats();
                }
                rusi_core::package_store::StoreState::Disabled { reason, .. } => {
                    if args.json {
                        // The JSON form still answers: an absent cache is an
                        // empty one.
                        stats.directory = rusi_core::cache_dir::rusi_cache_base()
                            .map(|base| base.join("packages"))
                            .unwrap_or_default();
                    } else {
                        println!("package cache: {reason}");
                        println!("entries: 0");
                        return Ok(());
                    }
                }
            }
            if args.json {
                let mut object = std::collections::BTreeMap::new();
                object.insert(
                    "directory".to_string(),
                    serde_json::Value::from(stats.directory.display().to_string()),
                );
                object.insert(
                    "entries".to_string(),
                    serde_json::Value::from(stats.entries),
                );
                object.insert(
                    "total_bytes".to_string(),
                    serde_json::Value::from(stats.total_bytes),
                );
                object.insert(
                    "oldest_use".to_string(),
                    match unix_seconds(stats.oldest_use) {
                        Some(seconds) => serde_json::Value::from(seconds),
                        None => serde_json::Value::Null,
                    },
                );
                object.insert(
                    "newest_use".to_string(),
                    match unix_seconds(stats.newest_use) {
                        Some(seconds) => serde_json::Value::from(seconds),
                        None => serde_json::Value::Null,
                    },
                );
                object.insert(
                    "temp_files".to_string(),
                    serde_json::Value::from(stats.temp_files),
                );
                object.insert(
                    "temp_bytes".to_string(),
                    serde_json::Value::from(stats.temp_bytes),
                );
                object.insert(
                    "symlinks".to_string(),
                    serde_json::Value::from(stats.symlinks),
                );
                object.insert(
                    "other_files".to_string(),
                    serde_json::Value::from(stats.other_files),
                );
                // A `BTreeMap` keeps the output sorted even when serde_json
                // preserves insertion order for JSON object values.
                println!("{}", serde_json::to_string(&object)?);
            } else {
                println!("directory: {}", stats.directory.display());
                println!("entries: {}", stats.entries);
                println!("total_bytes: {}", stats.total_bytes);
                match unix_seconds(stats.oldest_use) {
                    Some(seconds) => println!("oldest_use: {seconds}"),
                    None => println!("oldest_use: none"),
                }
                match unix_seconds(stats.newest_use) {
                    Some(seconds) => println!("newest_use: {seconds}"),
                    None => println!("newest_use: none"),
                }
                if stats.temp_files != 0 {
                    println!(
                        "temp_files: {} ({} bytes)",
                        stats.temp_files, stats.temp_bytes
                    );
                }
                if stats.symlinks != 0 {
                    println!("symlinks: {}", stats.symlinks);
                }
                if stats.other_files != 0 {
                    println!("other_files: {}", stats.other_files);
                }
            }
            Ok(())
        }
        CacheCommand::Prune(args) => {
            let mut limits = limits;
            if let Some(text) = args.max_size.as_ref() {
                match rusi_core::package_store::parse_byte_count(text) {
                    Some(bytes) => limits.max_bytes = bytes,
                    None => anyhow::bail!(
                        "--max-size {} is not a byte count rusi can read (a K, M, G or T suffix                          is allowed)",
                        text
                    ),
                }
            }
            if let Some(seconds) = args.max_age {
                limits.max_age = std::time::Duration::from_secs(seconds);
            }
            match rusi_core::package_store::PackageStore::resolve() {
                rusi_core::package_store::StoreState::Enabled(store) => {
                    let report = store.sweep(&limits, args.all);
                    println!("removed_idle: {}", report.removed_idle);
                    println!("removed_oversize: {}", report.removed_oversize);
                    println!("removed_temp: {}", report.removed_temp);
                    println!("removed_symlink: {}", report.removed_symlink);
                    if args.all {
                        println!("removed_all: {}", report.removed_all);
                    }
                    println!("kept: {}", report.kept);
                    println!("bytes_after: {}", report.bytes_after);
                    if report.failed != 0 {
                        println!("failed: {}", report.failed);
                    }
                    if args.all
                        && let Ok(base) = rusi_core::cache_dir::rusi_cache_base()
                    {
                        let (removed, problems) =
                            rusi_core::cache_dir::prune_auxiliary_caches(&base);
                        println!("auxiliary_removed: {removed}");
                        for problem in problems {
                            eprintln!("warning: {problem}");
                        }
                    }
                    Ok(())
                }
                rusi_core::package_store::StoreState::Disabled { reason, .. } => {
                    // Nothing to prune if there is no usable directory, and
                    // a missing one is not an error for this command.
                    println!("package cache: {reason}");
                    Ok(())
                }
            }
        }
    }
}

fn run_analysis_command(args: AnalysisArgs, scope: AnalysisScope) -> Result<()> {
    if args.format != "json" {
        anyhow::bail!(
            "unsupported report format {}; only json is currently implemented for the full report (use --callgraph-out/--dataflow-out for graph exports)",
            args.format
        );
    }

    let report = if args.dir.len() == 1 && !args.discover && args.root.is_none() {
        analyze_directory(&args, args.dir[0].clone(), scope)?
    } else {
        analyze_directories(&args, scope)?
    };

    if let Some(path) = args.callgraph_out.as_ref() {
        let call_graph = report
            .call_graph
            .as_ref()
            .context("callgraph export requested but no call graph was produced")?;
        write_call_graph_export(
            call_graph,
            &args.callgraph_export_format,
            path,
            args.pretty,
            report.hygiene_renamed,
        )?;
    }
    if let Some(path) = args.dataflow_out.as_ref() {
        let data_flow = report
            .data_flow
            .as_ref()
            .context("dataflow export requested but no data flow was produced")?;
        write_data_flow_export(
            data_flow,
            &args.dataflow_export_format,
            path,
            args.pretty,
            report.hygiene_renamed,
        )?;
    }

    rusi_core::stats::time_phase("report_write", || {
        write_report_json(&report, args.out.as_deref(), args.pretty)
    })?;

    if let Some(path) = args.stats_json.as_ref() {
        rusi_core::stats::write_stats_json(path)
            .with_context(|| format!("failed to write {}", path.display()))?;
    }
    // The report and stats are on disk; freeing the analysis state before the
    // process exits only costs time proportional to the report size. Unit
    // tests call this function repeatedly, so only the one-shot CLI path
    // skips the drop.
    #[cfg(not(test))]
    std::mem::forget(report);
    #[cfg(test)]
    drop(report);
    Ok(())
}

/// Arguments of the `memory-safety` command.
#[derive(Debug, Args)]
struct MemorySafetyArgs {
    #[arg(
        long,
        default_value = ".",
        help = "Crate or workspace directory to analyze"
    )]
    dir: PathBuf,
    #[arg(
        long,
        default_value = BACKEND_COMPILER,
        value_parser = [BACKEND_COMPILER, BACKEND_STABLE],
        help = "Backend that produces the findings: the compiler backend runs the full rule set, the stable backend reports unsafe impl Send and Sync findings at low confidence"
    )]
    backend: String,
    #[arg(
        long,
        default_value = "auto",
        help = "Toolchain for the compiler backend; ignored with --backend stable"
    )]
    toolchain: String,
    #[arg(
        long,
        default_value = "json",
        value_parser = ["json", "sarif"],
        help = "Findings as a JSON array, or as a SARIF 2.1.0 document"
    )]
    format: String,
    #[arg(long, short = 'o', visible_alias = "output")]
    out: Option<PathBuf>,
    #[arg(
        long,
        value_parser = ["high", "medium", "low"],
        help = "Drop findings below this confidence"
    )]
    min_confidence: Option<String>,
    #[arg(
        long,
        help = "JSON file whose entries add or replace unsafe API inventory entries by name"
    )]
    memory_api_config: Option<PathBuf>,
    #[arg(
        long,
        help = "Write the calls the stable arm's unsafe API inventory matched, as a JSON array of low-confidence records, to this file. Only the enclosing module's and block's `use` declarations resolve a call (not a parent module's, except through `use super::*`), and re-exports through another module's `pub use` are not followed"
    )]
    api_inventory: Option<PathBuf>,
    #[arg(long, default_value_t = false, help = "Include test sources/targets")]
    tests: bool,
    #[arg(
        long,
        default_value_t = false,
        help = "Print analysis progress to stderr"
    )]
    debug: bool,
    #[arg(long, default_value_t = false, help = "Indent the JSON output")]
    pretty: bool,
}

fn run_memory_safety_command(args: MemorySafetyArgs) -> Result<()> {
    if !args.min_confidence.is_none() {
        // clap's value_parser already rejected anything outside the three
        // levels; the check documents the contract for callers that build
        // the args programmatically.
        let level = args.min_confidence.as_deref().unwrap_or_default();
        if !matches!(level, "high" | "medium" | "low") {
            anyhow::bail!("unknown --min-confidence {level}; expected high, medium or low");
        }
    }
    // The inventory the command ships with, plus whatever the config file
    // adds or replaces by name. A file that does not parse is a usage
    // error, not a silent fallback: a run scored against a different
    // inventory would not mean what it claims.
    // Parse the config file here so a bad file is a usage error before the
    // analysis runs; the wrapper re-reads it and merges the same way.
    if let Some(path) = args.memory_api_config.as_ref() {
        rusi_schema::memsafe::MemoryApiInventory::with_config_file(path)
            .map_err(|error| anyhow::anyhow!("{error}"))?;
    }
    let dir = fs::canonicalize(&args.dir)
        .with_context(|| format!("failed to resolve {}", args.dir.display()))?;
    let options = AnalyzeOptionsInput {
        dir: dir.clone(),
        backend: args.backend.clone(),
        analysis_scope: AnalysisScope::Default,
        call_graph_mode: "static".to_string(),
        data_flow_mode: "security".to_string(),
        custom_data_flow_patterns: None,
        include_tests: args.tests,
        debug: args.debug,
        max_call_candidates: rusi_core::DEFAULT_MAX_CALL_CANDIDATES,
        max_dep_call_candidates: rusi_core::DEFAULT_MAX_DEP_CALL_CANDIDATES,
        include_dependencies: false,
        no_cache: false,
        all_platforms: false,
        memory_safety: true,
        memory_api_config: args.memory_api_config.clone(),
    };
    if options.backend == BACKEND_STABLE && args.toolchain != "auto" {
        eprintln!(
            "warning: --toolchain {} is ignored with --backend stable, which does not run a compiler",
            args.toolchain
        );
    }
    let report = if options.backend == BACKEND_STABLE {
        // The stable backend's syntax analysis carries its memory-safety
        // work itself: no wrapper to build and no rustc-dev toolchain to
        // find. Its findings are the low-confidence SEND records; the API
        // inventory calls it matches are `unsafe-code` signals on the
        // report, not findings, and the MIR-only rules need the compiler
        // backend.
        analyze(options)?
    } else {
        let mut driver_options = DriverOptions::from_analyze_options(&options);
        driver_options.rustc_toolchain = args.toolchain.clone();
        let envelope = run_driver(&driver_options)?;
        if envelope.backend_kind != rusi_driver::BACKEND_KIND_EMBEDDED {
            eprintln!(
                "warning: the compiler backend could not run for this toolchain, so the \
                 memory-safety fact passes produced nothing"
            );
            // The findings are the only output of this command, so the cause
            // is printed here or nowhere.
            for diagnostic in &envelope.payload.diagnostics {
                if matches!(
                    diagnostic.kind.as_str(),
                    "backend-error" | "backend-unsupported"
                ) {
                    eprintln!("{}", diagnostic_excerpt(&diagnostic.message));
                }
            }
        }
        // The findings the command prints come from the report the analysis
        // built, so a run over several crates merges them the way analyze does.
        analyze_with_optional_compiler(options, Some(envelope.into_compiler_payload()))?
    };
    let findings = &report.memory_safety_findings;
    match args.format.as_str() {
        "json" => write_findings_json(findings, args.out.as_deref(), args.pretty)?,
        "sarif" => {
            let source_root_uri = directory_uri(&dir);
            let document = rusi_schema::memsafe::sarif_document(
                findings,
                &rusi_schema::memsafe::MemorySafetyRuleRegistry::builtin(),
                "rusi",
                &report.tool.version,
                "https://github.com/cdxgen/cdxgen-plugins-bin",
                &source_root_uri,
                args.min_confidence.as_deref(),
            );
            write_document_json(&document, args.out.as_deref(), args.pretty)?;
        }
        other => anyhow::bail!("unsupported format {other}; expected json or sarif"),
    }
    let inventory_count = if let Some(path) = args.api_inventory.as_ref() {
        let (records, outside_root) = api_inventory_records(&report);
        let count = records.len();
        if outside_root > 0 {
            eprintln!(
                "{outside_root} inventory record(s) left out: the file lies outside the analysed directory"
            );
        }
        write_document_json(&records, Some(path), args.pretty)?;
        count
    } else {
        0
    };
    eprintln!(
        "memory-safety analysis complete. {} finding(s) written{}{}",
        findings.len(),
        match args.out.as_ref() {
            Some(path) => format!(" to {}", path.display()),
            None => String::new(),
        },
        match args.api_inventory.as_ref() {
            Some(path) => format!(
                ", {} inventory record(s) to {}",
                inventory_count,
                path.display()
            ),
            None => String::new(),
        }
    );
    Ok(())
}

/// The most lines of one backend diagnostic that are printed.
const DIAGNOSTIC_LINE_LIMIT: usize = 60;

/// A backend diagnostic cut down for the terminal. A failed build carries all
/// of cargo's output, so the excerpt keeps the first line, which says what
/// failed, and continues from the first compiler error.
fn diagnostic_excerpt(message: &str) -> String {
    let mut lines = message.lines();
    let Some(summary) = lines.next() else {
        return String::new();
    };
    let rest = lines.collect::<Vec<_>>();
    let start = rest
        .iter()
        .position(|line| line.starts_with("error"))
        .unwrap_or(0);
    let mut excerpt = vec![summary];
    excerpt.extend(rest[start..].iter().take(DIAGNOSTIC_LINE_LIMIT));
    let left_out = (rest.len() - start).saturating_sub(DIAGNOSTIC_LINE_LIMIT);
    let note = format!("({left_out} more lines; rerun with --debug to see them all)");
    if left_out > 0 {
        excerpt.push(&note);
    }
    excerpt.join("\n")
}

/// The longest `function` or `path` text a record carries, in characters.
/// A function name with generic receivers can run long; text past the limit
/// is cut so the file stays within `api-inventory.schema.json`.
const INVENTORY_TEXT_LIMIT: usize = 1000;

/// The longest `api` name a record carries, in characters.
const INVENTORY_API_LIMIT: usize = 200;

/// One record of the `--api-inventory` file: a call the stable arm's unsafe
/// API inventory matched. These records are not findings of the shared
/// contract, so the file is the only place they reach.
#[derive(Debug, serde::Serialize, PartialEq, Eq)]
struct ApiInventoryRecord {
    /// Relative to the analysed directory, with forward slashes.
    file: String,
    line: usize,
    column: usize,
    /// The qualified name of the function the call sits in, empty for a
    /// call outside one, cut to [`INVENTORY_TEXT_LIMIT`] characters.
    function: String,
    /// The inventory entry the call matched, as the registry names it
    /// (`ptr-read`).
    api: String,
    /// The callee path as the source spells it (`std::ptr::read`), cut to
    /// [`INVENTORY_TEXT_LIMIT`] characters.
    path: String,
    confidence: String,
}

fn truncate_chars(text: &str, limit: usize) -> String {
    text.chars().take(limit).collect()
}

/// Whether a path as the analysis recorded it is absolute: it starts with a
/// separator or a drive letter. The analysis records a file outside the
/// analysed directory by its absolute path.
fn is_absolute_display_path(path: &str) -> bool {
    path.starts_with('/') || path.as_bytes().get(1).is_some_and(|second| *second == b':')
}

/// The inventory records of one report, in file order, and the number left
/// out because their file lies outside the analysed directory (the schema
/// requires a relative `file`). The signals the stable arm raised for
/// inventory calls carry the entry name, the written callee path and the
/// enclosing function as properties.
fn api_inventory_records(report: &Report) -> (Vec<ApiInventoryRecord>, usize) {
    let mut outside_root = 0;
    let mut records: Vec<ApiInventoryRecord> = report
        .security_signals
        .iter()
        .filter(|signal| signal.category == "unsafe-code" && signal.properties.contains_key("api"))
        .filter(|signal| {
            let absolute = is_absolute_display_path(&signal.file_path);
            if absolute {
                outside_root += 1;
            }
            !absolute
        })
        .map(|signal| ApiInventoryRecord {
            file: signal.file_path.clone(),
            line: signal.position.line,
            column: signal.position.column,
            function: truncate_chars(
                signal
                    .properties
                    .get("function")
                    .map(String::as_str)
                    .unwrap_or_default(),
                INVENTORY_TEXT_LIMIT,
            ),
            api: truncate_chars(
                signal
                    .properties
                    .get("api")
                    .map(String::as_str)
                    .unwrap_or_default(),
                INVENTORY_API_LIMIT,
            ),
            path: truncate_chars(
                signal
                    .properties
                    .get("path")
                    .map(String::as_str)
                    .unwrap_or_default(),
                INVENTORY_TEXT_LIMIT,
            ),
            confidence: signal.confidence.clone(),
        })
        .collect();
    records.sort_by(|left, right| {
        (&left.file, left.line, left.column, &left.api).cmp(&(
            &right.file,
            right.line,
            right.column,
            &right.api,
        ))
    });
    records.dedup();
    (records, outside_root)
}

/// A directory as the `%SRCROOT%` URI base SARIF names artifact locations
/// with, percent-encoding what a URI cannot carry raw.
fn directory_uri(dir: &Path) -> String {
    let mut uri = String::from("file://");
    for component in String::from(dir.display().to_string().trim_start_matches('/')).split('/') {
        uri.push('/');
        for byte in component.bytes() {
            match byte {
                b'A'..=b'Z'
                | b'a'..=b'z'
                | b'0'..=b'9'
                | b'-'
                | b'_'
                | b'.'
                | b'~'
                | b'@'
                | b'+' => uri.push(byte as char),
                other => uri.push_str(&format!("%{other:02X}")),
            }
        }
    }
    uri.push('/');
    uri
}

/// Write the findings as a JSON array. The findings serialize in the shared
/// contract's camelCase, so the scorer and the schema read the file without
/// translation.
fn write_findings_json(
    findings: &[rusi_schema::memsafe::MemorySafetyFinding],
    out: Option<&Path>,
    pretty: bool,
) -> Result<()> {
    write_document_json(&findings, out, pretty)
}

fn write_document_json<T: serde::Serialize>(
    document: &T,
    out: Option<&Path>,
    pretty: bool,
) -> Result<()> {
    match out {
        Some(path) => {
            let file = fs::File::create(path)
                .with_context(|| format!("failed to create {}", path.display()))?;
            let mut writer = BufWriter::new(file);
            if pretty {
                serde_json::to_writer_pretty(&mut writer, document)
            } else {
                serde_json::to_writer(&mut writer, document)
            }
            .with_context(|| format!("failed to write {}", path.display()))?;
            writer.flush()?;
            Ok(())
        }
        None => {
            let stdout = std::io::stdout();
            let mut writer = BufWriter::new(stdout.lock());
            if pretty {
                serde_json::to_writer_pretty(&mut writer, document)?;
            } else {
                serde_json::to_writer(&mut writer, document)?;
            }
            writer.write_all(
                b"
",
            )?;
            writer.flush()?;
            Ok(())
        }
    }
}

/// Analyze one crate or workspace directory.
fn analyze_directory(args: &AnalysisArgs, dir: PathBuf, scope: AnalysisScope) -> Result<Report> {
    let mut options = AnalyzeOptionsInput {
        dir,
        backend: args.backend.clone(),
        analysis_scope: AnalysisScope::Default,
        call_graph_mode: args.callgraph.clone(),
        data_flow_mode: args.dataflow.clone(),
        custom_data_flow_patterns: None,
        include_tests: args.tests,
        debug: args.debug,
        max_call_candidates: args.max_call_candidates,
        max_dep_call_candidates: args.max_dep_call_candidates,
        include_dependencies: args.deps,
        no_cache: args.no_cache,
        all_platforms: args.all_platforms,
        memory_safety: false,
        memory_api_config: None,
    };
    apply_modeling(&mut options, scope, &args.modeling)?;
    if options.backend == BACKEND_COMPILER {
        let mut driver_options = DriverOptions::from_analyze_options(&options);
        driver_options.rustc_toolchain = args.toolchain.clone();
        let envelope = run_driver(&driver_options)?;
        analyze_with_optional_compiler(options, Some(envelope.into_compiler_payload()))
    } else {
        analyze(options)
    }
}

/// Analyze several directories and merge them into one report relative to a
/// single root.
fn analyze_directories(args: &AnalysisArgs, scope: AnalysisScope) -> Result<Report> {
    let mut dirs = Vec::new();
    let mut roots = Vec::new();
    for dir in &args.dir {
        let canonical = fs::canonicalize(dir)
            .with_context(|| format!("failed to resolve {}", dir.display()))?;
        if args.discover {
            let found = discover_crate_dirs(&canonical, &args.exclude)?;
            if found.is_empty() {
                anyhow::bail!("no Cargo.toml found below {}", canonical.display());
            }
            dirs.extend(found);
        } else {
            dirs.push(canonical.clone());
        }
        roots.push(canonical);
    }
    dirs.sort();
    dirs.dedup();
    let root = match args.root.as_ref() {
        Some(root) => fs::canonicalize(root)
            .with_context(|| format!("failed to resolve {}", root.display()))?,
        None if args.discover && roots.len() == 1 => roots.remove(0),
        None => common_root(&dirs).context("no directory to analyze")?,
    };
    let prefixes: Vec<String> = dirs
        .iter()
        .map(|dir| root_relative_prefix(&root, dir))
        .collect::<Result<_>>()?;
    let reports: Vec<Report> = if dirs.len() <= 1 {
        dirs.into_iter()
            .map(|dir| analyze_directory(args, dir, scope))
            .collect::<Result<_>>()?
    } else {
        let available = std::thread::available_parallelism()
            .map(|count| count.get())
            .unwrap_or(1);
        let workers = available.max(1).min(dirs.len());
        let per_directory = (available / workers).max(1);
        let next = std::sync::atomic::AtomicUsize::new(0);
        let (sender, receiver) = std::sync::mpsc::channel();
        std::thread::scope(|scope_ref| {
            for _ in 0..workers {
                let sender = sender.clone();
                let next = &next;
                let dirs = &dirs;
                scope_ref.spawn(move || {
                    loop {
                        let index = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        let Some(dir) = dirs.get(index) else {
                            break;
                        };
                        let result = rusi_core::with_worker_limit(per_directory, || {
                            analyze_directory(args, dir.clone(), scope)
                        });
                        if sender.send((index, result)).is_err() {
                            break;
                        }
                    }
                });
            }
            drop(sender);
        });
        let mut slots: Vec<Option<Result<Report>>> = (0..dirs.len()).map(|_| None).collect();
        for (index, result) in receiver {
            slots[index] = Some(result);
        }
        let mut reports = Vec::with_capacity(dirs.len());
        for slot in slots {
            reports.push(slot.context("directory analysis did not report a result")??);
        }
        reports
    };
    let parts = prefixes
        .into_iter()
        .zip(reports)
        .map(|(prefix, report)| CrateReport { prefix, report })
        .collect();
    merge_reports(&root, parts)
}

/// Serialize the report straight into the destination writer instead of
/// building the entire JSON document as an in-memory `String` first. For large
/// targets (whole-program graphs with millions of nodes) the intermediate
/// `String` was a full second copy of the output and a major contributor to
/// peak memory; streaming through a `BufWriter` removes it.
///
/// A report whose analysis renamed macro-hygiene bindings writes through a
/// [`SuffixStripWriter`], which drops the renaming suffixes from the bytes on
/// their way out. The report struct keeps them, so the strip costs no second
/// copy of the document.
///
/// Output is minified by default; `pretty` selects indented output.
fn write_report_json(report: &Report, out: Option<&Path>, pretty: bool) -> Result<()> {
    match out {
        Some(path) => {
            let file = fs::File::create(path)
                .with_context(|| format!("failed to create {}", path.display()))?;
            let buffered = BufWriter::with_capacity(256 * 1024, file);
            if report.hygiene_renamed {
                let mut writer = SuffixStripWriter::new(buffered);
                write_json(&mut writer, report, pretty)
                    .with_context(|| format!("failed to write report to {}", path.display()))?;
                writer
                    .finish()
                    .with_context(|| format!("failed to flush report to {}", path.display()))?;
            } else {
                let mut writer = buffered;
                write_json(&mut writer, report, pretty)
                    .with_context(|| format!("failed to write report to {}", path.display()))?;
                writer
                    .flush()
                    .with_context(|| format!("failed to flush report to {}", path.display()))?;
            }
        }
        None => {
            let stdout = std::io::stdout();
            let buffered = BufWriter::new(stdout.lock());
            if report.hygiene_renamed {
                let mut writer = SuffixStripWriter::new(buffered);
                write_json(&mut writer, report, pretty)?;
                writer.finish()?;
            } else {
                let mut writer = buffered;
                write_json(&mut writer, report, pretty)?;
                writer.write_all(b"\n")?;
                writer.flush()?;
            }
        }
    }
    Ok(())
}

fn write_json<W: Write, T: serde::Serialize>(
    writer: &mut W,
    value: &T,
    pretty: bool,
) -> serde_json::Result<()> {
    if pretty {
        serde_json::to_writer_pretty(writer, value)
    } else {
        serde_json::to_writer(writer, value)
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn diagnostic_excerpt_starts_at_the_first_error_and_is_bounded() {
        let mut message =
            String::from("build failed: Compiling a\n   Compiling b\nerror[E0004]: x");
        for line in 0..100 {
            message.push_str(&format!("\nline {line}"));
        }
        let excerpt = super::diagnostic_excerpt(&message);
        let lines = excerpt.lines().collect::<Vec<_>>();
        assert_eq!(lines[0], "build failed: Compiling a");
        assert_eq!(lines[1], "error[E0004]: x");
        assert_eq!(lines.len(), super::DIAGNOSTIC_LINE_LIMIT + 2);
        assert!(lines.last().unwrap().starts_with("(41 more lines"));
        assert_eq!(super::diagnostic_excerpt("one line"), "one line");
    }

    use std::path::PathBuf;
    use std::time::{SystemTime, UNIX_EPOCH};

    use rusi_schema::Report;

    use super::{
        AnalysisArgs, AnalysisScope, ModelingArgs, api_inventory_records, run_analysis_command,
        write_report_json,
    };

    fn inventory_signal(file: &str, function: &str, path: &str) -> rusi_schema::SecuritySignal {
        let mut signal = rusi_schema::SecuritySignal {
            category: "unsafe-code".to_string(),
            confidence: "low".to_string(),
            file_path: file.to_string(),
            ..Default::default()
        };
        signal.position.line = 1;
        signal.position.column = 1;
        signal.properties.insert("api".into(), "ptr-read".into());
        signal.properties.insert("function".into(), function.into());
        signal.properties.insert("path".into(), path.into());
        signal
    }

    #[test]
    fn inventory_records_cut_long_text_and_leave_out_files_outside_the_root() {
        let long = "x".repeat(2500);
        let report = Report {
            security_signals: vec![
                inventory_signal("src/lib.rs", &long, "std::ptr::read"),
                inventory_signal("/abs/other/lib.rs", "f", "std::ptr::read"),
                inventory_signal("C:/abs/lib.rs", "f", "std::ptr::read"),
            ],
            ..Default::default()
        };
        let (records, outside_root) = api_inventory_records(&report);
        assert_eq!(outside_root, 2);
        assert_eq!(records.len(), 1);
        assert_eq!(
            records[0].function.chars().count(),
            super::INVENTORY_TEXT_LIMIT
        );
        assert_eq!(records[0].file, "src/lib.rs");
    }

    #[test]
    fn write_report_json_defaults_to_minified_and_round_trips() {
        let mut report = Report {
            ..Default::default()
        };
        report.options.backend = "stable".to_string();

        let path = temp_report_path("stream-writer");
        write_report_json(&report, Some(path.as_path()), false).expect("streamed write succeeds");

        let written = std::fs::read_to_string(&path).expect("read streamed report");
        let _ = std::fs::remove_file(&path);

        // Default output is minified (compact), byte-identical to `to_string`.
        let expected = serde_json::to_string(&report).expect("reference serialization");
        assert_eq!(written, expected);
        // Minified output has no pretty-print indentation.
        assert!(!written.contains("\n  "));

        let parsed: Report = serde_json::from_str(&written).expect("round-trips back to Report");
        assert_eq!(parsed, report);
    }

    #[test]
    fn write_report_json_pretty_flag_indents() {
        let report = Report {
            ..Default::default()
        };

        let path = temp_report_path("stream-writer-pretty");
        write_report_json(&report, Some(path.as_path()), true).expect("streamed write succeeds");

        let written = std::fs::read_to_string(&path).expect("read streamed report");
        let _ = std::fs::remove_file(&path);

        let expected = serde_json::to_string_pretty(&report).expect("reference serialization");
        assert_eq!(written, expected);
        assert!(written.contains("\n  "));
    }

    fn fixture_path(name: &str) -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../fixtures")
            .join(name)
    }

    fn temp_report_path(name: &str) -> PathBuf {
        let timestamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("system clock is valid")
            .as_nanos();
        std::env::temp_dir().join(format!("rusi-{name}-{timestamp}.json"))
    }

    #[test]
    fn compiler_backend_cli_smoke_emits_backend_diagnostics() {
        let output_path = temp_report_path("compiler-backend-smoke");
        run_analysis_command(
            AnalysisArgs {
                deps: false,
                all_platforms: false,
                max_call_candidates: rusi_core::DEFAULT_MAX_CALL_CANDIDATES,
                max_dep_call_candidates: rusi_core::DEFAULT_MAX_DEP_CALL_CANDIDATES,
                dir: vec![fixture_path("basic-app")],
                root: None,
                discover: false,
                exclude: Vec::new(),
                backend: "compiler".to_string(),
                toolchain: "auto".to_string(),
                format: "json".to_string(),
                out: Some(output_path.clone()),
                callgraph_out: None,
                callgraph_export_format: "json".to_string(),
                dataflow_out: None,
                dataflow_export_format: "json".to_string(),
                callgraph: "static".to_string(),
                dataflow: "security".to_string(),
                tests: false,
                debug: false,
                no_cache: false,
                pretty: false,
                stats_json: None,
                modeling: ModelingArgs::default(),
            },
            AnalysisScope::Default,
        )
        .expect("compiler backend analyze succeeds");

        let report: Report = serde_json::from_str(
            &std::fs::read_to_string(&output_path).expect("read report output"),
        )
        .expect("parse report output");
        let _ = std::fs::remove_file(&output_path);

        assert_eq!(report.options.backend, "compiler");
        assert!(
            report
                .diagnostics
                .iter()
                .any(|diagnostic| diagnostic.kind == "backend-capability")
        );
        assert!(report.diagnostics.iter().any(|diagnostic| {
            diagnostic.kind == "compiler-source-evidence" || diagnostic.kind == "backend"
        }));
        assert!(report.call_graph.is_some());
        assert!(report.data_flow.is_some());
    }

    #[test]
    fn analyze_command_writes_callgraph_and_dataflow_exports() {
        let report_path = temp_report_path("export-report");
        let callgraph_path = temp_report_path("callgraph-export").with_extension("graphml");
        let dataflow_path = temp_report_path("dataflow-export").with_extension("gexf");

        run_analysis_command(
            AnalysisArgs {
                deps: false,
                all_platforms: false,
                max_call_candidates: rusi_core::DEFAULT_MAX_CALL_CANDIDATES,
                max_dep_call_candidates: rusi_core::DEFAULT_MAX_DEP_CALL_CANDIDATES,
                dir: vec![fixture_path("basic-app")],
                root: None,
                discover: false,
                exclude: Vec::new(),
                backend: "stable".to_string(),
                toolchain: "auto".to_string(),
                format: "json".to_string(),
                out: Some(report_path.clone()),
                callgraph_out: Some(callgraph_path.clone()),
                callgraph_export_format: "graphml".to_string(),
                dataflow_out: Some(dataflow_path.clone()),
                dataflow_export_format: "gexf".to_string(),
                callgraph: "static".to_string(),
                dataflow: "security".to_string(),
                tests: false,
                debug: false,
                no_cache: false,
                pretty: false,
                stats_json: None,
                modeling: ModelingArgs::default(),
            },
            AnalysisScope::Default,
        )
        .expect("analysis with exports succeeds");

        let callgraph_export =
            std::fs::read_to_string(&callgraph_path).expect("read callgraph export");
        let dataflow_export =
            std::fs::read_to_string(&dataflow_path).expect("read dataflow export");

        assert!(callgraph_export.contains("<graphml"));
        assert!(callgraph_export.contains("sourcePurl"));
        assert!(dataflow_export.contains("<gexf"));
        assert!(dataflow_export.contains("targetPurl"));

        let _ = std::fs::remove_file(report_path);
        let _ = std::fs::remove_file(callgraph_path);
        let _ = std::fs::remove_file(dataflow_path);
    }
}
