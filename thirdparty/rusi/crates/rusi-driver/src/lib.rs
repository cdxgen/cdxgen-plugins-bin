use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use anyhow::{Context, Result};
use cargo_metadata::{Metadata, MetadataCommand, Package};
use indexmap::IndexMap;
use proc_macro2::Span;
use quote::ToTokens;
use rusi_core::cache_dir::{create_owner_only_dir, rusi_cache_base};
use rusi_core::network;
use rusi_core::read_only::{
    LOCKFILE_PATH_ENV, PrivateLockfile, external_build_dir, is_writable_dir,
};
use rusi_core::{AnalyzeOptionsInput, CompilerBackendPayload};
use rusi_schema::{
    CallGraph, CompilerEvidence, CryptoComponent, CryptoEvidence, CryptoFinding, CryptoLibrary,
    CryptoMaterial, DataFlowEvidence, DataFlowStats, Declaration, Diagnostic, FileEvidence,
    GraphStats, ImportUsage, LibraryUsage, Position, SecuritySignal, WrapperWorkCounts,
    relative_display_path, stable_id,
};
use serde::{Deserialize, Serialize};
use syn::spanned::Spanned;
use syn::visit::Visit;
use syn::{
    Attribute, Expr, ExprLit, File, ForeignItem, ImplItemFn, ItemFn, ItemForeignMod, ItemImpl,
    ItemMacro, ItemMod, ItemStatic, Lit, LitStr, Meta, ReturnType, Signature, Token,
};

mod compiler_cache;

pub const BACKEND_KIND_STUB: &str = "compiler-stub";
pub const BACKEND_KIND_EMBEDDED: &str = "compiler-embedded";
pub const DRIVER_PROTOCOL_VERSION: &str = "rusi.driver/v0";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DriverOptions {
    pub analysis_root: PathBuf,
    pub call_graph_mode: String,
    pub data_flow_mode: String,
    pub include_tests: bool,
    pub rustc_toolchain: String,
    pub debug: bool,
    /// Ceiling on call-graph edges per ambiguous call site, which bounds the
    /// compiler backend's trait-callback fan-out the way it bounds the stable
    /// backend's over-approximated sites.
    pub max_call_candidates: usize,
    /// Run without the payload cache: the embedded build directory is
    /// cleared and rebuilt, and no payloads are read or stored. Set by
    /// `--no-cache`, or by a non-empty `RUSI_NO_CACHE`.
    pub no_cache: bool,
    /// Run the compiler backend's memory-safety fact passes and rules. The
    /// findings land on the report's `memory_safety_findings`. Set by the
    /// `memory-safety` command.
    pub memory_safety: bool,
    /// The `--memory-api-config` file: adds or replaces unsafe API
    /// inventory entries by name.
    pub memory_api_config: Option<String>,
}

impl DriverOptions {
    pub fn from_analyze_options(options: &AnalyzeOptionsInput) -> Self {
        Self {
            analysis_root: options.dir.clone(),
            call_graph_mode: options.call_graph_mode.clone(),
            data_flow_mode: options.data_flow_mode.clone(),
            include_tests: options.include_tests,
            rustc_toolchain: "auto".to_string(),
            debug: options.debug,
            max_call_candidates: options.max_call_candidates,
            no_cache: options.no_cache,
            memory_safety: options.memory_safety,
            memory_api_config: options
                .memory_api_config
                .as_ref()
                .map(|path| path.to_string_lossy().to_string()),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
pub struct DriverCapabilities {
    pub rustup_available: bool,
    pub available_toolchains: Vec<String>,
    pub requested_toolchain: String,
    pub resolved_toolchain: String,
    pub toolchain_available: bool,
    pub nightly_toolchain: bool,
    /// `rustc` release triple parsed out of `rustc_version`, as
    /// `major.minor.patch`. `None` when the version string could not be
    /// parsed, which is treated as "unknown" rather than "too old".
    #[serde(default)]
    pub rustc_release: Option<String>,
    /// Whether the resolved toolchain is at or above
    /// [`RUSTC_PRIVATE_VERSION_FLOOR`]. `true` when the version is unknown, so
    /// an unparseable version never silently disables the compiler backend.
    #[serde(default = "default_true")]
    pub rustc_version_supported: bool,
    /// Whether `rustc-dev` and `rust-src` are installed for the resolved
    /// toolchain. These are what the compiler backend actually links against.
    #[serde(default)]
    pub rustc_private_components: bool,
    pub embedded_backend_supported: bool,
    pub source_evidence_collected: bool,
    pub native_interop_collected: bool,
    pub mir_evidence_collected: bool,
    pub rustc_version: String,
    pub cargo_version: String,
    pub host: String,
}

impl DriverCapabilities {
    /// The installed toolchain that `--toolchain` named, whose cargo then
    /// reads the project's metadata. `auto` leaves that to the default cargo,
    /// which follows the project's own `rust-toolchain.toml`.
    fn named_toolchain(&self) -> Option<&str> {
        (self.rustup_available && self.toolchain_available && self.requested_toolchain != "auto")
            .then_some(self.resolved_toolchain.as_str())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct DriverProtocolEnvelope {
    pub protocol_version: String,
    pub backend_kind: String,
    pub analysis_root: String,
    pub capabilities: DriverCapabilities,
    pub payload: DriverProtocolPayload,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
pub struct DriverProtocolPayload {
    pub diagnostics: Vec<Diagnostic>,
    pub files: Vec<FileEvidence>,
    pub imports: Vec<ImportUsage>,
    pub declarations: Vec<Declaration>,
    pub usages: Vec<LibraryUsage>,
    pub security_signals: Vec<SecuritySignal>,
    pub crypto: Option<CryptoEvidence>,
    pub call_graph: Option<CallGraph>,
    pub data_flow: Option<DataFlowEvidence>,
    /// The memory-safety findings of the run. Absent on envelopes written
    /// before the field existed.
    #[serde(default)]
    pub memory_safety_findings: Vec<rusi_schema::memsafe::MemorySafetyFinding>,
    /// Work counters the wrapper's data-flow passes measured, summed over the
    /// crate artifacts. `None` when the wrapper predates the counters.
    #[serde(default)]
    pub work_counts: Option<WrapperWorkCounts>,
}

impl DriverProtocolEnvelope {
    pub fn from_payload(
        options: &DriverOptions,
        backend_kind: &str,
        capabilities: DriverCapabilities,
        payload: DriverProtocolPayload,
    ) -> Self {
        Self {
            protocol_version: DRIVER_PROTOCOL_VERSION.to_string(),
            backend_kind: backend_kind.to_string(),
            analysis_root: options.analysis_root.display().to_string(),
            capabilities,
            payload,
        }
    }

    pub fn into_compiler_payload(self) -> CompilerBackendPayload {
        CompilerBackendPayload {
            rustc_version: known_version(&self.capabilities.rustc_version),
            cargo_version: known_version(&self.capabilities.cargo_version),
            toolchain: self.capabilities.named_toolchain().map(str::to_string),
            diagnostics: self.payload.diagnostics,
            files: self.payload.files,
            imports: self.payload.imports,
            declarations: self.payload.declarations,
            usages: self.payload.usages,
            security_signals: self.payload.security_signals,
            crypto: self.payload.crypto,
            call_graph: self.payload.call_graph,
            data_flow: self.payload.data_flow,
            memory_safety_findings: self.payload.memory_safety_findings,
            work_counts: self.payload.work_counts,
        }
    }

    pub fn write_to_path(&self, output_path: &Path) -> Result<()> {
        let file = fs::File::create(output_path)
            .with_context(|| format!("failed to create {}", output_path.display()))?;
        let mut writer = std::io::BufWriter::new(file);
        // Intermediate driver-protocol artifact: minified to keep the temp file
        // small and fast to (de)serialize.
        serde_json::to_writer(&mut writer, self)
            .with_context(|| format!("failed to write {}", output_path.display()))?;
        writer
            .flush()
            .with_context(|| format!("failed to flush {}", output_path.display()))
    }

    pub fn read_from_path(path: &Path) -> Result<Self> {
        // Read through a buffered reader instead of `read_to_string`: the
        // envelope holds the whole per-crate evidence, and a second copy of it
        // as a `String` only raised the peak beside the parsed value.
        let file =
            fs::File::open(path).with_context(|| format!("failed to read {}", path.display()))?;
        let reader = std::io::BufReader::new(file);
        let envelope: Self = serde_json::from_reader(reader)
            .with_context(|| format!("failed to parse driver protocol from {}", path.display()))?;
        Ok(envelope)
    }
}

#[derive(Debug, Clone, Default)]
struct NativeInteropEvidence {
    files: Vec<FileEvidence>,
    declarations: Vec<Declaration>,
    usages: Vec<LibraryUsage>,
    security_signals: Vec<SecuritySignal>,
    foreign_symbols: HashMap<String, ForeignFunctionInfo>,
}

#[allow(dead_code)]
#[derive(Debug, Clone)]
struct ForeignFunctionInfo {
    declaration: Declaration,
    parameter_types: Vec<String>,
    abi: String,
    link_name: Option<String>,
}

#[derive(Debug, Clone)]
struct PackageContext {
    package_name: String,
    crate_name: String,
    root_dir: PathBuf,
    src_dir: PathBuf,
}

#[derive(Debug, Clone)]
struct NativeFileContext {
    package_name: String,
    package_path: String,
    relative_file_path: String,
    module_path: Vec<String>,
}

/// Runs the compiler backend over `options.analysis_root`.
///
/// It runs on its own thread with [`rusi_core::analysis_stack_size`] bytes of
/// stack, whatever thread calls it, because it parses every source file with
/// `syn` to find native interop, and a deeply nested expression that rustc
/// accepts overflowed the main thread's stack there.
pub fn run_driver(options: &DriverOptions) -> Result<DriverProtocolEnvelope> {
    rusi_core::on_analysis_stack(|| run_driver_on_this_thread(options))?
}

fn run_driver_on_this_thread(options: &DriverOptions) -> Result<DriverProtocolEnvelope> {
    let analysis_root = fs::canonicalize(&options.analysis_root).with_context(|| {
        format!(
            "failed to resolve compiler backend root {}",
            options.analysis_root.display()
        )
    })?;
    debug_log(
        options.debug,
        format_args!("pass=compiler-driver root={}", analysis_root.display()),
    );
    if network::is_offline(&analysis_root) {
        network::require_toolchain(&analysis_root, None)?;
        if options.rustc_toolchain != "auto" {
            network::require_toolchain(&analysis_root, Some(&options.rustc_toolchain))?;
        }
    }
    debug_log(
        options.debug,
        format_args!("pass=compiler-capability-detection"),
    );
    let mut capabilities = detect_capabilities(options, &analysis_root);
    let metadata = load_metadata(&analysis_root, capabilities.named_toolchain())?;
    let mut payload = DriverProtocolPayload::default();
    payload
        .diagnostics
        .push(capability_summary_diagnostic(&analysis_root, &capabilities));
    if let Some(diagnostic) = toolchain_floor_diagnostic(&analysis_root, &capabilities) {
        payload.diagnostics.push(diagnostic);
    }

    let mut backend_kind = BACKEND_KIND_STUB;

    if capabilities.embedded_backend_supported {
        debug_log(
            options.debug,
            format_args!("pass=embedded-compiler-backend"),
        );
        match collect_embedded_compiler_evidence(
            &analysis_root,
            metadata.workspace_root.as_std_path(),
            options,
            &capabilities,
        ) {
            Ok(evidence) => {
                capabilities.source_evidence_collected = !evidence.declarations.is_empty();
                capabilities.mir_evidence_collected =
                    evidence.call_graph.is_some() || evidence.data_flow.is_some();
                merge_file_evidence(&mut payload.files, evidence.files);
                extend_unique_imports(&mut payload.imports, evidence.imports);
                extend_unique_declarations(&mut payload.declarations, evidence.declarations);
                extend_unique_usages(&mut payload.usages, evidence.usages);
                extend_unique_security_signals(
                    &mut payload.security_signals,
                    evidence.security_signals,
                );
                merge_crypto_evidence(&mut payload.crypto, evidence.crypto);
                payload.call_graph = evidence.call_graph;
                payload.data_flow = evidence.data_flow;
                payload.memory_safety_findings = evidence.memory_safety_findings;
                payload.work_counts = evidence.work_counts;
                payload.diagnostics.extend(evidence.diagnostics);
                payload.diagnostics.push(Diagnostic {
                    kind: "compiler-source-evidence".to_string(),
                    message: format!(
                        "collected compiler source, callgraph, and MIR slicing evidence via embedded rustc callbacks using toolchain {}",
                        capabilities.resolved_toolchain
                    ),
                    package_path: None,
                    file_path: None,
                    position: Some(Position {
                        filename: analysis_root.display().to_string(),
                        line: 0,
                        column: 0,
                    }),
                });
                backend_kind = BACKEND_KIND_EMBEDDED;
            }
            Err(error) => payload.diagnostics.push(Diagnostic {
                kind: "backend-error".to_string(),
                message: format!("embedded compiler backend could not collect evidence: {error:#}"),
                package_path: None,
                file_path: None,
                position: Some(Position {
                    filename: analysis_root.display().to_string(),
                    line: 0,
                    column: 0,
                }),
            }),
        }
    }

    debug_log(options.debug, format_args!("pass=native-interop-scan"));
    match collect_native_interop_evidence(
        &analysis_root,
        &metadata,
        options.include_tests,
        options.debug,
    ) {
        Ok(evidence) => {
            capabilities.native_interop_collected =
                !evidence.declarations.is_empty() || !evidence.usages.is_empty();
            merge_file_evidence(&mut payload.files, evidence.files);
            extend_unique_declarations(&mut payload.declarations, evidence.declarations);
            extend_unique_usages(&mut payload.usages, evidence.usages);
            extend_unique_security_signals(
                &mut payload.security_signals,
                evidence.security_signals,
            );
            if capabilities.native_interop_collected {
                payload.diagnostics.push(Diagnostic {
                    kind: "native-interop".to_string(),
                    message: format!(
                        "collected native interop evidence for {} foreign symbol(s)",
                        evidence.foreign_symbols.len()
                    ),
                    package_path: None,
                    file_path: None,
                    position: Some(Position {
                        filename: analysis_root.display().to_string(),
                        line: 0,
                        column: 0,
                    }),
                });
            }
        }
        Err(error) => payload.diagnostics.push(Diagnostic {
            kind: "backend-error".to_string(),
            message: format!(
                "compiler backend could not collect native interop evidence: {error:#}"
            ),
            package_path: None,
            file_path: None,
            position: Some(Position {
                filename: analysis_root.display().to_string(),
                line: 0,
                column: 0,
            }),
        }),
    }

    if backend_kind == BACKEND_KIND_STUB {
        payload.diagnostics.push(Diagnostic {
            kind: "backend".to_string(),
            message: format!(
                "compiler backend selected for {}; embedded rustc support is unavailable for resolved toolchain {}",
                analysis_root.display(),
                capabilities.resolved_toolchain
            ),
            package_path: None,
            file_path: None,
            position: Some(Position {
                filename: analysis_root.display().to_string(),
                line: 0,
                column: 0,
            }),
        });
    }

    enrich_payload_purls(&metadata, &mut payload);
    debug_log(options.debug, format_args!("pass=compiler-driver-done"));

    Ok(DriverProtocolEnvelope::from_payload(
        options,
        backend_kind,
        capabilities,
        payload,
    ))
}

fn debug_log(enabled: bool, args: std::fmt::Arguments<'_>) {
    if enabled {
        eprintln!("rusi debug: {args}");
    }
}

fn load_metadata(dir: &Path, toolchain: Option<&str>) -> Result<Metadata> {
    let mut command = MetadataCommand::new();
    command.current_dir(dir);
    network::exec_metadata(command, toolchain, network::is_offline(dir), None)
        .context("cargo metadata failed for compiler backend")
}

/// Lowest `rustc` release whose `rustc_private` API surface the compiler
/// backend compiles against.
///
/// The backend links `rustc_driver`, `rustc_middle`, and friends, which carry
/// no stability guarantee and change shape most releases. Rust 1.98 is the
/// floor because `rustc_type_ir`'s `EarlyBinder::bind` gained a context
/// parameter there; earlier toolchains fail to build the wrapper.
///
/// Raise this whenever the wrapper adopts a newer `rustc_private` signature.
pub const RUSTC_PRIVATE_VERSION_FLOOR: (u64, u64, u64) = (1, 98, 0);

fn default_true() -> bool {
    true
}

/// Parse the release triple out of `rustc -Vv` / `rustc -V` output.
///
/// The first line has the shape `rustc 1.98.0 (88d9e12ae 2026-08-18)`, and on
/// pre-release channels the version carries a suffix — `1.100.0-nightly`,
/// `1.98.0-beta.3` — which is discarded so the numeric comparison still works.
/// Returns `None` for anything that does not parse, including the literal
/// `"unknown"` that [`capture_command_output`] yields when `rustc` is absent.
fn parse_rustc_release(version_output: &str) -> Option<(u64, u64, u64)> {
    let first_line = version_output.lines().next()?;
    let version_token = first_line
        .strip_prefix("rustc ")?
        .split_whitespace()
        .next()?;
    // Drop any `-nightly` / `-beta.N` pre-release suffix.
    let numeric = version_token
        .split_once('-')
        .map_or(version_token, |(head, _)| head);
    let mut parts = numeric.split('.');
    let major = parts.next()?.parse().ok()?;
    let minor = parts.next()?.parse().ok()?;
    // A two-component version such as `1.98` is read as `1.98.0`.
    let patch = match parts.next() {
        Some(value) => value.parse().ok()?,
        None => 0,
    };
    if parts.next().is_some() {
        return None;
    }
    Some((major, minor, patch))
}

/// Render a release triple the way `rustc` spells it.
fn format_rustc_release(release: (u64, u64, u64)) -> String {
    let (major, minor, patch) = release;
    format!("{major}.{minor}.{patch}")
}

/// Whether the compiler backend can run, and why not when it cannot.
#[derive(Debug, Clone, PartialEq, Eq)]
struct BackendSupport {
    rustc_release: Option<String>,
    rustc_version_supported: bool,
    rustc_private_components: bool,
    embedded_backend_supported: bool,
}

/// Decide whether the compiler backend is usable, from probe output alone.
///
/// Kept free of process spawning so the decision is testable on every
/// platform: `installed_components` is verbatim `rustup component list
/// --installed` output and `rustc_version` is verbatim `rustc -Vv` output.
///
/// The backend needs the `rustc_private` libraries, not a nightly *channel*. A
/// stable toolchain carrying `rustc-dev` and `rust-src` builds the wrapper
/// fine once `RUSTC_BOOTSTRAP` unlocks `#![feature(rustc_private)]` — and
/// those two components are exactly what `rust-toolchain.toml` asks rustup to
/// install for the pinned *stable* channel. Gating on the channel name instead
/// made the backend unreachable on the very toolchain the repository pins.
fn evaluate_backend_support(
    toolchain_available: bool,
    installed_components: &str,
    rustc_version: &str,
) -> BackendSupport {
    let rustc_private_components =
        installed_components.contains("rustc-dev") && installed_components.contains("rust-src");
    let parsed_release = parse_rustc_release(rustc_version);
    // An unparseable version must not disable the backend: we would rather
    // attempt the build and surface a real compiler error than silently
    // degrade to a stable-only analysis that looks like a successful run.
    let rustc_version_supported =
        parsed_release.is_none_or(|release| release >= RUSTC_PRIVATE_VERSION_FLOOR);
    BackendSupport {
        rustc_release: parsed_release.map(format_rustc_release),
        rustc_version_supported,
        rustc_private_components,
        embedded_backend_supported: toolchain_available
            && rustc_private_components
            && rustc_version_supported,
    }
}

fn detect_capabilities(options: &DriverOptions, analysis_root: &Path) -> DriverCapabilities {
    let offline = network::is_offline(analysis_root);
    let rustup_output = capture_command_output("rustup", &["toolchain", "list"], offline);
    let rustup_available = !rustup_output.is_empty() && rustup_output != "unknown";
    let available_toolchains = if rustup_available {
        rustup_output
            .lines()
            .map(|line| {
                line.split_whitespace()
                    .next()
                    .unwrap_or_default()
                    .to_string()
            })
            .filter(|line| !line.is_empty())
            .collect::<Vec<_>>()
    } else {
        Vec::new()
    };
    let requested_toolchain = options.rustc_toolchain.clone();
    let resolved_toolchain = resolve_toolchain(&requested_toolchain, &available_toolchains);
    let toolchain_available = if rustup_available {
        if requested_toolchain == "auto" {
            !resolved_toolchain.is_empty()
        } else {
            available_toolchains.iter().any(|toolchain| {
                toolchain == &resolved_toolchain || toolchain.starts_with(&resolved_toolchain)
            })
        }
    } else {
        requested_toolchain == "auto" || requested_toolchain == "stable"
    };
    let nightly_toolchain = resolved_toolchain.contains("nightly");
    let installed_components = if rustup_available && !resolved_toolchain.is_empty() {
        capture_command_output(
            "rustup",
            &[
                "component",
                "list",
                "--installed",
                "--toolchain",
                &resolved_toolchain,
            ],
            offline,
        )
    } else {
        String::new()
    };
    let rustc_version =
        capture_toolchain_rustc_version(&resolved_toolchain, rustup_available, offline);
    let support =
        evaluate_backend_support(toolchain_available, &installed_components, &rustc_version);
    let cargo_version =
        capture_toolchain_cargo_version(&resolved_toolchain, rustup_available, offline);
    let host = detect_host(
        analysis_root,
        &resolved_toolchain,
        rustup_available,
        offline,
    );

    DriverCapabilities {
        rustup_available,
        available_toolchains,
        requested_toolchain,
        resolved_toolchain,
        toolchain_available,
        nightly_toolchain,
        rustc_release: support.rustc_release,
        rustc_version_supported: support.rustc_version_supported,
        rustc_private_components: support.rustc_private_components,
        embedded_backend_supported: support.embedded_backend_supported,
        source_evidence_collected: false,
        native_interop_collected: false,
        mir_evidence_collected: false,
        rustc_version,
        cargo_version,
        host,
    }
}

fn capability_summary_diagnostic(root: &Path, capabilities: &DriverCapabilities) -> Diagnostic {
    Diagnostic {
        kind: "backend-capability".to_string(),
        message: format!(
            "compiler backend capability detection: requested={}, resolved={}, rustupAvailable={}, toolchainAvailable={}, nightly={}, rustcRelease={}, rustcVersionSupported={}, rustcPrivateComponents={}, embeddedBackend={}, host={}",
            capabilities.requested_toolchain,
            capabilities.resolved_toolchain,
            capabilities.rustup_available,
            capabilities.toolchain_available,
            capabilities.nightly_toolchain,
            capabilities.rustc_release.as_deref().unwrap_or("unknown"),
            capabilities.rustc_version_supported,
            capabilities.rustc_private_components,
            capabilities.embedded_backend_supported,
            capabilities.host
        ),
        package_path: None,
        file_path: None,
        position: Some(Position {
            filename: root.display().to_string(),
            line: 0,
            column: 0,
        }),
    }
}

/// Explain, in the report, why the compiler backend is unavailable.
///
/// Without this the only symptom of a too-old toolchain or a missing
/// `rustc-dev` was a silently stable-only analysis, which looks identical to a
/// successful run with fewer findings. Returns `None` when the backend is
/// usable, so a healthy run adds no noise.
fn toolchain_floor_diagnostic(
    root: &Path,
    capabilities: &DriverCapabilities,
) -> Option<Diagnostic> {
    if capabilities.embedded_backend_supported {
        return None;
    }
    let floor = format_rustc_release(RUSTC_PRIVATE_VERSION_FLOOR);
    let reason = if !capabilities.toolchain_available {
        format!(
            "toolchain '{}' is not installed",
            capabilities.resolved_toolchain
        )
    } else if !capabilities.rustc_version_supported {
        format!(
            "rustc {} is older than the {floor} required by the rustc_private APIs the compiler backend links against; upgrade the '{}' toolchain",
            capabilities
                .rustc_release
                .as_deref()
                .unwrap_or("(unparseable)"),
            capabilities.resolved_toolchain
        )
    } else {
        format!(
            "toolchain '{}' is missing the rustc-dev and rust-src components; install them with: rustup component add rustc-dev rust-src --toolchain {}",
            capabilities.resolved_toolchain, capabilities.resolved_toolchain
        )
    };
    Some(Diagnostic {
        kind: "backend-unsupported".to_string(),
        message: format!("compiler backend unavailable: {reason}"),
        package_path: None,
        file_path: None,
        position: Some(Position {
            filename: root.display().to_string(),
            line: 0,
            column: 0,
        }),
    })
}

/// The toolchain `auto` stands for: the rolling nightly when it is
/// installed, else the newest dated nightly, else stable.
///
/// A dated nightly (`nightly-2026-08-21-<host>`) is returned by its full
/// name, because `cargo +nightly` and `rustup run nightly` reach only the
/// rolling one: a machine or CI job that installs just a pinned nightly would
/// otherwise be sent to a toolchain it does not have.
fn resolve_toolchain(requested: &str, available_toolchains: &[String]) -> String {
    if requested != "auto" {
        return requested.to_string();
    }
    let (dated, rolling): (Vec<&String>, Vec<&String>) = available_toolchains
        .iter()
        .filter(|toolchain| toolchain.starts_with("nightly"))
        .partition(|toolchain| is_dated_nightly(toolchain));
    if !rolling.is_empty() {
        return "nightly".to_string();
    }
    // Dated names order by their date.
    if let Some(newest) = dated.into_iter().max() {
        return newest.clone();
    }
    if available_toolchains
        .iter()
        .any(|toolchain| toolchain.starts_with("stable"))
    {
        return "stable".to_string();
    }
    "stable".to_string()
}

/// Whether `toolchain` names a nightly of a given date, `nightly-YYYY-MM-DD`
/// with or without a host triple after it.
fn is_dated_nightly(toolchain: &str) -> bool {
    let Some(date) = toolchain
        .strip_prefix("nightly-")
        .and_then(|rest| rest.get(..10))
    else {
        return false;
    };
    date.bytes().enumerate().all(|(index, byte)| match index {
        4 | 7 => byte == b'-',
        _ => byte.is_ascii_digit(),
    })
}

/// The first line of captured version output (`rustc -Vv` puts the release
/// there), or `None` when the command failed.
fn known_version(captured: &str) -> Option<String> {
    let first = captured.lines().next()?.trim();
    (!first.is_empty() && first != "unknown").then(|| first.to_string())
}

fn capture_toolchain_rustc_version(
    toolchain: &str,
    rustup_available: bool,
    offline: bool,
) -> String {
    if rustup_available && !toolchain.is_empty() {
        let value = capture_command_output("rustup", &["run", toolchain, "rustc", "-Vv"], offline);
        if value != "unknown" && !value.is_empty() {
            return value;
        }
    }
    capture_command_output("rustc", &["-Vv"], offline)
}

fn capture_toolchain_cargo_version(
    toolchain: &str,
    rustup_available: bool,
    offline: bool,
) -> String {
    if rustup_available && !toolchain.is_empty() {
        let toolchain_arg = format!("+{toolchain}");
        let value = capture_command_output("cargo", &[&toolchain_arg, "-V"], offline);
        if value != "unknown" && !value.is_empty() {
            return value;
        }
    }
    capture_command_output("cargo", &["-V"], offline)
}

fn detect_host(
    _analysis_root: &Path,
    toolchain: &str,
    rustup_available: bool,
    offline: bool,
) -> String {
    let version = capture_toolchain_rustc_version(toolchain, rustup_available, offline);
    version
        .lines()
        .find_map(|line| line.strip_prefix("host: "))
        .map(|value| value.trim().to_string())
        .unwrap_or_else(|| format!("{}-{}", std::env::consts::ARCH, std::env::consts::OS))
}

fn capture_command_output(binary: &str, args: &[&str], offline: bool) -> String {
    let run = |program: &std::ffi::OsStr| {
        let mut command = Command::new(program);
        network::guard(&mut command, offline);
        command.args(args).output()
    };
    run(binary.as_ref())
        .or_else(|error| {
            // Portable installs put rustup and cargo in the user's cargo
            // home without adding it to PATH, which non-interactive
            // sessions do not read. A bare lookup that fails for one of
            // the two tool binaries falls back to that home.
            let looks_like_tool = binary == "rustup" || binary == "cargo";
            let not_found = error.kind() == std::io::ErrorKind::NotFound;
            if !(looks_like_tool && not_found) {
                return Err(error);
            }
            let home = std::env::var_os("CARGO_HOME")
                .map(std::path::PathBuf::from)
                .or_else(|| {
                    std::env::var_os("HOME")
                        .or_else(|| std::env::var_os("USERPROFILE"))
                        .map(|home| std::path::PathBuf::from(home).join(".cargo"))
                });
            match home {
                Some(dir) => run(dir.join("bin").join(binary).as_os_str()),
                None => Err(error),
            }
        })
        .ok()
        .and_then(|output| {
            if output.status.success() {
                String::from_utf8(output.stdout).ok()
            } else {
                None
            }
        })
        .map(|value| value.trim().to_string())
        .unwrap_or_else(|| "unknown".to_string())
}

fn cargo_check_target_args(include_tests: bool) -> &'static [&'static str] {
    if include_tests {
        &["--all-targets"]
    } else {
        &[]
    }
}

/// Sources needed to build `rusi-rustc-wrapper` outside the rusi checkout.
///
/// A released `rusi` binary runs on machines that have no rusi source tree, so
/// `CARGO_MANIFEST_DIR` (baked in at compile time, e.g. the CI runner path)
/// cannot be relied on. The wrapper must be compiled against the user's own
/// toolchain, so it is shipped as source and materialized on demand.
const EMBEDDED_WRAPPER_FILES: &[(&str, &str)] = &[
    ("Cargo.lock", include_str!("../../../Cargo.lock")),
    (
        "crates/rusi-rustc-wrapper/Cargo.toml",
        include_str!("../../rusi-rustc-wrapper/Cargo.toml"),
    ),
    // Probes the toolchain's `rustc_private` API shape; the wrapper does not
    // compile on toolchains past an API fork without the cfgs it sets.
    (
        "crates/rusi-rustc-wrapper/build.rs",
        include_str!("../../rusi-rustc-wrapper/build.rs"),
    ),
    (
        "crates/rusi-rustc-wrapper/src/main.rs",
        include_str!("../../rusi-rustc-wrapper/src/main.rs"),
    ),
    // The crate entry point, which the wrapper's Cargo.toml bin target names;
    // it includes main.rs as the engine or builds the stub when the build
    // script found rustc_private unavailable. Leaving it out of the list
    // makes a wrapper built from the embedded sources fail with a missing
    // file.
    (
        "crates/rusi-rustc-wrapper/src/wrapper_main.rs",
        include_str!("../../rusi-rustc-wrapper/src/wrapper_main.rs"),
    ),
    // A module of the wrapper the macro attribution lives in; leaving it out
    // of the list makes a wrapper built from the embedded sources fail with a
    // missing module.
    (
        "crates/rusi-rustc-wrapper/src/macro_origin.rs",
        include_str!("../../rusi-rustc-wrapper/src/macro_origin.rs"),
    ),
    // The memory-safety fact passes and rules; declared as a module by the
    // wrapper's main.rs, so leaving it out makes a wrapper built from the
    // embedded sources fail with a missing module.
    (
        "crates/rusi-rustc-wrapper/src/memory_safety.rs",
        include_str!("../../rusi-rustc-wrapper/src/memory_safety.rs"),
    ),
    (
        "crates/rusi-schema/Cargo.toml",
        include_str!("../../rusi-schema/Cargo.toml"),
    ),
    (
        "crates/rusi-schema/src/lib.rs",
        include_str!("../../rusi-schema/src/lib.rs"),
    ),
    (
        "crates/rusi-schema/src/fixpoint.rs",
        include_str!("../../rusi-schema/src/fixpoint.rs"),
    ),
    // The memory-safety finding model, which the schema's lib.rs declares
    // as a module, and the two data files it compiles in.
    (
        "crates/rusi-schema/src/memsafe.rs",
        include_str!("../../rusi-schema/src/memsafe.rs"),
    ),
    (
        "crates/rusi-schema/src/memory-apis.json",
        include_str!("../../rusi-schema/src/memory-apis.json"),
    ),
    (
        "crates/rusi-schema/src/memsafe-rules.json",
        include_str!("../../rusi-schema/src/memsafe-rules.json"),
    ),
];

/// The cargo profile the analysed project is checked with.
const CHECK_PROFILE: &str = "dev";

/// The cargo profile the embedded wrapper is built with.
const WRAPPER_PROFILE: &str = "rusi-wrapper";

/// The `[profile.rusi-wrapper]` table, shared by the materialized manifest and
/// the real workspace manifest (a test holds the two together).
///
/// The wrapper is the MIR data-flow engine the compiler backend runs, so it is
/// built optimized; cargo's default dev profile left every analysis running
/// unoptimized code. The release profile's size-first `opt-level`, LTO and
/// single codegen unit would only make the one-time build on a user's machine
/// slower, and the wrapper keeps unwinding like the rustc it is linked into.
macro_rules! wrapper_profile_toml {
    () => {
        "[profile.rusi-wrapper]\n\
         inherits = \"release\"\n\
         opt-level = 2\n\
         lto = false\n\
         codegen-units = 16\n\
         panic = \"unwind\"\n"
    };
}

/// Workspace manifest for the materialized wrapper sources. Mirrors the
/// `[workspace.package]` and dependency versions of the real workspace that the
/// member manifests inherit from, and its wrapper profile.
const EMBEDDED_WRAPPER_WORKSPACE_MANIFEST: &str = concat!(
    "[workspace]\n",
    "members = [\"crates/rusi-schema\", \"crates/rusi-rustc-wrapper\"]\n",
    "resolver = \"2\"\n\n",
    "[workspace.package]\n",
    "version = \"",
    env!("CARGO_PKG_VERSION"),
    "\"\n",
    "edition = \"2024\"\n",
    "license = \"MIT\"\n\n",
    "[workspace.dependencies]\n",
    "anyhow = \"1\"\n",
    "indexmap = { version = \"2\", features = [\"serde\"] }\n",
    "serde = { version = \"1\", features = [\"derive\"] }\n",
    "serde_json = { version = \"1\", features = [\"preserve_order\"] }\n",
    "sha2 = \"0.11\"\n\n",
    wrapper_profile_toml!(),
);

fn has_wrapper_sources(root: &Path) -> bool {
    root.join("Cargo.toml").is_file()
        && root.join("crates/rusi-rustc-wrapper/src/main.rs").is_file()
}

/// True when the crate sources under `root` are exactly the ones embedded in
/// this binary. `Cargo.lock` is left out: cargo trims the embedded whole-
/// workspace lockfile to the two crates on the first build, and rewriting it
/// on every run would race concurrent builds of the same tree.
fn embedded_sources_match(root: &Path) -> bool {
    EMBEDDED_WRAPPER_FILES
        .iter()
        .filter(|(relative, _)| *relative != "Cargo.lock")
        .all(|(relative, contents)| {
            fs::read_to_string(root.join(relative)).is_ok_and(|existing| existing == *contents)
        })
}

/// Resolves the workspace used to build the embedded wrapper, in order:
/// `RUSI_WRAPPER_SOURCE`, the compile-time checkout when it still holds the
/// sources this binary was built from (development builds), then the sources
/// embedded in this binary, written to the rusi cache directory.
fn rusi_workspace_root(debug: bool) -> Result<PathBuf> {
    if let Some(dir) = std::env::var_os("RUSI_WRAPPER_SOURCE").filter(|v| !v.is_empty()) {
        let dir = PathBuf::from(dir);
        if has_wrapper_sources(&dir) {
            return Ok(dir);
        }
        return Err(anyhow::anyhow!(
            "RUSI_WRAPPER_SOURCE={} does not contain the rusi-rustc-wrapper sources",
            dir.display()
        ));
    }
    // A checkout edited after this binary was built would otherwise yield a
    // wrapper that disagrees with the driver's protocol expectations.
    let checkout = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
    if has_wrapper_sources(&checkout) && embedded_sources_match(&checkout) {
        return Ok(checkout.canonicalize().unwrap_or(checkout));
    }
    let root = embedded_wrapper_cache_dir()?;
    materialize_embedded_wrapper(&root)?;
    debug_log(
        debug,
        format_args!("pass=embedded-wrapper-source root={}", root.display()),
    );
    Ok(root)
}

/// Cache directory keyed by version and a content hash, so a rebuilt binary
/// with changed wrapper sources never reuses a stale tree.
fn embedded_wrapper_cache_dir() -> Result<PathBuf> {
    // FNV-1a: stable across Rust releases, unlike `DefaultHasher`.
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    let mut feed = |bytes: &[u8]| {
        for byte in bytes {
            hash ^= u64::from(*byte);
            hash = hash.wrapping_mul(0x0100_0000_01b3);
        }
    };
    feed(EMBEDDED_WRAPPER_WORKSPACE_MANIFEST.as_bytes());
    for (path, contents) in EMBEDDED_WRAPPER_FILES {
        feed(path.as_bytes());
        feed(contents.as_bytes());
    }
    Ok(rusi_cache_base()?.join(format!(
        "wrapper-src-{}-{hash:016x}",
        env!("CARGO_PKG_VERSION")
    )))
}

fn materialized_tree_is_current(root: &Path) -> bool {
    embedded_sources_match(root)
        && root.join("Cargo.lock").is_file()
        && fs::read_to_string(root.join("Cargo.toml"))
            .is_ok_and(|existing| existing == EMBEDDED_WRAPPER_WORKSPACE_MANIFEST)
}

/// Writes the embedded sources to `root`. A current tree is reused untouched,
/// so concurrent runs never rewrite files under each other's builds. Anything
/// else is replaced wholesale: the tree is written to a private staging
/// directory beside `root` and renamed into place, which keeps stray files
/// (such as a planted `build.rs`) out and makes a half-written tree
/// unobservable.
fn materialize_embedded_wrapper(root: &Path) -> Result<()> {
    if materialized_tree_is_current(root) {
        return Ok(());
    }
    let parent = root
        .parent()
        .ok_or_else(|| anyhow::anyhow!("cache path {} has no parent", root.display()))?;
    fs::create_dir_all(parent).with_context(|| format!("failed to create {}", parent.display()))?;
    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|elapsed| elapsed.as_nanos())
        .unwrap_or_default();
    let staging = parent.join(format!(
        ".{}.staging-{}-{nonce}",
        root.file_name().unwrap_or_default().to_string_lossy(),
        std::process::id()
    ));
    // `mode` is owner-only on unix; on other hosts nothing mutates the builder.
    create_owner_only_dir(&staging)?;
    let written = (|| -> Result<()> {
        let files = std::iter::once(("Cargo.toml", EMBEDDED_WRAPPER_WORKSPACE_MANIFEST))
            .chain(EMBEDDED_WRAPPER_FILES.iter().copied());
        for (relative, contents) in files {
            let path = staging.join(relative);
            if let Some(dir) = path.parent() {
                fs::create_dir_all(dir)
                    .with_context(|| format!("failed to create {}", dir.display()))?;
            }
            fs::write(&path, contents)
                .with_context(|| format!("failed to write {}", path.display()))?;
        }
        Ok(())
    })();
    if let Err(error) = written {
        let _ = fs::remove_dir_all(&staging);
        return Err(error);
    }
    // Several rusi processes can get here at once. A stale tree is moved aside
    // with an atomic rename rather than deleted in place, so no process ever
    // sees a half-deleted `root`, and whoever installs a current tree first
    // wins; the others find it current on the next pass and discard theirs.
    let mut last_error = None;
    for attempt in 0..8 {
        if materialized_tree_is_current(root) {
            let _ = fs::remove_dir_all(&staging);
            return Ok(());
        }
        // `symlink_metadata` so a symlink planted at `root` is moved aside
        // itself rather than followed.
        if fs::symlink_metadata(root).is_ok() {
            let trash = parent.join(format!(
                ".{}.stale-{}-{nonce}-{attempt}",
                root.file_name().unwrap_or_default().to_string_lossy(),
                std::process::id()
            ));
            if fs::rename(root, &trash).is_ok() {
                let _ = fs::remove_dir_all(&trash);
                let _ = fs::remove_file(&trash);
            }
        }
        match fs::rename(&staging, root) {
            Ok(()) => return Ok(()),
            Err(error) => last_error = Some(error),
        }
    }
    let _ = fs::remove_dir_all(&staging);
    if materialized_tree_is_current(root) {
        return Ok(());
    }
    Err(last_error.expect("rename attempted"))
        .with_context(|| format!("failed to move wrapper sources to {}", root.display()))
}

fn ensure_embedded_wrapper_built(
    capabilities: &DriverCapabilities,
    debug: bool,
    offline: bool,
) -> Result<PathBuf> {
    let workspace_root = rusi_workspace_root(debug)?;
    let manifest_path = workspace_root.join("Cargo.toml");
    // Build into a dedicated target directory rather than the workspace's own
    // `target/`. This build is nested inside whatever cargo invocation is
    // already running — including `cargo test` on rusi itself — and sharing
    // `target/` lets it rewrite artifacts the outer build is still using,
    // which surfaced as a later `cargo test` step failing to load a crate it
    // had just built. A separate directory also avoids contending for the
    // outer build's lock.
    let wrapper_target_dir = workspace_root.join("target/rusi-wrapper");
    let mut command = Command::new("cargo");
    command.current_dir(&workspace_root);
    command.env("CARGO_TARGET_DIR", &wrapper_target_dir);
    if capabilities.rustup_available && !capabilities.resolved_toolchain.is_empty() {
        command.arg(format!("+{}", capabilities.resolved_toolchain));
    }
    command.args(["build", "--profile", WRAPPER_PROFILE, "--manifest-path"]);
    command.arg(&manifest_path);
    command.args(["-p", "rusi-rustc-wrapper"]);
    if offline {
        command.arg("--offline");
    }
    network::guard(&mut command, offline);
    if !capabilities.nightly_toolchain {
        // The wrapper declares `#![feature(rustc_private)]`, which a stable or
        // beta compiler rejects outright. `RUSTC_BOOTSTRAP=1` is how the Rust
        // project itself unlocks unstable features on a release compiler, and
        // it is what lets the `rustc-dev` component that `rust-toolchain.toml`
        // installs on *stable* be useful. Nightly needs no such unlocking, so
        // the variable is only set when it is required.
        command.env("RUSTC_BOOTSTRAP", "1");
    }
    debug_log(
        debug,
        format_args!(
            "pass=embedded-wrapper-build root={} toolchain={}",
            workspace_root.display(),
            capabilities.resolved_toolchain
        ),
    );
    if debug {
        let status = command
            .stdout(Stdio::null())
            .stderr(Stdio::inherit())
            .status()
            .with_context(|| {
                format!(
                    "failed to build embedded compiler wrapper from {}",
                    workspace_root.display()
                )
            })?;
        if !status.success() {
            return Err(anyhow::anyhow!(
                "failed to build embedded compiler wrapper; see debug output above"
            ));
        }
    } else {
        let output = command.output().with_context(|| {
            format!(
                "failed to build embedded compiler wrapper from {}",
                workspace_root.display()
            )
        })?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            let reason = offline
                .then(|| network::missing_crate_message(&stderr))
                .flatten()
                .unwrap_or_else(|| stderr.into_owned());
            return Err(anyhow::anyhow!(
                "failed to build embedded compiler wrapper: {reason}"
            ));
        }
    }
    // `EXE_SUFFIX` is empty everywhere except Windows, where the binary cargo
    // produced is `rusi-rustc-wrapper.exe`.
    let wrapper = wrapper_target_dir.join(WRAPPER_PROFILE).join(format!(
        "rusi-rustc-wrapper{}",
        std::env::consts::EXE_SUFFIX
    ));
    if wrapper.exists() {
        Ok(wrapper)
    } else {
        Err(anyhow::anyhow!(
            "embedded compiler wrapper binary not found at {}",
            wrapper.display()
        ))
    }
}

/// Where the compiler backend's `cargo check` writes.
struct BuildPlace {
    /// The directory the artifact and build directories are kept below: the
    /// analysis root, or a directory outside it when it cannot be written.
    root: PathBuf,
    external: bool,
    /// Set when the workspace cannot take a `Cargo.lock`.
    lockfile: Option<PrivateLockfile>,
}

impl BuildPlace {
    fn choose(analysis_root: &Path, workspace_root: &Path) -> Result<Self> {
        let in_tree = ["rusi-embedded", "rusi-embedded-build"]
            .iter()
            .all(|name| is_writable_dir(&analysis_root.join("target").join(name)));
        let root = if in_tree {
            analysis_root.to_path_buf()
        } else {
            external_build_dir(analysis_root)?
        };
        let lockfile = (!is_writable_dir(workspace_root))
            .then(|| PrivateLockfile::for_workspace(workspace_root))
            .transpose()?;
        Ok(Self {
            root,
            external: !in_tree,
            lockfile,
        })
    }

    fn child(&self, name: &str) -> Result<PathBuf> {
        if self.external {
            scoped_child_dir(&self.root, &[name])
        } else {
            scoped_child_dir(&self.root, &["target", name])
        }
    }

    /// Points a cargo command at the build directory and the lock file.
    fn apply(&self, command: &mut Command, build_target_dir: &Path) {
        command.env("CARGO_TARGET_DIR", build_target_dir);
        if self.external {
            // A `build.build-dir` setting of the project would otherwise put
            // intermediate files back below the source.
            command.env("CARGO_BUILD_BUILD_DIR", build_target_dir);
        }
        if let Some(lockfile) = &self.lockfile {
            command.env(LOCKFILE_PATH_ENV, lockfile.path());
        }
    }
}

fn collect_embedded_compiler_evidence(
    analysis_root: &Path,
    workspace_root: &Path,
    options: &DriverOptions,
    capabilities: &DriverCapabilities,
) -> Result<CompilerEvidence> {
    let offline = network::is_offline(analysis_root);
    let wrapper = ensure_embedded_wrapper_built(capabilities, options.debug, offline)?;
    let wrapper_hash = compiler_cache::file_hash(&wrapper)?;
    let place = BuildPlace::choose(analysis_root, workspace_root)?;
    let emit_dir = place.child("rusi-embedded")?;
    let build_target_dir = place.child("rusi-embedded-build")?;
    let payload_cache = compiler_cache::CompilerPayloadCache::resolve(options.no_cache);
    if let Some(cache) = payload_cache.as_ref() {
        cache.sweep_if_due();
    }
    // Cargo's fingerprint does not see the variables the wrapper reads (the
    // data-flow mode and the call-candidate ceiling), so a run with one of
    // them changed would find every crate fresh and never re-run the
    // wrapper; the driver records them and the wrapper hash in the build
    // directory and clears the directory when any changed. The wrapper
    // itself cargo does track, and with the cache off the run needs the
    // wrapper's own artifacts, not stored payloads, so the directory is
    // cleared for a full rebuild either way.
    let settings = format!(
        "mode={}\nmax_call_candidates={}\nmemory_safety={}\n",
        options.data_flow_mode, options.max_call_candidates, options.memory_safety
    );
    let settings_marker = build_target_dir.join(".rusi-build-settings");
    let recorded = format!("{settings}wrapper={wrapper_hash}\n");
    let keep_build_dir = payload_cache.is_some()
        && build_target_dir.exists()
        && fs::read_to_string(&settings_marker).is_ok_and(|text| text == recorded);
    if emit_dir.exists() {
        fs::remove_dir_all(&emit_dir)
            .with_context(|| format!("failed to clear {}", emit_dir.display()))?;
    }
    if !keep_build_dir && build_target_dir.exists() {
        fs::remove_dir_all(&build_target_dir)
            .with_context(|| format!("failed to clear {}", build_target_dir.display()))?;
    }
    fs::create_dir_all(&emit_dir)
        .with_context(|| format!("failed to create {}", emit_dir.display()))?;
    fs::create_dir_all(&build_target_dir)
        .with_context(|| format!("failed to create {}", build_target_dir.display()))?;
    ensure_directory_within_root(&place.root, &emit_dir)?;
    ensure_directory_within_root(&place.root, &build_target_dir)?;
    fs::write(&settings_marker, &recorded)
        .with_context(|| format!("failed to write {}", settings_marker.display()))?;

    let mut attempts = 0;
    let unserved = loop {
        attempts += 1;
        let output = run_embedded_cargo_check(
            analysis_root,
            options,
            capabilities,
            &wrapper,
            &emit_dir,
            &place,
        )?;
        let units = parse_cargo_units(&output.stdout);
        // Every fresh unit is served from the store; the units the wrapper
        // ran for wrote their own artifacts. A fresh unit with nothing
        // servable must compile again for its artifact.
        let mut missing: Vec<CargoUnit> = Vec::new();
        for unit in units.iter().filter(|unit| unit.fresh) {
            if !unit.produces_evidence(analysis_root, &options.data_flow_mode) {
                continue;
            }
            let served = payload_cache.as_ref().and_then(|cache| {
                unit.unit_candidates.iter().find_map(|unit_id| {
                    cache.get(&compiler_cache::CompilerPayloadCache::key(
                        analysis_root,
                        unit_id,
                        &wrapper_hash,
                        &settings,
                    ))
                })
            });
            let Some(payload) = served else {
                debug_log(
                    options.debug,
                    format_args!(
                        "pass=embedded-payload status=fetch-miss package={} candidates={}",
                        unit.package_id,
                        unit.unit_candidates.len()
                    ),
                );
                missing.push(unit.clone());
                continue;
            };
            match (
                payload.artifact_file_name(),
                payload.artifact_json.as_deref(),
            ) {
                (Some(file), Some(json)) => {
                    let path = emit_dir.join(file);
                    fs::write(&path, json.as_bytes())
                        .with_context(|| format!("failed to write {}", path.display()))?;
                }
                // A unit whose analysis found nothing stores no artifact.
                (None, None) if payload.file.is_none() => {}
                _ => {
                    missing.push(unit.clone());
                    continue;
                }
            }
            debug_log(
                options.debug,
                format_args!(
                    "pass=embedded-payload package={} fresh=true served=true",
                    unit.package_id
                ),
            );
        }
        compiler_cache::note_rebuilds(missing.len());
        if missing.is_empty() || attempts >= 3 {
            store_emitted_payloads(
                analysis_root,
                options,
                payload_cache.as_ref(),
                &emit_dir,
                &wrapper_hash,
                &settings,
            );
            break missing;
        }
        // Fresh but nothing servable: the narrowest tool that makes cargo
        // run the wrapper for exactly those units again is `cargo clean -p`
        // in the embedded build directory. A package id spec names one
        // package even where two versions of a crate share a name.
        let mut packages: Vec<&str> = missing
            .iter()
            .map(|unit| unit.clean_spec.as_str())
            .collect();
        packages.sort_unstable();
        packages.dedup();
        debug_log(
            options.debug,
            format_args!(
                "pass=embedded-payload status=rebuild missing={} packages={:?}",
                missing.len(),
                packages
            ),
        );
        let mut clean = Command::new("cargo");
        clean.current_dir(analysis_root);
        if capabilities.rustup_available && !capabilities.resolved_toolchain.is_empty() {
            clean.arg(format!("+{}", capabilities.resolved_toolchain));
        }
        // The profile is the check's own, or a `build.profile` setting would
        // clean another profile's artifacts and leave these units fresh.
        clean.args(["clean", "--profile", CHECK_PROFILE]);
        if offline {
            clean.arg("--offline");
        }
        network::guard(&mut clean, offline);
        for package in &packages {
            clean.args(["-p", package]);
        }
        place.apply(&mut clean, &build_target_dir);
        let cleaned = clean.output().with_context(|| {
            format!(
                "failed to clean {} in {}",
                packages.join(", "),
                analysis_root.display()
            )
        })?;
        if !cleaned.status.success() {
            return Err(anyhow::anyhow!(
                "cargo clean failed for {}: {}",
                packages.join(", "),
                String::from_utf8_lossy(&cleaned.stderr)
            ));
        }
    };

    let mut merger = CompilerEvidenceMerger::default();
    // The artifacts merge in file name order, so the merged evidence does
    // not depend on the order the directory lists them in.
    let mut artifacts = Vec::new();
    for entry in
        fs::read_dir(&emit_dir).with_context(|| format!("failed to read {}", emit_dir.display()))?
    {
        let path = entry?.path();
        if path.extension().is_some_and(|ext| ext == "json") {
            artifacts.push(path);
        }
    }
    artifacts.sort();
    for path in &artifacts {
        let content = fs::read_to_string(path)
            .with_context(|| format!("failed to read {}", path.display()))?;
        let artifact: CompilerEvidence = serde_json::from_str(&content)
            .with_context(|| format!("failed to parse compiler artifact {}", path.display()))?;
        merger.merge(artifact);
    }
    if artifacts.is_empty() {
        return Err(anyhow::anyhow!(
            "embedded compiler backend produced no artifacts in {}",
            emit_dir.display()
        ));
    }
    let mut evidence = merger.finish();
    // Units still unserved after the rebuilds are named in the report, so
    // a run that lost their evidence says so instead of looking complete.
    for unit in &unserved {
        evidence.diagnostics.push(rusi_schema::Diagnostic {
            kind: "compiler-cache".to_string(),
            message: format!(
                "the compiler backend could neither serve nor rebuild the evidence of {}; \
                 run with --no-cache for a full rebuild",
                unit.package_id
            ),
            package_path: None,
            file_path: None,
            position: None,
        });
    }
    Ok(evidence)
}

/// Runs the embedded `cargo check` once, with a JSON message stream on
/// stdout the driver reads the units' freshness from.
#[allow(clippy::too_many_arguments)]
fn run_embedded_cargo_check(
    analysis_root: &Path,
    options: &DriverOptions,
    capabilities: &DriverCapabilities,
    wrapper: &Path,
    emit_dir: &Path,
    place: &BuildPlace,
) -> Result<std::process::Output> {
    let build_target_dir = place.child("rusi-embedded-build")?;
    let mut command = Command::new("cargo");
    command.current_dir(analysis_root);
    if capabilities.rustup_available && !capabilities.resolved_toolchain.is_empty() {
        command.arg(format!("+{}", capabilities.resolved_toolchain));
    }
    command.arg("check");
    command.arg("--message-format=json");
    // Named explicitly, because a `build.profile` setting would otherwise
    // pick the profile, and with it `debug_assertions`, overflow checks and
    // the MIR the wrapper reads.
    command.args(["--profile", CHECK_PROFILE]);
    let offline = network::is_offline(analysis_root);
    if offline {
        command.arg("--offline");
    }
    network::guard(&mut command, offline);
    command.args(cargo_check_target_args(options.include_tests));
    command.env("RUSTC_WRAPPER", wrapper);
    command.env("RUSI_EMIT_DIR", emit_dir);
    command.env("RUSI_ANALYSIS_ROOT", analysis_root);
    command.env("RUSI_DATA_FLOW_MODE", &options.data_flow_mode);
    // The memory-safety fact passes run only when the command asked for
    // them; the config path adds or replaces inventory entries by name.
    if options.memory_safety {
        command.env("RUSI_MEMORY_SAFETY", "1");
        if let Some(config) = &options.memory_api_config {
            command.env("RUSI_MEMORY_API_CONFIG", config);
        }
    }
    command.env(
        "RUSI_MAX_CALL_CANDIDATES",
        options.max_call_candidates.to_string(),
    );
    if options.debug {
        command.env("RUSI_DEBUG", "1");
    }
    place.apply(&mut command, &build_target_dir);
    command.env("RUSI_EMIT_ROOT", &place.root);
    if place.external {
        command.env("RUSI_EXTERNAL_BUILD_DIR", &build_target_dir);
    } else {
        command.env_remove("RUSI_EXTERNAL_BUILD_DIR");
    }
    command.env("CARGO_INCREMENTAL", "0");
    debug_log(
        options.debug,
        format_args!(
            "pass=embedded-cargo-check root={} target_dir={} toolchain={} dataflow={} targets={} wrapper={}",
            analysis_root.display(),
            build_target_dir.display(),
            capabilities.resolved_toolchain,
            options.data_flow_mode,
            if options.include_tests {
                "all-targets"
            } else {
                "default"
            },
            wrapper.display()
        ),
    );
    // Cargo's progress and warnings reach the terminal only in debug runs;
    // otherwise they are kept for the failure message. Stdout carries the
    // JSON message stream either way.
    if options.debug {
        command.stderr(Stdio::inherit());
    }
    let output = command.output().with_context(|| {
        format!(
            "failed to run embedded compiler backend for {}",
            analysis_root.display()
        )
    })?;
    if !output.status.success() {
        return Err(if options.debug {
            anyhow::anyhow!(
                "embedded compiler backend failed for {}; see debug output above",
                analysis_root.display()
            )
        } else {
            let stderr = String::from_utf8_lossy(&output.stderr);
            let reason = offline
                .then(|| network::missing_crate_message(&stderr))
                .flatten()
                .unwrap_or_else(|| stderr.into_owned());
            anyhow::anyhow!(
                "embedded compiler backend failed for {}: {reason}",
                analysis_root.display()
            )
        });
    }
    Ok(output)
}

/// One unit cargo reported: the package it belongs to, whether it was
/// fresh, the identities its artifact paths allow, and the source path its
/// target compiles.
#[derive(Debug, Clone)]
struct CargoUnit {
    /// Cargo's package id, for the debug log and the report.
    package_id: String,
    /// What `cargo clean -p` is given to rebuild the unit: the package id
    /// when it is a package id spec, the package name otherwise.
    clean_spec: String,
    fresh: bool,
    /// The `rusi_schema::compiler_unit_id` values the unit's artifact paths
    /// allow, most specific first. The wrapper names the unit by its output
    /// directory and `-C extra-filename`; the paths show the directory, and
    /// the suffix sits in the file name for a library (`libfoo-<hash>.rmeta`),
    /// in the directory name for a build script under the older layout
    /// (`build/foo-<hash>/build-script-build`), and nowhere when cargo gave
    /// the unit a directory of its own and no suffix.
    unit_candidates: Vec<String>,
    src_path: Option<String>,
}

impl CargoUnit {
    /// Whether the wrapper would have written an artifact for this unit:
    /// the crate compiles from the analysis root, and under the default
    /// mode external crates are skipped the way the wrapper skips them. A
    /// build script's build.rs sits in the analyzed project, so its crate
    /// counts as one of the project's.
    fn produces_evidence(&self, analysis_root: &Path, data_flow_mode: &str) -> bool {
        // Both sides are canonicalized: on macOS, /tmp is a symlink to
        // /private/tmp, and cargo's source paths keep the spelling the
        // caller used while the root may arrive the other way.
        let canonical_root =
            std::fs::canonicalize(analysis_root).unwrap_or_else(|_| analysis_root.to_path_buf());
        let under_root = self.src_path.as_ref().is_some_and(|path| {
            std::fs::canonicalize(path)
                .map(|canonical| canonical.starts_with(&canonical_root))
                .unwrap_or(false)
        });
        under_root || data_flow_mode == "security-deps"
    }
}

/// Parses cargo's JSON message stream for the compiler-artifact units.
fn parse_cargo_units(stdout: &[u8]) -> Vec<CargoUnit> {
    let mut units = Vec::new();
    for line in stdout.split(|byte| *byte == b'\n') {
        let Ok(message) = serde_json::from_slice::<serde_json::Value>(line) else {
            continue;
        };
        if message.get("reason").and_then(|reason| reason.as_str()) != Some("compiler-artifact") {
            continue;
        }
        let package_id = message
            .get("package_id")
            .and_then(|value| value.as_str())
            .unwrap_or_default()
            .to_string();
        let fresh = message
            .get("fresh")
            .and_then(|value| value.as_bool())
            .unwrap_or(false);
        let first_file = message
            .get("filenames")
            .and_then(|value| value.as_array())
            .and_then(|files| files.first())
            .and_then(|value| value.as_str())
            .map(Path::new);
        let unit_candidates = first_file.map(unit_candidates).unwrap_or_default();
        let src_path = message
            .get("target")
            .and_then(|target| target.get("src_path"))
            .and_then(|value| value.as_str())
            .map(str::to_string);
        units.push(CargoUnit {
            clean_spec: clean_spec(&package_id),
            package_id,
            fresh,
            unit_candidates,
            src_path,
        });
    }
    units
}

/// The `cargo clean -p` argument for a package id. Cargo reports package
/// ids as package id specs (`registry+https://...#name@1.0.0`,
/// `path+file:///dir#0.1.0`), which `-p` accepts and which name exactly
/// one package; an id in the older `name version (source)` form gives its
/// name.
fn clean_spec(package_id: &str) -> String {
    if package_id.contains('#') {
        package_id.to_string()
    } else {
        package_id
            .split_whitespace()
            .next()
            .unwrap_or(package_id)
            .to_string()
    }
}

/// The unit identities an artifact path allows, most specific first; see
/// [`CargoUnit::unit_candidates`].
fn unit_candidates(artifact: &Path) -> Vec<String> {
    let Some(parent) = artifact.parent() else {
        return Vec::new();
    };
    let out_dir = std::fs::canonicalize(parent).unwrap_or_else(|_| parent.to_path_buf());
    let out_dir_text = out_dir.to_string_lossy();
    let file_stem = artifact
        .file_name()
        .and_then(|name| name.to_str())
        .and_then(|name| name.split('.').next());
    let dir_name = parent.file_name().and_then(|name| name.to_str());
    let mut suffixes: Vec<&str> = Vec::new();
    for suffix in [
        file_stem.and_then(hash_suffix),
        dir_name.and_then(hash_suffix),
        Some(""),
    ]
    .into_iter()
    .flatten()
    {
        if !suffixes.contains(&suffix) {
            suffixes.push(suffix);
        }
    }
    suffixes
        .into_iter()
        .map(|suffix| rusi_schema::compiler_unit_id(&out_dir_text, suffix))
        .collect()
}

/// The `-<hex>` suffix cargo appends as `-C extra-filename`, with its dash,
/// when `name` ends with one.
fn hash_suffix(name: &str) -> Option<&str> {
    let dash = name.rfind('-')?;
    let hash = &name[dash + 1..];
    (hash.len() >= 8 && hash.bytes().all(|byte| byte.is_ascii_hexdigit())).then_some(&name[dash..])
}

/// Stores the payloads this run's wrapper wrote, one entry per unit, so a
/// later run can serve them when cargo finds the unit fresh.
fn store_emitted_payloads(
    analysis_root: &Path,
    options: &DriverOptions,
    cache: Option<&compiler_cache::CompilerPayloadCache>,
    emit_dir: &Path,
    wrapper_hash: &str,
    settings: &str,
) {
    let Some(cache) = cache else {
        return;
    };
    let payloads = emit_dir.join("payloads");
    let Ok(entries) = fs::read_dir(&payloads) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let Ok(content) = fs::read(&path) else {
            continue;
        };
        let Ok(payload) = serde_json::from_slice::<compiler_cache::StoredPayload>(&content) else {
            continue;
        };
        let key = compiler_cache::CompilerPayloadCache::key(
            analysis_root,
            &payload.unit,
            wrapper_hash,
            settings,
        );
        cache.put(&key, &payload);
        debug_log(
            options.debug,
            format_args!(
                "pass=embedded-payload unit={} fresh=false stored={}",
                payload.unit,
                content.len()
            ),
        );
    }
}

/// Accumulates per-crate [`CompilerEvidence`] artifacts into a single merged
/// result in O(total items) time.
///
/// The previous implementation deduplicated every incoming item with a linear
/// `Vec::iter().any(|e| e.id == ...)` scan against the growing accumulator,
/// making whole-program merging O(n²) over the hundreds of per-crate artifacts
/// a large workspace emits. This struct keeps a hash index per collection so
/// each membership test is amortized O(1), and computes stats once at the end
/// instead of after every artifact.
#[derive(Default)]
struct CompilerEvidenceMerger {
    evidence: CompilerEvidence,
    import_keys: HashSet<String>,
    declaration_ids: HashSet<String>,
    usage_ids: HashSet<String>,
    signal_ids: HashSet<String>,
    /// The dedup keys of the merged memory-safety findings: site and rule,
    /// the plan's dedup key, so the same site found in two units reports
    /// once.
    memory_safety_keys: HashSet<String>,
    crypto: CryptoDedup,
    file_index: HashMap<String, usize>,
    file_dedup: Vec<FileDedup>,
    call_graph_node_ids: HashSet<String>,
    call_graph_edge_ids: HashSet<String>,
    call_graph_diagnostic_keys: HashSet<String>,
    data_flow_node_ids: HashSet<String>,
    data_flow_edge_ids: HashSet<String>,
    data_flow_slice_ids: HashSet<String>,
    data_flow_summary_ids: HashSet<String>,
    data_flow_diagnostic_keys: HashSet<String>,
    /// Sum of the counters every merged artifact carried, so the merged
    /// evidence reports the whole backend's work rather than one crate's.
    work_counts: WrapperWorkCounts,
}

/// Per-file dedup indices, kept parallel to `CompilerEvidenceMerger::evidence.files`.
#[derive(Default)]
struct FileDedup {
    import_keys: HashSet<String>,
    declaration_ids: HashSet<String>,
    usage_ids: HashSet<String>,
    signal_ids: HashSet<String>,
    crypto: CryptoDedup,
}

#[derive(Default)]
struct CryptoDedup {
    library_ids: HashSet<String>,
    component_ids: HashSet<String>,
    material_ids: HashSet<String>,
    finding_ids: HashSet<String>,
}

impl CompilerEvidenceMerger {
    fn merge(&mut self, artifact: CompilerEvidence) {
        let CompilerEvidence {
            diagnostics,
            files,
            imports,
            declarations,
            usages,
            security_signals,
            crypto,
            call_graph,
            data_flow,
            memory_safety_findings,
            work_counts,
        } = artifact;

        // Top-level diagnostics were never deduplicated by the original merge;
        // preserve that so repeated backend diagnostics are still reported.
        self.evidence.diagnostics.extend(diagnostics);
        for file in files {
            self.merge_file(file);
        }
        insert_unique_by(
            &mut self.evidence.imports,
            &mut self.import_keys,
            imports,
            import_key,
        );
        insert_unique_by(
            &mut self.evidence.declarations,
            &mut self.declaration_ids,
            declarations,
            |item| item.id.clone(),
        );
        insert_unique_by(
            &mut self.evidence.usages,
            &mut self.usage_ids,
            usages,
            |item| item.id.clone(),
        );
        insert_unique_by(
            &mut self.evidence.security_signals,
            &mut self.signal_ids,
            security_signals,
            |item| item.id.clone(),
        );
        merge_crypto_indexed(&mut self.evidence.crypto, crypto, &mut self.crypto);
        insert_unique_by(
            &mut self.evidence.memory_safety_findings,
            &mut self.memory_safety_keys,
            memory_safety_findings,
            |finding| finding.dedup_key(),
        );
        self.merge_call_graph(call_graph);
        self.merge_data_flow(data_flow);
        if let Some(counts) = work_counts {
            self.work_counts.summary_evaluations += counts.summary_evaluations;
            self.work_counts.block_evaluations_abstract += counts.block_evaluations_abstract;
            self.work_counts.block_evaluations_concrete += counts.block_evaluations_concrete;
        }
    }

    fn merge_file(&mut self, file: FileEvidence) {
        if let Some(&index) = self.file_index.get(&file.path) {
            let existing = &mut self.evidence.files[index];
            let dedup = &mut self.file_dedup[index];
            insert_unique_by(
                &mut existing.imports,
                &mut dedup.import_keys,
                file.imports,
                import_key,
            );
            insert_unique_by(
                &mut existing.declarations,
                &mut dedup.declaration_ids,
                file.declarations,
                |item| item.id.clone(),
            );
            insert_unique_by(
                &mut existing.usages,
                &mut dedup.usage_ids,
                file.usages,
                |item| item.id.clone(),
            );
            insert_unique_by(
                &mut existing.security_signals,
                &mut dedup.signal_ids,
                file.security_signals,
                |item| item.id.clone(),
            );
            merge_crypto_indexed(&mut existing.crypto, file.crypto, &mut dedup.crypto);
        } else {
            // Seed the dedup indices from the freshly inserted file so later
            // artifacts touching the same path merge against its contents.
            let mut dedup = FileDedup::default();
            dedup
                .import_keys
                .extend(file.imports.iter().map(import_key));
            dedup
                .declaration_ids
                .extend(file.declarations.iter().map(|item| item.id.clone()));
            dedup
                .usage_ids
                .extend(file.usages.iter().map(|item| item.id.clone()));
            dedup
                .signal_ids
                .extend(file.security_signals.iter().map(|item| item.id.clone()));
            if let Some(crypto) = &file.crypto {
                seed_crypto_dedup(&mut dedup.crypto, crypto);
            }
            self.file_index
                .insert(file.path.clone(), self.evidence.files.len());
            self.evidence.files.push(file);
            self.file_dedup.push(dedup);
        }
    }

    fn merge_call_graph(&mut self, incoming: Option<CallGraph>) {
        let Some(incoming) = incoming else {
            return;
        };
        let existing = self.evidence.call_graph.get_or_insert_with(|| CallGraph {
            mode: incoming.mode.clone(),
            ..CallGraph::default()
        });
        merge_mode(&mut existing.mode, &incoming.mode);
        insert_unique_by(
            &mut existing.nodes,
            &mut self.call_graph_node_ids,
            incoming.nodes,
            |item| item.id.clone(),
        );
        insert_unique_by(
            &mut existing.edges,
            &mut self.call_graph_edge_ids,
            incoming.edges,
            |item| item.id.clone(),
        );
        insert_unique_by(
            &mut existing.diagnostics,
            &mut self.call_graph_diagnostic_keys,
            incoming.diagnostics,
            diagnostic_key,
        );
    }

    fn merge_data_flow(&mut self, incoming: Option<DataFlowEvidence>) {
        let Some(incoming) = incoming else {
            return;
        };
        let existing = self
            .evidence
            .data_flow
            .get_or_insert_with(|| DataFlowEvidence {
                mode: incoming.mode.clone(),
                patterns: incoming.patterns.clone(),
                ..DataFlowEvidence::default()
            });
        merge_mode(&mut existing.mode, &incoming.mode);
        if existing.patterns.sources.is_empty()
            && existing.patterns.sinks.is_empty()
            && existing.patterns.passthroughs.is_empty()
        {
            existing.patterns = incoming.patterns.clone();
        }
        insert_unique_by(
            &mut existing.nodes,
            &mut self.data_flow_node_ids,
            incoming.nodes,
            |item| item.id.clone(),
        );
        insert_unique_by(
            &mut existing.edges,
            &mut self.data_flow_edge_ids,
            incoming.edges,
            |item| item.id.clone(),
        );
        insert_unique_by(
            &mut existing.slices,
            &mut self.data_flow_slice_ids,
            incoming.slices,
            |item| item.id.clone(),
        );
        insert_unique_by(
            &mut existing.summaries,
            &mut self.data_flow_summary_ids,
            incoming.summaries,
            |item| item.function_id.clone(),
        );
        insert_unique_by(
            &mut existing.diagnostics,
            &mut self.data_flow_diagnostic_keys,
            incoming.diagnostics,
            diagnostic_key,
        );
    }

    /// Finalize the merged evidence, computing graph/data-flow stats once over
    /// the fully merged collections rather than recomputing after each artifact.
    fn finish(mut self) -> CompilerEvidence {
        if let Some(call_graph) = &mut self.evidence.call_graph {
            call_graph.stats = GraphStats {
                node_count: call_graph.nodes.len(),
                edge_count: call_graph.edges.len(),
            };
        }
        if let Some(data_flow) = &mut self.evidence.data_flow {
            data_flow.stats = DataFlowStats {
                source_count: data_flow.nodes.iter().filter(|node| node.source).count(),
                sink_count: data_flow.nodes.iter().filter(|node| node.sink).count(),
                slice_count: data_flow.slices.len(),
                node_count: data_flow.nodes.len(),
                edge_count: data_flow.edges.len(),
                summary_count: data_flow.summaries.len(),
            };
        }
        self.evidence.work_counts = Some(self.work_counts);
        self.evidence
    }
}

/// Append every item from `incoming` to `target` whose key has not been seen
/// before, recording the key in `seen`. Amortized O(1) per item.
fn insert_unique_by<T, K, F>(target: &mut Vec<T>, seen: &mut HashSet<K>, incoming: Vec<T>, key: F)
where
    K: Eq + std::hash::Hash,
    F: Fn(&T) -> K,
{
    target.reserve(incoming.len());
    for item in incoming {
        if seen.insert(key(&item)) {
            target.push(item);
        }
    }
}

fn merge_crypto_indexed(
    target: &mut Option<CryptoEvidence>,
    incoming: Option<CryptoEvidence>,
    dedup: &mut CryptoDedup,
) {
    let Some(incoming) = incoming else {
        return;
    };
    let existing = target.get_or_insert_with(CryptoEvidence::default);
    insert_unique_by(
        &mut existing.libraries,
        &mut dedup.library_ids,
        incoming.libraries,
        |item| item.id.clone(),
    );
    insert_unique_by(
        &mut existing.components,
        &mut dedup.component_ids,
        incoming.components,
        |item| item.id.clone(),
    );
    insert_unique_by(
        &mut existing.materials,
        &mut dedup.material_ids,
        incoming.materials,
        |item| item.id.clone(),
    );
    insert_unique_by(
        &mut existing.findings,
        &mut dedup.finding_ids,
        incoming.findings,
        |item| item.id.clone(),
    );
    for (key, value) in incoming.properties {
        existing.properties.entry(key).or_insert(value);
    }
}

fn seed_crypto_dedup(dedup: &mut CryptoDedup, crypto: &CryptoEvidence) {
    dedup
        .library_ids
        .extend(crypto.libraries.iter().map(|item| item.id.clone()));
    dedup
        .component_ids
        .extend(crypto.components.iter().map(|item| item.id.clone()));
    dedup
        .material_ids
        .extend(crypto.materials.iter().map(|item| item.id.clone()));
    dedup
        .finding_ids
        .extend(crypto.findings.iter().map(|item| item.id.clone()));
}

fn merge_mode(existing: &mut String, incoming: &str) {
    if existing.is_empty() {
        *existing = incoming.to_string();
    } else if existing != incoming && !existing.contains(incoming) {
        *existing = format!("{existing},{incoming}");
    }
}

/// Stable dedup key for an [`ImportUsage`], matching the original tuple equality
/// over `(path, alias, package_path, position)`.
fn import_key(import_usage: &ImportUsage) -> String {
    format!(
        "{}\u{1}{:?}\u{1}{}\u{1}{}:{}:{}",
        import_usage.path,
        import_usage.alias,
        import_usage.package_path,
        import_usage.position.filename,
        import_usage.position.line,
        import_usage.position.column,
    )
}

/// Stable dedup key for a [`Diagnostic`], matching the original full-struct
/// equality used by `extend_unique_diagnostics`.
fn diagnostic_key(diagnostic: &Diagnostic) -> String {
    let position = diagnostic
        .position
        .as_ref()
        .map(|position| {
            format!(
                "{}:{}:{}",
                position.filename, position.line, position.column
            )
        })
        .unwrap_or_default();
    format!(
        "{}\u{1}{}\u{1}{}\u{1}{}\u{1}{}",
        diagnostic.kind,
        diagnostic.message,
        diagnostic.package_path.as_deref().unwrap_or(""),
        diagnostic.file_path.as_deref().unwrap_or(""),
        position,
    )
}

fn merge_file_evidence(target: &mut Vec<FileEvidence>, incoming: Vec<FileEvidence>) {
    let mut by_path: HashMap<String, usize> = target
        .iter()
        .enumerate()
        .map(|(index, file)| (file.path.clone(), index))
        .collect();
    for file in incoming {
        if let Some(&index) = by_path.get(&file.path) {
            let existing = &mut target[index];
            extend_unique_imports(&mut existing.imports, file.imports);
            extend_unique_declarations(&mut existing.declarations, file.declarations);
            extend_unique_usages(&mut existing.usages, file.usages);
            extend_unique_security_signals(&mut existing.security_signals, file.security_signals);
            merge_crypto_evidence(&mut existing.crypto, file.crypto);
        } else {
            by_path.insert(file.path.clone(), target.len());
            target.push(file);
        }
    }
}

fn merge_crypto_evidence(target: &mut Option<CryptoEvidence>, incoming: Option<CryptoEvidence>) {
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

fn enrich_payload_purls(metadata: &Metadata, payload: &mut DriverProtocolPayload) {
    let package_purls = metadata_package_purls(metadata);
    for file in &mut payload.files {
        file.purl = resolve_package_purl(&file.package_path, &package_purls);
        for declaration in &mut file.declarations {
            declaration.purl = resolve_package_purl(&declaration.package_path, &package_purls);
        }
        for usage in &mut file.usages {
            usage.purl = resolve_package_purl(&usage.package_path, &package_purls);
        }
        for signal in &mut file.security_signals {
            signal.purl = resolve_package_purl(&signal.package_path, &package_purls);
        }
    }
    for declaration in &mut payload.declarations {
        declaration.purl = resolve_package_purl(&declaration.package_path, &package_purls);
    }
    for usage in &mut payload.usages {
        usage.purl = resolve_package_purl(&usage.package_path, &package_purls);
    }
    for signal in &mut payload.security_signals {
        signal.purl = resolve_package_purl(&signal.package_path, &package_purls);
    }
    if let Some(call_graph) = &mut payload.call_graph {
        for node in &mut call_graph.nodes {
            node.purl = resolve_package_purl(&node.package_path, &package_purls);
            if node.purl.is_empty() {
                node.purl = resolve_package_purl(
                    &inferred_package_path(&node.qualified_name),
                    &package_purls,
                );
            }
        }
        // Edges carry no purls of their own: both endpoints' purls live on the
        // nodes the edge references.
    }
    if let Some(data_flow) = &mut payload.data_flow {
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

fn metadata_package_purls(metadata: &Metadata) -> HashMap<String, String> {
    let mut index = HashMap::new();
    for package in metadata.workspace_packages() {
        let version = package.version.to_string();
        let purl = build_cargo_purl(&package.name, Some(&version));
        for key in [package.name.to_string(), package.name.replace('-', "_")] {
            if !key.is_empty() {
                index.entry(key).or_insert_with(|| purl.clone());
            }
        }
    }
    index
}

fn resolve_package_purl(package_path: &str, package_purls: &HashMap<String, String>) -> String {
    let key = package_path
        .split("::")
        .next()
        .unwrap_or(package_path)
        .trim();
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

fn build_cargo_purl(package_name: &str, version: Option<&str>) -> String {
    let encoded_name = percent_encode_purl_segment(package_name);
    match version.filter(|value| !value.is_empty()) {
        Some(version) => format!(
            "pkg:cargo/{encoded_name}@{}",
            percent_encode_purl_segment(version)
        ),
        None => format!("pkg:cargo/{encoded_name}"),
    }
}

fn percent_encode_purl_segment(value: &str) -> String {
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

fn combined_purls(source_purl: &str, target_purl: &str) -> Vec<String> {
    let mut purls = std::collections::BTreeSet::new();
    if !source_purl.is_empty() {
        purls.insert(source_purl.to_string());
    }
    if !target_purl.is_empty() {
        purls.insert(target_purl.to_string());
    }
    purls.into_iter().collect()
}

fn extend_unique_crypto_libraries(target: &mut Vec<CryptoLibrary>, incoming: Vec<CryptoLibrary>) {
    let mut seen: std::collections::HashSet<String> =
        target.iter().map(|entry| entry.id.clone()).collect();
    for library in incoming {
        if seen.insert(library.id.clone()) {
            target.push(library);
        }
    }
}

fn extend_unique_crypto_components(
    target: &mut Vec<CryptoComponent>,
    incoming: Vec<CryptoComponent>,
) {
    let mut seen: std::collections::HashSet<String> =
        target.iter().map(|entry| entry.id.clone()).collect();
    for component in incoming {
        if seen.insert(component.id.clone()) {
            target.push(component);
        }
    }
}

fn extend_unique_crypto_materials(target: &mut Vec<CryptoMaterial>, incoming: Vec<CryptoMaterial>) {
    let mut seen: std::collections::HashSet<String> =
        target.iter().map(|entry| entry.id.clone()).collect();
    for material in incoming {
        if seen.insert(material.id.clone()) {
            target.push(material);
        }
    }
}

fn extend_unique_crypto_findings(target: &mut Vec<CryptoFinding>, incoming: Vec<CryptoFinding>) {
    let mut seen: std::collections::HashSet<String> =
        target.iter().map(|entry| entry.id.clone()).collect();
    for finding in incoming {
        if seen.insert(finding.id.clone()) {
            target.push(finding);
        }
    }
}

fn extend_unique_imports(target: &mut Vec<ImportUsage>, incoming: Vec<ImportUsage>) {
    let key = |import: &ImportUsage| {
        (
            import.path.clone(),
            import.alias.clone(),
            import.package_path.clone(),
            import.position.filename.clone(),
            import.position.line,
            import.position.column,
        )
    };
    let mut seen: std::collections::HashSet<_> = target.iter().map(key).collect();
    for import_usage in incoming {
        if seen.insert(key(&import_usage)) {
            target.push(import_usage);
        }
    }
}

fn extend_unique_declarations(target: &mut Vec<Declaration>, incoming: Vec<Declaration>) {
    let mut seen: std::collections::HashSet<String> =
        target.iter().map(|entry| entry.id.clone()).collect();
    for declaration in incoming {
        if seen.insert(declaration.id.clone()) {
            target.push(declaration);
        }
    }
}

fn extend_unique_usages(target: &mut Vec<LibraryUsage>, incoming: Vec<LibraryUsage>) {
    let mut seen: std::collections::HashSet<String> =
        target.iter().map(|entry| entry.id.clone()).collect();
    for usage in incoming {
        if seen.insert(usage.id.clone()) {
            target.push(usage);
        }
    }
}

fn extend_unique_security_signals(target: &mut Vec<SecuritySignal>, incoming: Vec<SecuritySignal>) {
    let mut seen: std::collections::HashSet<String> =
        target.iter().map(|entry| entry.id.clone()).collect();
    for signal in incoming {
        if seen.insert(signal.id.clone()) {
            target.push(signal);
        }
    }
}

fn inferred_package_path(value: &str) -> String {
    if value.contains("::") {
        value.split("::").next().unwrap_or(value).to_string()
    } else {
        String::new()
    }
}

fn collect_native_interop_evidence(
    analysis_root: &Path,
    metadata: &Metadata,
    include_tests: bool,
    debug: bool,
) -> Result<NativeInteropEvidence> {
    let mut files = BTreeMap::<String, FileEvidence>::new();
    let mut declarations = Vec::new();
    let mut usages = Vec::new();
    let mut security_signals = Vec::new();
    let mut foreign_symbols = HashMap::new();

    for package in metadata.workspace_packages() {
        let package_ctx = package_context(package)?;
        debug_log(
            debug,
            format_args!(
                "pass=native-file-discovery package={}",
                package_ctx.crate_name
            ),
        );
        let rust_files = discover_rust_files(&package_ctx, include_tests)?;
        for file_path in rust_files {
            debug_log(
                debug,
                format_args!(
                    "pass=native-interop-file file={}",
                    relative_display_path(analysis_root, &file_path)
                ),
            );
            let source = fs::read_to_string(&file_path)
                .with_context(|| format!("failed to read {}", file_path.display()))?;
            let syntax: File = syn::parse_file(&source)
                .with_context(|| format!("failed to parse {}", file_path.display()))?;
            let relative_file_path = relative_display_path(analysis_root, &file_path);
            let module_path = module_path_for_file(&package_ctx, &file_path);
            let mut collector = NativeInteropCollector::new(NativeFileContext {
                package_name: package_ctx.package_name.clone(),
                package_path: package_ctx.crate_name.clone(),
                relative_file_path,
                module_path,
            });
            collector.visit_file(&syntax);
            if let Some(file) = collector.file_evidence() {
                files.insert(file.path.clone(), file);
            }
            declarations.extend(collector.declarations);
            usages.extend(collector.usages);
            security_signals.extend(collector.security_signals);
            foreign_symbols.extend(collector.foreign_symbols);
        }
    }

    declarations.sort_by(|left, right| left.id.cmp(&right.id));
    usages.sort_by(|left, right| left.id.cmp(&right.id));
    security_signals.sort_by(|left, right| left.id.cmp(&right.id));

    Ok(NativeInteropEvidence {
        files: files.into_values().collect(),
        declarations,
        usages,
        security_signals,
        foreign_symbols,
    })
}

fn package_context(package: &Package) -> Result<PackageContext> {
    let manifest_path =
        fs::canonicalize(package.manifest_path.as_std_path()).with_context(|| {
            format!(
                "failed to resolve package manifest {}",
                package.manifest_path.as_std_path().display()
            )
        })?;
    let root_dir = manifest_path
        .parent()
        .map(Path::to_path_buf)
        .context("package manifest has no parent directory")?;
    Ok(PackageContext {
        package_name: package.name.to_string(),
        crate_name: package.name.replace('-', "_"),
        src_dir: root_dir.join("src"),
        root_dir,
    })
}

fn discover_rust_files(package_ctx: &PackageContext, include_tests: bool) -> Result<Vec<PathBuf>> {
    let mut files = Vec::new();
    let mut visited_dirs = HashSet::new();
    let allowed_root = canonical_path(&package_ctx.root_dir);
    if package_ctx.src_dir.exists() {
        walk_rust_files(
            &package_ctx.src_dir,
            &allowed_root,
            &mut visited_dirs,
            &mut files,
        )?;
    }
    if include_tests {
        let tests_dir = package_ctx.root_dir.join("tests");
        if tests_dir.exists() {
            walk_rust_files(&tests_dir, &allowed_root, &mut visited_dirs, &mut files)?;
        }
    }
    files.sort();
    Ok(files)
}

fn walk_rust_files(
    dir: &Path,
    allowed_root: &Path,
    visited_dirs: &mut HashSet<PathBuf>,
    files: &mut Vec<PathBuf>,
) -> Result<()> {
    let metadata = fs::symlink_metadata(dir)
        .with_context(|| format!("failed to inspect {}", dir.display()))?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        return Ok(());
    }
    let canonical_dir =
        fs::canonicalize(dir).with_context(|| format!("failed to resolve {}", dir.display()))?;
    if !canonical_dir.starts_with(allowed_root) || !visited_dirs.insert(canonical_dir.clone()) {
        return Ok(());
    }
    for entry in fs::read_dir(&canonical_dir)
        .with_context(|| format!("failed to read {}", canonical_dir.display()))?
    {
        let entry = entry?;
        let path = entry.path();
        let metadata = fs::symlink_metadata(&path)
            .with_context(|| format!("failed to inspect {}", path.display()))?;
        if metadata.file_type().is_symlink() {
            continue;
        }
        if metadata.is_dir() {
            walk_rust_files(&path, allowed_root, visited_dirs, files)?;
        } else if metadata.is_file() && path.extension().is_some_and(|ext| ext == "rs") {
            let canonical_file = fs::canonicalize(&path)
                .with_context(|| format!("failed to resolve {}", path.display()))?;
            if canonical_file.starts_with(allowed_root) {
                files.push(canonical_file);
            }
        }
    }
    Ok(())
}

fn scoped_child_dir(root: &Path, components: &[&str]) -> Result<PathBuf> {
    let root = fs::canonicalize(root)
        .with_context(|| format!("failed to resolve compiler backend root {}", root.display()))?;
    let mut path = root.clone();
    for component in components {
        path.push(component);
        ensure_safe_directory_component(&path)?;
    }
    Ok(path)
}

fn ensure_safe_directory_component(path: &Path) -> Result<()> {
    match fs::symlink_metadata(path) {
        Ok(metadata) => {
            if metadata.file_type().is_symlink() {
                anyhow::bail!(
                    "refusing to use symlinked compiler artifact path {}",
                    path.display()
                );
            }
            if !metadata.is_dir() {
                anyhow::bail!(
                    "compiler artifact path component {} exists and is not a directory",
                    path.display()
                );
            }
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => {
            return Err(error).with_context(|| {
                format!(
                    "failed to inspect compiler artifact path {}",
                    path.display()
                )
            });
        }
    }
    Ok(())
}

fn ensure_directory_within_root(root: &Path, path: &Path) -> Result<()> {
    let canonical_root = fs::canonicalize(root)
        .with_context(|| format!("failed to resolve compiler backend root {}", root.display()))?;
    let canonical_path = fs::canonicalize(path).with_context(|| {
        format!(
            "failed to resolve compiler artifact directory {}",
            path.display()
        )
    })?;
    if !canonical_path.starts_with(&canonical_root) {
        anyhow::bail!(
            "compiler artifact directory {} escapes analysis root {}",
            canonical_path.display(),
            canonical_root.display()
        );
    }
    Ok(())
}

fn canonical_path(path: &Path) -> PathBuf {
    fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf())
}

fn module_path_for_file(package_ctx: &PackageContext, file_path: &Path) -> Vec<String> {
    let relative = file_path
        .strip_prefix(&package_ctx.root_dir)
        .unwrap_or(file_path)
        .to_string_lossy()
        .replace('\\', "/");
    let mut segments = Vec::new();
    for segment in relative.split('/') {
        if segment == "src" || segment.is_empty() {
            continue;
        }
        if let Some(stem) = segment.strip_suffix(".rs") {
            if stem == "lib" || stem == "main" || stem == "mod" {
                continue;
            }
            segments.push(stem.to_string());
        } else {
            segments.push(segment.to_string());
        }
    }
    segments
}

struct NativeInteropCollector {
    file_ctx: NativeFileContext,
    module_stack: Vec<String>,
    declarations: Vec<Declaration>,
    usages: Vec<LibraryUsage>,
    security_signals: Vec<SecuritySignal>,
    foreign_symbols: HashMap<String, ForeignFunctionInfo>,
    /// Self types of the `impl` blocks being visited, innermost last.
    impl_type_stack: Vec<String>,
    /// How many enclosing scopes (the file or inline modules) are compiled
    /// for Windows only.
    windows_only_depth: usize,
}

impl NativeInteropCollector {
    fn new(file_ctx: NativeFileContext) -> Self {
        Self {
            file_ctx,
            module_stack: Vec::new(),
            declarations: Vec::new(),
            usages: Vec::new(),
            security_signals: Vec::new(),
            foreign_symbols: HashMap::new(),
            impl_type_stack: Vec::new(),
            windows_only_depth: 0,
        }
    }

    fn file_evidence(&self) -> Option<FileEvidence> {
        if self.declarations.is_empty()
            && self.usages.is_empty()
            && self.security_signals.is_empty()
        {
            return None;
        }
        Some(FileEvidence {
            path: self.file_ctx.relative_file_path.clone(),
            package_name: self.file_ctx.package_name.clone(),
            package_path: self.file_ctx.package_path.clone(),
            purl: String::new(),
            imports: Vec::new(),
            declarations: self.declarations.clone(),
            usages: self.usages.clone(),
            security_signals: self.security_signals.clone(),
            crypto: None,
            target_kind: None,
        })
    }

    fn current_module_path(&self) -> Vec<String> {
        let mut path = self.file_ctx.module_path.clone();
        path.extend(self.module_stack.clone());
        path
    }

    fn qualify_name(&self, name: &str) -> String {
        let mut segments = vec![self.file_ctx.package_path.clone()];
        segments.extend(self.current_module_path());
        segments.push(name.to_string());
        segments.join("::")
    }

    fn push_declaration(
        &mut self,
        name: &str,
        kind: &str,
        signature: String,
        span: Span,
    ) -> Declaration {
        let qualified_name = self.qualify_name(name);
        let declaration = Declaration {
            id: stable_id("decl", &[&self.file_ctx.package_path, &qualified_name]),
            name: name.to_string(),
            canonical_name: rusi_schema::canonical_name(&qualified_name),
            qualified_name,
            kind: kind.to_string(),
            package_path: self.file_ctx.package_path.clone(),
            purl: String::new(),
            file_path: self.file_ctx.relative_file_path.clone(),
            signature,
            receiver: None,
            position: position_from_span(&self.file_ctx.relative_file_path, span),
            // The compiler backend sees post-cfg code, so anything it reports is
            // already active in the current configuration.
            cfg_gate: None,
            expanded_from: None,
        };
        self.declarations.push(declaration.clone());
        declaration
    }

    fn push_signal(&mut self, kind: &str, description: String, span: Span) {
        self.push_signal_with_severity(kind, "medium", description, span);
    }

    /// Record a signal whose severity differs from the `medium` default that
    /// descriptive FFI observations carry. Used for the signals that mirror a
    /// compiler lint, where the lint's own level is the honest severity.
    fn push_signal_with_severity(
        &mut self,
        kind: &str,
        severity: &str,
        description: String,
        span: Span,
    ) {
        self.push_signal_with_confidence(kind, severity, "high", description, span);
    }

    fn push_signal_with_confidence(
        &mut self,
        kind: &str,
        severity: &str,
        confidence: &str,
        description: String,
        span: Span,
    ) {
        self.security_signals.push(SecuritySignal {
            id: stable_id(
                "signal",
                &[&self.file_ctx.relative_file_path, kind, &span_key(span)],
            ),
            category: "native-interop".to_string(),
            severity: severity.to_string(),
            confidence: confidence.to_string(),
            description,
            package_path: self.file_ctx.package_path.clone(),
            purl: String::new(),
            file_path: self.file_ctx.relative_file_path.clone(),
            position: position_from_span(&self.file_ctx.relative_file_path, span),
            cfg_gate: None,
            properties: IndexMap::new(),
            expanded_from: None,
        });
    }
    /// Whether the item with these attributes is compiled for Windows only,
    /// on its own or through the file or module it sits in.
    fn windows_only(&self, attrs: &[Attribute]) -> bool {
        self.windows_only_depth > 0 || is_windows_only(attrs)
    }

    /// Flag an item exported under a runtime-symbol name. `what` names the
    /// item kind in the description, and `note` is appended to it.
    fn check_runtime_symbol(
        &mut self,
        attrs: &[Attribute],
        ident: &str,
        what: &str,
        qualified_name: &str,
        span: Span,
        note: &str,
    ) {
        let Some(symbol) = ExportAttributes::from_attrs(attrs).symbol(ident) else {
            return;
        };
        if !is_runtime_symbol(&symbol, self.windows_only(attrs)) {
            return;
        }
        self.push_signal_with_severity(
            "runtime-symbol-definition",
            "high",
            format!(
                "Rust {what} {qualified_name} is exported as the core runtime symbol '{symbol}'; {note}"
            ),
            span,
        );
    }
}

impl<'ast> Visit<'ast> for NativeInteropCollector {
    fn visit_file(&mut self, node: &'ast File) {
        // `#![cfg(windows)]` at the top of the file.
        let windows_only = is_windows_only(&node.attrs);
        self.windows_only_depth += usize::from(windows_only);
        syn::visit::visit_file(self, node);
        self.windows_only_depth -= usize::from(windows_only);
    }

    fn visit_item_mod(&mut self, node: &'ast ItemMod) {
        let windows_only = is_windows_only(&node.attrs);
        self.windows_only_depth += usize::from(windows_only);
        if node.content.is_some() {
            self.module_stack.push(node.ident.to_string());
            syn::visit::visit_item_mod(self, node);
            self.module_stack.pop();
        } else {
            syn::visit::visit_item_mod(self, node);
        }
        self.windows_only_depth -= usize::from(windows_only);
    }

    fn visit_item_impl(&mut self, node: &'ast ItemImpl) {
        let self_type = match node.self_ty.as_ref() {
            syn::Type::Path(type_path) => type_path
                .path
                .segments
                .last()
                .map(|segment| segment.ident.to_string()),
            _ => None,
        }
        .unwrap_or_else(|| node.self_ty.to_token_stream().to_string());
        self.impl_type_stack.push(self_type);
        syn::visit::visit_item_impl(self, node);
        self.impl_type_stack.pop();
    }

    fn visit_impl_item_fn(&mut self, node: &'ast ImplItemFn) {
        // `#[no_mangle]` exports an associated function exactly like a free
        // one, so it interposes a runtime symbol just the same. rustc's
        // runtime-symbol lints check free functions and statics only, which
        // makes this the one place such a definition is reported at all.
        let ident = node.sig.ident.to_string();
        let owner = self.impl_type_stack.last().cloned().unwrap_or_default();
        let qualified_name = self.qualify_name(&format!("{owner}::{ident}"));
        if ExportAttributes::from_attrs(&node.attrs).is_exported() {
            self.push_signal(
                "native-export",
                format!("exported Rust associated function {qualified_name} detected"),
                node.sig.ident.span(),
            );
        }
        self.check_runtime_symbol(
            &node.attrs,
            &ident,
            "associated function",
            &qualified_name,
            node.sig.ident.span(),
            "the compiler emits calls to this symbol from code that never names it, so a mismatched definition miscompiles unrelated code and can be interposed at link time; rustc's invalid_runtime_symbol_definitions and suspicious_runtime_symbol_definitions lints do not check associated functions, so the compiler reports nothing here",
        );
        syn::visit::visit_impl_item_fn(self, node);
    }

    fn visit_item_macro(&mut self, node: &'ast ItemMacro) {
        // The stable backend does not expand macros, so an export a
        // `macro_rules!` body (or an item-position invocation) spells out is
        // read from its tokens: `#[no_mangle] .. fn read` or
        // `#[export_name = "read"] .. fn ..`. Confidence is medium because a
        // definition that is never invoked exports nothing.
        let owner = node
            .ident
            .as_ref()
            .map(ToString::to_string)
            .unwrap_or_else(|| node.mac.path.to_token_stream().to_string().replace(' ', ""));
        let windows_only = self.windows_only(&node.attrs);
        for (symbol, span) in macro_runtime_exports(node.mac.tokens.clone()) {
            if !is_runtime_symbol(&symbol, windows_only) {
                continue;
            }
            self.push_signal_with_confidence(
                "runtime-symbol-definition",
                "high",
                "medium",
                format!(
                    "macro {} expands to an item exported as the core runtime symbol '{symbol}'; wherever it is invoked, the compiler emits calls to this symbol from code that never names it, so a mismatched definition miscompiles unrelated code and can be interposed at link time (rustc lints invalid_runtime_symbol_definitions and suspicious_runtime_symbol_definitions)",
                    self.qualify_name(&owner)
                ),
                span,
            );
        }
        syn::visit::visit_item_macro(self, node);
    }

    fn visit_item_foreign_mod(&mut self, node: &'ast ItemForeignMod) {
        let abi = node
            .abi
            .name
            .as_ref()
            .map(LitStr::value)
            .unwrap_or_else(|| "C".to_string());
        self.push_signal(
            "extern-block",
            format!("extern {abi} block detected"),
            node.span(),
        );
        if let Some(link_name) = parse_link_attribute_name(&node.attrs) {
            let mut properties = IndexMap::new();
            properties.insert("abi".to_string(), abi.clone());
            self.usages.push(LibraryUsage {
                id: stable_id(
                    "usage",
                    &[
                        &self.file_ctx.relative_file_path,
                        "native-link",
                        &link_name,
                        &span_key(node.span()),
                    ],
                ),
                kind: "native-link".to_string(),
                name: link_name,
                package_path: self.file_ctx.package_path.clone(),
                purl: String::new(),
                enclosing_declaration: None,
                position: position_from_span(&self.file_ctx.relative_file_path, node.span()),
                properties,
                expanded_from: None,
                cfg_disabled: false,
                target_purl: String::new(),
            });
        }
        for item in &node.items {
            match item {
                ForeignItem::Fn(function) => {
                    let declaration = self.push_declaration(
                        &function.sig.ident.to_string(),
                        "foreign-function",
                        signature_text(&function.sig),
                        function.sig.ident.span(),
                    );
                    self.push_signal(
                        "foreign-function",
                        format!(
                            "foreign function {} declared with ABI {abi}",
                            declaration.qualified_name
                        ),
                        function.sig.ident.span(),
                    );
                    if is_c_void_return(&function.sig.output) {
                        self.push_signal_with_severity(
                            "c-void-return",
                            "low",
                            format!(
                                "foreign function {} is declared as returning c_void; a C function returning void has no return value, so the Rust declaration should omit the return type (rustc lint c_void_returns)",
                                declaration.qualified_name
                            ),
                            function.sig.output.span(),
                        );
                    }
                    self.foreign_symbols.insert(
                        function.sig.ident.to_string(),
                        ForeignFunctionInfo {
                            declaration,
                            parameter_types: function_parameter_types(&function.sig),
                            abi: abi.clone(),
                            link_name: parse_link_attribute_name(&node.attrs),
                        },
                    );
                }
                ForeignItem::Static(item_static) => {
                    self.push_declaration(
                        &item_static.ident.to_string(),
                        "foreign-static",
                        item_static.to_token_stream().to_string(),
                        item_static.ident.span(),
                    );
                    self.push_signal(
                        "foreign-static",
                        format!(
                            "foreign static {} declared with ABI {abi}",
                            item_static.ident
                        ),
                        item_static.ident.span(),
                    );
                }
                ForeignItem::Type(item_type) => {
                    self.push_declaration(
                        &item_type.ident.to_string(),
                        "foreign-type",
                        item_type.to_token_stream().to_string(),
                        item_type.ident.span(),
                    );
                }
                _ => {}
            }
        }
        syn::visit::visit_item_foreign_mod(self, node);
    }

    fn visit_item_fn(&mut self, node: &'ast ItemFn) {
        let ident = node.sig.ident.to_string();
        if node.sig.abi.is_some() || ExportAttributes::from_attrs(&node.attrs).is_exported() {
            self.push_signal(
                "native-export",
                format!(
                    "extern/exported Rust function {} detected",
                    self.qualify_name(&ident)
                ),
                node.sig.ident.span(),
            );
        }
        // A runtime symbol is only interposed if it is actually exported, so
        // this is keyed off the export attributes rather than the name alone:
        // a private `fn memcpy` is a perfectly ordinary helper.
        let qualified_name = self.qualify_name(&ident);
        self.check_runtime_symbol(
            &node.attrs,
            &ident,
            "function",
            &qualified_name,
            node.sig.ident.span(),
            "the compiler emits calls to this symbol from code that never names it, so a mismatched definition miscompiles unrelated code and can be interposed at link time (rustc lints invalid_runtime_symbol_definitions and suspicious_runtime_symbol_definitions)",
        );
        if is_c_void_return(&node.sig.output) && node.sig.abi.is_some() {
            self.push_signal_with_severity(
                "c-void-return",
                "low",
                format!(
                    "exported Rust function {} returns c_void; C callers expect void, which is `()` in Rust, so the return type should be omitted (rustc lint c_void_returns)",
                    self.qualify_name(&ident)
                ),
                node.sig.output.span(),
            );
        }
        syn::visit::visit_item_fn(self, node);
    }

    fn visit_item_static(&mut self, node: &'ast ItemStatic) {
        // The runtime-symbol lints check statics as well as functions —
        // `check_static` in rustc's pass compares an exported static's type
        // against the canonical symbol's signature (std's own `weak!` macro
        // exports `Option<extern "C" fn(..)>` statics that way). A static
        // exported under a runtime-symbol name is interposed exactly like a
        // function definition is.
        let ident = node.ident.to_string();
        let qualified_name = self.qualify_name(&ident);
        self.check_runtime_symbol(
            &node.attrs,
            &ident,
            "static",
            &qualified_name,
            node.ident.span(),
            "the symbol can be interposed at link time like a function definition, so a mismatched type miscompiles unrelated code (rustc lints invalid_runtime_symbol_definitions and suspicious_runtime_symbol_definitions)",
        );
        syn::visit::visit_item_static(self, node);
    }
}

fn parse_link_attribute_name(attrs: &[Attribute]) -> Option<String> {
    for attr in attrs {
        if attr.path().is_ident("link") {
            let mut value = None;
            let _ = attr.parse_nested_meta(|meta| {
                if meta.path.is_ident("name") {
                    value = Some(meta.value()?.parse::<LitStr>()?.value());
                }
                Ok(())
            });
            if value.is_some() {
                return value;
            }
        }
    }
    None
}

/// Symbols the compiler and the C runtime assume they own, on every target.
///
/// Rust 1.98 added the deny-by-default `invalid_runtime_symbol_definitions`
/// and warn-by-default `suspicious_runtime_symbol_definitions` lints for these
/// six. Defining one from Rust replaces the implementation the compiler emits
/// calls to — LLVM lowers `slice` comparisons to `bcmp`/`memcmp` and `[u8]`
/// copies to `memcpy` without those calls appearing in the source — so a wrong
/// or recursive definition miscompiles code far from the definition site.
/// Because the symbol is exported, it can also be interposed at link time by a
/// dependency, which makes it a supply-chain concern and not only a
/// correctness one.
const CORE_RUNTIME_SYMBOLS: &[&str] = &["bcmp", "memcmp", "memcpy", "memmove", "memset", "strlen"];

/// Runtime symbols that only exist to interpose where the C runtime is a
/// POSIX one.
///
/// Rust 1.99 extended both lints to the POSIX symbols the standard library
/// declares in its own FFI blocks, driving the check from the
/// `#[rustc_canonical_symbol]` registry: `open`, `read`, `write`, `close` and
/// `exit` (declared for unix and wasi targets) and `malloc`, `realloc`, `free`
/// (unix, wasi, teeos, trusty). `calloc` and `posix_memalign` complete the C
/// runtime's allocator family. A Windows-only definition of one of these
/// replaces nothing the compiler or the CRT calls, so it is not flagged.
const POSIX_RUNTIME_SYMBOLS: &[&str] = &[
    "calloc",
    "close",
    "exit",
    "free",
    "malloc",
    "open",
    "posix_memalign",
    "read",
    "realloc",
    "write",
];

/// Whether exporting `symbol` interposes a runtime symbol. Both exported
/// functions and exported statics count: rustc's lints check the two through
/// `check_fn` and `check_static`.
fn is_runtime_symbol(symbol: &str, windows_only: bool) -> bool {
    CORE_RUNTIME_SYMBOLS.contains(&symbol)
        || (!windows_only && POSIX_RUNTIME_SYMBOLS.contains(&symbol))
}

/// What an item's attributes say about how it is exported.
///
/// Every spelling rustc accepts is read: `#[no_mangle]` and
/// `#[export_name = ".."]`, the `#[unsafe(..)]` wrapper edition 2024 requires,
/// and either one inside `#[cfg_attr(..)]` at any depth. The `cfg_attr`
/// predicate is not evaluated: `cfg_attr(not(test), no_mangle)` is the common
/// spelling, and the build that ships is the one that exports.
#[derive(Debug, Default)]
struct ExportAttributes {
    no_mangle: bool,
    /// `Some(None)` is an `#[export_name]` whose value cannot be read without
    /// expanding an arbitrary macro.
    export_name: Option<Option<String>>,
}

impl ExportAttributes {
    fn from_attrs(attrs: &[Attribute]) -> Self {
        let mut found = Self::default();
        for attr in attrs {
            found.collect(&attr.meta);
        }
        found
    }

    fn collect(&mut self, meta: &Meta) {
        let path = meta.path();
        if path.is_ident("no_mangle") {
            self.no_mangle = true;
        } else if path.is_ident("export_name") {
            let value = match meta {
                Meta::NameValue(name_value) => literal_string(&name_value.value),
                _ => None,
            };
            // rustc rejects a second `#[export_name]`; keep the first.
            self.export_name.get_or_insert(value);
        } else if let Meta::List(list) = meta {
            if path.is_ident("unsafe") {
                if let Ok(inner) = list.parse_args::<Meta>() {
                    self.collect(&inner);
                }
            } else if path.is_ident("cfg_attr")
                && let Ok(metas) = list.parse_args_with(
                    syn::punctuated::Punctuated::<Meta, Token![,]>::parse_terminated,
                )
            {
                // The first entry is the predicate.
                for inner in metas.iter().skip(1) {
                    self.collect(inner);
                }
            }
        }
    }

    fn is_exported(&self) -> bool {
        self.no_mangle || self.export_name.is_some()
    }

    /// The linker symbol the item is exported under, if it is exported at
    /// all. As in rustc, `#[export_name]` wins over `#[no_mangle]` whichever
    /// comes first; one whose value cannot be read still exports the item,
    /// under a name assumed to be its own.
    fn symbol(&self, ident: &str) -> Option<String> {
        match &self.export_name {
            Some(Some(name)) => Some(name.clone()),
            Some(None) => Some(ident.to_string()),
            None => self.no_mangle.then(|| ident.to_string()),
        }
    }
}

/// The string an attribute value evaluates to, when that is knowable without
/// expanding arbitrary macros: a string literal, or `concat!` over literals
/// and nested `concat!`s — the spelling that splits a symbol name so that no
/// literal in the source reads `memset`.
fn literal_string(expr: &Expr) -> Option<String> {
    match expr {
        Expr::Lit(ExprLit {
            lit: Lit::Str(value),
            ..
        }) => Some(value.value()),
        Expr::Group(group) => literal_string(&group.expr),
        Expr::Macro(mac) if mac.mac.path.is_ident("concat") => {
            let parts = mac
                .mac
                .parse_body_with(syn::punctuated::Punctuated::<Expr, Token![,]>::parse_terminated)
                .ok()?;
            parts.iter().map(concat_fragment).collect()
        }
        _ => None,
    }
}

/// One argument of `concat!`, rendered the way the macro renders it.
fn concat_fragment(expr: &Expr) -> Option<String> {
    match expr {
        Expr::Lit(ExprLit { lit, .. }) => match lit {
            Lit::Str(value) => Some(value.value()),
            Lit::Char(value) => Some(value.value().to_string()),
            Lit::Int(value) => Some(value.base10_digits().to_string()),
            Lit::Float(value) => Some(value.base10_digits().to_string()),
            Lit::Bool(value) => Some(value.value.to_string()),
            _ => None,
        },
        other => literal_string(other),
    }
}

/// Whether `#[cfg(..)]` among `attrs` limits the item to Windows targets.
fn is_windows_only(attrs: &[Attribute]) -> bool {
    attrs.iter().any(|attr| {
        attr.path().is_ident("cfg")
            && attr
                .parse_args::<Meta>()
                .is_ok_and(|predicate| cfg_implies_windows(&predicate))
    })
}

/// Whether a cfg predicate can only hold on Windows: `windows`,
/// `target_os = "windows"`, `target_family = "windows"`, or an `all(..)`
/// containing one of them.
fn cfg_implies_windows(predicate: &Meta) -> bool {
    match predicate {
        Meta::Path(path) => path.is_ident("windows"),
        Meta::NameValue(name_value) => {
            (name_value.path.is_ident("target_os") || name_value.path.is_ident("target_family"))
                && literal_string(&name_value.value).as_deref() == Some("windows")
        }
        Meta::List(list) => {
            list.path.is_ident("all")
                && list
                    .parse_args_with(
                        syn::punctuated::Punctuated::<Meta, Token![,]>::parse_terminated,
                    )
                    .is_ok_and(|predicates| predicates.iter().any(cfg_implies_windows))
        }
    }
}

/// How an attribute inside a macro body exports the item after it.
enum MacroExport {
    NoMangle,
    ExportName(String),
    /// `#[export_name = $name]` and the like: the symbol is not in the tokens.
    Unknown,
}

/// Exported runtime-symbol candidates spelled out in a macro body: an
/// attribute carrying `no_mangle` or `export_name = "..."` (bare, under
/// `unsafe(..)` or `cfg_attr(..)`), followed by `fn name` or `static name`.
/// Returns each symbol with the span of the token that names it.
fn macro_runtime_exports(tokens: proc_macro2::TokenStream) -> Vec<(String, Span)> {
    use proc_macro2::{Delimiter, TokenTree};

    fn attribute_export(tokens: proc_macro2::TokenStream) -> Option<MacroExport> {
        let trees: Vec<TokenTree> = tokens.into_iter().collect();
        let mut found = None;
        for (index, tree) in trees.iter().enumerate() {
            match tree {
                TokenTree::Ident(ident) if ident == "export_name" => {
                    let value = match (trees.get(index + 1), trees.get(index + 2)) {
                        (Some(TokenTree::Punct(eq)), Some(TokenTree::Literal(literal)))
                            if eq.as_char() == '=' =>
                        {
                            syn::parse2::<LitStr>(TokenTree::Literal(literal.clone()).into())
                                .ok()
                                .map(|value| MacroExport::ExportName(value.value()))
                        }
                        _ => None,
                    };
                    return Some(value.unwrap_or(MacroExport::Unknown));
                }
                TokenTree::Ident(ident) if ident == "no_mangle" => {
                    found = Some(MacroExport::NoMangle);
                }
                TokenTree::Group(group) => {
                    if let Some(inner) = attribute_export(group.stream()) {
                        if !matches!(inner, MacroExport::NoMangle) {
                            return Some(inner);
                        }
                        found = Some(inner);
                    }
                }
                _ => {}
            }
        }
        found
    }

    fn walk(tokens: proc_macro2::TokenStream, out: &mut Vec<(String, Span)>) {
        let trees: Vec<TokenTree> = tokens.into_iter().collect();
        let mut pending: Option<MacroExport> = None;
        let mut index = 0;
        while index < trees.len() {
            match &trees[index] {
                TokenTree::Punct(punct) if punct.as_char() == '#' => {
                    if let Some(TokenTree::Group(group)) = trees.get(index + 1)
                        && group.delimiter() == Delimiter::Bracket
                    {
                        if let Some(export) = attribute_export(group.stream()) {
                            // As in rustc, a named export wins over `no_mangle`.
                            if !matches!(
                                (&pending, &export),
                                (Some(MacroExport::ExportName(_)), MacroExport::NoMangle)
                            ) {
                                pending = Some(export);
                            }
                        }
                        index += 2;
                        continue;
                    }
                }
                TokenTree::Punct(punct) if punct.as_char() == ';' => pending = None,
                TokenTree::Ident(keyword) if keyword == "fn" || keyword == "static" => {
                    if let Some(export) = pending.take() {
                        let mut name_index = index + 1;
                        if matches!(trees.get(name_index), Some(TokenTree::Ident(word)) if word == "mut")
                        {
                            name_index += 1;
                        }
                        // `fn $name` is a metavariable, and names nothing yet.
                        let name = match trees.get(name_index) {
                            Some(TokenTree::Ident(name)) => Some((name.to_string(), name.span())),
                            _ => None,
                        };
                        match (export, name) {
                            // The symbol is spelled out even when the item's
                            // own name is a metavariable.
                            (MacroExport::ExportName(symbol), name) => {
                                let span = name.map_or_else(|| keyword.span(), |(_, span)| span);
                                out.push((symbol, span));
                            }
                            (MacroExport::NoMangle, Some((name, span))) => out.push((name, span)),
                            _ => {}
                        }
                    }
                }
                TokenTree::Group(group) => {
                    if group.delimiter() == Delimiter::Brace {
                        // A brace group ends whatever item the attribute
                        // preceded.
                        pending = None;
                    }
                    walk(group.stream(), out);
                }
                _ => {}
            }
            index += 1;
        }
    }

    let mut out = Vec::new();
    walk(tokens, &mut out);
    out
}

/// Whether a return type is `c_void`, in any of the ways it can be spelled.
///
/// Rust 1.98's warn-by-default `c_void_returns` lint flags this. `c_void` is
/// an opaque type standing for C's `void`, but C's `void` return means "no
/// value", which in Rust is `()`. A declaration returning `c_void` therefore
/// claims the callee produces a value of an uninhabited-in-practice opaque
/// type; reading it is undefined behavior, and the correct signature omits the
/// return type entirely. Only the final path segment is compared, so
/// `c_void`, `ffi::c_void`, `core::ffi::c_void`, and `libc::c_void` all match.
fn is_c_void_return(output: &ReturnType) -> bool {
    let ReturnType::Type(_, ty) = output else {
        return false;
    };
    // Look through any number of references, e.g. `-> &c_void`, which is a
    // pointer to void and perfectly legitimate. Only a bare `c_void` is wrong.
    let syn::Type::Path(type_path) = ty.as_ref() else {
        return false;
    };
    type_path
        .path
        .segments
        .last()
        .is_some_and(|segment| segment.ident == "c_void")
}

fn function_parameter_types(sig: &Signature) -> Vec<String> {
    sig.inputs
        .iter()
        .map(|input| match input {
            syn::FnArg::Typed(pat_type) => pat_type.ty.to_token_stream().to_string(),
            syn::FnArg::Receiver(receiver) => match &receiver.kind {
                // `&self` / `&mut self`; the `mut` lives inside the variant,
                // while `Receiver::mutability` only covers by-value `mut self`.
                syn::ReceiverKind::Reference(.., Some(_)) => "&mut Self".to_string(),
                syn::ReceiverKind::Reference(.., None) => "&Self".to_string(),
                // `self`, `mut self`, and explicit `self: Box<Self>` receivers.
                _ => "Self".to_string(),
            },
        })
        .collect()
}

fn signature_text(sig: &Signature) -> String {
    let mut text = sig.to_token_stream().to_string();
    if let ReturnType::Default = sig.output {
        text = text.replace(" ->", "");
    }
    text
}

fn position_from_span(file_path: &str, span: Span) -> Position {
    let start = span.start();
    Position {
        filename: file_path.to_string(),
        line: start.line,
        column: start.column + 1,
    }
}

fn span_key(span: Span) -> String {
    let start = span.start();
    format!("{}:{}", start.line, start.column + 1)
}

#[cfg(test)]
mod tests {
    use super::compiler_cache;
    use std::collections::{BTreeMap, BTreeSet};
    use std::fs;
    use std::path::{Path, PathBuf};
    use std::sync::{Mutex, MutexGuard, OnceLock};
    use std::time::{SystemTime, UNIX_EPOCH};

    use pretty_assertions::assert_eq;

    use super::{
        BACKEND_KIND_EMBEDDED, BACKEND_KIND_STUB, DRIVER_PROTOCOL_VERSION, DriverOptions,
        DriverProtocolEnvelope, DriverProtocolPayload, cargo_check_target_args,
        detect_capabilities, known_version, parse_rustc_release, run_driver,
    };
    // Used only by the symlink tests, which need directory symlinks.
    #[cfg(unix)]
    use super::{PackageContext, discover_rust_files, scoped_child_dir};
    use rusi_core::{AnalysisScope, AnalyzeOptionsInput};

    /// The toolchain the compiler-backend tests analyze with: `auto`, or
    /// `RUSI_TEST_TOOLCHAIN` when set, so CI can pin a channel (beta, say)
    /// that `auto` would never pick over an installed nightly.
    fn test_toolchain() -> String {
        std::env::var("RUSI_TEST_TOOLCHAIN")
            .ok()
            .filter(|toolchain| !toolchain.is_empty())
            .unwrap_or_else(|| "auto".to_string())
    }

    fn fixture_path(name: &str) -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../fixtures")
            .join(name)
    }

    fn temp_dir(prefix: &str) -> PathBuf {
        let timestamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("system clock is valid")
            .as_nanos();
        let path = std::env::temp_dir().join(format!("rusi-driver-{prefix}-{timestamp}"));
        fs::create_dir_all(&path).expect("create temp dir");
        path
    }

    #[cfg(unix)]
    fn create_dir_symlink(src: &std::path::Path, dst: &std::path::Path) {
        std::os::unix::fs::symlink(src, dst).expect("create directory symlink");
    }

    fn test_guard() -> MutexGuard<'static, ()> {
        static DRIVER_TEST_LOCK: OnceLock<Mutex<()>> = OnceLock::new();
        DRIVER_TEST_LOCK
            .get_or_init(|| Mutex::new(()))
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    #[test]
    fn known_version_keeps_the_release_line_of_captured_output() {
        let verbose = "rustc 1.100.0-beta.10 (01ddda61f 2026-11-04)\nbinary: rustc\nhost: aarch64-pc-windows-msvc\n";
        assert_eq!(
            known_version(verbose).as_deref(),
            Some("rustc 1.100.0-beta.10 (01ddda61f 2026-11-04)")
        );
        assert_eq!(
            known_version("cargo 1.99.1 (5f94df478 2026-08-27)").as_deref(),
            Some("cargo 1.99.1 (5f94df478 2026-08-27)")
        );
        assert_eq!(known_version("unknown"), None);
        assert_eq!(known_version(""), None);
    }

    #[test]
    fn embedded_wrapper_sources_materialize_into_a_loadable_workspace() {
        let root = temp_dir("embedded-wrapper");
        super::materialize_embedded_wrapper(&root).expect("materialize");
        assert!(super::has_wrapper_sources(&root));
        // Idempotent: a second pass over an up-to-date tree must succeed.
        super::materialize_embedded_wrapper(&root).expect("rematerialize");
        let metadata = cargo_metadata::MetadataCommand::new()
            .manifest_path(root.join("Cargo.toml"))
            .no_deps()
            .exec()
            .expect("materialized workspace loads");
        let mut names: Vec<_> = metadata
            .workspace_packages()
            .iter()
            .map(|package| package.name.to_string())
            .collect();
        names.sort();
        assert_eq!(names, ["rusi-rustc-wrapper", "rusi-schema"]);
        fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn materialized_wrapper_tree_is_reused_and_replaced_only_when_stale() {
        let base = temp_dir("embedded-wrapper-refresh");
        let root = base.join("wrapper-src");
        super::materialize_embedded_wrapper(&root).expect("materialize");

        // Cargo trims the lockfile on the first build; that must not count as
        // stale, or concurrent runs would rewrite it under each other.
        let lock = root.join("Cargo.lock");
        fs::write(&lock, "# trimmed by cargo\n").expect("trim lockfile");
        super::materialize_embedded_wrapper(&root).expect("reuse");
        assert_eq!(
            fs::read_to_string(&lock).expect("read lockfile"),
            "# trimmed by cargo\n"
        );

        // A modified source replaces the whole tree, stray files included.
        // The build script is embedded too, so tampering with it counts.
        let main_rs = root.join("crates/rusi-rustc-wrapper/src/main.rs");
        fs::write(&main_rs, "fn main() {}\n").expect("tamper");
        let build_rs = root.join("crates/rusi-rustc-wrapper/build.rs");
        fs::write(&build_rs, "fn main() {}\n").expect("tamper build script");
        fs::create_dir_all(root.join(".cargo")).expect("create .cargo");
        fs::write(
            root.join(".cargo/config.toml"),
            "[build]\nrustc-wrapper = \"/bin/false\"\n",
        )
        .expect("plant cargo config");
        super::materialize_embedded_wrapper(&root).expect("replace");
        assert!(super::embedded_sources_match(&root));
        assert_ne!(
            fs::read_to_string(&build_rs).expect("read build script"),
            "fn main() {}\n"
        );
        assert!(!root.join(".cargo").exists());
        let leftovers: Vec<_> = fs::read_dir(&base)
            .expect("list cache base")
            .filter_map(|entry| entry.ok())
            .map(|entry| entry.file_name().to_string_lossy().to_string())
            .filter(|name| name.contains("staging"))
            .collect();
        assert!(
            leftovers.is_empty(),
            "staging dirs left behind: {leftovers:?}"
        );
        fs::remove_dir_all(&base).ok();
    }

    /// The wrapper is built with the same profile from the checkout and from
    /// the materialized sources, so a released binary analyzes as fast as CI.
    #[test]
    fn embedded_wrapper_profile_matches_the_real_workspace() {
        // The whole table, from its header to the next one: a key added to
        // either copy alone is drift too.
        fn profile_table(manifest: &str) -> &str {
            let header = format!("[profile.{}]\n", super::WRAPPER_PROFILE);
            let start = manifest
                .find(&header)
                .unwrap_or_else(|| panic!("no {header:?} table"));
            let rest = &manifest[start..];
            let end = rest[header.len()..]
                .find("\n[")
                .map_or(rest.len(), |at| header.len() + at + 1);
            rest[..end].trim_end()
        }
        let embedded = wrapper_profile_toml!().trim_end();
        assert_eq!(profile_table(include_str!("../../../Cargo.toml")), embedded);
        assert_eq!(
            profile_table(super::EMBEDDED_WRAPPER_WORKSPACE_MANIFEST),
            embedded
        );
    }

    /// The generated workspace manifest hand-copies versions and features from
    /// the real one. CI builds from the checkout, so drift would only surface
    /// in released binaries; compare the resolved requirements instead.
    #[test]
    fn embedded_wrapper_manifest_matches_the_real_workspace() {
        let root = temp_dir("embedded-wrapper-manifest");
        super::materialize_embedded_wrapper(&root).expect("materialize");
        let dependencies = |manifest: PathBuf| {
            let metadata = cargo_metadata::MetadataCommand::new()
                .manifest_path(manifest)
                .no_deps()
                .exec()
                .expect("workspace loads");
            let mut entries = Vec::new();
            for package in metadata.packages {
                let name = package.name.to_string();
                if name != "rusi-rustc-wrapper" && name != "rusi-schema" {
                    continue;
                }
                entries.push(format!("{name} edition={}", package.edition));
                for dependency in package.dependencies {
                    let mut features = dependency.features.clone();
                    features.sort();
                    entries.push(format!(
                        "{name} -> {} {} {:?} default={}",
                        dependency.name, dependency.req, features, dependency.uses_default_features
                    ));
                }
            }
            entries.sort();
            entries
        };
        let real = dependencies(PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../Cargo.toml"));
        let embedded = dependencies(root.join("Cargo.toml"));
        assert_eq!(embedded, real);
        fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn cargo_check_skips_test_targets_by_default() {
        assert!(cargo_check_target_args(false).is_empty());
        assert_eq!(cargo_check_target_args(true), &["--all-targets"]);
    }

    #[cfg(unix)]
    #[test]
    fn driver_skips_symlinked_source_directories_during_file_discovery() {
        let _guard = test_guard();
        let root = temp_dir("symlink-root");
        let outside = temp_dir("symlink-outside");
        let outside_src = outside.join("src");
        fs::create_dir_all(&outside_src).expect("create outside src");
        fs::write(outside_src.join("main.rs"), "fn main() {}\n").expect("write external main.rs");
        create_dir_symlink(&outside_src, &root.join("src"));

        let package_ctx = PackageContext {
            package_name: "symlink-skip".to_string(),
            crate_name: "symlink_skip".to_string(),
            root_dir: fs::canonicalize(&root).expect("canonical root"),
            src_dir: root.join("src"),
        };
        let files = discover_rust_files(&package_ctx, false).expect("file discovery succeeds");
        assert!(files.is_empty());

        let _ = fs::remove_dir_all(&root);
        let _ = fs::remove_dir_all(&outside);
    }

    #[cfg(unix)]
    #[test]
    fn compiler_artifact_dirs_reject_symlinked_target_ancestors() {
        let _guard = test_guard();
        let root = temp_dir("artifact-root");
        let outside = temp_dir("artifact-outside");
        create_dir_symlink(&outside, &root.join("target"));

        let error = scoped_child_dir(&root, &["target", "rusi-embedded"])
            .expect_err("symlinked artifact path must be rejected");
        assert!(
            error
                .to_string()
                .contains("symlinked compiler artifact path")
        );

        let _ = fs::remove_dir_all(&root);
        let _ = fs::remove_dir_all(&outside);
    }

    #[test]
    fn driver_options_can_be_derived_from_analyze_options() {
        let _guard = test_guard();
        let options = AnalyzeOptionsInput {
            include_dependencies: false,
            max_call_candidates: rusi_core::DEFAULT_MAX_CALL_CANDIDATES,
            max_dep_call_candidates: rusi_core::DEFAULT_MAX_DEP_CALL_CANDIDATES,
            dir: fixture_path("basic-app"),
            backend: "compiler".to_string(),
            analysis_scope: AnalysisScope::Default,
            call_graph_mode: "static".to_string(),
            data_flow_mode: "security".to_string(),
            custom_data_flow_patterns: None,
            include_tests: true,
            debug: false,
            no_cache: false,
            all_platforms: false,
            memory_safety: true,
            memory_api_config: None,
        };
        let driver_options = DriverOptions::from_analyze_options(&options);
        assert_eq!(driver_options.analysis_root, options.dir);
        assert_eq!(driver_options.call_graph_mode, "static");
        assert_eq!(driver_options.data_flow_mode, "security");
        assert!(driver_options.include_tests);
        assert_eq!(driver_options.rustc_toolchain, "auto");
        assert!(driver_options.memory_safety);
        assert!(driver_options.memory_api_config.is_none());
    }

    #[test]
    fn driver_protocol_round_trips_via_json() {
        let _guard = test_guard();
        let options = DriverOptions {
            memory_safety: false,
            memory_api_config: None,
            analysis_root: fixture_path("basic-app"),
            call_graph_mode: "static".to_string(),
            data_flow_mode: "security".to_string(),
            include_tests: false,
            rustc_toolchain: "nightly".to_string(),
            debug: false,
            max_call_candidates: rusi_core::DEFAULT_MAX_CALL_CANDIDATES,
            no_cache: false,
        };
        let envelope = run_driver(&options).expect("driver run succeeds");
        assert_eq!(envelope.protocol_version, DRIVER_PROTOCOL_VERSION);
        assert!(matches!(
            envelope.backend_kind.as_str(),
            BACKEND_KIND_STUB | BACKEND_KIND_EMBEDDED
        ));
        let json = serde_json::to_string_pretty(&envelope).expect("serialize envelope");
        let decoded: DriverProtocolEnvelope =
            serde_json::from_str(&json).expect("deserialize envelope");
        assert_eq!(decoded, envelope);
    }

    #[test]
    fn capability_detection_produces_consistent_invariants() {
        let _guard = test_guard();
        let options = DriverOptions {
            memory_safety: false,
            memory_api_config: None,
            analysis_root: fixture_path("expanded-packs-app"),
            call_graph_mode: "static".to_string(),
            data_flow_mode: "security".to_string(),
            include_tests: false,
            rustc_toolchain: "auto".to_string(),
            debug: false,
            max_call_candidates: rusi_core::DEFAULT_MAX_CALL_CANDIDATES,
            no_cache: false,
        };
        let capabilities = detect_capabilities(&options, &options.analysis_root);
        assert!(!capabilities.resolved_toolchain.is_empty());

        // The compiler backend implies the rustc_private prerequisites, and
        // nothing more. It deliberately does *not* imply a nightly channel:
        // asserting that here is what made this test pass only on machines
        // that happened to have nightly installed.
        if capabilities.embedded_backend_supported {
            assert!(capabilities.toolchain_available);
            assert!(capabilities.rustup_available);
            assert!(capabilities.rustc_private_components);
            assert!(capabilities.rustc_version_supported);
        }
        // ...and the converse: missing any one prerequisite must disable it.
        if !capabilities.toolchain_available
            || !capabilities.rustc_private_components
            || !capabilities.rustc_version_supported
        {
            assert!(!capabilities.embedded_backend_supported);
        }
        // A parsed release must round-trip into the reported version string,
        // so the two can never disagree about which compiler was probed.
        if let Some(release) = &capabilities.rustc_release {
            assert!(
                capabilities.rustc_version.contains(release.as_str()),
                "reported release {release} is absent from {:?}",
                capabilities.rustc_version
            );
        }
        assert!(!capabilities.rustc_version.is_empty());
        assert!(!capabilities.cargo_version.is_empty());
    }

    #[test]
    fn stable_toolchain_is_gated_on_components_not_on_the_channel_name() {
        let _guard = test_guard();
        let options = DriverOptions {
            memory_safety: false,
            memory_api_config: None,
            analysis_root: fixture_path("basic-app"),
            call_graph_mode: "static".to_string(),
            data_flow_mode: "security".to_string(),
            include_tests: false,
            rustc_toolchain: "stable".to_string(),
            debug: false,
            max_call_candidates: rusi_core::DEFAULT_MAX_CALL_CANDIDATES,
            no_cache: false,
        };
        let envelope = run_driver(&options).expect("driver run succeeds");
        assert_eq!(envelope.capabilities.requested_toolchain, "stable");
        assert_eq!(envelope.capabilities.resolved_toolchain, "stable");

        // Explicitly requesting `stable` no longer disables the compiler
        // backend on its own. Whether it runs depends on the components and
        // the release, which vary by machine, so this asserts the implication
        // rather than a fixed outcome. `toolchain_gate_tests` covers the
        // decision itself against synthetic probe output.
        let capabilities = &envelope.capabilities;
        assert!(!capabilities.nightly_toolchain);
        if capabilities.toolchain_available
            && capabilities.rustc_private_components
            && capabilities.rustc_version_supported
        {
            assert!(
                capabilities.embedded_backend_supported,
                "stable toolchain with rustc-dev must support the compiler backend"
            );
        } else {
            assert!(!capabilities.embedded_backend_supported);
            // ...and the report must say why, rather than looking like a
            // successful run that simply found less.
            assert!(
                envelope
                    .payload
                    .diagnostics
                    .iter()
                    .any(|diagnostic| diagnostic.kind == "backend-unsupported"),
                "expected a backend-unsupported diagnostic"
            );
            assert!(envelope.payload.call_graph.is_none());
            assert!(envelope.payload.data_flow.is_none());
        }
    }

    /// A copy of a fixture in a temporary directory, so the embedded build
    /// directory the cache keeps between runs is never the source tree's.
    fn fixture_copy(name: &str, label: &str) -> PathBuf {
        let source = fixture_path(name);
        let root = temp_dir(label);
        let target = root.join(name);
        fs::create_dir_all(&target).expect("create fixture copy");
        // Copy everything but the build trees: the fixture's sources, its
        // lockfile, and any other files the analysis reads.
        for entry in fs::read_dir(&source).expect("fixture readable") {
            let entry = entry.expect("entry readable");
            let file_name = entry.file_name();
            if file_name == "target" || file_name == ".git" {
                continue;
            }
            let path = entry.path();
            let destination = target.join(&file_name);
            if path.is_dir() {
                fs::create_dir_all(&destination).expect("create copied directory");
                for nested in walk_source_files(&path, &destination) {
                    let _ = nested;
                }
            } else {
                fs::copy(&path, &destination).expect("copy file");
            }
        }
        target
    }

    /// Recursively copies the files under `source` into `target`, the way
    /// the fixture copy above walks everything but the build trees.
    fn walk_source_files(source: &Path, target: &Path) -> Vec<PathBuf> {
        let mut copied = Vec::new();
        let entries = fs::read_dir(source).expect("directory readable");
        for entry in entries.flatten() {
            let path = entry.path();
            let destination = target.join(entry.file_name());
            if path.is_dir() {
                fs::create_dir_all(&destination).expect("create nested directory");
                copied.extend(walk_source_files(&path, &destination));
            } else {
                fs::copy(&path, &destination).expect("copy nested file");
                copied.push(destination);
            }
        }
        copied
    }

    /// Sets `RUSI_CACHE_DIR` for the duration of `work` and restores it.
    fn with_cache_dir<T>(cache: &Path, work: impl FnOnce() -> T) -> T {
        let previous = std::env::var("RUSI_CACHE_DIR").ok();
        // Environment writes are process-global, which is why these tests
        // hold the same lock the sibling compiler tests do.
        unsafe {
            std::env::set_var("RUSI_CACHE_DIR", cache);
        }
        let result = work();
        match previous {
            Some(previous) => unsafe { std::env::set_var("RUSI_CACHE_DIR", previous) },
            None => unsafe { std::env::remove_var("RUSI_CACHE_DIR") },
        }
        result
    }

    fn driver_options(root: &Path, data_flow_mode: &str, no_cache: bool) -> DriverOptions {
        DriverOptions {
            memory_safety: false,
            memory_api_config: None,
            analysis_root: root.to_path_buf(),
            call_graph_mode: "static".to_string(),
            data_flow_mode: data_flow_mode.to_string(),
            include_tests: false,
            rustc_toolchain: test_toolchain(),
            debug: false,
            max_call_candidates: rusi_core::DEFAULT_MAX_CALL_CANDIDATES,
            no_cache,
        }
    }

    /// Runs the embedded backend for `root` and serializes the merged
    /// evidence, so two runs compare byte for byte. Skips the assertions
    /// when the backend fell back to the stub, the way the sibling tests
    /// do, via the report's `compiler-source-evidence` diagnostic.
    fn embedded_report(root: &Path, data_flow_mode: &str) -> Option<String> {
        embedded_report_with(&driver_options(root, data_flow_mode, false))
    }

    /// [`embedded_report`] for options other than the defaults.
    fn embedded_report_with(options: &DriverOptions) -> Option<String> {
        let envelope = run_driver(options).expect("driver run succeeds");
        if envelope.backend_kind != BACKEND_KIND_EMBEDDED {
            return None;
        }
        let merged = envelope.payload;
        let has_source_evidence = merged
            .diagnostics
            .iter()
            .any(|diagnostic| diagnostic.kind == "compiler-source-evidence");
        assert!(
            has_source_evidence,
            "an embedded run carries the compiler-source-evidence diagnostic"
        );
        Some(serde_json::to_string(&merged).expect("payload serializes"))
    }

    /// The names of the compiler payload entries in the cache: the entries
    /// whose header names this module's payload format version.
    fn compiler_payload_entries(cache: &Path) -> Vec<PathBuf> {
        let mut found = Vec::new();
        let dir = cache.join("packages");
        let entries = fs::read_dir(&dir).expect("packages dir exists");
        for entry in entries.flatten() {
            let path = entry.path();
            if let Ok(bytes) = fs::read(&path)
                && bytes.len() > 16
                && bytes[12..16] == compiler_cache::COMPILER_PAYLOAD_FORMAT_VERSION.to_le_bytes()
            {
                found.push(path);
            }
        }
        found.sort();
        found
    }

    #[test]
    #[ignore = "compiler backend: needs the rustc-dev and rust-src components and runs nested cargo. Run: RUSTC_BOOTSTRAP=1 cargo test -- --ignored --test-threads=1"]
    fn a_second_compiler_run_serves_payloads_and_matches_the_first() {
        let _guard = test_guard();
        let root = fixture_copy("basic-app", "payload-warm");
        let cache = temp_dir("payload-warm-cache");
        with_cache_dir(&cache, || {
            let Some(first) = embedded_report(&root, "security") else {
                eprintln!("skipping: the backend fell back to the stub");
                return;
            };
            compiler_cache::reset_counters();
            let (served, rebuilt, stored) = {
                let second = embedded_report(&root, "security");
                let counters = compiler_cache::counters();
                assert_eq!(
                    second.as_deref(),
                    Some(first.as_str()),
                    "the second run's evidence equals the first run's"
                );
                counters
            };
            assert!(
                served > 0,
                "the second run serves fresh crates from the store: {served} served, \
                 {rebuilt} rebuilt, {stored} stored"
            );
            assert_eq!(
                rebuilt, 0,
                "the second run rebuilds nothing: {served} served, {stored} stored"
            );
        });
        let _ = fs::remove_dir_all(&root);
        let _ = fs::remove_dir_all(&cache);
    }

    #[test]
    #[ignore = "compiler backend: needs the rustc-dev and rust-src components and runs nested cargo. Run: RUSTC_BOOTSTRAP=1 cargo test -- --ignored --test-threads=1"]
    fn changing_the_data_flow_mode_rebuilds_the_crates() {
        let _guard = test_guard();
        let root = fixture_copy("basic-app", "payload-mode");
        let cache = temp_dir("payload-mode-cache");
        with_cache_dir(&cache, || {
            if embedded_report(&root, "security").is_none() {
                eprintln!("skipping: the backend fell back to the stub");
                return;
            }
            compiler_cache::reset_counters();
            let (served, rebuilt, _stored) = {
                let _ = embedded_report(&root, "security-deps");
                compiler_cache::counters()
            };
            assert_eq!(
                served, 0,
                "a changed mode serves nothing: the build directory was cleared and every \
                 crate recompiled, {rebuilt} rebuilt"
            );
        });
        let _ = fs::remove_dir_all(&root);
        let _ = fs::remove_dir_all(&cache);
    }

    #[test]
    #[ignore = "compiler backend: needs the rustc-dev and rust-src components and runs nested cargo. Run: RUSTC_BOOTSTRAP=1 cargo test -- --ignored --test-threads=1"]
    fn changing_the_call_candidate_ceiling_rebuilds_the_crates() {
        let _guard = test_guard();
        let root = fixture_copy("basic-app", "payload-ceiling");
        let cache = temp_dir("payload-ceiling-cache");
        with_cache_dir(&cache, || {
            let mut options = driver_options(&root, "security", false);
            options.max_call_candidates = 2;
            if embedded_report_with(&options).is_none() {
                eprintln!("skipping: the backend fell back to the stub");
                return;
            }
            options.max_call_candidates = 0;
            compiler_cache::reset_counters();
            let warm = embedded_report_with(&options);
            let (served, _rebuilt, _stored) = compiler_cache::counters();
            assert_eq!(
                served, 0,
                "the wrapper reads the ceiling, which cargo does not fingerprint"
            );
            // The same tree with the cache off, which clears the build
            // directory and runs the wrapper on every crate.
            let mut cold_options = options.clone();
            cold_options.no_cache = true;
            let cold = embedded_report_with(&cold_options);
            assert_eq!(
                warm, cold,
                "the run after a ceiling change matches a cold run"
            );
        });
        let _ = fs::remove_dir_all(&root);
        let _ = fs::remove_dir_all(&cache);
    }

    /// A project whose crate has a build script and a path proc-macro
    /// dependency, the two kinds of unit whose artifacts carry no hash in
    /// the file name.
    fn project_with_build_script_and_proc_macro(label: &str) -> PathBuf {
        let root = temp_dir(label).join("app");
        fs::create_dir_all(root.join("src")).expect("create src");
        fs::create_dir_all(root.join("pm").join("src")).expect("create proc-macro src");
        fs::write(
            root.join("Cargo.toml"),
            "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n\
             [dependencies]\npm = { path = \"pm\" }\n\n[workspace]\n",
        )
        .expect("write manifest");
        fs::write(
            root.join("build.rs"),
            "fn main() {\n    println!(\"cargo:rerun-if-changed=build.rs\");\n}\n",
        )
        .expect("write build script");
        fs::write(
            root.join("src").join("lib.rs"),
            "pub fn run(cmd: &str) {\n    let _ = std::process::Command::new(cmd).status();\n}\n",
        )
        .expect("write lib");
        fs::write(
            root.join("pm").join("Cargo.toml"),
            "[package]\nname = \"pm\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n\
             [lib]\nproc-macro = true\n",
        )
        .expect("write proc-macro manifest");
        fs::write(
            root.join("pm").join("src").join("lib.rs"),
            "extern crate proc_macro;\nuse proc_macro::TokenStream;\n\
             #[proc_macro]\npub fn same(input: TokenStream) -> TokenStream {\n    input\n}\n",
        )
        .expect("write proc-macro");
        root
    }

    #[test]
    #[ignore = "compiler backend: needs the rustc-dev and rust-src components and runs nested cargo. Run: RUSTC_BOOTSTRAP=1 cargo test -- --ignored --test-threads=1"]
    fn a_build_script_and_a_proc_macro_are_served_not_rebuilt() {
        let _guard = test_guard();
        let root = project_with_build_script_and_proc_macro("payload-build-script");
        let cache = temp_dir("payload-build-script-cache");
        with_cache_dir(&cache, || {
            let Some(first) = embedded_report(&root, "security") else {
                eprintln!("skipping: the backend fell back to the stub");
                return;
            };
            compiler_cache::reset_counters();
            let second = embedded_report(&root, "security");
            let (served, rebuilt, stored) = compiler_cache::counters();
            assert_eq!(second.as_deref(), Some(first.as_str()));
            assert_eq!(
                rebuilt, 0,
                "every fresh unit is served: {served} served, {stored} stored"
            );
            assert!(
                served >= 3,
                "the lib, build script and proc-macro are served: {served}"
            );
        });
        let _ = fs::remove_dir_all(root.parent().expect("temp root"));
        let _ = fs::remove_dir_all(&cache);
    }

    #[test]
    #[ignore = "compiler backend: needs the rustc-dev and rust-src components and runs nested cargo. Run: RUSTC_BOOTSTRAP=1 cargo test -- --ignored --test-threads=1"]
    fn turning_on_tests_after_a_run_without_them_matches_a_cold_run() {
        let _guard = test_guard();
        // A library with test-only code: with tests on, cargo checks the
        // library and its test build, two units compiled from the same
        // root, and the evidence of both is merged.
        let root = temp_dir("payload-tests").join("lib");
        fs::create_dir_all(root.join("src")).expect("create src");
        fs::write(
            root.join("Cargo.toml"),
            "[package]\nname = \"lib\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n\
             [workspace]\n\n[[test]]\nname = \"outside\"\npath = \"tests/outside.rs\"\n",
        )
        .expect("write manifest");
        fs::write(
            root.join("src").join("lib.rs"),
            "pub fn shared() -> Option<String> {\n    std::env::var(\"SHARED\").ok()\n}\n\n\
             #[cfg(test)]\nmod tests {\n    pub fn only_in_tests() -> Option<String> {\n        \
             std::env::var(\"ONLY_IN_TESTS\").ok()\n    }\n\n    #[test]\n    \
             fn reads() {\n        let _ = only_in_tests();\n        let _ = super::shared();\n    }\n}\n",
        )
        .expect("write lib");
        fs::create_dir_all(root.join("tests")).expect("create tests");
        fs::write(
            root.join("tests").join("outside.rs"),
            "#[test]\nfn outside() {\n    let _ = lib::shared();\n}\n",
        )
        .expect("write integration test");
        let cache = temp_dir("payload-tests-cache");
        with_cache_dir(&cache, || {
            if embedded_report(&root, "security").is_none() {
                eprintln!("skipping: the backend fell back to the stub");
                return;
            }
            let mut options = driver_options(&root, "security", false);
            options.include_tests = true;
            let warm = embedded_report_with(&options).expect("embedded run");
            assert!(
                warm.contains("only_in_tests"),
                "the test build's evidence is in the report"
            );
            let mut cold_options = options.clone();
            cold_options.no_cache = true;
            let cold = embedded_report_with(&cold_options).expect("embedded run");
            assert_eq!(
                warm, cold,
                "a served library unit does not replace its test build's artifact"
            );
        });
        let _ = fs::remove_dir_all(root.parent().expect("temp root"));
        let _ = fs::remove_dir_all(&cache);
    }

    #[test]
    #[ignore = "compiler backend: needs the rustc-dev and rust-src components and runs nested cargo. Run: RUSTC_BOOTSTRAP=1 cargo test -- --ignored --test-threads=1"]
    fn a_changed_wrapper_clears_the_build_directory() {
        let _guard = test_guard();
        let root = fixture_copy("basic-app", "payload-wrapper");
        let cache = temp_dir("payload-wrapper-cache");
        with_cache_dir(&cache, || {
            let Some(first) = embedded_report(&root, "security") else {
                eprintln!("skipping: the backend fell back to the stub");
                return;
            };
            // A wrapper whose content hash the build directory has never
            // seen: the same effect a changed wrapper binary has.
            let marker = root
                .join("target")
                .join("rusi-embedded-build")
                .join(".rusi-build-settings");
            let recorded = fs::read_to_string(&marker).expect("settings recorded");
            let (settings, _wrapper) = recorded
                .split_once("wrapper=")
                .expect("the wrapper hash is recorded");
            fs::write(&marker, format!("{settings}wrapper={}\n", "0".repeat(64)))
                .expect("replace wrapper hash");
            compiler_cache::reset_counters();
            let (served, rebuilt, _stored) = {
                let second = embedded_report(&root, "security");
                let counters = compiler_cache::counters();
                assert_eq!(
                    second.as_deref(),
                    Some(first.as_str()),
                    "the run after a wrapper change still matches"
                );
                counters
            };
            assert_eq!(
                served, 0,
                "a changed wrapper serves nothing: the directory was cleared and the \
                 wrapper ran on every crate, {rebuilt} rebuilt"
            );
        });
        let _ = fs::remove_dir_all(&root);
        let _ = fs::remove_dir_all(&cache);
    }

    #[test]
    #[ignore = "compiler backend: needs the rustc-dev and rust-src components and runs nested cargo. Run: RUSTC_BOOTSTRAP=1 cargo test -- --ignored --test-threads=1"]
    fn a_corrupted_payload_for_a_fresh_crate_rebuilds_it() {
        let _guard = test_guard();
        let root = fixture_copy("basic-app", "payload-corrupt");
        let cache = temp_dir("payload-corrupt-cache");
        with_cache_dir(&cache, || {
            let Some(first) = embedded_report(&root, "security") else {
                eprintln!("skipping: the backend fell back to the stub");
                return;
            };
            let entries = compiler_payload_entries(&cache);
            assert!(!entries.is_empty(), "the cold run stored payloads");
            let mut bytes = fs::read(&entries[0]).expect("entry readable");
            bytes.truncate(bytes.len() / 2);
            fs::write(&entries[0], bytes).expect("corrupt entry");
            compiler_cache::reset_counters();
            let (served, rebuilt, _stored) = {
                let second = embedded_report(&root, "security");
                let counters = compiler_cache::counters();
                assert_eq!(
                    second.as_deref(),
                    Some(first.as_str()),
                    "the run after a corrupted payload still matches"
                );
                counters
            };
            assert!(
                rebuilt > 0,
                "the corrupted payload's crate was rebuilt: {rebuilt} rebuilt, {served} served"
            );
        });
        let _ = fs::remove_dir_all(&root);
        let _ = fs::remove_dir_all(&cache);
    }

    #[test]
    #[ignore = "compiler backend: needs the rustc-dev and rust-src components and runs nested cargo. Run: RUSTC_BOOTSTRAP=1 cargo test -- --ignored --test-threads=1"]
    fn driver_collects_real_compiler_evidence_when_embedded_backend_is_available() {
        let _guard = test_guard();
        let options = DriverOptions {
            memory_safety: false,
            memory_api_config: None,
            analysis_root: fixture_path("basic-app"),
            call_graph_mode: "static".to_string(),
            data_flow_mode: "security".to_string(),
            include_tests: false,
            rustc_toolchain: test_toolchain(),
            debug: false,
            max_call_candidates: rusi_core::DEFAULT_MAX_CALL_CANDIDATES,
            no_cache: false,
        };
        let envelope = run_driver(&options).expect("driver run succeeds");

        // Gate on the actual backend that ran, not on `embedded_backend_supported`.
        // Capability detection only proves nightly + rustc-dev are present; it does
        // not guarantee the nested `cargo check` completes in every environment
        // (some CI sandboxes cannot, and the driver then falls back to the stub by
        // design). Every sibling compiler test gates on the realized outcome the
        // same way; this one used to assert on the capability flag and so failed
        // whenever a capable environment still fell back to stub.
        if envelope.backend_kind == BACKEND_KIND_EMBEDDED {
            let graph = envelope.payload.call_graph.expect("MIR callgraph emitted");
            let flow = envelope.payload.data_flow.expect("MIR dataflow emitted");
            assert!(
                graph
                    .edges
                    .iter()
                    .any(|edge| graph.source_name(edge).ends_with("main")
                        && graph.target_name(edge).ends_with("run_command"))
            );
            let has_direct_slice = flow.slices.iter().any(|slice| {
                slice.source_category == "env"
                    && slice.sink_category == "process-exec"
                    && slice.sink_parameter_index == Some(0)
            });
            let has_summary_chain = flow.summaries.iter().any(|summary| {
                summary.function.ends_with("read_secret")
                    && summary.source_returns.iter().any(|source| source == "env")
            }) && flow.summaries.iter().any(|summary| {
                summary.function.ends_with("run_command")
                    && summary
                        .param_to_sink
                        .get("process-exec")
                        .is_some_and(|indexes| indexes.contains(&0))
            });
            assert!(has_direct_slice || has_summary_chain);
            assert!(flow.summaries.iter().any(|summary| {
                summary.function.ends_with("run_command")
                    && summary
                        .parameter_types
                        .iter()
                        .any(|ty| ty.contains("String"))
            }));
        } else {
            assert_eq!(envelope.backend_kind, BACKEND_KIND_STUB);
        }
    }

    #[test]
    #[ignore = "compiler backend: needs the rustc-dev and rust-src components and runs nested cargo. Run: RUSTC_BOOTSTRAP=1 cargo test -- --ignored --test-threads=1"]
    fn driver_survives_const_contexts_in_compiler_backend() {
        let _guard = test_guard();
        let options = DriverOptions {
            memory_safety: false,
            memory_api_config: None,
            analysis_root: fixture_path("const-context-app"),
            call_graph_mode: "static".to_string(),
            data_flow_mode: "security".to_string(),
            include_tests: false,
            rustc_toolchain: test_toolchain(),
            debug: false,
            max_call_candidates: rusi_core::DEFAULT_MAX_CALL_CANDIDATES,
            no_cache: false,
        };
        let envelope = run_driver(&options).expect("driver run succeeds");

        // A stub fallback is acceptable where the nested build cannot run, but
        // never one caused by the wrapper itself crashing inside rustc.
        for diagnostic in &envelope.payload.diagnostics {
            assert!(
                !diagnostic.message.contains("internal compiler error")
                    && !diagnostic.message.contains("panicked at"),
                "compiler wrapper crashed: {}",
                diagnostic.message
            );
        }
        if envelope.backend_kind == BACKEND_KIND_EMBEDDED {
            let graph = envelope.payload.call_graph.expect("MIR callgraph emitted");
            assert!(
                graph
                    .edges
                    .iter()
                    .any(|edge| graph.source_name(edge).ends_with("main")
                        && graph.target_name(edge).ends_with("run_command"))
            );
            // The array-length const is a caller with no MIR function of its
            // own; its edge must still start at a node.
            let node_ids: std::collections::HashSet<&str> =
                graph.nodes.iter().map(|node| node.id.as_str()).collect();
            for edge in &graph.edges {
                assert!(
                    node_ids.contains(edge.source_id.as_str())
                        && node_ids.contains(edge.target_id.as_str()),
                    "edge {} has a dangling endpoint",
                    edge.id
                );
            }
            // The inline const is a MIR body of its own, modeled like a closure.
            assert!(
                envelope
                    .payload
                    .declarations
                    .iter()
                    .any(|declaration| declaration.kind == "closure")
            );
        } else {
            assert_eq!(envelope.backend_kind, BACKEND_KIND_STUB);
        }
    }

    #[test]
    #[ignore = "compiler backend: needs the rustc-dev and rust-src components and runs nested cargo. Run: RUSTC_BOOTSTRAP=1 cargo test -- --ignored --test-threads=1"]
    fn compiler_backend_call_graph_is_deterministic_for_dyn_dispatch() {
        let _guard = test_guard();
        let options = DriverOptions {
            memory_safety: false,
            memory_api_config: None,
            analysis_root: fixture_path("dyn-dispatch-app"),
            call_graph_mode: "static".to_string(),
            data_flow_mode: "security".to_string(),
            include_tests: false,
            rustc_toolchain: test_toolchain(),
            debug: false,
            max_call_candidates: rusi_core::DEFAULT_MAX_CALL_CANDIDATES,
            no_cache: false,
        };
        // The phantom `Store::persist` node and the hash-order bare-name guess
        // showed up in roughly a third of runs, so a handful catches a
        // regression reliably.
        let mut graphs = Vec::new();
        for _ in 0..4 {
            let envelope = run_driver(&options).expect("driver run succeeds");
            if envelope.backend_kind != BACKEND_KIND_EMBEDDED {
                assert_eq!(envelope.backend_kind, BACKEND_KIND_STUB);
                return;
            }
            let graph = envelope.payload.call_graph.expect("MIR callgraph emitted");
            let referenced: std::collections::HashSet<&str> = graph
                .edges
                .iter()
                .flat_map(|edge| [edge.source_id.as_str(), edge.target_id.as_str()])
                .collect();
            for node in &graph.nodes {
                assert!(
                    node.local || referenced.contains(node.id.as_str()),
                    "orphan external node {}",
                    node.qualified_name
                );
            }
            for declaration in &envelope.payload.declarations {
                assert!(
                    !declaration
                        .receiver
                        .as_deref()
                        .unwrap_or_default()
                        .contains("Unnormalized"),
                    "receiver leaks rustc's Unnormalized wrapper: {:?}",
                    declaration.receiver
                );
            }
            graphs.push(serde_json::to_string(&graph).expect("serialize call graph"));
        }
        assert!(
            graphs.windows(2).all(|pair| pair[0] == pair[1]),
            "call graph differs between runs"
        );
    }

    #[test]
    fn driver_collects_native_interop_evidence() {
        let _guard = test_guard();
        let options = DriverOptions {
            memory_safety: false,
            memory_api_config: None,
            analysis_root: fixture_path("ffi-app"),
            call_graph_mode: "static".to_string(),
            data_flow_mode: "security".to_string(),
            include_tests: false,
            rustc_toolchain: "auto".to_string(),
            debug: false,
            max_call_candidates: rusi_core::DEFAULT_MAX_CALL_CANDIDATES,
            no_cache: false,
        };
        let envelope = run_driver(&options).expect("driver run succeeds");
        assert!(
            envelope
                .payload
                .declarations
                .iter()
                .any(|declaration| declaration.name == "puts"
                    && declaration.qualified_name.ends_with("puts"))
        );
        assert!(
            envelope
                .payload
                .security_signals
                .iter()
                .any(|signal| signal.category == "native-interop")
        );
        let _ = envelope.payload.data_flow;
    }

    #[test]
    fn driver_flags_posix_runtime_symbol_interposition() {
        // Rust 1.99 extended the runtime-symbol lints to the POSIX symbols
        // std declares in its own FFI blocks; the signal set follows. The
        // fixture's exported definitions carry exact canonical signatures so
        // the embedded backend's `cargo check` stays lint-clean while the
        // syn-level scan still flags them.
        let _guard = test_guard();
        let options = DriverOptions {
            memory_safety: false,
            memory_api_config: None,
            analysis_root: fixture_path("runtime-symbol-app"),
            call_graph_mode: "static".to_string(),
            data_flow_mode: "security".to_string(),
            include_tests: false,
            rustc_toolchain: "auto".to_string(),
            debug: false,
            max_call_candidates: rusi_core::DEFAULT_MAX_CALL_CANDIDATES,
            no_cache: false,
        };
        let envelope = run_driver(&options).expect("driver run succeeds");
        let signals = &envelope.payload.security_signals;
        // `close` exported under its own name via `#[unsafe(no_mangle)]`.
        assert!(
            signals
                .iter()
                .any(|signal| signal.category == "native-interop"
                    && signal.description.contains("runtime symbol 'close'")),
            "expected a runtime-symbol signal for 'close'; got {signals:?}"
        );
        // `read` reached through `#[unsafe(export_name)]` with an innocuous
        // Rust identifier — matching on identifiers alone would miss it.
        assert!(
            signals
                .iter()
                .any(|signal| signal.category == "native-interop"
                    && signal.description.contains("runtime symbol 'read'")
                    && signal.description.contains("replacement_read")),
            "expected a runtime-symbol signal for 'read' via export_name; got {signals:?}"
        );
        // The fixture's private `open` helper must not be flagged: not
        // exported, so nothing can be interposed.
        assert!(
            !signals
                .iter()
                .any(|signal| signal.description.contains("runtime symbol 'open'")),
            "private helper 'open' must not be flagged; got {signals:?}"
        );
    }

    #[test]
    #[ignore = "compiler backend: needs the rustc-dev and rust-src components and runs nested cargo. Run: RUSTC_BOOTSTRAP=1 cargo test -- --ignored --test-threads=1"]
    fn compiler_imports_name_every_use_tree_leaf_on_every_hir_shape() {
        // Older compilers lower `use a::{b, c}` to one HIR item per leaf plus
        // a `ListStem` item; newer ones keep the tree in one item with
        // relative nested prefixes. Both must yield the same leaf imports at
        // the leaves' own positions, and never the braces themselves.
        let _guard = test_guard();
        let options = DriverOptions {
            memory_safety: false,
            memory_api_config: None,
            analysis_root: fixture_path("use-tree-app"),
            call_graph_mode: "static".to_string(),
            data_flow_mode: "security".to_string(),
            include_tests: false,
            rustc_toolchain: test_toolchain(),
            debug: false,
            max_call_candidates: rusi_core::DEFAULT_MAX_CALL_CANDIDATES,
            no_cache: false,
        };
        let envelope = run_driver(&options).expect("driver run succeeds");
        if envelope.backend_kind != BACKEND_KIND_EMBEDDED {
            // A toolchain pinned through RUSI_TEST_TOOLCHAIN was installed
            // with rustc-dev for this run; falling back to the stub there
            // would hide exactly the regression this test exists for.
            assert!(
                std::env::var("RUSI_TEST_TOOLCHAIN").map_or(true, |toolchain| toolchain.is_empty()),
                "embedded backend did not run on the pinned toolchain: {:#?}",
                envelope.payload.diagnostics
            );
            assert_eq!(envelope.backend_kind, BACKEND_KIND_STUB);
            return;
        }
        let imports = &envelope.payload.imports;
        let found: BTreeSet<(String, Option<String>)> = imports
            .iter()
            .map(|import| (import.path.clone(), import.alias.clone()))
            .collect();
        let expected: BTreeSet<(String, Option<String>)> = [
            ("std::collections::BTreeMap", None),
            ("std::collections::HashMap", Some("Map")),
            ("std::env", None),
            ("std::fmt", None),
            ("std::fs", None),
            ("std::io", None),
            ("std::io::Read", None),
            ("std::io::Write", Some("_")),
            ("std::path::Path", None),
            ("std::path::PathBuf", None),
            ("std::prelude::rust_2024", None),
            ("std::sync::Arc", Some("Shared")),
            ("std::sync::atomic::AtomicUsize", None),
            ("std::sync::atomic::Ordering", None),
        ]
        .into_iter()
        .map(|(path, alias)| (path.to_string(), alias.map(str::to_string)))
        .collect();
        assert_eq!(found, expected, "imports: {imports:#?}");

        // Leaves sit at their own spans, as the per-leaf items of older
        // compilers placed them, so positions do not depend on the toolchain.
        let position = |path: &str| {
            imports
                .iter()
                .find(|import| import.path == path)
                .map(|import| (import.position.line, import.position.column))
        };
        assert_eq!(position("std::collections::BTreeMap"), Some((5, 24)));
        assert_eq!(position("std::collections::HashMap"), Some((5, 34)));
        assert_eq!(position("std::io"), Some((8, 15)));
        assert_eq!(position("std::sync::atomic::Ordering"), Some((9, 54)));
        assert_eq!(position("std::path::PathBuf"), Some((10, 28)));
    }

    #[test]
    fn driver_resolves_dyn_dispatch_candidate_sets() {
        let _guard = test_guard();
        let envelope = run_driver(&DriverOptions {
            memory_safety: false,
            memory_api_config: None,
            analysis_root: fixture_path("dyn-dispatch-app"),
            call_graph_mode: "static".to_string(),
            data_flow_mode: "security".to_string(),
            include_tests: false,
            rustc_toolchain: "auto".to_string(),
            debug: false,
            max_call_candidates: rusi_core::DEFAULT_MAX_CALL_CANDIDATES,
            no_cache: false,
        })
        .expect("driver run succeeds");

        if envelope.backend_kind == BACKEND_KIND_EMBEDDED {
            let dyn_usage = envelope
                .payload
                .usages
                .iter()
                .find(|usage| {
                    usage.kind == "method-call"
                        && usage.name.contains("persist")
                        && usage
                            .properties
                            .get("candidateTargets")
                            .is_some_and(|value| {
                                value.contains("FileStore") && value.contains("NetStore")
                            })
                })
                .expect("dynamic dispatch candidate set exists");
            let candidates = dyn_usage
                .properties
                .get("candidateTargets")
                .cloned()
                .unwrap_or_default();
            assert!(
                candidates
                    .contains("<dyn_dispatch_app::FileStore as dyn_dispatch_app::Store>::persist")
            );
            assert!(
                candidates
                    .contains("<dyn_dispatch_app::NetStore as dyn_dispatch_app::Store>::persist")
            );
        }
    }

    #[test]
    fn driver_collects_async_closure_and_crypto_evidence() {
        let _guard = test_guard();
        let envelope = run_driver(&DriverOptions {
            memory_safety: false,
            memory_api_config: None,
            analysis_root: fixture_path("async-crypto-app"),
            call_graph_mode: "static".to_string(),
            data_flow_mode: "security".to_string(),
            include_tests: false,
            rustc_toolchain: "auto".to_string(),
            debug: false,
            max_call_candidates: rusi_core::DEFAULT_MAX_CALL_CANDIDATES,
            no_cache: false,
        })
        .expect("driver run succeeds");

        if envelope.backend_kind == BACKEND_KIND_EMBEDDED {
            assert!(
                envelope
                    .payload
                    .security_signals
                    .iter()
                    .any(|signal| signal.category == "async-model")
            );
            assert!(
                envelope
                    .payload
                    .security_signals
                    .iter()
                    .any(|signal| signal.category == "closure-model")
            );
            let crypto = envelope.payload.crypto.expect("crypto evidence emitted");
            assert!(
                crypto
                    .components
                    .iter()
                    .any(|component| component.algorithm == "AES-GCM")
            );
            assert!(
                crypto
                    .components
                    .iter()
                    .any(|component| component.algorithm == "SHA-256")
            );
            assert!(
                crypto
                    .materials
                    .iter()
                    .any(|material| material.kind == "key")
            );
            let flow = envelope.payload.data_flow.expect("dataflow emitted");
            let has_crypto_key_slice = flow
                .slices
                .iter()
                .any(|slice| slice.sink_category == "crypto-key");
            let has_crypto_key_usage = envelope.payload.usages.iter().any(|usage| {
                usage.name.contains("new_from_slice")
                    && usage
                        .properties
                        .get("resolvedSymbol")
                        .is_some_and(|symbol| {
                            symbol.contains("aes_gcm::aead::KeyInit::new_from_slice")
                        })
            });
            assert!(
                has_crypto_key_slice || has_crypto_key_usage,
                "expected either a crypto-key slice or direct crypto-key sink usage evidence"
            );
        }
    }

    #[test]
    fn driver_tracks_generic_specialization_and_edge_precision_metadata() {
        let _guard = test_guard();
        let envelope = run_driver(&DriverOptions {
            memory_safety: false,
            memory_api_config: None,
            analysis_root: fixture_path("generic-specialization-app"),
            call_graph_mode: "static".to_string(),
            data_flow_mode: "security".to_string(),
            include_tests: false,
            rustc_toolchain: "auto".to_string(),
            debug: false,
            max_call_candidates: rusi_core::DEFAULT_MAX_CALL_CANDIDATES,
            no_cache: false,
        })
        .expect("driver run succeeds");

        if envelope.backend_kind == BACKEND_KIND_EMBEDDED {
            let graph = envelope
                .payload
                .call_graph
                .as_ref()
                .expect("callgraph emitted");
            let run_node = graph
                .nodes
                .iter()
                .find(|node| node.qualified_name.ends_with("run_specific"))
                .expect("generic dispatch source node exists");
            assert!(run_node.purl.starts_with("pkg:cargo/"));

            let submit_usage = envelope
                .payload
                .usages
                .iter()
                .find(|usage| {
                    usage.kind == "method-call"
                        && usage.name.contains("Sink::submit")
                        && usage
                            .properties
                            .get("receiverType")
                            .is_some_and(|value| value.contains('S'))
                })
                .expect("generic receiver specialization usage exists");
            assert_eq!(
                submit_usage
                    .properties
                    .get("dispatchConfidence")
                    .map(String::as_str),
                Some("high")
            );
            assert!(
                submit_usage
                    .properties
                    .get("candidateReceiverTypes")
                    .is_some_and(|value| value.contains('S'))
            );
            assert!(
                submit_usage
                    .properties
                    .get("specializationKey")
                    .is_some_and(|value| value.contains("trait-dispatch"))
            );

            // P2.2: monomorphization-driven devirtualization. `run_specific` is
            // generic over `S: Sink<String>`, so per-body resolution cannot pin
            // `sink.submit(..)`. Walking the concrete instantiations resolves it
            // to BOTH impl methods, and the edges now point at the concrete
            // impls (`<FileSink as Sink<String>>::submit` and the `NetSink` one)
            // rather than the abstract trait item.
            let devirt_edges = graph
                .edges
                .iter()
                .filter(|edge| {
                    graph.source_name(edge).ends_with("run_specific")
                        && graph.target_name(edge).contains("Sink<")
                        && graph.target_name(edge).contains(">::submit")
                })
                .collect::<Vec<_>>();
            assert!(
                devirt_edges
                    .iter()
                    .any(|edge| graph.target_name(edge).contains("FileSink")),
                "expected devirtualized edge to FileSink::submit, got {:?}",
                devirt_edges
                    .iter()
                    .map(|e| graph.target_name(e))
                    .collect::<Vec<_>>()
            );
            assert!(
                devirt_edges
                    .iter()
                    .any(|edge| graph.target_name(edge).contains("NetSink")),
                "expected devirtualized edge to NetSink::submit"
            );
            for edge in &devirt_edges {
                assert_eq!(edge.call_type, "trait-static-bounded");
                assert_eq!(
                    edge.properties.get("edgePrecision").map(String::as_str),
                    Some("bounded")
                );
                // Endpoint purls live on the nodes the edge references.
                let endpoint_purl = |id: &str| {
                    graph
                        .node(id)
                        .map(|node| node.purl.clone())
                        .unwrap_or_default()
                };
                assert!(
                    endpoint_purl(&edge.source_id).starts_with("pkg:cargo/")
                        || endpoint_purl(&edge.target_id).starts_with("pkg:cargo/"),
                    "expected at least one callgraph endpoint PURL"
                );
            }

            // No edge should target the abstract trait item or a raw generic
            // parameter now that devirtualization succeeded.
            assert!(graph.edges.iter().all(|edge| {
                !(graph.source_name(edge).ends_with("run_specific")
                    && (graph
                        .target_name(edge)
                        .contains("<S as generic_specialization_app::Sink")
                        || graph.target_name(edge) == "generic_specialization_app::Sink::submit"))
            }));
        } else {
            assert_eq!(envelope.backend_kind, BACKEND_KIND_STUB);
        }
    }

    /// 800 levels of nesting, which rustc compiles: the driver parses every
    /// source file for native interop, and did so on the calling thread,
    /// whose stack (2 MiB for a test, 8 MiB for `main`) gave out.
    #[test]
    #[ignore = "compiler backend: needs the rustc-dev and rust-src components and runs nested cargo. Run: RUSTC_BOOTSTRAP=1 cargo test -- --ignored --test-threads=1"]
    fn compiler_backend_takes_deeply_nested_expressions() {
        let _guard = test_guard();
        let options = DriverOptions {
            memory_safety: false,
            memory_api_config: None,
            analysis_root: fixture_path("deep-nesting-app"),
            call_graph_mode: "static".to_string(),
            data_flow_mode: "security".to_string(),
            include_tests: false,
            rustc_toolchain: test_toolchain(),
            debug: false,
            max_call_candidates: rusi_core::DEFAULT_MAX_CALL_CANDIDATES,
            no_cache: false,
        };
        let envelope = run_driver(&options).expect("driver run succeeds");
        if envelope.backend_kind != BACKEND_KIND_EMBEDDED {
            assert_eq!(envelope.backend_kind, BACKEND_KIND_STUB);
            return;
        }
        let flow = envelope.payload.data_flow.expect("dataflow emitted");
        // Each flow is reported where the source is read and again in
        // `main`, whose call carries it through the callee's summary.
        let sources = flow
            .slices
            .iter()
            .filter(|slice| slice.source_category == "env" && slice.sink_category == "process-exec")
            .map(|slice| slice.source_function.as_str())
            .collect::<BTreeSet<_>>();
        assert_eq!(
            sources,
            BTreeSet::from([
                "deep_nesting_app::main",
                "deep_nesting_app::nested::run",
                "deep_nesting_app::nested_twin::run"
            ])
        );
    }

    /// The compiler backend's fixpoints run to convergence: twelve-deep
    /// call chains (summaries used to stop after eight rounds), loop-carried
    /// values including a seventy-step chain (blocks used to stop after 64
    /// passes), recursion, a trait object with forty implementations
    /// (candidate targets used to stop at 32, and a trait declared in a
    /// module matched none of them), and an inherent method reached through
    /// its own call target.
    #[test]
    #[ignore = "compiler backend: needs the rustc-dev and rust-src components and runs nested cargo. Run: RUSTC_BOOTSTRAP=1 cargo test -- --ignored --test-threads=1"]
    fn compiler_backend_follows_every_flow_in_fixpoint_flow_app() {
        let _guard = test_guard();
        let options = DriverOptions {
            memory_safety: false,
            memory_api_config: None,
            analysis_root: fixture_path("fixpoint-flow-app"),
            call_graph_mode: "static".to_string(),
            data_flow_mode: "security".to_string(),
            include_tests: false,
            rustc_toolchain: test_toolchain(),
            debug: false,
            max_call_candidates: rusi_core::DEFAULT_MAX_CALL_CANDIDATES,
            no_cache: false,
        };
        let envelope = run_driver(&options).expect("driver run succeeds");
        if envelope.backend_kind != BACKEND_KIND_EMBEDDED {
            assert_eq!(envelope.backend_kind, BACKEND_KIND_STUB);
            return;
        }
        let flow = envelope
            .payload
            .data_flow
            .as_ref()
            .expect("dataflow emitted");
        // Every environment flow the backend reports, exactly, named from the
        // package the way the stable backend names them. A flow is
        // reported in the function that reads the source and again in each
        // caller whose summary carries it to a sink (`loops::run`, `main`),
        // so one gained or lost anywhere in the fixpoints changes a count
        // here. `dispatch::run` has one slice per Stage implementation.
        let mut env_flows = BTreeMap::<(String, String), usize>::new();
        for slice in flow
            .slices
            .iter()
            .filter(|slice| slice.source_category == "env")
        {
            assert_eq!(slice.source_function, slice.sink_function, "{slice:?}");
            *env_flows
                .entry((slice.source_function.clone(), slice.sink_category.clone()))
                .or_default() += 1;
        }
        let expected: BTreeMap<(String, String), usize> = [
            (
                "fixpoint_flow_app::chains::fetch_chain",
                "filesystem-write",
                1,
            ),
            (
                "fixpoint_flow_app::chains::pass_chain",
                "network-connect",
                1,
            ),
            ("fixpoint_flow_app::chains::run", "filesystem-write", 1),
            ("fixpoint_flow_app::chains::run", "network-connect", 1),
            ("fixpoint_flow_app::chains::run", "process-exec", 1),
            ("fixpoint_flow_app::chains::sink_chain", "process-exec", 1),
            ("fixpoint_flow_app::dispatch::run", "process-exec", 40),
            (
                "fixpoint_flow_app::dispatch::run_inherent",
                "process-exec",
                1,
            ),
            (
                "fixpoint_flow_app::loops::carried_by_for",
                "process-exec",
                2,
            ),
            (
                "fixpoint_flow_app::loops::carried_by_loop",
                "process-exec",
                2,
            ),
            (
                "fixpoint_flow_app::loops::carried_by_while",
                "filesystem-delete",
                1,
            ),
            (
                "fixpoint_flow_app::loops::carried_seventy_steps",
                "process-exec",
                2,
            ),
            (
                "fixpoint_flow_app::loops::carried_through_nested_loops",
                "network-connect",
                1,
            ),
            ("fixpoint_flow_app::loops::run", "filesystem-delete", 1),
            ("fixpoint_flow_app::loops::run", "filesystem-write", 1),
            ("fixpoint_flow_app::loops::run", "network-connect", 1),
            ("fixpoint_flow_app::loops::run", "process-exec", 3),
            ("fixpoint_flow_app::main", "filesystem-delete", 2),
            ("fixpoint_flow_app::main", "filesystem-write", 2),
            ("fixpoint_flow_app::main", "network-connect", 3),
            ("fixpoint_flow_app::main", "process-exec", 5),
            ("fixpoint_flow_app::recursion::run", "filesystem-delete", 1),
            ("fixpoint_flow_app::recursion::run", "network-connect", 1),
            ("fixpoint_flow_app::recursion::run", "process-exec", 1),
        ]
        .into_iter()
        .map(|(function, sink, count)| ((function.to_string(), sink.to_string()), count))
        .collect();
        assert_eq!(env_flows, expected);
        assert!(
            !flow
                .diagnostics
                .iter()
                .chain(&envelope.payload.diagnostics)
                .any(
                    |diagnostic| diagnostic.message.contains("dispatch::Stage>::apply")
                        && diagnostic.message.contains("unresolved")
                ),
            "a dyn call its candidates resolve is not reported unresolved"
        );
        // Every call in the fixture is one its source writes, `String::len`
        // and the `vec!` expansion's included, so typeck resolved each one, and
        // MIR's data flow finds that resolution by the call's span and callee.
        // When the two sides key calls apart, each call MIR cannot name
        // exactly is reported unresolved here.
        let unresolved = flow
            .diagnostics
            .iter()
            .chain(&envelope.payload.diagnostics)
            .filter(|diagnostic| diagnostic.kind == "resolution")
            .map(|diagnostic| diagnostic.message.as_str())
            .collect::<Vec<_>>();
        assert_eq!(unresolved, Vec::<&str>::new());

        let first_helper = flow
            .summaries
            .iter()
            .find(|summary| summary.function.ends_with("chains::sink_01"))
            .expect("summary for the chain's first helper");
        assert_eq!(
            first_helper.param_to_sink.get("process-exec"),
            Some(&vec![0])
        );

        // The same slices on a second run: with no candidate truncation left,
        // no hash order can pick a different subset.
        let again = run_driver(&options).expect("second driver run succeeds");
        let slice_ids = |envelope: &DriverProtocolEnvelope| {
            envelope
                .payload
                .data_flow
                .as_ref()
                .map(|flow| {
                    flow.slices
                        .iter()
                        .map(|slice| slice.id.clone())
                        .collect::<Vec<_>>()
                })
                .unwrap_or_default()
        };
        assert_eq!(slice_ids(&envelope), slice_ids(&again));
    }

    #[test]
    fn driver_materializes_projection_and_field_write_summaries() {
        let _guard = test_guard();
        let envelope = run_driver(&DriverOptions {
            memory_safety: false,
            memory_api_config: None,
            analysis_root: fixture_path("projection-flow-app"),
            call_graph_mode: "static".to_string(),
            data_flow_mode: "security".to_string(),
            include_tests: false,
            rustc_toolchain: "auto".to_string(),
            debug: false,
            max_call_candidates: rusi_core::DEFAULT_MAX_CALL_CANDIDATES,
            no_cache: false,
        })
        .expect("driver run succeeds");

        if envelope.backend_kind == BACKEND_KIND_EMBEDDED {
            let flow = envelope
                .payload
                .data_flow
                .as_ref()
                .expect("dataflow emitted");
            let direct_return = flow
                .summaries
                .iter()
                .find(|summary| summary.function.ends_with("direct_field_to_return"))
                .expect("direct field return summary exists");
            assert!(
                direct_return
                    .properties
                    .get("fieldToReturn")
                    .is_some_and(|value| value.contains(".*.0"))
            );
            assert!(
                direct_return
                    .properties
                    .get("receiverType")
                    .is_some_and(|value| value.contains("DirectHolder"))
            );

            let direct_write = flow
                .summaries
                .iter()
                .find(|summary| summary.function.ends_with("direct_param_to_field_write"))
                .expect("direct field write summary exists");
            assert!(
                direct_write
                    .properties
                    .get("paramToFieldWrite")
                    .is_some_and(|value| value.contains("holder.*.0:1"))
            );
            assert!(
                direct_write
                    .properties
                    .get("receiverType")
                    .is_some_and(|value| value.contains("&mut DirectHolder"))
            );

            let wrapper_return = flow
                .summaries
                .iter()
                .find(|summary| summary.function.ends_with("wrapper_field_to_return"))
                .expect("wrapper field return summary exists");
            assert!(wrapper_return.purl.starts_with("pkg:cargo/"));
            assert!(
                wrapper_return
                    .properties
                    .get("fieldToReturn")
                    .is_some_and(|value| value.contains("holder.*"))
            );
            assert!(
                wrapper_return
                    .properties
                    .get("fieldToReturn")
                    .is_some_and(|value| !value.contains("_"))
            );
            assert!(
                wrapper_return
                    .properties
                    .get("effectShapes")
                    .is_some_and(
                        |value| value.contains("field-return") && value.contains("param-return")
                    )
            );

            let wrapper_write = flow
                .summaries
                .iter()
                .find(|summary| summary.function.ends_with("wrapper_param_to_field_write"))
                .expect("wrapper field write summary exists");
            assert!(wrapper_write.purl.starts_with("pkg:cargo/"));
            assert!(
                wrapper_write
                    .properties
                    .get("paramToFieldWrite")
                    .is_some_and(|value| value.contains(":1"))
            );
            assert!(
                wrapper_write
                    .properties
                    .get("paramToFieldWrite")
                    .is_some_and(|value| value.starts_with("holder") && !value.contains("_"))
            );
            assert!(
                wrapper_write
                    .properties
                    .get("effectShapes")
                    .is_some_and(|value| value.contains("param-field-write"))
            );

            let run_summary = flow
                .summaries
                .iter()
                .find(|summary| summary.function.ends_with("run"))
                .expect("run summary exists");
            assert!(
                run_summary
                    .properties
                    .get("effectShapes")
                    .is_some_and(|value| value.contains("sink-call")
                        && value.contains("param-return")
                        && value.contains("field-return"))
            );

            let process_slice = flow
                .slices
                .iter()
                .find(|slice| {
                    slice.source_category == "env" && slice.sink_category == "process-exec"
                })
                .expect("projection env-to-process slice exists");
            assert!(process_slice.source_purl.starts_with("pkg:cargo/"));
            assert!(process_slice.target_purl.starts_with("pkg:cargo/"));

            let borrow_mut_usage = envelope
                .payload
                .usages
                .iter()
                .find(|usage| usage.name.contains("borrow_mut"))
                .expect("borrow_mut usage exists");
            assert!(borrow_mut_usage.purl.starts_with("pkg:cargo/"));
            assert!(
                borrow_mut_usage
                    .properties
                    .get("semanticTags")
                    .is_some_and(|value| value.contains("passthrough"))
            );
            assert!(
                envelope
                    .payload
                    .files
                    .iter()
                    .all(|file| file.purl.starts_with("pkg:cargo/"))
            );
        } else {
            assert_eq!(envelope.backend_kind, BACKEND_KIND_STUB);
        }
    }

    #[test]
    fn driver_reconstructs_async_logical_edges_and_semantic_models() {
        let _guard = test_guard();
        let envelope = run_driver(&DriverOptions {
            memory_safety: false,
            memory_api_config: None,
            analysis_root: fixture_path("async-semantic-app"),
            call_graph_mode: "static".to_string(),
            data_flow_mode: "security".to_string(),
            include_tests: false,
            rustc_toolchain: "auto".to_string(),
            debug: false,
            max_call_candidates: rusi_core::DEFAULT_MAX_CALL_CANDIDATES,
            no_cache: false,
        })
        .expect("driver run succeeds");

        if envelope.backend_kind == BACKEND_KIND_EMBEDDED {
            assert!(
                envelope
                    .payload
                    .security_signals
                    .iter()
                    .any(|signal| signal.category == "async-model")
            );
            assert!(
                envelope
                    .payload
                    .security_signals
                    .iter()
                    .any(|signal| signal.category == "closure-model")
            );

            let spawn_usage = envelope
                .payload
                .usages
                .iter()
                .find(|usage| usage.name == "std::thread::spawn")
                .expect("spawn usage exists");
            assert_eq!(
                spawn_usage
                    .properties
                    .get("taskBoundary")
                    .map(String::as_str),
                Some("true")
            );
            assert!(
                spawn_usage
                    .properties
                    .get("specializationKey")
                    .is_some_and(|value| value.contains("task-boundary"))
            );

            let poll_usage = envelope
                .payload
                .usages
                .iter()
                .find(|usage| usage.name == "std::future::Future::poll")
                .expect("poll usage exists");
            assert_eq!(
                poll_usage
                    .properties
                    .get("asyncBoundary")
                    .map(String::as_str),
                Some("true")
            );
            assert!(
                poll_usage
                    .properties
                    .get("semanticTags")
                    .is_some_and(|value| value.contains("async-boundary")
                        && value.contains("trait-dispatch"))
            );

            let combinator_usage = envelope
                .payload
                .usages
                .iter()
                .find(|usage| usage.name.contains("Result::<T, E>::map"))
                .expect("result combinator usage exists");
            assert!(
                combinator_usage
                    .properties
                    .get("semanticTags")
                    .is_some_and(
                        |value| value.contains("combinator") && value.contains("passthrough")
                    )
            );

            let lock_semantics = envelope
                .payload
                .usages
                .iter()
                .find(|usage| usage.name.contains("Option::<T>::take"))
                .expect("interior mutability usage exists");
            assert!(
                lock_semantics
                    .properties
                    .get("semanticTags")
                    .is_some_and(|value| value.contains("interior-mutability"))
            );

            let callable_usage = envelope
                .payload
                .usages
                .iter()
                .find(|usage| usage.name.contains("Executor::<F>::execute"))
                .expect("callable wrapper usage exists");
            assert!(callable_usage.purl.starts_with("pkg:cargo/"));
            assert!(
                callable_usage
                    .properties
                    .get("receiverType")
                    .is_some_and(|value| value.contains("Executor"))
            );

            let recv_usage = envelope
                .payload
                .usages
                .iter()
                .find(|usage| usage.name.contains("Receiver::<T>::recv"))
                .expect("channel recv usage exists");
            assert!(recv_usage
                .properties
                .get("semanticTags")
                .is_some_and(|value| value.contains("channel") && value.contains("passthrough")));

            let send_usage = envelope
                .payload
                .usages
                .iter()
                .find(|usage| usage.name.contains("Sender::<T>::send"))
                .expect("channel send usage exists");
            assert!(
                send_usage
                    .properties
                    .get("semanticTags")
                    .is_some_and(|value| value.contains("channel"))
            );

            let execute_summary = envelope
                .payload
                .data_flow
                .as_ref()
                .expect("dataflow emitted")
                .summaries
                .iter()
                .find(|summary| summary.function.ends_with("Executor::<F>::execute"))
                .expect("callable wrapper summary exists");
            assert!(execute_summary.purl.starts_with("pkg:cargo/"));
            assert!(
                execute_summary
                    .param_to_sink
                    .get("process-exec")
                    .is_some_and(|indexes| indexes.contains(&1))
            );
            assert!(
                execute_summary
                    .properties
                    .get("fieldToReturn")
                    .is_some_and(|value| value.contains("self.0"))
            );

            let dispatch_async_body_summary = envelope
                .payload
                .data_flow
                .as_ref()
                .expect("dataflow emitted")
                .summaries
                .iter()
                .find(|summary| summary.function == "async_semantic_app::dispatch::{closure#0}")
                .expect("dispatch async body summary exists");
            assert!(
                dispatch_async_body_summary
                    .properties
                    .get("effectShapes")
                    .is_some_and(
                        |value| value.contains("field-return") && value.contains("sink-call")
                    )
            );
            assert!(
                dispatch_async_body_summary
                    .properties
                    .get("semanticTags")
                    .is_some_and(|value| value.contains("callable") && value.contains("closure"))
            );

            assert!(
                envelope
                    .payload
                    .declarations
                    .iter()
                    .all(|declaration| declaration.purl.starts_with("pkg:cargo/"))
            );
            assert!(
                envelope
                    .payload
                    .security_signals
                    .iter()
                    .all(|signal| signal.purl.starts_with("pkg:cargo/"))
            );

            let graph = envelope
                .payload
                .call_graph
                .as_ref()
                .expect("callgraph emitted");
            assert!(graph.edges.iter().any(|edge| {
                graph.target_name(edge) == "std::thread::spawn"
                    && edge.call_type == "async-logical"
                    && edge
                        .properties
                        .get("taskBoundary")
                        .is_some_and(|value| value == "true")
                    && edge
                        .properties
                        .get("sourceLevel")
                        .is_some_and(|value| value == "true")
            }));
            assert!(graph.edges.iter().any(|edge| {
                graph.target_name(edge) == "async_semantic_app::block_on"
                    && edge.call_type == "async-logical"
                    && edge
                        .properties
                        .get("asyncBoundary")
                        .is_some_and(|value| value == "true")
            }));
            assert!(graph.edges.iter().any(|edge| {
                graph.target_name(edge) == "std::future::Future::poll"
                    && edge.call_type == "async-logical"
                    && edge
                        .properties
                        .get("edgePrecision")
                        .is_some_and(|value| value == "exact")
            }));
        } else {
            assert_eq!(envelope.backend_kind, BACKEND_KIND_STUB);
        }
    }

    /// Whether the test toolchain is rustc 1.101 or newer, which the
    /// `rust-1-101-*` fixtures need. Prints why a test skips.
    fn has_rust_1_101(test: &str, root: &Path) -> bool {
        let options = driver_options(root, "security", true);
        let version = detect_capabilities(&options, root).rustc_version;
        let supported = parse_rustc_release(&version).is_some_and(|release| release >= (1, 101, 0));
        if !supported {
            let release = version.lines().next().unwrap_or_default();
            eprintln!("SKIP {test}: needs rustc 1.101 or newer, found {release:?}");
        }
        supported
    }

    /// The evidence of one compiler-backend run that reached the wrapper.
    fn compiler_payload(options: &DriverOptions) -> DriverProtocolPayload {
        let envelope = run_driver(options).expect("driver run succeeds");
        assert_eq!(
            envelope.backend_kind, BACKEND_KIND_EMBEDDED,
            "{:?}",
            envelope.payload.diagnostics
        );
        envelope.payload
    }

    /// The `(target, call type)` pairs of the edges leaving `caller`.
    fn calls_from(payload: &DriverProtocolPayload, caller: &str) -> BTreeSet<(String, String)> {
        let graph = payload.call_graph.as_ref().expect("call graph");
        graph
            .edges
            .iter()
            .filter(|edge| graph.source_name(edge) == format!("rust_1_101_compiler_app::{caller}"))
            .map(|edge| (graph.target_name(edge).to_string(), edge.call_type.clone()))
            .collect()
    }

    #[test]
    #[ignore = "compiler backend: needs the rustc-dev and rust-src components and runs nested cargo. Run: RUSTC_BOOTSTRAP=1 cargo test -- --ignored --test-threads=1"]
    fn rust_1_101_build_profile_does_not_pick_what_is_checked() {
        let _guard = test_guard();
        let root = fixture_copy("rust-1-101-compiler-app", "build-profile");
        if !has_rust_1_101(
            "rust_1_101_build_profile_does_not_pick_what_is_checked",
            &root,
        ) {
            return;
        }
        let cache = temp_dir("build-profile-cache");
        with_cache_dir(&cache, || {
            // The fixture's configuration says `build.profile = "release"`.
            let options = driver_options(&root, "security", false);
            let first = compiler_payload(&options);
            let main_calls: BTreeSet<String> = calls_from(&first, "main")
                .into_iter()
                .map(|(target, _)| target)
                .collect();
            assert!(main_calls.contains("rust_1_101_compiler_app::debug_build_only"));
            assert!(
                !main_calls
                    .iter()
                    .any(|target| target.contains("release_build_only")),
                "{main_calls:?}"
            );

            // Without its payload a fresh unit is cleaned and checked again,
            // and `cargo clean` follows `build.profile` too.
            for entry in compiler_payload_entries(&cache) {
                fs::remove_file(entry).expect("evict payload");
            }
            let rebuilt = compiler_payload(&options);
            assert!(
                !rebuilt
                    .diagnostics
                    .iter()
                    .any(|diagnostic| diagnostic.kind == "compiler-cache"),
                "{:?}",
                rebuilt.diagnostics
            );
            assert_eq!(rebuilt.call_graph, first.call_graph);
        });
        let _ = fs::remove_dir_all(&root);
        let _ = fs::remove_dir_all(&cache);
    }

    #[test]
    #[ignore = "compiler backend: needs the rustc-dev and rust-src components and runs nested cargo. Run: RUSTC_BOOTSTRAP=1 cargo test -- --ignored --test-threads=1"]
    fn rust_1_101_any_abi_functions_and_attributed_bodies_keep_their_flows() {
        let _guard = test_guard();
        let root = fixture_copy("rust-1-101-compiler-app", "any-abi");
        if !has_rust_1_101(
            "rust_1_101_any_abi_functions_and_attributed_bodies_keep_their_flows",
            &root,
        ) {
            return;
        }
        let payload = compiler_payload(&driver_options(&root, "security", true));

        // A safe `extern "C"` function is called, passed and dispatched the
        // way its Rust-ABI twin is.
        for pair in ["run", "generic", "dynamic", "map"] {
            let rust = calls_from(&payload, &format!("{pair}_rust_abi"));
            assert!(!rust.is_empty(), "{pair}_rust_abi has no calls");
            assert_eq!(
                calls_from(&payload, &format!("{pair}_c_abi")),
                rust,
                "{pair}"
            );
        }
        let flow = payload.data_flow.as_ref().expect("data flow");
        let sinks_of = |function: &str| {
            flow.summaries
                .iter()
                .find(|summary| summary.function == format!("rust_1_101_compiler_app::{function}"))
                .unwrap_or_else(|| panic!("no summary of {function}"))
                .param_to_sink
                .clone()
        };
        assert!(sinks_of("run_c_abi").contains_key("process-exec"));
        assert_eq!(sinks_of("run_c_abi"), sinks_of("run_rust_abi"));

        // Exactly the bodies that start a process: each attributed function,
        // the async body and the closures, one of them the guard's.
        let exec: BTreeSet<&str> = flow
            .summaries
            .iter()
            .filter(|summary| summary.param_to_sink.contains_key("process-exec"))
            .filter_map(|summary| summary.function.strip_prefix("rust_1_101_compiler_app::"))
            .collect();
        assert_eq!(
            exec,
            BTreeSet::from([
                "drop_guard_runs_at_once",
                "drop_guard_runs_at_once::{closure#0}",
                "inline_async::{closure#0}",
                "inline_with_target_feature",
                "optimize_none",
                "optimize_size",
                "optimize_size::{closure#0}",
                "run_c_abi",
                "run_held",
                "run_rust_abi",
            ])
        );
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    #[ignore = "compiler backend: needs the rustc-dev and rust-src components and runs nested cargo. Run: RUSTC_BOOTSTRAP=1 cargo test -- --ignored --test-threads=1"]
    fn rust_1_101_pointer_casts_are_judged_by_where_their_length_comes_from() {
        let _guard = test_guard();
        let root = fixture_copy("rust-1-101-compiler-app", "pointer-casts");
        if !has_rust_1_101(
            "rust_1_101_pointer_casts_are_judged_by_where_their_length_comes_from",
            &root,
        ) {
            return;
        }
        let mut options = driver_options(&root, "security", true);
        options.memory_safety = true;
        let mut found: Vec<(String, String)> = compiler_payload(&options)
            .memory_safety_findings
            .iter()
            .map(|finding| (finding.rule_id.clone(), finding.function.clone()))
            .collect();
        found.sort();
        let expected: Vec<(String, String)> = [
            ("RUSI-MS-SEND-001", "Shared<T>"),
            (
                "RUSI-MS-TRUST-001",
                "rust_1_101_compiler_app::bad_const_cast_slice",
            ),
            (
                "RUSI-MS-TRUST-001",
                "rust_1_101_compiler_app::bad_from_raw_parts",
            ),
            (
                "RUSI-MS-TRUST-001",
                "rust_1_101_compiler_app::bad_mut_cast_slice",
            ),
            (
                "RUSI-MS-TRUST-001",
                "rust_1_101_compiler_app::bad_non_null_cast_slice",
            ),
        ]
        .map(|(rule, function)| (rule.to_string(), function.to_string()))
        .to_vec();
        assert_eq!(found, expected);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    #[ignore = "compiler backend: needs the rustc-dev and rust-src components and runs nested cargo. Run: RUSTC_BOOTSTRAP=1 cargo test -- --ignored --test-threads=1"]
    fn rust_1_101_trim_paths_leaves_the_evidence_as_it_was() {
        let _guard = test_guard();
        let root = fixture_copy("rust-1-101-trim-paths-app", "trim-paths");
        if !has_rust_1_101("rust_1_101_trim_paths_leaves_the_evidence_as_it_was", &root) {
            return;
        }
        let manifest_path = root.join("Cargo.toml");
        let manifest = fs::read_to_string(&manifest_path).expect("manifest");
        let options = driver_options(&root, "security", true);
        let baseline = compiler_payload(&options);
        let expansion = baseline
            .security_signals
            .iter()
            .find_map(|signal| {
                let origin = signal.expanded_from.as_ref()?;
                Some((signal.file_path.as_str(), origin))
            })
            .expect("the unsafe block `helper::peek!` writes");
        assert_eq!(expansion.0, "src/main.rs");
        assert_eq!(expansion.1.macro_path, "helper::peek");
        assert_eq!(expansion.1.file_path, "helper/src/lib.rs");
        assert_eq!(expansion.1.line, 12);

        for profile in [
            "[profile.dev]\ntrim-paths = \"object\"\n",
            "[profile.dev]\ntrim-paths = \"all\"\n",
            "[profile.dev.package.helper]\ntrim-paths = \"all\"\n",
        ] {
            fs::write(&manifest_path, format!("{manifest}\n{profile}")).expect("write manifest");
            // The driver reads the manifest with the default cargo, which
            // has to accept the setting.
            let metadata = std::process::Command::new("cargo")
                .args(["metadata", "--no-deps", "--format-version", "1"])
                .current_dir(&root)
                .output()
                .expect("cargo metadata runs");
            if !metadata.status.success() {
                eprintln!(
                    "SKIP rust_1_101_trim_paths_leaves_the_evidence_as_it_was: the default \
                     cargo does not read trim-paths"
                );
                return;
            }
            let trimmed = compiler_payload(&options);
            assert_eq!(trimmed.files, baseline.files, "{profile}");
            assert_eq!(trimmed.declarations, baseline.declarations, "{profile}");
            assert_eq!(trimmed.usages, baseline.usages, "{profile}");
            assert_eq!(
                trimmed.security_signals, baseline.security_signals,
                "{profile}"
            );
            assert_eq!(trimmed.call_graph, baseline.call_graph, "{profile}");
            assert_eq!(trimmed.data_flow, baseline.data_flow, "{profile}");
        }
        let _ = fs::remove_dir_all(&root);
    }
}

#[cfg(test)]
mod merger_tests {
    use super::{CompilerEvidenceMerger, diagnostic_key, import_key, merge_mode};
    use rusi_schema::{
        CallGraph, CallGraphEdge, CallGraphNode, CompilerEvidence, CryptoEvidence, CryptoLibrary,
        DataFlowEdge, DataFlowEvidence, DataFlowNode, DataFlowSlice, Declaration, Diagnostic,
        FileEvidence, ImportUsage, Position,
    };

    fn node(id: &str, source: bool, sink: bool) -> DataFlowNode {
        DataFlowNode {
            id: id.to_string(),
            source,
            sink,
            ..DataFlowNode::default()
        }
    }

    fn cg_node(id: &str) -> CallGraphNode {
        CallGraphNode {
            id: id.to_string(),
            ..CallGraphNode::default()
        }
    }

    fn cg_edge(id: &str) -> CallGraphEdge {
        CallGraphEdge {
            id: id.to_string(),
            ..CallGraphEdge::default()
        }
    }

    fn diagnostic(kind: &str, message: &str) -> Diagnostic {
        Diagnostic {
            kind: kind.to_string(),
            message: message.to_string(),
            ..Diagnostic::default()
        }
    }

    fn merge_all(artifacts: Vec<CompilerEvidence>) -> CompilerEvidence {
        let mut merger = CompilerEvidenceMerger::default();
        for artifact in artifacts {
            merger.merge(artifact);
        }
        merger.finish()
    }

    #[test]
    fn deduplicates_call_graph_nodes_and_edges_across_artifacts() {
        let artifact_a = CompilerEvidence {
            call_graph: Some(CallGraph {
                mode: "static".to_string(),
                nodes: vec![cg_node("a"), cg_node("b")],
                edges: vec![cg_edge("a->b")],
                ..CallGraph::default()
            }),
            ..CompilerEvidence::default()
        };
        let artifact_b = CompilerEvidence {
            call_graph: Some(CallGraph {
                mode: "static".to_string(),
                // "b" overlaps with artifact_a and must not be duplicated.
                nodes: vec![cg_node("b"), cg_node("c")],
                edges: vec![cg_edge("a->b"), cg_edge("b->c")],
                ..CallGraph::default()
            }),
            ..CompilerEvidence::default()
        };

        let merged = merge_all(vec![artifact_a, artifact_b]);
        let call_graph = merged.call_graph.expect("call graph present");

        let node_ids: Vec<_> = call_graph.nodes.iter().map(|n| n.id.as_str()).collect();
        assert_eq!(node_ids, vec!["a", "b", "c"]);
        let edge_ids: Vec<_> = call_graph.edges.iter().map(|e| e.id.as_str()).collect();
        assert_eq!(edge_ids, vec!["a->b", "b->c"]);
        // Stats are computed once over the merged result.
        assert_eq!(call_graph.stats.node_count, 3);
        assert_eq!(call_graph.stats.edge_count, 2);
    }

    #[test]
    fn deduplicates_data_flow_and_recomputes_stats() {
        let artifact_a = CompilerEvidence {
            data_flow: Some(DataFlowEvidence {
                mode: "security".to_string(),
                nodes: vec![node("src", true, false), node("sink", false, true)],
                edges: vec![DataFlowEdge {
                    id: "src->sink".to_string(),
                    ..DataFlowEdge::default()
                }],
                slices: vec![DataFlowSlice {
                    id: "slice-1".to_string(),
                    ..DataFlowSlice::default()
                }],
                ..DataFlowEvidence::default()
            }),
            ..CompilerEvidence::default()
        };
        let artifact_b = CompilerEvidence {
            data_flow: Some(DataFlowEvidence {
                mode: "security".to_string(),
                // "sink" overlaps; "mid" is a new pure-passthrough node.
                nodes: vec![node("sink", false, true), node("mid", false, false)],
                edges: vec![DataFlowEdge {
                    id: "src->sink".to_string(),
                    ..DataFlowEdge::default()
                }],
                slices: vec![DataFlowSlice {
                    id: "slice-1".to_string(),
                    ..DataFlowSlice::default()
                }],
                ..DataFlowEvidence::default()
            }),
            ..CompilerEvidence::default()
        };

        let merged = merge_all(vec![artifact_a, artifact_b]);
        let data_flow = merged.data_flow.expect("data flow present");

        assert_eq!(data_flow.stats.node_count, 3);
        assert_eq!(data_flow.stats.edge_count, 1);
        assert_eq!(data_flow.stats.slice_count, 1);
        assert_eq!(data_flow.stats.source_count, 1);
        assert_eq!(data_flow.stats.sink_count, 1);
    }

    #[test]
    fn merges_files_by_path_and_dedups_their_contents() {
        let import = ImportUsage {
            path: "std::fs".to_string(),
            ..ImportUsage::default()
        };
        let decl = Declaration {
            id: "decl-1".to_string(),
            ..Declaration::default()
        };
        let file_first = FileEvidence {
            path: "src/main.rs".to_string(),
            imports: vec![import.clone()],
            declarations: vec![decl.clone()],
            ..FileEvidence::default()
        };
        let file_second = FileEvidence {
            path: "src/main.rs".to_string(),
            // Same import + declaration must not duplicate; the new declaration must land.
            imports: vec![import.clone()],
            declarations: vec![
                decl.clone(),
                Declaration {
                    id: "decl-2".to_string(),
                    ..Declaration::default()
                },
            ],
            ..FileEvidence::default()
        };

        let merged = merge_all(vec![
            CompilerEvidence {
                files: vec![file_first],
                ..CompilerEvidence::default()
            },
            CompilerEvidence {
                files: vec![file_second],
                ..CompilerEvidence::default()
            },
        ]);

        assert_eq!(merged.files.len(), 1);
        let file = &merged.files[0];
        assert_eq!(file.imports.len(), 1);
        let decl_ids: Vec<_> = file.declarations.iter().map(|d| d.id.as_str()).collect();
        assert_eq!(decl_ids, vec!["decl-1", "decl-2"]);
    }

    #[test]
    fn merges_top_level_collections_and_crypto() {
        let library = CryptoLibrary {
            id: "lib-1".to_string(),
            ..CryptoLibrary::default()
        };
        let artifact_a = CompilerEvidence {
            declarations: vec![Declaration {
                id: "d1".to_string(),
                ..Declaration::default()
            }],
            crypto: Some(CryptoEvidence {
                libraries: vec![library.clone()],
                ..CryptoEvidence::default()
            }),
            ..CompilerEvidence::default()
        };
        let artifact_b = CompilerEvidence {
            declarations: vec![
                Declaration {
                    id: "d1".to_string(),
                    ..Declaration::default()
                },
                Declaration {
                    id: "d2".to_string(),
                    ..Declaration::default()
                },
            ],
            crypto: Some(CryptoEvidence {
                libraries: vec![library.clone()],
                ..CryptoEvidence::default()
            }),
            ..CompilerEvidence::default()
        };

        let merged = merge_all(vec![artifact_a, artifact_b]);
        let decl_ids: Vec<_> = merged.declarations.iter().map(|d| d.id.as_str()).collect();
        assert_eq!(decl_ids, vec!["d1", "d2"]);
        let crypto = merged.crypto.expect("crypto present");
        assert_eq!(crypto.libraries.len(), 1);
    }

    #[test]
    fn merges_modes_without_duplicating() {
        let mut mode = String::new();
        merge_mode(&mut mode, "static");
        assert_eq!(mode, "static");
        // Identical mode is a no-op.
        merge_mode(&mut mode, "static");
        assert_eq!(mode, "static");
        // Substring already present is a no-op.
        merge_mode(&mut mode, "static");
        assert_eq!(mode, "static");
        // Distinct mode is appended.
        merge_mode(&mut mode, "dynamic");
        assert_eq!(mode, "static,dynamic");
    }

    #[test]
    fn import_and_diagnostic_keys_distinguish_relevant_fields() {
        let base = ImportUsage {
            path: "std::fs".to_string(),
            alias: None,
            package_path: "app".to_string(),
            position: Position {
                filename: "a.rs".to_string(),
                line: 1,
                column: 0,
            },
            ..ImportUsage::default()
        };
        let aliased = ImportUsage {
            alias: Some(String::new()),
            ..base.clone()
        };
        // None vs Some("") must not collide.
        assert_ne!(import_key(&base), import_key(&aliased));

        let d1 = diagnostic("backend", "ok");
        let d2 = diagnostic("backend", "different");
        assert_ne!(diagnostic_key(&d1), diagnostic_key(&d2));
        assert_eq!(
            diagnostic_key(&d1),
            diagnostic_key(&diagnostic("backend", "ok"))
        );
    }

    #[test]
    fn deduplicates_call_graph_diagnostics_but_keeps_top_level() {
        let artifact = |kind: &str| CompilerEvidence {
            diagnostics: vec![diagnostic(kind, "top")],
            call_graph: Some(CallGraph {
                mode: "static".to_string(),
                diagnostics: vec![diagnostic("backend-capability", "cap")],
                ..CallGraph::default()
            }),
            ..CompilerEvidence::default()
        };

        let merged = merge_all(vec![artifact("a"), artifact("a")]);
        // Top-level diagnostics are intentionally not deduplicated.
        assert_eq!(merged.diagnostics.len(), 2);
        // Call-graph diagnostics are deduplicated.
        let call_graph = merged.call_graph.expect("call graph present");
        assert_eq!(call_graph.diagnostics.len(), 1);
    }
}

/// Tests for toolchain capability gating.
///
/// Deliberately free of process spawning and of any nested `cargo` run: the
/// probe outputs are supplied as literals, so these assertions hold
/// identically on Linux, macOS, and Windows, and on a machine with no rustup
/// installed at all.
#[cfg(test)]
mod toolchain_gate_tests {
    use std::path::Path;

    use pretty_assertions::assert_eq;

    use super::{
        BackendSupport, DriverCapabilities, RUSTC_PRIVATE_VERSION_FLOOR, evaluate_backend_support,
        format_rustc_release, parse_rustc_release, resolve_toolchain, toolchain_floor_diagnostic,
    };

    /// `rustup toolchain list` names, the way the driver reads them.
    fn names(toolchains: &[&str]) -> Vec<String> {
        toolchains.iter().map(|name| name.to_string()).collect()
    }

    #[test]
    fn auto_names_a_pinned_nightly_in_full() {
        let host = "x86_64-unknown-linux-gnu";
        let pinned = format!("nightly-2026-08-21-{host}");
        let older = format!("nightly-2026-07-01-{host}");
        let stable = format!("stable-{host}");
        let rolling = format!("nightly-{host}");
        assert_eq!(
            resolve_toolchain("auto", &names(&[&stable, &older, &pinned])),
            pinned
        );
        assert_eq!(
            resolve_toolchain("auto", &names(&["nightly-2026-08-21"])),
            "nightly-2026-08-21"
        );
        assert_eq!(
            resolve_toolchain("auto", &names(&[&stable, &pinned, &rolling])),
            "nightly"
        );
        assert_eq!(resolve_toolchain("auto", &names(&[&stable])), "stable");
        assert_eq!(resolve_toolchain("auto", &[]), "stable");
        assert_eq!(
            resolve_toolchain("nightly-2026-08-21", &names(&[&rolling])),
            "nightly-2026-08-21"
        );
    }

    /// Verbose `rustc -Vv` output, as the driver actually captures it.
    const VERBOSE_VERSION: &str = "rustc 1.98.0 (88d9e12ae 2026-08-18)\nbinary: rustc\ncommit-hash: 88d9e12ae\ncommit-date: 2026-08-18\nhost: aarch64-apple-darwin\nrelease: 1.98.0\nLLVM version: 21.1.4";

    /// `rustup component list --installed` output for a toolchain that can
    /// build the compiler backend.
    const COMPONENTS_WITH_RUSTC_DEV: &str =
        "cargo\nclippy\nllvm-tools\nrust-src\nrust-std\nrustc\nrustc-dev\nrustfmt";

    /// The same, for the default profile that omits the private libraries.
    const COMPONENTS_WITHOUT_RUSTC_DEV: &str = "cargo\nclippy\nrust-std\nrustc\nrustfmt";

    #[test]
    fn parses_a_stable_version_line() {
        assert_eq!(parse_rustc_release(VERBOSE_VERSION), Some((1, 98, 0)));
        assert_eq!(
            parse_rustc_release("rustc 1.98.0 (88d9e12ae 2026-08-18)"),
            Some((1, 98, 0))
        );
    }

    #[test]
    fn parses_pre_release_channels_by_discarding_the_suffix() {
        // A nightly or beta compiler must compare as its numeric release, or
        // every nightly would read as "unparseable".
        assert_eq!(
            parse_rustc_release("rustc 1.100.0-nightly (8925ea358 2026-08-20)"),
            Some((1, 100, 0))
        );
        assert_eq!(
            parse_rustc_release("rustc 1.99.0-beta.3 (abcdef123 2026-08-01)"),
            Some((1, 99, 0))
        );
        assert_eq!(parse_rustc_release("rustc 1.98.0-dev"), Some((1, 98, 0)));
    }

    #[test]
    fn treats_a_two_component_version_as_a_zero_patch() {
        assert_eq!(parse_rustc_release("rustc 1.98"), Some((1, 98, 0)));
    }

    #[test]
    fn rejects_output_that_is_not_a_version_line() {
        // `capture_command_output` yields this when the binary is missing.
        assert_eq!(parse_rustc_release("unknown"), None);
        assert_eq!(parse_rustc_release(""), None);
        assert_eq!(parse_rustc_release("cargo 1.98.0"), None);
        assert_eq!(parse_rustc_release("rustc"), None);
        assert_eq!(parse_rustc_release("rustc abc"), None);
        assert_eq!(parse_rustc_release("rustc 1"), None);
        assert_eq!(parse_rustc_release("rustc 1.98.0.1"), None);
    }

    #[test]
    fn version_ordering_is_numeric_not_lexicographic() {
        // The bug this guards: "1.100.0" sorts before "1.98.0" as a string.
        let older = parse_rustc_release("rustc 1.97.0").expect("parses");
        let floor = parse_rustc_release("rustc 1.98.0").expect("parses");
        let newer = parse_rustc_release("rustc 1.100.0-nightly").expect("parses");
        assert!(older < floor);
        assert!(newer > floor);
        assert_eq!(floor, RUSTC_PRIVATE_VERSION_FLOOR);
    }

    #[test]
    fn formats_a_release_triple_the_way_rustc_spells_it() {
        assert_eq!(format_rustc_release((1, 98, 0)), "1.98.0");
        assert_eq!(format_rustc_release((1, 100, 2)), "1.100.2");
    }

    #[test]
    fn a_stable_toolchain_with_rustc_dev_supports_the_backend() {
        // The behavior change: the compiler backend no longer requires a
        // nightly *channel*, only the rustc_private components and a new
        // enough release. `rust-toolchain.toml` pins stable and asks for
        // exactly these components.
        let support = evaluate_backend_support(true, COMPONENTS_WITH_RUSTC_DEV, VERBOSE_VERSION);
        assert_eq!(
            support,
            BackendSupport {
                rustc_release: Some("1.98.0".to_string()),
                rustc_version_supported: true,
                rustc_private_components: true,
                embedded_backend_supported: true,
            }
        );
    }

    #[test]
    fn a_nightly_toolchain_with_rustc_dev_still_supports_the_backend() {
        let support = evaluate_backend_support(
            true,
            COMPONENTS_WITH_RUSTC_DEV,
            "rustc 1.100.0-nightly (8925ea358 2026-08-20)",
        );
        assert!(support.embedded_backend_supported);
        assert_eq!(support.rustc_release.as_deref(), Some("1.100.0"));
    }

    #[test]
    fn missing_rustc_private_components_disable_the_backend() {
        let support = evaluate_backend_support(true, COMPONENTS_WITHOUT_RUSTC_DEV, VERBOSE_VERSION);
        assert!(!support.rustc_private_components);
        assert!(!support.embedded_backend_supported);
        // The version itself was fine; only the components were missing.
        assert!(support.rustc_version_supported);
    }

    #[test]
    fn rust_src_alone_is_not_enough() {
        // Both components are required; `rust-src` without `rustc-dev` gives
        // sources but no libraries to link against.
        let support = evaluate_backend_support(true, "cargo\nrust-src\nrustc", VERBOSE_VERSION);
        assert!(!support.rustc_private_components);
        assert!(!support.embedded_backend_supported);
    }

    #[test]
    fn a_toolchain_below_the_floor_disables_the_backend() {
        let support = evaluate_backend_support(
            true,
            COMPONENTS_WITH_RUSTC_DEV,
            "rustc 1.96.0 (abcdef123 2026-05-01)",
        );
        assert!(!support.rustc_version_supported);
        assert!(!support.embedded_backend_supported);
        // The release is still reported, so the diagnostic can name it.
        assert_eq!(support.rustc_release.as_deref(), Some("1.96.0"));
    }

    #[test]
    fn the_floor_itself_is_supported() {
        // A `>` instead of `>=` here would reject the exact pinned version.
        let support =
            evaluate_backend_support(true, COMPONENTS_WITH_RUSTC_DEV, "rustc 1.98.0 (aaa 2026)");
        assert!(support.rustc_version_supported);
        assert!(support.embedded_backend_supported);
    }

    #[test]
    fn an_unparseable_version_is_treated_as_supported() {
        // Leniency is deliberate: a real compiler error from the wrapper build
        // is more useful than a silent downgrade to a stable-only analysis.
        let support = evaluate_backend_support(true, COMPONENTS_WITH_RUSTC_DEV, "unknown");
        assert_eq!(support.rustc_release, None);
        assert!(support.rustc_version_supported);
        assert!(support.embedded_backend_supported);
    }

    #[test]
    fn an_unavailable_toolchain_disables_the_backend() {
        let support = evaluate_backend_support(false, COMPONENTS_WITH_RUSTC_DEV, VERBOSE_VERSION);
        assert!(!support.embedded_backend_supported);
        // ...but the components and version are still reported accurately.
        assert!(support.rustc_private_components);
        assert!(support.rustc_version_supported);
    }

    fn capabilities_for(support: BackendSupport, toolchain_available: bool) -> DriverCapabilities {
        DriverCapabilities {
            rustup_available: true,
            available_toolchains: vec!["stable".to_string()],
            requested_toolchain: "auto".to_string(),
            resolved_toolchain: "stable".to_string(),
            toolchain_available,
            nightly_toolchain: false,
            rustc_release: support.rustc_release,
            rustc_version_supported: support.rustc_version_supported,
            rustc_private_components: support.rustc_private_components,
            embedded_backend_supported: support.embedded_backend_supported,
            source_evidence_collected: false,
            native_interop_collected: false,
            mir_evidence_collected: false,
            rustc_version: "rustc 1.98.0".to_string(),
            cargo_version: "cargo 1.98.0".to_string(),
            host: "aarch64-apple-darwin".to_string(),
        }
    }

    #[test]
    fn a_healthy_toolchain_produces_no_diagnostic() {
        let support = evaluate_backend_support(true, COMPONENTS_WITH_RUSTC_DEV, VERBOSE_VERSION);
        let capabilities = capabilities_for(support, true);
        assert!(toolchain_floor_diagnostic(Path::new("/repo"), &capabilities).is_none());
    }

    #[test]
    fn a_stale_toolchain_diagnostic_names_the_version_and_the_floor() {
        let support =
            evaluate_backend_support(true, COMPONENTS_WITH_RUSTC_DEV, "rustc 1.96.0 (a 2026)");
        let capabilities = capabilities_for(support, true);
        let diagnostic =
            toolchain_floor_diagnostic(Path::new("/repo"), &capabilities).expect("diagnostic");
        assert_eq!(diagnostic.kind, "backend-unsupported");
        assert!(
            diagnostic.message.contains("1.96.0"),
            "{}",
            diagnostic.message
        );
        assert!(
            diagnostic.message.contains("1.98.0"),
            "{}",
            diagnostic.message
        );
        assert!(
            diagnostic.message.contains("upgrade"),
            "{}",
            diagnostic.message
        );
    }

    #[test]
    fn a_missing_component_diagnostic_gives_the_rustup_command_to_run() {
        let support = evaluate_backend_support(true, COMPONENTS_WITHOUT_RUSTC_DEV, VERBOSE_VERSION);
        let capabilities = capabilities_for(support, true);
        let diagnostic =
            toolchain_floor_diagnostic(Path::new("/repo"), &capabilities).expect("diagnostic");
        assert_eq!(diagnostic.kind, "backend-unsupported");
        assert!(
            diagnostic
                .message
                .contains("rustup component add rustc-dev rust-src --toolchain stable"),
            "{}",
            diagnostic.message
        );
    }

    #[test]
    fn a_missing_toolchain_is_reported_before_components_or_version() {
        // An absent toolchain makes the component and version probes
        // meaningless, so it must be the reason given.
        let support = evaluate_backend_support(false, "", "unknown");
        let capabilities = capabilities_for(support, false);
        let diagnostic =
            toolchain_floor_diagnostic(Path::new("/repo"), &capabilities).expect("diagnostic");
        assert!(
            diagnostic.message.contains("is not installed"),
            "{}",
            diagnostic.message
        );
    }

    #[test]
    fn capabilities_deserialize_from_a_report_written_before_the_new_fields() {
        // Older reports have no rustcRelease / rustcVersionSupported /
        // rustcPrivateComponents keys. They must still load, and must not
        // claim the toolchain is too old just because the field is absent.
        let json = r#"{
            "rustup_available": true,
            "available_toolchains": ["stable"],
            "requested_toolchain": "auto",
            "resolved_toolchain": "stable",
            "toolchain_available": true,
            "nightly_toolchain": false,
            "embedded_backend_supported": false,
            "source_evidence_collected": false,
            "native_interop_collected": false,
            "mir_evidence_collected": false,
            "rustc_version": "rustc 1.98.0",
            "cargo_version": "cargo 1.98.0",
            "host": "x86_64-unknown-linux-gnu"
        }"#;
        let capabilities: DriverCapabilities =
            serde_json::from_str(json).expect("legacy capabilities deserialize");
        assert_eq!(capabilities.rustc_release, None);
        assert!(capabilities.rustc_version_supported);
        assert!(!capabilities.rustc_private_components);
    }
}

/// Tests for the FFI signals that mirror the lints Rust 1.98 introduced.
///
/// These drive the collector over source text parsed in-memory, so they need
/// no fixture on disk, no `cargo metadata`, and no particular toolchain.
#[cfg(test)]
mod native_lint_signal_tests {
    use syn::visit::Visit;

    use pretty_assertions::assert_eq;

    use super::{NativeFileContext, NativeInteropCollector};

    /// Collect native-interop signals from Rust source text.
    fn signals_for(source: &str) -> Vec<(String, String)> {
        let syntax = syn::parse_file(source).expect("fixture source parses");
        let mut collector = NativeInteropCollector::new(NativeFileContext {
            package_name: "demo".to_string(),
            package_path: "demo".to_string(),
            // Spelled with forward slashes so the expected values below are
            // identical on Windows.
            relative_file_path: "src/lib.rs".to_string(),
            module_path: Vec::new(),
        });
        collector.visit_file(&syntax);
        collector
            .security_signals
            .into_iter()
            .map(|signal| (signal.id, signal.description))
            .collect()
    }

    /// Collect only the signals whose description mentions `needle`.
    fn descriptions_containing(source: &str, needle: &str) -> Vec<String> {
        signals_for(source)
            .into_iter()
            .map(|(_, description)| description)
            .filter(|description| description.contains(needle))
            .collect()
    }

    fn severities_for_kind(source: &str, needle: &str) -> Vec<String> {
        let syntax = syn::parse_file(source).expect("fixture source parses");
        let mut collector = NativeInteropCollector::new(NativeFileContext {
            package_name: "demo".to_string(),
            package_path: "demo".to_string(),
            relative_file_path: "src/lib.rs".to_string(),
            module_path: Vec::new(),
        });
        collector.visit_file(&syntax);
        collector
            .security_signals
            .into_iter()
            .filter(|signal| signal.description.contains(needle))
            .map(|signal| signal.severity)
            .collect()
    }

    #[test]
    fn flags_a_foreign_function_returning_c_void() {
        let found = descriptions_containing(
            r#"
            unsafe extern "C" {
                fn do_work() -> core::ffi::c_void;
            }
            "#,
            "c_void_returns",
        );
        assert_eq!(found.len(), 1);
        assert!(found[0].contains("do_work"), "{}", found[0]);
    }

    #[test]
    fn recognizes_every_spelling_of_c_void() {
        for spelling in ["c_void", "ffi::c_void", "core::ffi::c_void", "libc::c_void"] {
            let source = format!(r#"unsafe extern "C" {{ fn f() -> {spelling}; }}"#);
            assert_eq!(
                descriptions_containing(&source, "c_void_returns").len(),
                1,
                "expected {spelling} to be flagged"
            );
        }
    }

    #[test]
    fn does_not_flag_a_pointer_to_c_void() {
        // `-> *mut c_void` is the correct, extremely common way to return an
        // opaque handle. Only a bare `c_void` value is the mistake.
        let source = r#"
            unsafe extern "C" {
                fn allocate() -> *mut core::ffi::c_void;
                fn borrow() -> *const c_void;
            }
            "#;
        assert!(descriptions_containing(source, "c_void_returns").is_empty());
    }

    #[test]
    fn does_not_flag_a_foreign_function_with_no_return_type() {
        let source = r#"unsafe extern "C" { fn f(); }"#;
        assert!(descriptions_containing(source, "c_void_returns").is_empty());
    }

    #[test]
    fn does_not_flag_an_ordinary_rust_return_type() {
        let source = r#"unsafe extern "C" { fn f() -> i32; }"#;
        assert!(descriptions_containing(source, "c_void_returns").is_empty());
    }

    #[test]
    fn flags_an_exported_rust_function_returning_c_void() {
        let found = descriptions_containing(
            r#"
            #[unsafe(no_mangle)]
            pub extern "C" fn callback() -> core::ffi::c_void { todo!() }
            "#,
            "c_void_returns",
        );
        assert_eq!(found.len(), 1);
        assert!(found[0].contains("callback"), "{}", found[0]);
    }

    #[test]
    fn does_not_flag_a_plain_rust_function_returning_c_void() {
        // Without an `extern` ABI there is no C caller to mislead, so this is
        // out of scope for the lint the signal mirrors.
        let source = "fn helper() -> core::ffi::c_void { todo!() }";
        assert!(descriptions_containing(source, "c_void_returns").is_empty());
    }

    #[test]
    fn a_c_void_return_is_low_severity() {
        let severities = severities_for_kind(
            r#"unsafe extern "C" { fn f() -> c_void; }"#,
            "c_void_returns",
        );
        assert_eq!(severities, vec!["low".to_string()]);
    }

    #[test]
    fn flags_a_no_mangle_definition_of_a_runtime_symbol() {
        let found = descriptions_containing(
            r#"
            #[unsafe(no_mangle)]
            pub extern "C" fn memcpy(d: *mut u8, s: *const u8, n: usize) -> *mut u8 { todo!() }
            "#,
            "runtime symbol",
        );
        assert_eq!(found.len(), 1);
        assert!(found[0].contains("'memcpy'"), "{}", found[0]);
    }

    #[test]
    fn flags_the_pre_2024_spelling_of_no_mangle() {
        // Edition 2021 crates in a workspace still write the bare attribute.
        let found = descriptions_containing(
            r#"
            #[no_mangle]
            pub extern "C" fn strlen(s: *const u8) -> usize { todo!() }
            "#,
            "runtime symbol",
        );
        assert_eq!(found.len(), 1);
        assert!(found[0].contains("'strlen'"), "{}", found[0]);
    }

    #[test]
    fn flags_a_runtime_symbol_reached_through_export_name() {
        // The Rust identifier is innocuous; only the exported symbol collides.
        // Matching on the identifier alone would miss this entirely.
        let found = descriptions_containing(
            r#"
            #[unsafe(export_name = "memcmp")]
            pub extern "C" fn my_compare(a: *const u8, b: *const u8, n: usize) -> i32 { todo!() }
            "#,
            "runtime symbol",
        );
        assert_eq!(found.len(), 1);
        assert!(found[0].contains("'memcmp'"), "{}", found[0]);
        assert!(found[0].contains("my_compare"), "{}", found[0]);
    }

    #[test]
    fn flags_the_pre_2024_spelling_of_export_name() {
        let found = descriptions_containing(
            r#"
            #[export_name = "bcmp"]
            pub extern "C" fn cmp(a: *const u8, b: *const u8, n: usize) -> i32 { todo!() }
            "#,
            "runtime symbol",
        );
        assert_eq!(found.len(), 1);
        assert!(found[0].contains("'bcmp'"), "{}", found[0]);
    }

    #[test]
    fn flags_the_posix_runtime_symbols_rust_1_99_lints() {
        // Rust 1.99 extended the runtime-symbol lints from the six core
        // memory/string names to the POSIX symbols std declares in its own
        // FFI blocks. Each is reached through `export_name` so the Rust
        // identifier cannot accidentally match on its own.
        for symbol in ["open", "read", "write", "close", "exit"] {
            let source = format!(
                r#"
                #[unsafe(export_name = "{symbol}")]
                pub extern "C" fn replacement() -> i32 {{ todo!() }}
                "#,
            );
            let found = descriptions_containing(&source, "runtime symbol");
            // `contains` is a plain method call, so the quoted-symbol needle
            // is built with `format!` — `contains("'{symbol}'")` would pass
            // the literal braces through unmatched.
            let needle = format!("'{symbol}'");
            assert_eq!(found.len(), 1, "expected {symbol} to be flagged");
            assert!(found[0].contains(&needle), "{symbol}: {}", found[0]);
        }
    }

    #[test]
    fn does_not_flag_private_helpers_named_after_posix_runtime_symbols() {
        // `open`/`read`/`write`/`close` are ordinary Rust helper names; the
        // 1.99 lint extension makes this false-positive guard matter more
        // than it did for the memory symbols. Not exported, not interposed.
        let source = r#"
            fn open(path: &str) -> Option<u8> { let _ = path; None }
            fn read(fd: u32) -> u8 { let _ = fd; 0 }
            fn write(fd: u32, byte: u8) { let _ = fd; let _ = byte; }
            fn close(fd: u32) { let _ = fd; }
            fn exit(code: i32) -> ! { let _ = code; unreachable!() }
            "#;
        assert!(descriptions_containing(source, "runtime symbol").is_empty());
    }

    #[test]
    fn flags_an_exported_static_named_after_a_runtime_symbol() {
        // rustc's lints check statics as well as functions (`check_static`);
        // a static exported under a runtime-symbol name interposes it just
        // the same. std's own `weak!` macro exports Option<fn> statics.
        let found = descriptions_containing(
            r#"
            #[unsafe(export_name = "malloc")]
            pub static FAKE_ALLOC: Option<unsafe extern "C" fn(usize) -> *mut u8> = None;
            "#,
            "runtime symbol",
        );
        assert_eq!(found.len(), 1);
        assert!(found[0].contains("'malloc'"), "{}", found[0]);
        assert!(found[0].contains("FAKE_ALLOC"), "{}", found[0]);
        assert!(found[0].contains("static"), "{}", found[0]);
    }

    #[test]
    fn flags_the_pre_2024_spelling_of_an_exported_static() {
        let found = descriptions_containing(
            r#"
            #[no_mangle]
            pub static exit: Option<unsafe extern "C" fn(i32) -> !> = None;
            "#,
            "runtime symbol",
        );
        assert_eq!(found.len(), 1);
        assert!(found[0].contains("'exit'"), "{}", found[0]);
    }

    #[test]
    fn does_not_flag_a_private_static_named_after_a_runtime_symbol() {
        let source = r#"static memcpy: fn(*mut u8, *const u8, usize) = || todo!();"#;
        assert!(descriptions_containing(source, "runtime symbol").is_empty());
    }

    /// Collect `(confidence, description)` for signals mentioning `needle`.
    fn confidences_for(source: &str, needle: &str) -> Vec<(String, String)> {
        let syntax = syn::parse_file(source).expect("fixture source parses");
        let mut collector = NativeInteropCollector::new(NativeFileContext {
            package_name: "demo".to_string(),
            package_path: "demo".to_string(),
            relative_file_path: "src/lib.rs".to_string(),
            module_path: Vec::new(),
        });
        collector.visit_file(&syntax);
        collector
            .security_signals
            .into_iter()
            .filter(|signal| signal.description.contains(needle))
            .map(|signal| (signal.confidence, signal.description))
            .collect()
    }

    #[test]
    fn export_name_wins_over_no_mangle_in_either_order() {
        // rustc exports under `export_name` whichever attribute comes first,
        // so a leading `no_mangle` must not hide the real symbol.
        for source in [
            r#"#[unsafe(no_mangle)] #[unsafe(export_name = "exit")]
               pub extern "C" fn innocuous(code: i32) -> ! { loop {} }"#,
            r#"#[unsafe(export_name = "exit")] #[unsafe(no_mangle)]
               pub extern "C" fn innocuous(code: i32) -> ! { loop {} }"#,
            r#"#[no_mangle] #[export_name = "exit"]
               pub extern "C" fn innocuous(code: i32) -> ! { loop {} }"#,
        ] {
            let found = descriptions_containing(source, "runtime symbol");
            assert_eq!(found.len(), 1, "{source}");
            assert!(found[0].contains("'exit'"), "{}", found[0]);
        }
    }

    #[test]
    fn concat_export_names_are_evaluated() {
        // `concat!` splits the name so no literal reads `memset`; rustc
        // evaluates it, and so must the scan.
        for source in [
            r#"#[unsafe(export_name = concat!("mem", "set"))] pub extern "C" fn sneaky() {}"#,
            r#"#[export_name = concat!("me", 'm', concat!("se", "t"))] pub extern "C" fn sneaky() {}"#,
            r#"#[unsafe(export_name = concat!("st", "rlen"))] pub static SNEAKY: u8 = 0;"#,
        ] {
            let found = descriptions_containing(source, "runtime symbol");
            assert_eq!(found.len(), 1, "{source}");
            assert!(
                found[0].contains("'memset'") || found[0].contains("'strlen'"),
                "{}",
                found[0]
            );
        }
        // Not knowable without expansion: assumed to export under its own,
        // innocuous name, so nothing is claimed.
        assert!(
            descriptions_containing(
                r#"#[unsafe(export_name = env!("SYMBOL"))] pub extern "C" fn sneaky() {}"#,
                "runtime symbol"
            )
            .is_empty()
        );
    }

    #[test]
    fn exports_under_cfg_attr_are_seen() {
        // `cfg_attr(not(test), no_mangle)` is the usual no_std spelling; the
        // predicate is not evaluated because the shipped build exports.
        for (source, symbol) in [
            (
                r#"#[cfg_attr(not(test), unsafe(no_mangle))]
                   pub unsafe extern "C" fn write(fd: i32, buf: *const u8, n: usize) -> isize { 0 }"#,
                "'write'",
            ),
            (
                r#"#[cfg_attr(unix, unsafe(export_name = "read"))]
                   pub unsafe extern "C" fn innocuous() {}"#,
                "'read'",
            ),
            (
                r#"#[cfg_attr(all(), cfg_attr(unix, no_mangle))]
                   pub extern "C" fn memcpy() {}"#,
                "'memcpy'",
            ),
        ] {
            let found = descriptions_containing(source, "runtime symbol");
            assert_eq!(found.len(), 1, "{source}");
            assert!(found[0].contains(symbol), "{}", found[0]);
        }
        // The export itself is reported too.
        assert_eq!(
            descriptions_containing(
                "#[cfg_attr(not(test), no_mangle)] fn exported_helper() {}",
                "extern/exported Rust function",
            )
            .len(),
            1
        );
    }

    #[test]
    fn flags_an_exported_associated_function() {
        // rustc's runtime-symbol lints skip associated functions, but
        // `#[no_mangle]` exports them all the same.
        let found = descriptions_containing(
            r#"pub struct Shim;
               impl Shim {
                   #[unsafe(no_mangle)]
                   pub unsafe extern "C" fn close(fd: i32) -> i32 { fd }
               }"#,
            "runtime symbol",
        );
        assert_eq!(found.len(), 1);
        assert!(found[0].contains("associated function"), "{}", found[0]);
        assert!(found[0].contains("demo::Shim::close"), "{}", found[0]);
        assert!(found[0].contains("'close'"), "{}", found[0]);
        assert!(
            found[0].contains("do not check associated functions"),
            "{}",
            found[0]
        );
        assert_eq!(
            descriptions_containing(
                "pub struct Shim; impl Shim { #[no_mangle] pub extern \"C\" fn hook() {} }",
                "exported Rust associated function demo::Shim::hook",
            )
            .len(),
            1
        );
        // Not exported: an ordinary method.
        assert!(
            descriptions_containing(
                "pub struct File; impl File { pub fn close(self) {} pub fn read(&self) {} }",
                "runtime symbol"
            )
            .is_empty()
        );
    }

    #[test]
    fn flags_runtime_symbols_exported_from_macro_bodies() {
        let found = confidences_for(
            r#"macro_rules! shim {
                   () => {
                       #[unsafe(no_mangle)]
                       pub unsafe extern "C" fn read(fd: i32, buf: *mut u8, n: usize) -> isize { 0 }
                   };
               }
               macro_rules! named {
                   ($name:ident) => {
                       #[unsafe(export_name = "memcpy")]
                       pub extern "C" fn $name() {}
                   };
               }
               shim!();"#,
            "runtime symbol",
        );
        let symbols: Vec<_> = found
            .iter()
            .map(|(confidence, description)| {
                assert_eq!(confidence, "medium", "{description}");
                assert!(description.starts_with("macro "), "{description}");
                if description.contains("'read'") {
                    "read"
                } else {
                    "memcpy"
                }
            })
            .collect();
        assert_eq!(symbols, ["read", "memcpy"]);
        // `#[no_mangle] fn $name`: the symbol is chosen at the call site.
        assert!(
            descriptions_containing(
                "macro_rules! any { ($name:ident) => { #[no_mangle] pub extern \"C\" fn $name() {} }; }",
                "runtime symbol"
            )
            .is_empty()
        );
        // A runtime-symbol name with no export attribute is just a helper.
        assert!(
            descriptions_containing(
                "macro_rules! helper { () => { fn read() {} #[no_mangle] fn hook() {} }; }",
                "runtime symbol"
            )
            .is_empty()
        );
    }

    #[test]
    fn posix_runtime_symbols_are_not_flagged_in_windows_only_code() {
        // The POSIX runtime symbols are linted only for unix-like targets; a
        // Windows-only definition interposes nothing.
        for source in [
            r#"#[cfg(windows)] #[unsafe(no_mangle)]
               pub unsafe extern "C" fn write(fd: i32, buf: *const u8, n: usize) -> isize { 0 }"#,
            r#"#[cfg(target_os = "windows")] mod win {
                   #[unsafe(no_mangle)] pub extern "C" fn malloc(n: usize) -> *mut u8 { std::ptr::null_mut() }
               }"#,
            r#"#![cfg(all(windows, target_arch = "x86_64"))]
               #[unsafe(no_mangle)] pub extern "C" fn close(fd: i32) -> i32 { fd }"#,
        ] {
            assert!(
                descriptions_containing(source, "runtime symbol").is_empty(),
                "{source}"
            );
        }
        // The core memory symbols are lowered to on every target.
        let found = descriptions_containing(
            r#"#[cfg(windows)] #[unsafe(no_mangle)]
               pub unsafe extern "C" fn memcpy(d: *mut u8, s: *const u8, n: usize) -> *mut u8 { d }"#,
            "runtime symbol",
        );
        assert_eq!(found.len(), 1);
        // `any(windows, unix)` is not Windows-only.
        assert_eq!(
            descriptions_containing(
                r#"#[cfg(any(windows, unix))] #[unsafe(no_mangle)] pub extern "C" fn close(fd: i32) -> i32 { fd }"#,
                "runtime symbol"
            )
            .len(),
            1
        );
    }

    #[test]
    fn does_not_flag_a_private_function_named_after_a_runtime_symbol() {
        // Not exported, so nothing can be interposed and the compiler's own
        // calls are unaffected. This is the main false-positive risk.
        let source = "fn memcpy(d: *mut u8, s: *const u8, n: usize) { todo!() }";
        assert!(descriptions_containing(source, "runtime symbol").is_empty());
    }

    #[test]
    fn does_not_flag_an_extern_fn_named_after_a_runtime_symbol_without_export() {
        // `extern "C"` alone controls the ABI, not the symbol's visibility to
        // the linker as an overriding definition.
        let source = r#"pub extern "C" fn malloc(n: usize) -> *mut u8 { todo!() }"#;
        assert!(descriptions_containing(source, "runtime symbol").is_empty());
    }

    #[test]
    fn does_not_flag_an_exported_function_with_an_ordinary_name() {
        let source = r#"
            #[unsafe(no_mangle)]
            pub extern "C" fn my_library_init() -> i32 { todo!() }
            "#;
        assert!(descriptions_containing(source, "runtime symbol").is_empty());
    }

    #[test]
    fn does_not_flag_a_foreign_declaration_of_a_runtime_symbol() {
        // Declaring `memcpy` to call it is normal; defining it is the problem.
        let source = r#"
            unsafe extern "C" {
                fn memcpy(d: *mut u8, s: *const u8, n: usize) -> *mut u8;
            }
            "#;
        assert!(descriptions_containing(source, "runtime symbol").is_empty());
    }

    #[test]
    fn a_runtime_symbol_definition_is_high_severity() {
        let severities = severities_for_kind(
            r#"
            #[unsafe(no_mangle)]
            pub extern "C" fn free(p: *mut u8) { todo!() }
            "#,
            "runtime symbol",
        );
        assert_eq!(severities, vec!["high".to_string()]);
    }

    #[test]
    fn signal_ids_are_distinct_per_signal() {
        // Two signals at different spans in one file must not collide, or the
        // report deduplicates a real finding away.
        let ids: Vec<String> = signals_for(
            r#"
            #[unsafe(no_mangle)]
            pub extern "C" fn memcpy(d: *mut u8) -> *mut u8 { todo!() }
            #[unsafe(no_mangle)]
            pub extern "C" fn memset(d: *mut u8) -> *mut u8 { todo!() }
            "#,
        )
        .into_iter()
        .map(|(id, _)| id)
        .collect();
        let unique: std::collections::HashSet<&String> = ids.iter().collect();
        assert_eq!(ids.len(), unique.len(), "duplicate signal ids: {ids:?}");
    }
}

/// Every source file the wrapper compiles must be on the embedded list,
/// or the driver materializes and builds a stale tree on the analysing
/// machine. The wrapper sources only exist in the plugins repository
/// checkout; elsewhere the test steps aside.
#[test]
fn embedded_wrapper_files_cover_every_wrapper_source() {
    let src = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../rusi-rustc-wrapper/src");
    let Ok(entries) = std::fs::read_dir(&src) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.extension().and_then(|ext| ext.to_str()) != Some("rs") {
            continue;
        }
        let name = path
            .file_name()
            .and_then(|name| name.to_str())
            .expect("file name");
        assert!(
            EMBEDDED_WRAPPER_FILES
                .iter()
                .any(|(embedded, _)| embedded.ends_with(name)),
            "{name} is missing from EMBEDDED_WRAPPER_FILES, so the driver would build the wrapper without it"
        );
    }
}
