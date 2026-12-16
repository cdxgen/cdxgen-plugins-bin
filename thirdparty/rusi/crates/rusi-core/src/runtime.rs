use super::*;

pub(crate) fn load_metadata(dir: &Path, filter_platform: Option<&str>) -> Result<Metadata> {
    let mut command = MetadataCommand::new();
    command.current_dir(dir);
    if let Some(triple) = filter_platform {
        command.other_options(vec!["--filter-platform".to_string(), triple.to_string()]);
    }
    command.exec().context("cargo metadata failed")
}

/// The host target triple, as `rustc -vV` reports it, which
/// `cargo metadata --filter-platform` reads. `None` when `rustc` cannot be
/// asked, in which case the run plans every platform rather than guessing.
pub(crate) fn host_triple() -> Option<String> {
    capture_command_output("rustc", &["-vV"])
        .lines()
        .find_map(|line| line.strip_prefix("host: ").map(str::to_string))
}

/// Build a map of HTTP framework crate name → purl, looking up resolved
/// versions from cargo metadata. Used by the api-discovery pass so each
/// emitted `ApiEndpoint` can identify the dependency crate that actually
/// owns the routing (axum, actix-web, rocket) rather than the user's
/// own package. When a supported framework is referenced in source but
/// not present in the resolved dependency graph (test fixtures, etc.)
/// the entry falls back to an unversioned `pkg:cargo/<name>` purl so the
/// field is never blank.
pub(crate) fn build_framework_purls(metadata: &Metadata) -> BTreeMap<String, String> {
    const SUPPORTED_FRAMEWORK_CRATES: &[&str] = &["axum", "actix-web", "rocket"];
    let mut purls = BTreeMap::new();
    for crate_name in SUPPORTED_FRAMEWORK_CRATES {
        purls.insert(crate_name.to_string(), format!("pkg:cargo/{}", crate_name));
    }
    for package in &metadata.packages {
        let name = package.name.as_str();
        if SUPPORTED_FRAMEWORK_CRATES.contains(&name) {
            purls.insert(
                name.to_string(),
                format!("pkg:cargo/{}@{}", name, package.version),
            );
        }
    }
    purls
}

/// Versions for the report's runtime: those of the toolchain the compiler
/// backend resolved where it says, otherwise of the `rustc` and `cargo` on
/// `PATH`.
pub(crate) fn collect_runtime_versions(
    compiler_payload: Option<&CompilerBackendPayload>,
) -> RuntimeVersions {
    let rustc_version = compiler_payload
        .and_then(|payload| payload.rustc_version.clone())
        .unwrap_or_else(|| capture_command_output("rustc", &["--version"]));
    let cargo_version = compiler_payload
        .and_then(|payload| payload.cargo_version.clone())
        .unwrap_or_else(|| capture_command_output("cargo", &["--version"]));
    let host = std::env::consts::ARCH.to_string() + "-" + std::env::consts::OS;
    RuntimeVersions {
        rustc_version,
        cargo_version,
        host,
    }
}

pub(crate) fn capture_command_output(binary: &str, args: &[&str]) -> String {
    Command::new(binary)
        .args(args)
        .output()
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

pub(crate) fn parallel_map_collect<T, U, F>(items: &[T], func: F) -> Vec<U>
where
    T: Sync,
    U: Send,
    F: Fn(&T) -> U + Sync,
{
    let workers = analysis_worker_count().min(items.len().max(1));
    if workers <= 1 || items.len() <= 1 {
        return items.iter().map(&func).collect();
    }

    let chunk_size = items.len().div_ceil(workers);
    let mut flattened = Vec::with_capacity(items.len());
    let stack_size = analysis_stack_size();
    std::thread::scope(|scope| {
        let mut handles = Vec::new();
        for chunk in items.chunks(chunk_size) {
            let func_ref = &func;
            handles.push(
                std::thread::Builder::new()
                    .name("rusi-worker".to_string())
                    .stack_size(stack_size)
                    .spawn_scoped(scope, move || {
                        chunk.iter().map(func_ref).collect::<Vec<U>>()
                    })
                    .expect("failed to spawn an analysis worker"),
            );
        }
        for handle in handles {
            flattened.extend(handle.join().expect("parallel worker panicked"));
        }
    });
    flattened
}

/// Maps `func` over a prefix of `items` on the analysis workers.
///
/// Workers claim items in order and stop claiming once `stop` says so, so
/// the claimed items are always a prefix and every one of them finishes.
/// The result has one slot per item; the items never claimed stay `None`.
/// Claiming one item at a time also balances files of very different sizes
/// better than fixed chunks.
pub(crate) fn parallel_map_prefix_until<T, U, F, S>(items: &[T], func: F, stop: S) -> Vec<Option<U>>
where
    T: Sync,
    U: Send,
    F: Fn(&T) -> U + Sync,
    S: Fn() -> bool + Sync,
{
    use std::sync::atomic::{AtomicUsize, Ordering};
    let next = AtomicUsize::new(0);
    let claim_and_run = || {
        let mut done = Vec::new();
        while !stop() {
            let index = next.fetch_add(1, Ordering::Relaxed);
            let Some(item) = items.get(index) else {
                break;
            };
            done.push((index, func(item)));
        }
        done
    };
    let workers = analysis_worker_count().min(items.len().max(1));
    let mut slots: Vec<Option<U>> = (0..items.len()).map(|_| None).collect();
    let mut place = |done: Vec<(usize, U)>| {
        for (index, result) in done {
            slots[index] = Some(result);
        }
    };
    if workers <= 1 {
        place(claim_and_run());
        return slots;
    }
    let stack_size = analysis_stack_size();
    std::thread::scope(|scope| {
        let handles: Vec<_> = (0..workers)
            .map(|_| {
                std::thread::Builder::new()
                    .name("rusi-worker".to_string())
                    .stack_size(stack_size)
                    .spawn_scoped(scope, claim_and_run)
                    .expect("failed to spawn an analysis worker")
            })
            .collect();
        for handle in handles {
            place(handle.join().expect("parallel worker panicked"));
        }
    });
    slots
}

/// How many worker threads the parallel passes run on. `RUSI_THREADS`
/// overrides the machine's parallelism, the way `RUST_MIN_STACK` overrides
/// the stack size.
pub(crate) fn analysis_worker_count() -> usize {
    std::env::var("RUSI_THREADS")
        .ok()
        .and_then(|value| value.parse::<usize>().ok())
        .filter(|value| *value > 0)
        .unwrap_or_else(|| {
            std::thread::available_parallelism()
                .map(|count| count.get())
                .unwrap_or(1)
        })
        .max(1)
}
