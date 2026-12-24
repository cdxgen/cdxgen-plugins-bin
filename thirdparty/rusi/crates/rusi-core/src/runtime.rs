use super::*;

pub(crate) fn load_metadata(
    dir: &Path,
    filter_platform: Option<&str>,
    toolchain: Option<&str>,
) -> Result<Metadata> {
    let mut command = MetadataCommand::new();
    command.current_dir(dir);
    network::exec_metadata(
        command,
        toolchain,
        network::is_offline(dir),
        filter_platform,
    )
}

/// The host target triple, as `rustc -vV` reports it, which
/// `cargo metadata --filter-platform` reads. `None` when `rustc` cannot be
/// asked, in which case the run plans every platform rather than guessing.
/// A named `toolchain` is the one asked, since the metadata comes from it.
pub(crate) fn host_triple(toolchain: Option<&str>, offline: bool) -> Option<String> {
    let selector = toolchain.map(|toolchain| format!("+{toolchain}"));
    let args: Vec<&str> = selector.as_deref().into_iter().chain(["-vV"]).collect();
    capture_guarded_output("rustc", &args, offline)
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
    offline: bool,
) -> RuntimeVersions {
    let rustc_version = compiler_payload
        .and_then(|payload| payload.rustc_version.clone())
        .unwrap_or_else(|| capture_guarded_output("rustc", &["--version"], offline));
    let cargo_version = compiler_payload
        .and_then(|payload| payload.cargo_version.clone())
        .unwrap_or_else(|| capture_guarded_output("cargo", &["--version"], offline));
    let host = std::env::consts::ARCH.to_string() + "-" + std::env::consts::OS;
    RuntimeVersions {
        rustc_version,
        cargo_version,
        host,
    }
}

pub(crate) fn capture_command_output(binary: &str, args: &[&str]) -> String {
    capture_guarded_output(binary, args, network::is_offline(Path::new(".")))
}

fn capture_guarded_output(binary: &str, args: &[&str], offline: bool) -> String {
    let mut command = Command::new(binary);
    network::guard(&mut command, offline);
    command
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

/// A job submitted to the run's worker pool. The job borrows caller data
/// that outlives the pool's completion wait; the caller guarantees every job
/// has finished before those borrows end.
pub(crate) struct ErasedTask {
    data: *mut (),
    run: unsafe fn(*mut ()),
    drop: unsafe fn(*mut ()),
}

unsafe impl Send for ErasedTask {}

impl ErasedTask {
    pub(crate) fn new<F: FnOnce() + Send>(func: F) -> Self {
        unsafe fn run_boxed<F: FnOnce()>(data: *mut ()) {
            let func = unsafe { Box::from_raw(data as *mut F) };
            func();
        }
        unsafe fn drop_boxed<F>(data: *mut ()) {
            drop(unsafe { Box::from_raw(data as *mut F) });
        }
        Self {
            data: Box::into_raw(Box::new(func)) as *mut (),
            run: run_boxed::<F>,
            drop: drop_boxed::<F>,
        }
    }

    pub(crate) unsafe fn execute(mut self) {
        let run = self.run;
        let data = std::mem::replace(&mut self.data, std::ptr::null_mut());
        unsafe { run(data) };
    }
}

impl Drop for ErasedTask {
    fn drop(&mut self) {
        if !self.data.is_null() {
            let drop = self.drop;
            let data = std::mem::replace(&mut self.data, std::ptr::null_mut());
            unsafe { drop(data) };
        }
    }
}

thread_local! {
    static CURRENT_POOL: std::cell::Cell<*const crate::module_tree::DiscoveryPool> =
        const { std::cell::Cell::new(std::ptr::null()) };
}

/// Installs a pool as the one parallel stages of the current run use, and
/// restores the previous pool when the guard drops.
pub(crate) struct CurrentPoolGuard {
    previous: *const crate::module_tree::DiscoveryPool,
}

pub(crate) fn set_current_pool(pool: &crate::module_tree::DiscoveryPool) -> CurrentPoolGuard {
    let pointer = pool as *const crate::module_tree::DiscoveryPool;
    let previous = CURRENT_POOL.with(|cell| {
        let previous = cell.get();
        cell.set(pointer);
        previous
    });
    CurrentPoolGuard { previous }
}

impl Drop for CurrentPoolGuard {
    fn drop(&mut self) {
        CURRENT_POOL.with(|cell| cell.set(self.previous));
    }
}

fn current_pool() -> Option<&'static crate::module_tree::DiscoveryPool> {
    let pointer = CURRENT_POOL.with(|cell| cell.get());
    if pointer.is_null() {
        None
    } else {
        // The pointer names the pool installed by `set_current_pool`, whose
        // guard lives for the whole analysis on this thread and joins all
        // workers before dropping.
        Some(unsafe { &*pointer })
    }
}

/// The thread-scoped fallback used when no run worker pool is installed, and
/// by callers whose jobs may call back into the run pool.
pub(crate) fn parallel_map_collect_local<T, U, F>(items: &[T], func: F) -> Vec<U>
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
    if let Some(pool) = current_pool() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let next = std::sync::Arc::new(AtomicUsize::new(0));
        let (sender, receiver) = std::sync::mpsc::channel();
        let mut tasks = Vec::with_capacity(workers);
        for _ in 0..workers {
            let sender = sender.clone();
            let next = std::sync::Arc::clone(&next);
            let func_ref = &func;
            tasks.push(ErasedTask::new(move || {
                loop {
                    let index = next.fetch_add(1, Ordering::Relaxed);
                    let Some(item) = items.get(index) else {
                        break;
                    };
                    let result = func_ref(item);
                    if sender.send((index, result)).is_err() {
                        break;
                    }
                }
            }));
        }
        drop(sender);
        pool.run_tasks(tasks);
        let mut slots: Vec<Option<U>> = (0..items.len()).map(|_| None).collect();
        for (index, result) in receiver {
            slots[index] = Some(result);
        }
        return slots.into_iter().flatten().collect();
    }

    parallel_map_collect_local(items, func)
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
    if let Some(pool) = current_pool() {
        if workers <= 1 {
            place(claim_and_run());
            return slots;
        }
        let next = std::sync::Arc::new(AtomicUsize::new(0));
        let (sender, receiver) = std::sync::mpsc::channel();
        let mut tasks = Vec::with_capacity(workers);
        for _ in 0..workers {
            let sender = sender.clone();
            let next = std::sync::Arc::clone(&next);
            let func_ref = &func;
            let stop_ref = &stop;
            tasks.push(ErasedTask::new(move || {
                while !stop_ref() {
                    let index = next.fetch_add(1, Ordering::Relaxed);
                    let Some(item) = items.get(index) else {
                        break;
                    };
                    let result = func_ref(item);
                    if sender.send((index, result)).is_err() {
                        break;
                    }
                }
            }));
        }
        drop(sender);
        pool.run_tasks(tasks);
        for (index, result) in receiver {
            slots[index] = Some(result);
        }
        return slots;
    }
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

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::ErasedTask;

    #[test]
    fn a_task_panic_waits_for_running_siblings_before_unwinding() {
        let pool = crate::module_tree::DiscoveryPool::spawn(2);
        let finished = Arc::new(AtomicUsize::new(0));
        let sibling_finished = Arc::clone(&finished);
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            pool.run_tasks(vec![
                ErasedTask::new(|| panic!("task panic")),
                ErasedTask::new(move || {
                    std::thread::sleep(std::time::Duration::from_millis(100));
                    sibling_finished.fetch_add(1, Ordering::SeqCst);
                }),
            ]);
        }));
        assert!(result.is_err(), "the task panic is re-raised");
        assert_eq!(
            finished.load(Ordering::SeqCst),
            1,
            "the sibling finished before the panic unwound the caller"
        );
    }
}

thread_local! {
    static WORKER_LIMIT: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// Limits the worker threads analysis passes use on this thread and the
/// analysis thread spawned from it. Zero means no per-run limit.
pub struct WorkerLimitGuard {
    previous: usize,
}

impl WorkerLimitGuard {
    pub(crate) fn set(limit: usize) -> Self {
        let previous = WORKER_LIMIT.with(|cell| cell.replace(limit));
        Self { previous }
    }
}

impl Drop for WorkerLimitGuard {
    fn drop(&mut self) {
        WORKER_LIMIT.with(|cell| cell.set(self.previous));
    }
}

/// Runs `work` with the analysis worker count capped at `limit` for this
/// call. Multi-directory runs use it so each directory's pool stays within
/// the machine's total parallelism instead of multiplying it.
pub fn with_worker_limit<T>(limit: usize, work: impl FnOnce() -> T) -> T {
    let _guard = WorkerLimitGuard::set(limit.max(1));
    work()
}

pub(crate) fn current_worker_limit() -> usize {
    WORKER_LIMIT.with(std::cell::Cell::get)
}

/// How many worker threads the parallel passes run on. `RUSI_THREADS`
/// overrides the machine's parallelism, the way `RUST_MIN_STACK` overrides
/// the stack size.
pub(crate) fn analysis_worker_count() -> usize {
    let configured = std::env::var("RUSI_THREADS")
        .ok()
        .and_then(|value| value.parse::<usize>().ok())
        .filter(|value| *value > 0)
        .unwrap_or_else(|| {
            std::thread::available_parallelism()
                .map(|count| count.get())
                .unwrap_or(1)
        })
        .max(1);
    let limit = current_worker_limit();
    if limit > 0 {
        configured.min(limit)
    } else {
        configured
    }
}
