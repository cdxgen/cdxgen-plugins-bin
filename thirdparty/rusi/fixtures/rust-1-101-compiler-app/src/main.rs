//! Fixture for what Rust 1.101 changes under the compiler backend and the
//! memory-safety mode. It needs rustc 1.101 or newer.
//!
//! `.cargo/config.toml` sets `build.profile = "release"`, so a check that
//! followed it would compile `release_build_only` and leave
//! `debug_build_only` out. The `Fn` pairs hold a safe `extern "C"` function
//! beside its Rust-ABI twin, which 1.101 lets stand in the same places. The
//! memory-safety cases cover the pointer casts, funnel shifts and `SyncView`
//! stabilized in 1.101, with a look-alike that must stay silent beside each
//! shape that is reported.

use std::cell::Cell;
use std::process::Command;
use std::ptr::NonNull;
use std::sync::SyncView;

// The build profile.

#[cfg(debug_assertions)]
fn debug_build_only() {
    run_rust_abi(std::env::var("DEBUG_BUILD").unwrap_or_default());
}

#[cfg(not(debug_assertions))]
fn release_build_only() {
    run_rust_abi(std::env::var("RELEASE_BUILD").unwrap_or_default());
}

// `Fn` traits for safe functions of any ABI.

#[allow(improper_ctypes_definitions)]
extern "C" fn run_c_abi(program: String) -> usize {
    Command::new(program).status().ok();
    0
}

fn run_rust_abi(program: String) -> usize {
    Command::new(program).status().ok();
    0
}

fn generic_c_abi<F: Fn(String) -> usize>(f: F, value: String) -> usize {
    f(value)
}

fn generic_rust_abi<F: Fn(String) -> usize>(f: F, value: String) -> usize {
    f(value)
}

fn dynamic_c_abi(f: &dyn Fn(String) -> usize, value: String) -> usize {
    f(value)
}

fn dynamic_rust_abi(f: &dyn Fn(String) -> usize, value: String) -> usize {
    f(value)
}

fn map_c_abi() -> usize {
    std::env::args().map(run_c_abi).count()
}

fn map_rust_abi() -> usize {
    std::env::args().map(run_rust_abi).count()
}

// Attributes and inference 1.101 accepts.

#[optimize(none)]
fn optimize_none(program: String) {
    Command::new(program).status().ok();
}

#[optimize(size)]
fn optimize_size(program: String) {
    let launch = move || {
        Command::new(program).status().ok();
    };
    launch();
}

#[cfg_attr(target_arch = "aarch64", target_feature(enable = "neon"))]
#[cfg_attr(target_arch = "x86_64", target_feature(enable = "sse2"))]
#[cfg_attr(any(target_arch = "aarch64", target_arch = "x86_64"), inline(always))]
fn inline_with_target_feature(program: String) {
    Command::new(program).status().ok();
}

#[inline(always)]
async fn inline_async(program: String) {
    Command::new(program).status().ok();
}

fn late_unary_operand() -> i64 {
    let value = Default::default();
    let negated = -value;
    let typed: i64 = value;
    negated + typed
}

trait Source {
    type Item;
}

struct Environment;

impl Source for Environment {
    type Item = String;
}

/// `T::Item` names the associated type without the trait, which 1.101
/// resolves in a parameter default.
struct Holder<T: Source, U = T::Item>(Option<T>, U);

fn run_held(holder: Holder<Environment>) {
    Command::new(holder.1).status().ok();
}

/// `let _ =` drops the guard at once, so its closure runs here. 1.101 denies
/// the pattern by lint, which the attribute allows.
#[allow(let_underscore_drop_guard)]
fn drop_guard_runs_at_once() {
    let _ = std::mem::DropGuard::new(String::from("true"), |program| {
        Command::new(program).status().ok();
    });
}

// Memory safety.

/// A safe trait whose result the unsafe code below may or may not check.
pub trait Sizer {
    fn size(&self) -> usize;
}

struct Fixed;

impl Sizer for Fixed {
    fn size(&self) -> usize {
        3
    }
}

/// RUSI-MS-TRUST-001: an untrusted length becomes the slice pointer's.
pub fn bad_const_cast_slice<S: Sizer>(sizer: &S, data: &[u8; 8]) -> u8 {
    let len = sizer.size();
    let slice = data.as_ptr().cast_slice(len);
    unsafe { (&*slice)[0] }
}

/// The same through `*mut T`.
pub fn bad_mut_cast_slice<S: Sizer>(sizer: &S, data: &mut [u8; 8]) -> u8 {
    let len = sizer.size();
    let slice = data.as_mut_ptr().cast_slice(len);
    unsafe { (&*slice)[0] }
}

/// The same through `NonNull`.
pub fn bad_non_null_cast_slice<S: Sizer>(sizer: &S, data: &mut [u8; 8]) -> u8 {
    let len = sizer.size();
    let slice = NonNull::from(&mut data[0]).cast_slice(len);
    unsafe { slice.as_ref()[0] }
}

/// RUSI-MS-TRUST-001 through the call the compiler spells
/// `std::slice::from_raw_parts`.
pub fn bad_from_raw_parts<S: Sizer>(sizer: &S, data: &[u8; 8]) -> u8 {
    let len = sizer.size();
    unsafe { std::slice::from_raw_parts(data.as_ptr(), len)[0] }
}

/// The look-alike: the length is bounded before the cast.
pub fn good_guarded_cast_slice<S: Sizer>(sizer: &S, data: &[u8; 8]) -> u8 {
    let len = sizer.size();
    if len <= 8 {
        let slice = data.as_ptr().cast_slice(len);
        unsafe { (&*slice)[0] }
    } else {
        0
    }
}

/// The look-alike: the length is the array's own.
pub fn good_own_length(data: &[u8; 8]) -> u8 {
    let slice = data.as_ptr().cast_slice(data.len());
    unsafe { (&*slice)[0] }
}

/// A checked cast: `None` when the address is not aligned, so there is
/// nothing to report.
pub fn good_checked_cast(data: &[u8; 8]) -> bool {
    data.as_ptr().try_cast_aligned::<u32>().is_some()
        && NonNull::from(&data[0]).try_cast_aligned::<u32>().is_some()
}

/// Unsafe arithmetic with no memory role: an unsafe block, and no
/// memory-safety finding.
pub fn funnel(high: u32, low: u32, shift: u32) -> u32 {
    let shift = shift % 32;
    unsafe { high.unchecked_funnel_shl(low, shift) ^ high.unchecked_funnel_shr(low, shift) }
}

/// `SyncView` is `Sync` for any `T` without an `unsafe impl`.
pub struct Viewed<T>(pub SyncView<T>);

/// RUSI-MS-SEND-001: the raw pointer field gets no bound, whatever the
/// `SyncView` beside it allows.
pub struct Shared<T>(pub *const T, pub SyncView<T>);

unsafe impl<T> Sync for Shared<T> {}

fn assert_sync<T: Sync>() {}

fn main() {
    #[cfg(debug_assertions)]
    debug_build_only();
    #[cfg(not(debug_assertions))]
    release_build_only();

    generic_c_abi(run_c_abi, String::new());
    generic_rust_abi(run_rust_abi, String::new());
    dynamic_c_abi(&run_c_abi, String::new());
    dynamic_rust_abi(&run_rust_abi, String::new());
    map_c_abi();
    map_rust_abi();

    optimize_none(String::new());
    optimize_size(String::new());
    // SAFETY: the feature is part of the target's baseline.
    #[allow(unused_unsafe)]
    unsafe {
        inline_with_target_feature(String::new())
    };
    drop(inline_async(String::new()));
    late_unary_operand();
    let holder: Holder<Environment> = Holder(None, std::env::var("HELD").unwrap_or_default());
    run_held(holder);
    drop_guard_runs_at_once();

    let mut data = [1u8; 8];
    bad_const_cast_slice(&Fixed, &data);
    bad_mut_cast_slice(&Fixed, &mut data);
    bad_non_null_cast_slice(&Fixed, &mut data);
    bad_from_raw_parts(&Fixed, &data);
    good_guarded_cast_slice(&Fixed, &data);
    good_own_length(&data);
    good_checked_cast(&data);
    funnel(1, 2, 3);
    assert_sync::<Viewed<Cell<u8>>>();
    assert_sync::<Shared<u8>>();
}
