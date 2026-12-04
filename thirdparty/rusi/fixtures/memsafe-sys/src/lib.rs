//! Hand-written fixtures for RUSI-MS-SYS-001, SYS-002 and SYS-003: a
//! process-wide write under a read lock, `exit` reachable from a drop
//! path, and a process-wide release on a path a spawned thread reaches.

use std::sync::RwLock;

static STATE: RwLock<u32> = RwLock::new(0);

extern "C" {
    fn setenv(name: *const std::ffi::c_char, value: *const std::ffi::c_char, overwrite: i32) -> i32;
    fn munmap(addr: *mut u8, len: usize) -> i32;
}

/// A raw mapping address the fixture can move into a spawned thread; the
/// wrapper carries no type parameter, so the unbounded-impl rule stays
/// silent about it.
struct MappingAddr(*mut u8);

impl MappingAddr {
    fn addr(&self) -> *mut u8 {
        self.0
    }
}

// SAFETY: the fixture owns the mapping for its lifetime.
unsafe impl Send for MappingAddr {}

/// SYS-001: `setenv` writes process-wide state while only a read guard is
/// held, so two threads can interleave the write.
pub fn bad_env_under_read_guard() {
    let guard = STATE.read().unwrap();
    let name = std::ffi::CString::new("RUSI_FIXTURE").unwrap();
    let value = std::ffi::CString::new("1").unwrap();
    unsafe { setenv(name.as_ptr(), value.as_ptr(), 1) }; // @expect rule=RUSI-MS-SYS-001 cwe=362
    drop(guard);
}

/// SYS-001, good twin: the same write under a write guard, which excludes
/// concurrent readers.
pub fn good_env_under_write_guard() {
    let mut guard = STATE.write().unwrap();
    *guard += 1;
    let name = std::ffi::CString::new("RUSI_FIXTURE").unwrap();
    let value = std::ffi::CString::new("1").unwrap();
    unsafe { setenv(name.as_ptr(), value.as_ptr(), 1) }; // @nofinding
}

/// SYS-002: `exit` from a drop body runs from any unwind that reaches the
/// scope, and skips the handlers of every thread still running.
pub struct Exiter;

impl Drop for Exiter {
    fn drop(&mut self) {
        std::process::exit(2); // @expect rule=RUSI-MS-SYS-002 cwe=415
    }
}

/// SYS-002, good twin: a drop body that only records a value, leaving the
/// exit decision to `main`.
pub struct Noter;

static NOTED: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);

impl Drop for Noter {
    fn drop(&mut self) {
        NOTED.store(1, std::sync::atomic::Ordering::SeqCst); // @nofinding
    }
}

/// SYS-003: the spawned thread's path releases a process-wide mapping,
/// while other threads may still touch the pages.
pub fn bad_munmap_on_spawned_thread(addr: *mut u8, len: usize) {
    let moved = MappingAddr(addr);
    let handle = std::thread::spawn(move || {
        unsafe { munmap(moved.addr(), len) }; // @expect rule=RUSI-MS-SYS-003 cwe=416
    });
    let _ = handle.join();
}

/// SYS-003, good twin: the release runs on the spawning path itself,
/// before any thread exists that could race it.
pub fn good_munmap_off_thread_paths(addr: *mut u8, len: usize) {
    unsafe { munmap(addr, len) }; // @nofinding
}

/// Keeps the crate's spawn call away from the release above.
pub fn spawns_untouched_work(input: usize) -> usize {
    let handle = std::thread::spawn(move || input + 1);
    handle.join().unwrap()
}
