//! Hand-written fixtures for the trust rules: unsafe code that trusts a
//! safe trait implementation. Each one is generic over the trait, the way
//! a library ships the bug: the caller chooses the implementation, and the
//! unsafe code inside trusts it.

/// A safe trait whose contract the unsafe code relies on.
pub trait AsStrLike {
    fn as_str(&self) -> &str;
}

/// An implementation that breaks the implicit contract: the second call
/// returns a longer string than the first, the `join` bug shape.
pub struct GrowingImpl {
    calls: std::cell::Cell<usize>,
}

impl AsStrLike for GrowingImpl {
    fn as_str(&self) -> &str {
        let calls = self.calls.get();
        self.calls.set(calls + 1);
        if calls == 0 {
            "ab"
        } else {
            "much-longer-borrow-than-the-first"
        }
    }
}

/// A well-behaved implementation for the negative controls.
pub struct StableImpl(String);

impl StableImpl {
    pub fn new(value: &str) -> Self {
        Self(String::from(value))
    }
}

impl AsStrLike for StableImpl {
    fn as_str(&self) -> &str {
        &self.0
    }
}

/// RUSI-MS-TRUST-001: the result of an untrusted call sizes an unchecked
/// read with no guard bounding it by the slice's own length.
pub fn bad_index_from_call<T: AsStrLike>(bytes: &[u8], pick: &T) -> u8 {
    let borrowed = pick.as_str();
    let len = borrowed.len();
    unsafe { *bytes.as_ptr().add(len) } // @expect rule=RUSI-MS-TRUST-001 cwe=125
}

/// The look-alike: the read is guarded by the slice's length.
pub fn good_index_guarded<T: AsStrLike>(bytes: &[u8], pick: &T) -> Option<u8> {
    let borrowed = pick.as_str();
    let len = borrowed.len();
    if len < bytes.len() {
        Some(unsafe { *bytes.as_ptr().add(len) }) // @nofinding
    } else {
        None
    }
}

/// RUSI-MS-TRUST-002: the same untrusted method called twice on one value,
/// the first result sizing what the second drives.
pub fn bad_double_call<T: AsStrLike>(bytes: &[u8], pick: &T) -> u8 {
    let first = pick.as_str().len();
    let second = pick.as_str();
    unsafe { *bytes.as_ptr().add(first + second.len()) } // @expect rule=RUSI-MS-TRUST-002 cwe=367
}

/// The look-alike: one call, result kept, read guarded.
pub fn good_single_call<T: AsStrLike>(bytes: &[u8], pick: &T) -> Option<u8> {
    let index = pick.as_str().len();
    if index < bytes.len() {
        Some(bytes[index]) // @nofinding
    } else {
        None
    }
}

/// RUSI-MS-TRUST-003: bytes derived from an untrusted call reach a
/// `requiresUtf8` API.
pub fn bad_utf8_from_call<T: AsStrLike>(pick: &T) -> String {
    let bytes = pick.as_str().as_bytes().to_vec();
    unsafe { String::from_utf8_unchecked(bytes) } // @expect rule=RUSI-MS-TRUST-003 cwe=838
}

/// The look-alike: the bytes are checked first.
pub fn good_utf8_checked<T: AsStrLike>(pick: &T) -> Option<String> {
    let bytes = pick.as_str().as_bytes().to_vec();
    String::from_utf8(bytes).ok() // @nofinding
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_fixtures_run() {
        let bytes: &[u8] = b"abc";
        let stable = StableImpl::new("ab");
        assert_eq!(good_index_guarded(bytes, &stable), Some(b'a'));
        assert_eq!(good_single_call(bytes, &stable), Some(b'a'));
        assert_eq!(good_utf8_checked(&stable), Some(String::from("ab")));
    }
}
