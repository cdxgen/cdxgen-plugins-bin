//! Hand-written fixture for RUSI-MS-SEND-001 behind a macro: one
//! `macro_rules!` invocation expands to two `unsafe impl Send` blocks, and
//! each impl must get its own finding at the invocation site. The type and
//! trait of the impl tell two findings at one expansion site apart, so a
//! site-only dedupe would keep the first impl only.

pub struct A<T>(T);
pub struct B<T>(T);
macro_rules! both {
    () => {
        unsafe impl<T> Send for A<T> {} // @nofinding
        unsafe impl<T> Send for B<T> {} // @nofinding
    };
}
both!(); // @expect rule=RUSI-MS-SEND-001 cwe=362 confidence=medium @expect rule=RUSI-MS-SEND-001 cwe=362 confidence=medium
