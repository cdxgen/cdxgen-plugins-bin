//! Hand-written fixtures for RUSI-MS-SEND-001: an `unsafe impl Send` or
//! `Sync` for a type whose type parameter has no `Send` or `Sync` bound.
//! Each bad function is paired with a good look-alike that carries the
//! bound, which stays silent.

use std::marker::PhantomData;

/// Holds a `T` with no bounds at all: the unbounded-parameter shape.
pub struct SharedUnbounded<T> {
    value: *mut T,
    marker: PhantomData<T>,
}

impl<T> SharedUnbounded<T> {
    pub fn new(value: *mut T) -> Self {
        Self {
            value,
            marker: PhantomData,
        }
    }
}

// SAFETY: intentionally unsound for the fixture: nothing bounds `T`.
unsafe impl<T> Send for SharedUnbounded<T> {} // @expect rule=RUSI-MS-SEND-001 cwe=362

/// The look-alike: the parameter carries the bound, so the impl is sound.
pub struct SharedBounded<T: Send> {
    value: *mut T,
    marker: PhantomData<T>,
}

impl<T: Send> SharedBounded<T> {
    pub fn new(value: *mut T) -> Self {
        Self {
            value,
            marker: PhantomData,
        }
    }
}

// SAFETY: `T: Send` bounds the parameter, so the promise holds.
unsafe impl<T: Send> Send for SharedBounded<T> {} // @nofinding

/// A `Sync` impl with the same unbounded shape.
pub struct SyncUnbounded<T> {
    value: *mut T,
}

unsafe impl<T> Sync for SyncUnbounded<T> {} // @expect rule=RUSI-MS-SEND-001 cwe=362

/// A `Sync` impl whose parameter is bound: silent.
pub struct SyncBounded<T: Sync> {
    value: *mut T,
}

unsafe impl<T: Sync> Sync for SyncBounded<T> {} // @nofinding
