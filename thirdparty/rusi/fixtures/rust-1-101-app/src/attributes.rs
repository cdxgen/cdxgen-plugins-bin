//! Syntax that Rust 1.101 newly accepts: `#[optimize]`, `#[inline(always)]`
//! together with `#[target_feature]`, a unary operand whose type is inferred
//! later, and an associated-type path in a type parameter default.

use crate::{input, run};

#[optimize(size)]
fn size_optimized(value: String) {
    let forward = move || run(value);
    forward();
}

struct Runner;

impl Runner {
    #[optimize(speed)]
    fn speed_optimized(&self, value: String) {
        run(value);
    }
}

#[optimize(none)]
async fn unoptimized(value: String) {
    run(value);
}

#[inline(always)]
#[cfg_attr(target_arch = "x86_64", target_feature(enable = "sse2"))]
#[cfg_attr(target_arch = "aarch64", target_feature(enable = "neon"))]
fn featured(value: String) {
    run(value);
}

trait Stored {
    type Item;
}

struct Text;

impl Stored for Text {
    type Item = String;
}

struct Slot<T: Stored, U = T::Item> {
    kind: T,
    item: U,
}

fn optimized_function() {
    size_optimized(input());
}

fn optimized_method() {
    Runner.speed_optimized(input());
}

fn optimized_async() {
    let _future = unoptimized(input());
}

#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
fn inline_target_feature() {
    // SAFETY: SSE2 and NEON are part of the baseline of these targets.
    unsafe {
        featured(input());
    }
}

fn inferred_unary_operand() {
    let mut numbers = Vec::new();
    let inverted = !numbers.pop().unwrap_or_default();
    numbers.push(0_u8);
    let text = input();
    run(format!("{text}{inverted}"));
}

fn associated_default() {
    let slot: Slot<Text> = Slot {
        kind: Text,
        item: input(),
    };
    let Slot { kind: Text, item } = slot;
    run(item);
}

pub fn run_all() {
    optimized_function();
    optimized_method();
    optimized_async();
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    inline_target_feature();
    inferred_unary_operand();
    associated_default();
}
