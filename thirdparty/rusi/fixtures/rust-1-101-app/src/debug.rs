//! The closure-taking builders of `fmt::Debug*`, stabilized in Rust 1.101. A
//! call made inside one of the closures is a call of the surrounding `fmt`.

use std::fmt;

use crate::{input, run};

fn struct_field(formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
    run(input());
    formatter.write_str("struct")
}

fn tuple_field(formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
    formatter.write_str("tuple")
}

fn list_entry(formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
    formatter.write_str("list")
}

fn set_entry(formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
    formatter.write_str("set")
}

fn map_key(formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
    formatter.write_str("key")
}

fn map_value(formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
    formatter.write_str("value")
}

struct Record;

impl fmt::Debug for Record {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Record")
            .field_with("field", |inner| struct_field(inner))
            .finish()?;
        formatter
            .debug_tuple("Record")
            .field_with(|inner| tuple_field(inner))
            .finish()?;
        formatter
            .debug_list()
            .entry_with(|inner| list_entry(inner))
            .finish()?;
        formatter
            .debug_set()
            .entry_with(|inner| set_entry(inner))
            .finish()?;
        formatter
            .debug_map()
            .key_with(|inner| map_key(inner))
            .value_with(|inner| map_value(inner))
            .finish()
    }
}

pub fn run_all() {
    let _text = format!("{Record:?}");
}
