//! Library APIs stabilized in Rust 1.101: `String::into_chars`,
//! `Vec::try_remove`, `split_once` and `rsplit_once` on slices,
//! `CStr::display` and the new `NonZero` conversions.

use std::ffi::CString;
use std::num::NonZero;

use crate::{input, run};

fn chars_collected() {
    let text: String = input().into_chars().collect();
    run(text);
}

fn chars_pushed() {
    let mut text = String::new();
    for character in input().into_chars() {
        text.push(character);
    }
    run(text);
}

fn clean_chars_counted() {
    let count = input().into_chars().count();
    run(count.to_string());
}

fn removed_checked() {
    let mut values = vec![input()];
    if let Some(value) = values.try_remove(0) {
        run(value);
    }
}

fn clean_removed_checked() {
    let _unused = input();
    let mut values = vec![String::from("fixed")];
    if let Some(value) = values.try_remove(0) {
        run(value);
    }
}

fn is_separator(value: &str) -> bool {
    value.is_empty()
}

fn slice_split() {
    let values = vec![input(), String::new()];
    if let Some((head, _)) = values.split_once(|value| is_separator(value)) {
        run(head.concat());
    }
}

fn slice_split_reverse() {
    let values = vec![String::new(), input()];
    if let Some((_, tail)) = values.rsplit_once(|value| is_separator(value)) {
        run(tail.concat());
    }
}

fn str_split() {
    let text = input();
    if let Some((head, _)) = text.split_once(',') {
        run(head.to_string());
    }
}

fn clean_slice_split() {
    let _unused = input();
    let values = vec![String::from("fixed"), String::new()];
    if let Some((head, _)) = values.split_once(|value| is_separator(value)) {
        run(head.concat());
    }
}

fn c_string_displayed() {
    let text = CString::new(input()).unwrap_or_default();
    run(text.display().to_string());
}

fn first_byte() -> u8 {
    input().as_bytes().first().copied().unwrap_or(1)
}

fn nonzero_into_array() {
    if let Some(number) = NonZero::new(first_byte()) {
        let [byte]: [u8; 1] = [number].into();
        run(byte.to_string());
    }
}

fn nonzero_into_reference() {
    if let Some(number) = NonZero::new(first_byte()) {
        let byte: &u8 = (&number).into();
        run(byte.to_string());
    }
}

fn clean_nonzero_length() {
    if let Some(length) = NonZero::new(input().len()) {
        run(length.to_string());
    }
}

pub fn run_all() {
    chars_collected();
    chars_pushed();
    clean_chars_counted();
    removed_checked();
    clean_removed_checked();
    slice_split();
    slice_split_reverse();
    str_split();
    clean_slice_split();
    c_string_displayed();
    nonzero_into_array();
    nonzero_into_reference();
    clean_nonzero_length();
}
