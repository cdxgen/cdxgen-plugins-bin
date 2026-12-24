//! `std::sync::SyncView`, stabilized in Rust 1.101, wraps a value and hands it
//! back through `into_inner`, `as_ref`, `as_mut` and `clone`.

use std::sync::SyncView;

use crate::{input, run};

fn view_new() {
    let view = SyncView::new(input());
    run(view.into_inner());
}

fn view_from() {
    let view = SyncView::from(input());
    run(view.into_inner());
}

fn view_into() {
    let view: SyncView<String> = input().into();
    run(view.into_inner());
}

fn view_as_mut() {
    let mut view = SyncView::new(input());
    run(view.as_mut().clone());
}

fn view_as_ref() {
    let view = SyncView::new(input());
    run(view.as_ref().clone());
}

fn view_clone() {
    let view = SyncView::new(input());
    let copy = view.clone();
    run(copy.into_inner());
}

fn view_from_mut() {
    let mut text = input();
    let view = SyncView::from_mut(&mut text);
    run(view.as_mut().clone());
}

fn clean_view() {
    let _unused = input();
    let view = SyncView::new(String::from("fixed"));
    run(view.into_inner());
}

fn view_of_closure() {
    let view = SyncView::new(|value: String| run(value));
    view(input());
}

pub fn run_all() {
    view_new();
    view_from();
    view_into();
    view_as_mut();
    view_as_ref();
    view_clone();
    view_from_mut();
    clean_view();
    view_of_closure();
}
