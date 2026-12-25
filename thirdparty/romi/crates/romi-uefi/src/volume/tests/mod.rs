mod build;
mod images;
mod sections;
mod volumes;

use crate::volume::register;
use romi_core::testing::{Scanned, scan};
use serde_json::Value;

fn report(image: Vec<u8>) -> Scanned {
    scan(register, image)
}

fn attributes<'a>(node: &'a Value, name: &str) -> &'a str {
    node["attributes"][name].as_str().unwrap_or_default()
}
