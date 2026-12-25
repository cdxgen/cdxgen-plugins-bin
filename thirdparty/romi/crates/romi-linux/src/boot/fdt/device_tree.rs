//! A device tree blob, as the Devicetree Specification v0.4 defines it. It
//! names the board and, in a bootloader's control tree, the keys that verified
//! boot requires.

use super::tree::{self, Node, Tree};
use crate::boot::util::mask_secrets;
use romi_core::{Confidence, Cx, Format, Kind, Magic, Match, Origin, Parser, Result};
use serde_json::{Map, Value};

const MAGICS: &[Magic] = &[Magic {
    bytes: tree::MAGIC,
    offset: 0,
    align: 4,
}];
const MAX_KEYS: usize = 32;

pub(super) struct DeviceTree;

/// The verification keys of U-Boot's control tree (`/signature/key-*`, see
/// U-Boot's doc/usage/fit/signature.rst).
fn keys(tree: &Tree<'_>, root: &Node<'_>) -> Vec<Value> {
    let Some(signature) = tree.child(root, "signature") else {
        return Vec::new();
    };
    tree.children(signature)
        .take(MAX_KEYS)
        .map(|key| {
            let mut out = Map::new();
            out.insert("name".into(), key.name_text().into());
            for (property, attribute) in [
                ("required", "required"),
                ("algo", "algorithm"),
                ("key-name-hint", "keyNameHint"),
            ] {
                if let Some(value) = key.string(property) {
                    out.insert(attribute.into(), value.into());
                }
            }
            Value::Object(out)
        })
        .collect()
}

impl Parser for DeviceTree {
    fn format(&self) -> Format {
        Format {
            id: "device-tree",
            kind: Kind::Blob,
            version: 1,
            description: "Flattened device tree (Devicetree Specification v0.4)",
        }
    }

    fn magics(&self) -> &'static [Magic] {
        MAGICS
    }

    fn probe(&self, data: &[u8], _origin: Origin<'_>) -> Option<Match> {
        let header = tree::header(data)?;
        Some(Match::new(Confidence::High, Some(header.total as u64)))
    }

    fn parse(&self, cx: &mut Cx<'_>) -> Result<()> {
        let data = cx.data().clone();
        let tree = tree::parse(cx, &data)?;
        let Some(root) = tree.root() else {
            return Ok(());
        };
        if let Some(header) = tree::header(&data) {
            cx.attr("formatVersion", header.version);
            cx.attr("totalSize", header.total);
        }
        let model = root.string("model");
        if cx.name().is_none()
            && let Some(model) = &model
        {
            cx.set_name(model.clone());
        }
        cx.attr_opt("model", model);
        let compatible = root.strings("compatible");
        if !compatible.is_empty() {
            cx.attr("compatible", compatible);
        }
        cx.attr_opt("serialNumber", root.string("serial-number"));
        let chosen = tree.child(root, "chosen");
        let bootargs = chosen.and_then(|node| node.string("bootargs"));
        cx.attr_opt("bootargs", bootargs.map(|text| mask_secrets(&text)));
        let keys = keys(&tree, root);
        if !keys.is_empty() {
            cx.attr("verificationKeys", keys);
        }
        Ok(())
    }
}
