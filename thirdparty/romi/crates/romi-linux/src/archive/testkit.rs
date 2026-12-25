//! The small tree from which the reference images in the `testdata`
//! directories were made, with `mksquashfs` 4.5.1 and 3.3, `mkfs.erofs` 1.8,
//! `mkfs.cramfs` 2.38, `genromfs` 0.5.2 and GNU `cpio` 2.13. The expected
//! values are those of the source files: `sha256sum`, `stat` and `getcap`.

use romi_core::Registry;
use romi_core::testing::{Scanned, torture};

/// The hash of `hello world` and a newline.
pub(super) const HELLO: &str = "a948904f2f0f479b8f8197694b30184b0d2ed1c1cd2a1ec0fb85d299a192a447";
/// The hash of the one byte `x`.
const OWN: &str = "2d711642b726b04401627ca9fbac32f5c8530fb1903cc4db02258717921a4881";
/// Size and hash of `big` in the tree with 16 KiB of data and holes.
pub(super) const BIG: (u64, &str) = (
    16197,
    "0a2c41a3f09c014f04b273b3e4621203e06d31ca81eedee224beb6235e83e26c",
);
/// Size and hash of `big` in the tree that fits uncompressed formats.
pub(super) const SMALL: (u64, &str) = (
    85,
    "e8cc9c986ac2698fb8e9bf2eecac2a27a71771117940ee9340e4ef6ccde0013e",
);
/// `cap_net_raw+ep`, as `getfattr` shows it.
const CAPABILITY: &str = "0x0100000200200000000000000000000000000000";

/// What a format can store of the tree.
pub(super) struct Stored {
    pub big: (u64, &'static str),
    pub permissions: bool,
    pub owners: bool,
    /// The group of `own`, which some formats cut to 8 bits.
    pub group: u32,
    pub capabilities: bool,
}

impl Stored {
    pub fn all(big: (u64, &'static str)) -> Self {
        Self {
            big,
            permissions: true,
            owners: true,
            group: 2000,
            capabilities: true,
        }
    }
}

/// Checks every entry of the tree against the values of the source files.
pub(super) fn check_tree(report: &Scanned, stored: Stored) {
    assert!(report.codes().is_empty(), "{:?}", report.codes());
    assert_eq!(
        report.paths(),
        ["/", "big", "d", "d/hello", "hard", "link", "null", "own"]
    );
    let expected = [
        ("/", "directory", "0755"),
        ("big", "file", "4755"),
        ("d", "directory", "0755"),
        ("d/hello", "file", "0644"),
        ("hard", "file", "0644"),
        ("link", "symlink", "0777"),
        ("null", "char-device", "0644"),
        ("own", "file", "0640"),
    ];
    for (path, kind, mode) in expected {
        let entry = report.path(path);
        let attributes = &entry["attributes"];
        assert_eq!(attributes["type"], kind, "{path}");
        if stored.permissions {
            assert_eq!(attributes["mode"], mode, "{path}");
        }
        if stored.owners && path != "own" {
            assert_eq!(attributes["uid"], 0, "{path}");
            assert_eq!(attributes["gid"], 0, "{path}");
        }
    }
    for (path, size, hash) in [
        ("big", stored.big.0, stored.big.1),
        ("d/hello", 12, HELLO),
        ("hard", 12, HELLO),
        ("own", 1, OWN),
    ] {
        assert_eq!(report.path(path)["size"], size, "{path}");
        assert_eq!(report.path(path)["sha256"], hash, "{path}");
    }
    if stored.owners {
        assert_eq!(report.path("own")["attributes"]["uid"], 1000);
        assert_eq!(report.path("own")["attributes"]["gid"], stored.group);
    }
    assert_eq!(report.path("link")["attributes"]["target"], "d/hello");
    let null = &report.path("null")["attributes"];
    assert_eq!(
        (&null["deviceMajor"], &null["deviceMinor"]),
        (&1.into(), &3.into())
    );
    if stored.capabilities {
        let hello = &report.path("d/hello")["attributes"];
        assert_eq!(hello["securityCapability"], CAPABILITY);
    }
}

/// The parsers of this module.
pub(super) fn parsers(registry: &mut Registry) {
    super::register(registry);
}

pub(super) fn scan(data: impl Into<Vec<u8>>) -> Scanned {
    romi_core::testing::scan(parsers, data)
}

pub(super) fn torment(image: &[u8]) {
    torture(parsers, image);
}

/// `data` with `bytes` written at `offset`.
pub(super) fn patched(data: &[u8], offset: usize, bytes: &[u8]) -> Vec<u8> {
    let mut out = data.to_vec();
    out[offset..offset + bytes.len()].copy_from_slice(bytes);
    out
}
