use crate::archive::testkit::*;

const IMAGE: &[u8] = include_bytes!("testdata/image");

#[test]
fn a_tree_without_permissions() {
    let report = scan(IMAGE);
    check_tree(
        &report,
        Stored {
            permissions: false,
            owners: false,
            capabilities: false,
            ..Stored::all(SMALL)
        },
    );
    assert_eq!(report.root()["attributes"]["label"], "tiny");
    assert_eq!(report.path("big")["attributes"]["executable"], true);
    assert!(report.path("own")["attributes"]["mode"].is_null());
}

/// Makes the words of `data` add up to zero in the field at `field`.
fn seal(data: &mut [u8], field: usize) {
    data[field..field + 4].fill(0);
    let sum = data.as_chunks::<4>().0.iter().fold(0u32, |sum, word| {
        sum.wrapping_add(u32::from_be_bytes(*word))
    });
    data[field..field + 4].copy_from_slice(&sum.wrapping_neg().to_be_bytes());
}

/// A file header of 32 bytes with a short name.
fn header(next: u32, special: u32, name: &[u8]) -> Vec<u8> {
    let mut out = vec![0; 32];
    out[..4].copy_from_slice(&next.to_be_bytes());
    out[4..8].copy_from_slice(&special.to_be_bytes());
    out[16..16 + name.len()].copy_from_slice(name);
    seal(&mut out, 12);
    out
}

fn volume(headers: &[Vec<u8>]) -> Vec<u8> {
    let mut image = b"-rom1fs-".to_vec();
    image.extend([0; 8]);
    image.extend(b"v\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0");
    image.extend(headers.concat());
    let size = image.len() as u32;
    image[8..12].copy_from_slice(&size.to_be_bytes());
    let checked = image.len().min(512);
    seal(&mut image[..checked], 12);
    image
}

#[test]
fn loops_are_found() {
    // The second header points back to the first one.
    let chain = volume(&[header(64 | 2, 0, b"a"), header(32 | 2, 0, b"b")]);
    let report = scan(chain);
    assert_eq!(report.paths(), ["/", "a", "b"]);
    assert_eq!(report.codes(), ["cycle"]);
    // Two hard links that name each other.
    let links = volume(&[header(64, 64, b"a"), header(0, 32, b"b")]);
    let report = scan(links);
    assert_eq!(report.paths(), ["/"]);
    assert_eq!(report.codes(), ["cycle"]);
    // A directory whose chain is its own parent chain.
    let directory = volume(&[header(1, 32, b"d")]);
    assert_eq!(scan(directory).codes(), ["cycle"]);
}

#[test]
fn damage_is_named() {
    let changed = scan(patched(IMAGE, 20, b"x"));
    assert_eq!(changed.root()["format"], "unknown");
    let cut = scan(&IMAGE[..IMAGE.len() / 2]);
    assert!(cut.codes().contains(&"truncated"), "{:?}", cut.codes());
}

#[test]
fn torture_images() {
    torment(IMAGE);
}
