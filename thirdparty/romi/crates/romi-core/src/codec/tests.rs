use super::*;
use std::io::Write;

fn sample() -> Vec<u8> {
    (0..200_000_u32)
        .flat_map(|n| (n / 7).to_le_bytes())
        .collect()
}

/// Decodes `packed` with bytes after it, and with every kind of damage.
fn check(algo: Algo, packed: &[u8], exact: bool) {
    let mut budget = Budget::new(Limits::default());
    let mut input = packed.to_vec();
    if exact {
        input.extend([0xa5; 100]);
    }
    let decoded = budget.decode(algo, &input, u64::MAX).unwrap();
    assert!(decoded.data == sample(), "{algo:?} differs");
    if exact {
        assert_eq!(decoded.consumed, packed.len(), "{algo:?} consumed");
    }
    let cap = sample().len() as u64;
    assert!(
        budget.decode(algo, packed, cap).is_ok(),
        "{algo:?} at its size"
    );
    assert!(
        budget.decode(algo, packed, cap - 1).is_err(),
        "{algo:?} over its cap"
    );
    for end in (0..packed.len()).step_by(packed.len() / 40 + 1) {
        let _ = budget.decode(algo, &packed[..end], 1 << 20);
    }
}

#[test]
fn deflate_family() {
    let level = flate2::Compression::best();
    let mut gzip = flate2::write::GzEncoder::new(Vec::new(), level);
    gzip.write_all(&sample()).unwrap();
    check(Algo::Gzip, &gzip.finish().unwrap(), true);
    let mut zlib = flate2::write::ZlibEncoder::new(Vec::new(), level);
    zlib.write_all(&sample()).unwrap();
    check(Algo::Zlib, &zlib.finish().unwrap(), true);
    let mut raw = flate2::write::DeflateEncoder::new(Vec::new(), level);
    raw.write_all(&sample()).unwrap();
    check(Algo::Deflate, &raw.finish().unwrap(), true);
}

#[test]
fn bzip2() {
    let mut encoder = ::bzip2::write::BzEncoder::new(Vec::new(), ::bzip2::Compression::best());
    encoder.write_all(&sample()).unwrap();
    check(Algo::Bzip2, &encoder.finish().unwrap(), true);
}

#[test]
fn zstd() {
    let packed = ruzstd::encoding::compress_to_vec(
        &sample()[..],
        ruzstd::encoding::CompressionLevel::Fastest,
    );
    check(Algo::Zstd, &packed, true);
}

#[test]
fn lzma_family() {
    let options = lzma_rust2::LzmaOptions::with_preset(6);
    for size in [None, Some(sample().len() as u64)] {
        let mut encoder =
            lzma_rust2::LzmaWriter::new_use_header(Vec::new(), &options, size).unwrap();
        encoder.write_all(&sample()).unwrap();
        check(Algo::Lzma, &encoder.finish().unwrap(), size.is_some());
    }
    let options = lzma_rust2::XzOptions::with_preset(6);
    let mut encoder = lzma_rust2::XzWriter::new(Vec::new(), options).unwrap();
    encoder.write_all(&sample()).unwrap();
    check(Algo::Xz, &encoder.finish().unwrap(), true);
}

#[test]
fn lz4_family() {
    let mut encoder = lz4_flex::frame::FrameEncoder::new(Vec::new());
    encoder.write_all(&sample()).unwrap();
    check(Algo::Lz4Frame, &encoder.finish().unwrap(), true);

    let block = lz4_flex::block::compress(&sample());
    check(Algo::Lz4Block, &block, false);

    let mut legacy = 0x184c_2102_u32.to_le_bytes().to_vec();
    legacy.extend((block.len() as u32).to_le_bytes());
    legacy.extend(&block);
    check(Algo::Lz4Legacy, &legacy, true);
}
