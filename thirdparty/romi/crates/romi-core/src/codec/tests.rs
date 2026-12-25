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

#[test]
fn a_cut_lz4_legacy_stream_is_an_error() {
    let first = lz4_flex::block::compress(&vec![7; 8 << 20]);
    let second = lz4_flex::block::compress(b"the last and smaller block");
    let mut stream = 0x184c_2102_u32.to_le_bytes().to_vec();
    for block in [&first, &second] {
        stream.extend((block.len() as u32).to_le_bytes());
        stream.extend(block);
    }
    let decode =
        |data: &[u8]| Budget::new(Limits::default()).decode(Algo::Lz4Legacy, data, u64::MAX);
    assert_eq!(decode(&stream).unwrap().data.len(), (8 << 20) + 26);
    assert!(decode(&stream[..stream.len() - 5]).is_err());
    // Linux appends the size of the kernel after the last block.
    let kernel = [&stream[..8 + first.len()], &(8_u32 << 20).to_le_bytes()].concat();
    let decoded = decode(&kernel).unwrap();
    assert_eq!(decoded.data.len(), 8 << 20);
    assert_eq!(decoded.consumed, kernel.len() - 4);
}

#[test]
fn blocks_name_the_limit_that_stops_them() {
    // Four literals, a match of length 5, then the end mark.
    let lzo = [21, b'a', b'b', b'c', b'd', 0x23, 0, 0, 0x11, 0, 0];
    let lz4 = lz4_flex::block::compress(b"abcdddddd");
    for (algo, packed) in [(Algo::Lzo, &lzo[..]), (Algo::Lz4Block, &lz4)] {
        let code = |limits: Limits, cap| {
            let mut budget = Budget::new(limits);
            budget
                .decode(algo, packed, cap)
                .map(|_| ())
                .map_err(|error| error.code)
        };
        assert_eq!(code(Limits::default(), 9), Ok(()));
        assert_eq!(code(Limits::default(), 8), Err(Code::DecompressionFailed));
        let small = Limits {
            max_section: 8,
            ..Limits::default()
        };
        assert_eq!(code(small, 9), Err(Code::SectionBudget));
        let small = Limits {
            max_total: 8,
            ..Limits::default()
        };
        assert_eq!(code(small, 9), Err(Code::InputBudget));
    }
}

#[test]
fn assembled_data_is_bounded_by_its_parts() {
    let mut budget = Budget::new(Limits::default());
    assert_eq!(budget.assemble(1 << 20, 1).unwrap().len(), 1 << 20);
    assert_eq!(
        budget.assemble(2 << 20, 1).unwrap_err().code,
        Code::RatioLimit
    );
    assert!(budget.assemble(2 << 20, 1 << 20).is_ok());
}
