//! Shared parts of the fuzz targets. They call the same functions as the
//! command line, with smaller limits so that one input takes little time.

use romi::core::codec::{Algo, Budget};
use romi::core::{Bytes, Limits, Mode, Options, Registry, scan};
use std::time::Duration;

fn limits() -> Limits {
    Limits {
        max_section: 4 << 20,
        max_total: 16 << 20,
        max_nodes: 20_000,
        // Longer than the timeout of the fuzzer, so that a parser that relies
        // on the clock to stop is found.
        max_time: Duration::from_secs(3600),
        ..Limits::default()
    }
}

/// Fuzzes the parsers that `register` adds. The first byte selects one of
/// them, so that formats without a magic are reached as well.
pub fn family(register: impl Fn(&mut Registry), data: &[u8]) {
    let Some((first, data)) = data.split_first() else { return };
    let mut registry = Registry::default();
    register(&mut registry);
    let formats: Vec<_> = registry.iter().map(|parser| parser.format().id).collect();
    let mode = match formats.get(usize::from(*first)) {
        Some(id) => Mode::As(id),
        None => Mode::Search,
    };
    let options = Options { limits: limits(), mode, ..Options::default() };
    scan("fuzz", Bytes::copy_from_slice(data), registry, options);
}

/// Fuzzes all formats together, as `romi scan` runs them.
pub fn everything(data: &[u8]) {
    let options = Options { limits: limits(), ..Options::default() };
    romi::scan("fuzz", Bytes::copy_from_slice(data), options);
}

/// Fuzzes the decompressors. The first byte selects one.
pub fn codecs(data: &[u8]) {
    let Some((first, data)) = data.split_first() else { return };
    let algo = Algo::ALL[usize::from(*first) % Algo::ALL.len()];
    let _ = Budget::new(limits()).decode(algo, data, 1 << 20);
}
