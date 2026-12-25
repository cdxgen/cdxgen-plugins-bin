//! Bounds that hold for any input.

use std::time::Duration;

/// Limits for one walk. The defaults suit images up to a few gigabytes.
#[derive(Debug, Clone)]
pub struct Limits {
    /// Largest input file that is read.
    pub max_input: u64,
    /// Deepest nesting of nodes.
    pub max_depth: u32,
    /// Largest result of one decompression, and largest file whose content is
    /// inspected inside a filesystem.
    pub max_section: u64,
    /// Largest sum of all decompression results, and separately of all file
    /// contents read from filesystems.
    pub max_total: u64,
    /// Largest expansion factor, checked once a result exceeds
    /// [`Limits::RATIO_FLOOR`].
    pub max_ratio: u64,
    /// Most nodes in a report.
    pub max_nodes: usize,
    /// Longest walk.
    pub max_time: Duration,
    /// Most bytes that extraction writes.
    pub max_extract: u64,
}

impl Limits {
    /// Results up to this size may have any expansion factor. Erased flash
    /// compresses by several thousand to one, and small results are harmless.
    pub const RATIO_FLOOR: u64 = 16 << 20;
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_input: 4 << 30,
            max_depth: 64,
            max_section: 256 << 20,
            max_total: 4 << 30,
            max_ratio: 1000,
            max_nodes: 1_000_000,
            max_time: Duration::from_secs(300),
            max_extract: 8 << 30,
        }
    }
}
