//! Opening the partitions of a table and the space between them.

use romi_core::{Child, Code, Cx, Error, Kind, Mode, Result};
use serde_json::Value;
use std::ops::Range;

/// Most partitions that one table may describe.
pub(super) const MAX_PARTITIONS: usize = 1024;

/// One entry of a partition table, with positions in bytes.
pub(super) struct Partition {
    pub start: u64,
    pub size: u64,
    pub name: String,
    pub attributes: Vec<(&'static str, Value)>,
}

enum Item<'a> {
    Partition(&'a Partition, bool),
    Gap(Range<usize>),
}

impl Item<'_> {
    fn start(&self) -> u64 {
        match self {
            Item::Partition(partition, _) => partition.start,
            Item::Gap(range) => range.start as u64,
        }
    }
}

/// Opens every partition, and every range that neither a partition nor one of
/// the `structures` of the table covers, in the order of their offsets.
pub(super) fn open(
    cx: &mut Cx<'_>,
    partitions: &[Partition],
    structures: &[Range<u64>],
) -> Result<()> {
    let len = cx.data().len() as u64;
    let mut items = gaps(len, partitions, structures);
    let mut sorted: Vec<&Partition> = partitions.iter().collect();
    sorted.sort_by_key(|partition| partition.start);
    let mut end = 0;
    for partition in sorted {
        let overlaps = partition.start < end;
        end = end.max(partition.start.saturating_add(partition.size));
        items.push(Item::Partition(partition, overlaps));
    }
    items.sort_by_key(Item::start);

    // Overlapping partitions could otherwise make the walk read the disk once
    // for every entry of the table.
    let mut budget = len.saturating_mul(2);
    for item in items {
        cx.tick()?;
        let result = match item {
            Item::Gap(range) => gap(cx, range),
            Item::Partition(partition, overlaps) => {
                open_partition(cx, partition, overlaps, &mut budget)
            }
        };
        cx.keep(result)?;
    }
    Ok(())
}

fn gaps<'a>(len: u64, partitions: &[Partition], structures: &[Range<u64>]) -> Vec<Item<'a>> {
    let mut covered: Vec<Range<u64>> = partitions
        .iter()
        .map(|p| p.start..p.start.saturating_add(p.size))
        .chain(structures.iter().cloned())
        .filter(|range| !range.is_empty())
        .collect();
    covered.sort_by_key(|range| range.start);
    covered.push(len..len);
    let mut items = Vec::new();
    let mut end = 0;
    for range in covered {
        let start = range.start.min(len);
        if start > end
            && let (Ok(from), Ok(to)) = (usize::try_from(end), usize::try_from(start))
        {
            items.push(Item::Gap(from..to));
        }
        end = end.max(range.end).min(len);
    }
    items
}

/// Space that no partition covers often holds a bootloader, so it is searched
/// unless it is plain padding.
fn gap(cx: &mut Cx<'_>, range: Range<usize>) -> Result<()> {
    let data = cx.data().get(range.clone()).unwrap_or_default();
    let first = data.first().copied();
    if data.iter().all(|byte| Some(*byte) == first) {
        return cx.gap(range);
    }
    let size = range.len();
    let mut child = Child::new(Kind::Blob, "unknown");
    // The first 440 bytes of a disk are the boot code of its boot record.
    if range == (0..440) {
        child = child.name("boot code");
    }
    cx.child(child, range.start, size, |cx| {
        cx.attr("unallocated", true);
        cx.descend(Mode::Search)
    })
}

fn open_partition(
    cx: &mut Cx<'_>,
    partition: &Partition,
    overlaps: bool,
    budget: &mut u64,
) -> Result<()> {
    let len = cx.data().len() as u64;
    let available = partition.size.min(len.saturating_sub(partition.start));
    let open = available.min(*budget);
    *budget -= open;
    let child = Child::new(Kind::Region, "partition").name(partition.name.clone());
    let describe = |cx: &mut Cx<'_>| {
        for (name, value) in &partition.attributes {
            cx.attr(name, value.clone());
        }
        if available < partition.size {
            cx.diag(Error::truncated(
                "the partition extends past the end of the data",
            ));
        }
        if overlaps {
            cx.diag(Error::malformed("the partition overlaps another one"));
        }
        if open < available {
            cx.diag(Error::malformed(
                "the overlapping partitions are too large to be read",
            ));
        }
        // A partition that starts where the table starts would be read as the
        // same table again.
        if partition.start == 0 && available > 0 {
            cx.diag(Error::new(
                Code::Cycle,
                "the partition includes its own partition table",
            ));
            return Ok(());
        }
        cx.descend(Mode::Search)
    };
    if partition.start <= len {
        cx.child(child, partition.start, open, describe)
    } else {
        cx.derived(child, Vec::new(), describe)
    }
}
