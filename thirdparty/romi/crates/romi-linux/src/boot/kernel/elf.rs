//! Recognizes an uncompressed kernel in ELF form (vmlinux) by the sections that
//! only a kernel has. The ELF format is the System V ABI.

use romi_core::Reader;

const MAX_SECTIONS: u16 = 4096;

#[derive(Debug, Clone, Copy)]
pub(super) struct Elf {
    pub machine: u16,
    pub entry: u64,
    /// Where the section header table ends, which ends the file.
    pub size: usize,
}

struct Layout {
    big: bool,
    wide: bool,
    data_len: usize,
}

impl Layout {
    fn number(&self, data: &[u8], offset: usize, size: usize) -> Option<u64> {
        let bytes = data.get(offset..offset.checked_add(size)?)?;
        let mut out = 0_u64;
        for index in 0..bytes.len() {
            let at = if self.big {
                index
            } else {
                bytes.len() - 1 - index
            };
            out = out << 8 | u64::from(bytes[at]);
        }
        Some(out)
    }

    fn offset(&self, data: &[u8], offset: usize) -> Option<usize> {
        let size = if self.wide { 8 } else { 4 };
        usize::try_from(self.number(data, offset, size)?)
            .ok()
            .filter(|offset| *offset <= self.data_len)
    }
}

/// The names of all sections and the end of their headers.
fn sections<'a>(data: &'a [u8], layout: &Layout) -> Option<(Vec<&'a [u8]>, usize)> {
    let (table_at, entry_at, count_at, names_at) = if layout.wide {
        (0x28, 0x3a, 0x3c, 0x3e)
    } else {
        (0x20, 0x2e, 0x30, 0x32)
    };
    let table = layout.offset(data, table_at)?;
    let entry = usize::from(u16::try_from(layout.number(data, entry_at, 2)?).ok()?);
    let count = u16::try_from(layout.number(data, count_at, 2)?).ok()?;
    let names_index = usize::from(u16::try_from(layout.number(data, names_at, 2)?).ok()?);
    if count == 0 || count > MAX_SECTIONS {
        return None;
    }
    let header = |index: usize| index.checked_mul(entry)?.checked_add(table);
    let offset_field = if layout.wide { 0x18 } else { 0x10 };
    let names = layout.offset(data, header(names_index)?.checked_add(offset_field)?)?;
    let mut out = Vec::new();
    for index in 0..usize::from(count) {
        let name = layout.number(data, header(index)?, 4)?;
        let start = names.checked_add(usize::try_from(name).ok()?)?;
        let rest = data.get(start..)?;
        let end = rest.iter().take(64).position(|byte| *byte == 0)?;
        out.push(&rest[..end]);
    }
    let end = header(usize::from(count))?;
    Some((out, end))
}

/// The header, when the ELF file is a kernel.
pub(super) fn kernel(data: &[u8]) -> Option<Elf> {
    let mut reader = Reader::new(data);
    if reader.take(4).ok()? != b"\x7fELF" {
        return None;
    }
    let class = reader.u8().ok()?;
    let order = reader.u8().ok()?;
    if !(1..=2).contains(&class) || !(1..=2).contains(&order) {
        return None;
    }
    let layout = Layout {
        big: order == 2,
        wide: class == 2,
        data_len: data.len(),
    };
    // Executables, or position independent ones for relocatable kernels.
    if !(2..=3).contains(&layout.number(data, 16, 2)?) {
        return None;
    }
    let (names, size) = sections(data, &layout)?;
    let has = |name: &str| names.contains(&name.as_bytes());
    if !(has("__ksymtab_strings") || (has(".init.text") && has("__param"))) {
        return None;
    }
    Some(Elf {
        machine: u16::try_from(layout.number(data, 18, 2)?).ok()?,
        entry: layout.number(data, 24, if layout.wide { 8 } else { 4 })?,
        size,
    })
}
