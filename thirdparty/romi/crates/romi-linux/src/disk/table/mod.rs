//! Partition tables.

mod gpt;
mod mbr;
mod names;
mod parts;

pub(super) use gpt::Gpt;
pub(super) use mbr::Mbr;

#[cfg(test)]
mod tests;
