//! The superblock, which also says which variant of the format follows.

use crate::archive::time::rfc3339;
use romi_core::{Algo, Code, Confidence, Cx, Error, Match, Reader, Result};

/// Marks a pointer to a table that the image does not have.
pub(super) const NO_TABLE: u64 = u64::MAX;

/// Reads whole fields in the byte order of the image.
#[derive(Clone)]
pub(super) struct Fields<'a> {
    reader: Reader<'a>,
    big: bool,
}

impl<'a> Fields<'a> {
    pub fn at(data: &'a [u8], offset: u64, big: bool) -> Result<Self> {
        Ok(Self {
            reader: Reader::at(data, usize::try_from(offset).unwrap_or(usize::MAX))?,
            big,
        })
    }

    pub fn u8(&mut self) -> Result<u8> {
        self.reader.u8()
    }

    pub fn u16(&mut self) -> Result<u16> {
        if self.big {
            self.reader.u16_be()
        } else {
            self.reader.u16_le()
        }
    }

    pub fn u32(&mut self) -> Result<u32> {
        if self.big {
            self.reader.u32_be()
        } else {
            self.reader.u32_le()
        }
    }

    pub fn u64(&mut self) -> Result<u64> {
        if self.big {
            self.reader.u64_be()
        } else {
            self.reader.u64_le()
        }
    }
}

pub(super) struct Superblock {
    pub magic: [u8; 4],
    pub big: bool,
    pub major: u16,
    pub minor: u16,
    pub block_size: u32,
    pub block_log: u16,
    /// The compressor of 4.0. Version 3 always uses zlib.
    pub compressor: u16,
    pub flags: u16,
    pub inode_count: u32,
    pub created: u32,
    pub root: u64,
    pub bytes_used: u64,
    pub fragment_count: u32,
    pub id_count: u32,
    pub gid_count: u32,
    pub id_table: u64,
    pub gid_table: u64,
    pub xattr_table: u64,
    pub inode_table: u64,
    pub directory_table: u64,
    pub fragment_table: u64,
}

const VENDOR: [&[u8]; 5] = [b"shsq", b"qshs", b"tqsh", b"hsqt", b"sqlz"];

/// The byte order in which the version is a plausible one.
fn order(data: &[u8]) -> Option<(bool, u16)> {
    let field = data.get(28..30)?;
    let [a, b] = [*field.first()?, *field.get(1)?];
    match (u16::from_le_bytes([a, b]), u16::from_be_bytes([a, b])) {
        (major @ 1..=4, _) => Some((false, major)),
        (_, major @ 1..=4) => Some((true, major)),
        _ => None,
    }
}

impl Superblock {
    pub fn read(data: &[u8]) -> Result<Self> {
        let magic: [u8; 4] = Reader::new(data).array()?;
        let (big, major) = order(data).ok_or_else(|| Error::malformed("unknown version"))?;
        let mut superblock = Self {
            magic,
            big,
            major,
            minor: 0,
            block_size: 0,
            block_log: 0,
            compressor: 1,
            flags: 0,
            inode_count: 0,
            created: 0,
            root: 0,
            bytes_used: 0,
            fragment_count: 0,
            id_count: 0,
            gid_count: 0,
            id_table: NO_TABLE,
            gid_table: NO_TABLE,
            xattr_table: NO_TABLE,
            inode_table: 0,
            directory_table: 0,
            fragment_table: NO_TABLE,
        };
        match major {
            4 => superblock.read_v4(data)?,
            3 => superblock.read_v3(data)?,
            _ => {
                let mut f = Fields::at(data, 30, big)?;
                superblock.minor = f.u16()?;
                f.u16()?;
                superblock.block_log = f.u16()?;
            }
        }
        Ok(superblock)
    }

    fn read_v4(&mut self, data: &[u8]) -> Result<()> {
        let mut f = Fields::at(data, 4, self.big)?;
        self.inode_count = f.u32()?;
        self.created = f.u32()?;
        self.block_size = f.u32()?;
        self.fragment_count = f.u32()?;
        self.compressor = f.u16()?;
        self.block_log = f.u16()?;
        self.flags = f.u16()?;
        self.id_count = u32::from(f.u16()?);
        self.major = f.u16()?;
        self.minor = f.u16()?;
        self.root = f.u64()?;
        self.bytes_used = f.u64()?;
        self.id_table = f.u64()?;
        self.xattr_table = f.u64()?;
        self.inode_table = f.u64()?;
        self.directory_table = f.u64()?;
        self.fragment_table = f.u64()?;
        Ok(())
    }

    fn read_v3(&mut self, data: &[u8]) -> Result<()> {
        let mut f = Fields::at(data, 4, self.big)?;
        self.inode_count = f.u32()?;
        // The 32-bit forms of the table positions that 2.x used.
        for _ in 0..5 {
            f.u32()?;
        }
        self.major = f.u16()?;
        self.minor = f.u16()?;
        f.u16()?;
        self.block_log = f.u16()?;
        self.flags = u16::from(f.u8()?);
        self.id_count = u32::from(f.u8()?);
        self.gid_count = u32::from(f.u8()?);
        self.created = f.u32()?;
        self.root = f.u64()?;
        self.block_size = f.u32()?;
        self.fragment_count = f.u32()?;
        f.u32()?;
        self.bytes_used = f.u64()?;
        self.id_table = f.u64()?;
        self.gid_table = f.u64()?;
        self.inode_table = f.u64()?;
        self.directory_table = f.u64()?;
        self.fragment_table = f.u64()?;
        Ok(())
    }

    /// Whether the block size is one that mksquashfs writes.
    fn plausible_blocks(&self) -> bool {
        (12..=20).contains(&self.block_log) && self.block_size == 1 << self.block_log
    }

    pub fn is_vendor(&self) -> bool {
        VENDOR.contains(&self.magic.as_slice())
    }

    /// The compression method of the image.
    pub fn algo(&self) -> Result<Algo> {
        Ok(match self.compressor {
            1 => Algo::Zlib,
            2 => Algo::Lzma,
            3 => Algo::Lzo,
            4 => Algo::Xz,
            5 => Algo::Lz4Block,
            6 => Algo::Zstd,
            other => {
                return Err(Error::new(
                    Code::CompressionUnsupported,
                    format!("unknown SquashFS compressor {other}"),
                ));
            }
        })
    }

    /// Fails for the variants whose layout has not been verified.
    pub fn check_supported(&self) -> Result<()> {
        let unsupported = |what: String| Err(Error::new(Code::FilesystemUnsupported, what));
        if self.is_vendor() {
            return unsupported(format!(
                "the vendor variant with magic {} is not listed",
                String::from_utf8_lossy(&self.magic)
            ));
        }
        match (self.major, self.big) {
            (4, false) | (3, _) => {}
            (4, true) => return unsupported("big-endian SquashFS 4.0 is not listed".into()),
            (major, _) => return unsupported(format!("SquashFS {major} is not listed")),
        }
        if !self.plausible_blocks() {
            return Err(Error::malformed("the block size is not valid"));
        }
        Ok(())
    }

    pub fn describe(&self, cx: &mut Cx<'_>) {
        cx.attr("version", format!("{}.{}", self.major, self.minor));
        if self.big {
            cx.attr("byteOrder", "big");
        }
        if self.is_vendor() {
            cx.attr("magic", String::from_utf8_lossy(&self.magic).into_owned());
        }
        if !matches!(self.major, 3 | 4) {
            return;
        }
        cx.attr("blockSize", self.block_size);
        let compression = match (self.major, self.compressor) {
            (3, _) | (_, 1) => Some("gzip"),
            (_, 2) => Some("lzma"),
            (_, 3) => Some("lzo"),
            (_, 4) => Some("xz"),
            (_, 5) => Some("lz4"),
            (_, 6) => Some("zstd"),
            _ => None,
        };
        match compression {
            Some(name) => cx.attr("compression", name),
            None => cx.attr("compression", self.compressor),
        }
        cx.attr_opt("created", rfc3339(u64::from(self.created)));
        cx.attr("inodeCount", self.inode_count);
    }
}

/// The match of a superblock whose fields fit together.
pub(super) fn probe(data: &[u8]) -> Option<Match> {
    let superblock = Superblock::read(data).ok()?;
    let size = (superblock.major >= 3).then_some(superblock.bytes_used);
    let tables_fit = superblock.inode_table < superblock.directory_table
        && superblock.directory_table <= superblock.bytes_used;
    let plausible = superblock.minor <= 10
        && if superblock.major < 3 {
            (12..=20).contains(&superblock.block_log)
        } else {
            superblock.plausible_blocks() && tables_fit
        };
    if !plausible {
        return None;
    }
    let confidence = if superblock.major < 3 || superblock.is_vendor() {
        Confidence::Medium
    } else {
        Confidence::High
    };
    Some(Match::new(confidence, size))
}
