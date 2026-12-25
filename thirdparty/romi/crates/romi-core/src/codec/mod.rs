//! Decompression with budgets.
//!
//! Every decompressor writes through [`Budget`], so no format can expand past
//! the limits. Decoders that allocate a window from a header field are given a
//! cap for it as well.

mod efi;
mod lzo;
mod rtime;

use crate::diag::{Code, Error, Result};
use crate::limits::Limits;
use std::io::{self, Read};
use std::time::Instant;

/// A compression method.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Algo {
    Gzip,
    Zlib,
    /// Deflate without a header.
    Deflate,
    /// The `.lzma` format with a 13-byte header.
    Lzma,
    /// EDK II's `.lzma` data that also went through the x86 branch filter.
    LzmaX86,
    Xz,
    Lz4Frame,
    /// The format of `lz4 -l`, which Linux uses for kernels.
    Lz4Legacy,
    /// One LZ4 block without a header.
    Lz4Block,
    Zstd,
    Bzip2,
    Brotli,
    /// One LZO1X block without a header.
    Lzo,
    /// EFI 1.1 compression, with its 8-byte header.
    Efi,
    /// Tiano compression, with its 8-byte header.
    Tiano,
    /// The run-length method of JFFS2.
    Rtime,
}

impl Algo {
    pub const ALL: &'static [Algo] = &[
        Algo::Gzip,
        Algo::Zlib,
        Algo::Deflate,
        Algo::Lzma,
        Algo::LzmaX86,
        Algo::Xz,
        Algo::Lz4Frame,
        Algo::Lz4Legacy,
        Algo::Lz4Block,
        Algo::Zstd,
        Algo::Bzip2,
        Algo::Brotli,
        Algo::Lzo,
        Algo::Efi,
        Algo::Tiano,
        Algo::Rtime,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Algo::Gzip => "gzip",
            Algo::Zlib => "zlib",
            Algo::Deflate => "deflate",
            Algo::Lzma => "lzma",
            Algo::LzmaX86 => "lzma-x86",
            Algo::Xz => "xz",
            Algo::Lz4Frame | Algo::Lz4Legacy | Algo::Lz4Block => "lz4",
            Algo::Zstd => "zstd",
            Algo::Bzip2 => "bzip2",
            Algo::Brotli => "brotli",
            Algo::Lzo => "lzo",
            Algo::Efi => "efi",
            Algo::Tiano => "tiano",
            Algo::Rtime => "rtime",
        }
    }
}

/// The result of one decompression.
#[derive(Debug, Default)]
pub struct Decoded {
    pub data: Vec<u8>,
    /// Bytes of input that the stream used. Data may follow it. For
    /// [`Algo::LzmaX86`] and [`Algo::Brotli`] this is the whole input.
    pub consumed: usize,
}

/// Most bytes of names, attributes and evidence in a report.
const MAX_REPORT_TEXT: usize = 256 << 20;

/// What a walk has used so far.
#[derive(Debug)]
pub struct Budget {
    pub(crate) limits: Limits,
    pub(crate) decoded: u64,
    pub(crate) entries: u64,
    /// Bytes of names, attributes and evidence in the report.
    text: usize,
    started: Instant,
    ticks: u32,
}

impl Budget {
    pub fn new(limits: Limits) -> Self {
        Self {
            limits,
            decoded: 0,
            entries: 0,
            text: 0,
            started: Instant::now(),
            ticks: 0,
        }
    }

    /// Fails when the walk has run out of time. Cheap enough for inner loops.
    pub fn tick(&mut self) -> Result<()> {
        self.ticks = self.ticks.wrapping_add(1);
        if self.ticks.is_multiple_of(64) {
            self.check_time()
        } else {
            Ok(())
        }
    }

    pub(crate) fn text(&mut self, size: usize) {
        self.text = self.text.saturating_add(size);
    }

    /// Fails when the report holds as much text as allowed. A small image can
    /// repeat a long name for every node.
    pub(crate) fn check_text(&self) -> Result<()> {
        if self.text > MAX_REPORT_TEXT {
            return Err(Error::new(
                Code::NodeLimit,
                "the report holds too much text",
            ));
        }
        Ok(())
    }

    pub fn check_time(&self) -> Result<()> {
        if self.started.elapsed() > self.limits.max_time {
            return Err(Error::new(Code::TimeLimit, "the walk took too long"));
        }
        Ok(())
    }

    /// Decompresses `input` to at most `cap` bytes. A larger result is an
    /// error, never a silently shortened one.
    pub fn decode(&mut self, algo: Algo, input: &[u8], cap: u64) -> Result<Decoded> {
        let asked = cap;
        let cap = cap.min(self.limits.max_section);
        let mut src = input;
        // Bytes that a decoder took from `src` but did not use.
        let mut unread = 0;
        let data = match algo {
            Algo::Gzip => self.pump(flate2::bufread::GzDecoder::new(&mut src), input, cap)?,
            Algo::Zlib => self.pump(flate2::bufread::ZlibDecoder::new(&mut src), input, cap)?,
            Algo::Deflate => {
                self.pump(flate2::bufread::DeflateDecoder::new(&mut src), input, cap)?
            }
            Algo::Bzip2 => self.pump(bzip2::bufread::BzDecoder::new(&mut src), input, cap)?,
            Algo::Lzma => {
                let mut reader = lzma(&mut src, cap)?;
                let data = self.pump(&mut reader, input, cap)?;
                unread = reader.into_parts().1.len();
                data
            }
            Algo::LzmaX86 => {
                let lzma = lzma(&mut src, cap)?;
                self.pump(
                    lzma_rust2::filter::bcj::BcjReader::new_x86(lzma, 0),
                    input,
                    cap,
                )?
            }
            Algo::Xz => self.pump(
                lzma_rust2::XzReader::new_mem_limit(&mut src, false, kib(cap)),
                input,
                cap,
            )?,
            Algo::Lz4Frame => {
                self.pump(lz4_flex::frame::FrameDecoder::new(&mut src), input, cap)?
            }
            Algo::Zstd => {
                let mut decoder = ruzstd::decoding::FrameDecoder::new();
                decoder.set_max_window_size(cap.max(1 << 20));
                let reader =
                    ruzstd::decoding::StreamingDecoder::new_with_decoder(&mut src, decoder)
                        .map_err(failed)?;
                self.pump(reader, input, cap)?
            }
            Algo::Brotli => {
                let reader = brotli_decompressor::Decompressor::new(&mut src, 4096);
                self.pump(reader, input, cap)?
            }
            Algo::Lz4Legacy => {
                let (data, consumed) = self.lz4_legacy(input, cap)?;
                src = &input[consumed..];
                data
            }
            Algo::Lz4Block => {
                let mut out = vec![0; self.block_size(cap)?];
                let size = match lz4_flex::block::decompress_into(input, &mut out) {
                    Ok(size) => size,
                    Err(lz4_flex::block::DecompressError::OutputTooSmall { .. }) => {
                        return Err(self.too_long(asked, out.len()));
                    }
                    Err(error) => return Err(failed(error)),
                };
                out.truncate(size);
                src = &[];
                self.charge(input.len(), 0, size as u64)?;
                out
            }
            Algo::Lzo | Algo::Efi | Algo::Tiano | Algo::Rtime => {
                let cap = self.block_size(cap)?;
                let out = match algo {
                    Algo::Lzo => lzo::decompress(input, cap),
                    Algo::Rtime => rtime::decompress(input, cap),
                    _ => efi::decompress(input, cap, algo == Algo::Tiano),
                };
                let out = out.map_err(|error| match error.code {
                    Code::SectionBudget => self.too_long(asked, cap),
                    _ => error,
                })?;
                src = &[];
                self.charge(input.len(), 0, out.len() as u64)?;
                out
            }
        };
        if matches!(algo, Algo::LzmaX86 | Algo::Brotli) {
            src = &[];
        }
        Ok(Decoded {
            data,
            consumed: input.len() - src.len() - unread,
        })
    }

    /// Allocates zeroed space for data that is put together from `stored`
    /// bytes of the image.
    pub(crate) fn assemble(&mut self, size: u64, stored: u64) -> Result<Vec<u8>> {
        // No decompressor limits this ratio, so little is allowed on top.
        let allowed = stored.saturating_mul(self.limits.max_ratio);
        if size > allowed.max(1 << 20) {
            return Err(Error::new(
                Code::RatioLimit,
                "the assembled data is far larger than its parts",
            ));
        }
        if size > self.limits.max_section {
            return Err(Error::new(
                Code::SectionBudget,
                "the assembled data is too large",
            ));
        }
        self.decoded = self.decoded.saturating_add(size);
        if self.decoded > self.limits.max_total {
            return Err(Error::new(
                Code::InputBudget,
                "too much data was decompressed",
            ));
        }
        self.check_time()?;
        usize::try_from(size)
            .map(|size| vec![0; size])
            .map_err(|_| Error::new(Code::SectionBudget, "the assembled data is too large"))
    }

    /// The error for a block that does not fit in `had` bytes, when the caller
    /// allowed `asked`.
    fn too_long(&self, asked: u64, had: usize) -> Error {
        if had as u64 == asked {
            failed("the data is longer than its stated size")
        } else if had as u64 == self.limits.max_section {
            Error::new(Code::SectionBudget, "the payload is too large")
        } else {
            Error::new(Code::InputBudget, "too much data was decompressed")
        }
    }

    /// Largest buffer that a method without streaming may fill.
    fn block_size(&self, cap: u64) -> Result<usize> {
        self.check_time()?;
        let left = self.limits.max_total.saturating_sub(self.decoded);
        if left == 0 {
            return Err(Error::new(
                Code::InputBudget,
                "too much data was decompressed",
            ));
        }
        usize::try_from(cap.min(left)).map_err(|_| Error::new(Code::SectionBudget, "too large"))
    }

    /// Accounts for `new` more bytes of a result that already had `have`.
    fn charge(&mut self, input: usize, have: u64, new: u64) -> Result<()> {
        self.decoded = self.decoded.saturating_add(new);
        let size = have.saturating_add(new);
        if self.decoded > self.limits.max_total {
            return Err(Error::new(
                Code::InputBudget,
                "too much data was decompressed",
            ));
        }
        let allowed = (input as u64).saturating_mul(self.limits.max_ratio);
        if size > Limits::RATIO_FLOOR && size > allowed {
            return Err(Error::new(Code::RatioLimit, "the payload expands too much"));
        }
        self.check_time()
    }

    fn pump(&mut self, mut reader: impl Read, input: &[u8], cap: u64) -> Result<Vec<u8>> {
        let mut out = Vec::new();
        let mut chunk = [0; 32 << 10];
        loop {
            let size = match reader.read(&mut chunk) {
                Ok(0) => return Ok(out),
                Ok(size) => size,
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(error) => return Err(failed(error)),
            };
            if (out.len() + size) as u64 > cap {
                return Err(Error::new(
                    Code::SectionBudget,
                    format!("the payload is larger than {cap} bytes when decompressed"),
                ));
            }
            self.charge(input.len(), out.len() as u64, size as u64)?;
            out.extend_from_slice(&chunk[..size]);
        }
    }

    fn lz4_legacy(&mut self, input: &[u8], cap: u64) -> Result<(Vec<u8>, usize)> {
        const MAGIC: [u8; 4] = 0x184c_2102_u32.to_le_bytes();
        const BLOCK: usize = 8 << 20;
        let mut reader = crate::Reader::new(input);
        if reader.array()? != MAGIC {
            return Err(Error::new(
                Code::DecompressionFailed,
                "no LZ4 legacy header",
            ));
        }
        let mut out = Vec::new();
        let mut block = vec![0; BLOCK];
        while reader.remaining() >= 4 {
            let before = reader.pos();
            let size = reader.array()?;
            if size == MAGIC {
                continue;
            }
            let size = u32::from_le_bytes(size) as usize;
            // Linux appends the size of the kernel, so a value that is not a
            // block ends the stream.
            if size == 0 || reader.remaining() == 0 {
                reader.seek(before)?;
                break;
            }
            let written =
                lz4_flex::block::decompress_into(reader.take(size)?, &mut block).map_err(failed)?;
            if (out.len() + written) as u64 > cap {
                return Err(Error::new(Code::SectionBudget, "the payload is too large"));
            }
            self.charge(input.len(), out.len() as u64, written as u64)?;
            out.extend_from_slice(&block[..written]);
            if written < BLOCK {
                break;
            }
        }
        Ok((out, reader.pos()))
    }
}

/// Memory limit for an XZ stream. Its window may be larger than its result,
/// so small results still get room for the usual presets.
fn kib(cap: u64) -> u32 {
    u32::try_from((cap >> 10).max(96 << 10)).unwrap_or(u32::MAX)
}

/// A reader for `.lzma` data whose window is no larger than the result can be,
/// whatever the header asks for.
fn lzma<'a, 'b>(
    src: &'a mut &'b [u8],
    cap: u64,
) -> Result<lzma_rust2::LzmaReader<&'a mut &'b [u8]>> {
    let mut header = crate::Reader::new(src);
    let props = header.u8()?;
    let dict = header.u32_le()?;
    let size = header.u64_le()?;
    let consumed = header.pos();
    *src = &src[consumed..];
    let known = if size == u64::MAX { cap } else { size };
    if known > cap {
        return Err(Error::new(
            Code::SectionBudget,
            format!("the payload is larger than {cap} bytes when decompressed"),
        ));
    }
    let window = u64::from(dict).min(known.max(4096)) as u32;
    lzma_rust2::LzmaReader::new_with_props(src, size, props, window, None).map_err(failed)
}

fn failed(error: impl std::fmt::Display) -> Error {
    Error::new(Code::DecompressionFailed, error.to_string())
}

#[cfg(test)]
mod tests;
