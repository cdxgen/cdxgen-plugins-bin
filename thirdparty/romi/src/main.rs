use clap::{Args, Parser, Subcommand};
use romi::core::{Bytes, Extractor, Limits, Options, Select};
use std::fs::File;
use std::io::{self, BufWriter, Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

/// List what is inside a firmware image.
#[derive(Debug, Parser)]
#[command(name = "romi", version, about, arg_required_else_help = true)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Describe an image as a romi/1 JSON report. Writes nothing else.
    Scan {
        /// Firmware image
        path: PathBuf,
        #[command(flatten)]
        output: Output,
        #[command(flatten)]
        limits: LimitArgs,
    },
    /// Describe an image and write payloads from it to a new directory.
    Extract {
        /// Firmware image
        path: PathBuf,
        /// Directory to create. It must not exist or be empty.
        #[arg(long)]
        dest: PathBuf,
        /// What to write
        #[arg(long, value_delimiter = ',', default_value = "modules,filesystems,sboms",
              value_parser = parse_select)]
        select: Vec<Select>,
        #[command(flatten)]
        output: Output,
        #[command(flatten)]
        limits: LimitArgs,
    },
    /// List the formats that this build understands, as JSON.
    Formats,
    /// Print the licences of the data from other projects in this program.
    Notices,
}

#[derive(Debug, Args)]
struct Output {
    /// Write the report to this file instead of standard output
    #[arg(short, long)]
    output: Option<PathBuf>,
    /// Indent the report
    #[arg(long)]
    pretty: bool,
}

#[derive(Debug, Args)]
#[command(next_help_heading = "Limits")]
struct LimitArgs {
    /// Largest input file in MiB
    #[arg(long, value_name = "MIB")]
    max_input: Option<u64>,
    /// Deepest nesting of nodes
    #[arg(long, value_name = "COUNT", value_parser = clap::value_parser!(u32).range(1..=256))]
    max_depth: Option<u32>,
    /// Largest payload after decompression in MiB
    #[arg(long, value_name = "MIB")]
    max_section: Option<u64>,
    /// Largest sum of all decompressed payloads in MiB
    #[arg(long, value_name = "MIB")]
    max_total: Option<u64>,
    /// Largest expansion factor of a payload
    #[arg(long, value_name = "FACTOR")]
    max_ratio: Option<u64>,
    /// Most nodes in the report
    #[arg(long, value_name = "COUNT")]
    max_nodes: Option<usize>,
    /// Longest run in seconds
    #[arg(long, value_name = "SECONDS")]
    max_time: Option<u64>,
    /// Most data that extraction writes in MiB
    #[arg(long, value_name = "MIB")]
    max_extract: Option<u64>,
}

impl LimitArgs {
    fn limits(&self) -> Limits {
        let mib =
            |value: Option<u64>, default| value.map_or(default, |v| v.saturating_mul(1 << 20));
        let default = Limits::default();
        Limits {
            max_input: mib(self.max_input, default.max_input),
            max_depth: self.max_depth.unwrap_or(default.max_depth),
            max_section: mib(self.max_section, default.max_section),
            max_total: mib(self.max_total, default.max_total),
            max_ratio: self.max_ratio.unwrap_or(default.max_ratio),
            max_nodes: self.max_nodes.unwrap_or(default.max_nodes),
            max_time: self.max_time.map_or(default.max_time, Duration::from_secs),
            max_extract: mib(self.max_extract, default.max_extract),
        }
    }
}

fn parse_select(value: &str) -> Result<Select, String> {
    Select::ALL
        .into_iter()
        .find(|select| select.as_str() == value)
        .ok_or_else(|| "expected modules, filesystems or sboms".to_owned())
}

fn main() -> ExitCode {
    let result = match Cli::parse().command {
        Command::Scan {
            path,
            output,
            limits,
        } => run(&path, &output, &limits.limits(), None),
        Command::Extract {
            path,
            dest,
            select,
            output,
            limits,
        } => run(&path, &output, &limits.limits(), Some((&dest, &select))),
        Command::Formats => formats(),
        Command::Notices => io::stdout().write_all(include_bytes!("../NOTICE")),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("romi: {error}");
            ExitCode::FAILURE
        }
    }
}

fn run(
    path: &Path,
    output: &Output,
    limits: &Limits,
    extract: Option<(&Path, &[Select])>,
) -> io::Result<()> {
    let data = read(path, limits.max_input)
        .map_err(|error| io::Error::new(error.kind(), format!("{}: {error}", path.display())))?;
    let extractor = extract
        .map(|(dest, select)| {
            Extractor::create(dest, select, limits.max_extract).map_err(|error| {
                io::Error::new(error.kind(), format!("{}: {error}", dest.display()))
            })
        })
        .transpose()?;
    let name = path
        .file_name()
        .unwrap_or(path.as_os_str())
        .to_string_lossy();
    let options = Options {
        limits: limits.clone(),
        extractor,
        ..Options::default()
    };
    let report = romi::scan(&name, data, options);
    let mut out: Box<dyn Write> = match &output.output {
        Some(path) => Box::new(File::create(path)?),
        None => Box::new(io::stdout().lock()),
    };
    print(&mut out, &report, output.pretty)
}

fn read(path: &Path, max: u64) -> io::Result<Bytes> {
    let file = File::open(path)?;
    if !file.metadata()?.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "not a regular file",
        ));
    }
    let mut data = Vec::new();
    // One byte more than allowed tells a file that is too large from one that
    // just fits, even when it grows while it is read.
    file.take(max.saturating_add(1)).read_to_end(&mut data)?;
    if data.len() as u64 > max {
        return Err(io::Error::new(
            io::ErrorKind::FileTooLarge,
            "the image is larger than --max-input allows",
        ));
    }
    Ok(data.into())
}

fn formats() -> io::Result<()> {
    let mut formats: Vec<_> = romi::registry()
        .iter()
        .map(|parser| parser.format())
        .map(|format| {
            serde_json::json!({
                "id": format.id,
                "kind": format.kind,
                "version": format.version,
                "description": format.description,
            })
        })
        .collect();
    formats.sort_by(|a, b| a["id"].as_str().cmp(&b["id"].as_str()));
    let value = serde_json::json!({
        "schema": romi::core::report::SCHEMA,
        "version": env!("CARGO_PKG_VERSION"),
        "databases": romi::databases(),
        "formats": formats,
    });
    print(&mut io::stdout().lock(), &value, true)
}

fn print(out: &mut dyn Write, value: &impl serde::Serialize, pretty: bool) -> io::Result<()> {
    let mut out = Escaped(BufWriter::new(out));
    if pretty {
        serde_json::to_writer_pretty(&mut out, value)?;
    } else {
        serde_json::to_writer(&mut out, value)?;
    }
    out.write_all(b"\n")?;
    out.flush()
}

/// Writes JSON with those characters as escapes that JSON allows in strings but
/// that can control a terminal or reorder the text around them.
struct Escaped<W>(W);

impl<W: Write> Write for Escaped<W> {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        // The serializer passes strings in pieces that are whole characters.
        let text = std::str::from_utf8(data).map_err(io::Error::other)?;
        let mut done = 0;
        for (at, c) in text.char_indices() {
            if matches!(c, '\u{7f}'..='\u{9f}' | '\u{61c}' | '\u{200e}' | '\u{200f}'
                | '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
            {
                self.0.write_all(&data[done..at])?;
                write!(self.0, "\\u{:04x}", u32::from(c))?;
                done = at + c.len_utf8();
            }
        }
        self.0.write_all(&data[done..])?;
        Ok(data.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.0.flush()
    }
}
