# romi

romi, the ROM inspector, lists what is inside a firmware image. It reads UEFI firmware, coreboot and Intel or AMD platform images, bootloaders, Linux kernels, disk images, and the filesystems that embedded Linux systems use. It walks through every container and compression layer and prints one JSON report with the parts it found, the software it could identify and the evidence for each identification, any SBOM embedded in the image, and everything it could not read.

romi reads one file. It opens no network connections, starts no processes and never runs anything from the image. The [threat model](THREAT_MODEL.md) explains how it treats hostile images.

## Usage

```bash
romi scan firmware.bin --output report.json
romi extract firmware.bin --dest unpacked --output report.json
romi formats
```

`scan` describes the image and writes nothing but the report. `extract` also writes UEFI modules, the contents of filesystems and embedded SBOMs to a new directory; `--select modules`, `--select filesystems` and `--select sboms` choose among them. `formats` lists what this build understands. `romi scan --help` lists the limits on size, depth, expansion and time, which can be changed for unusually large images.

The exit code is 0 when a report was written, also when parts of the image could not be read. Check `stats.complete` and `diagnostics` for that. The exit code is 1 when the image cannot be opened or the output cannot be written, and 2 for a wrong command line.

## The report

The report follows [`schemas/romi-1.schema.json`](schemas/romi-1.schema.json), and [JSON_ATTRIBUTE_REFERENCE.md](JSON_ATTRIBUTE_REFERENCE.md) describes each format and its attributes. Its main parts are:

- `nodes`: the tree of everything found, in the order of the image. A node's `id` is its place in the tree, so `0.1.18` is the nineteenth part of the second part of the input. Offsets are relative to the parent, because the parent may be decompressed data.
- `identities`: the software that romi could name, each with a confidence and the evidence for it.
- `sboms`: CoSWID, SPDX and CycloneDX documents found in the image.
- `diagnostics`: a code, a node and a message for each thing that was not read or deserves attention.
- `stats`: counts, and `complete`, which is `false` when a limit or damage kept romi from reading a part.

The same image and the same romi version always give the same bytes.

## Layout of the source

| Path | Contents |
| --- | --- |
| `crates/romi-core` | The walker, limits, decompressors, extraction and report |
| `crates/romi-uefi` | UEFI volumes and modules, platform images of Intel, AMD and coreboot, variables, signatures |
| `crates/romi-linux` | Boot images and kernels, partition tables, filesystems, raw flash, archives |
| `crates/romi-sbom` | Embedded SBOMs: uSWID, CoSWID, SPDX and CycloneDX |
| `fuzz` | Fuzz targets, one for each family of formats |
| `tools` | The generator of the list of EDK II module GUIDs |

A format implements the `Parser` trait in `crates/romi-core/src/parser.rs`: `probe` decides cheaply whether data is in this format and how large it is, and `parse` describes it through a `Cx`, which adds nodes, hands payloads to other parsers, and applies all limits. A parser returns an error for damaged data and the walker turns it into a diagnostic. New parsers need tests, among them `testing::torture`, which scans hundreds of damaged copies of an image.

The readers are written for this project from public specifications, so that every size, loop and allocation is under the same limits. `backhand`, the usual crate for SquashFS, was considered and left out because it brings a GPL-licensed LZO crate into the build. No code comes from GPL-licensed tools, which were only run to compare results.

## Development

```bash
make lint test
cargo +nightly fuzz run scan -- -max_total_time=60
python3 -I -B tools/test_edk2_guid_db.py
```

`ROMI_SEEDS=$PWD/fuzz/corpus cargo test --workspace --all-features` writes the images of the tests as a starting corpus for the fuzzers. `make all` builds the release binaries for the platforms of the host.

## Third-party data

`crates/romi-uefi/src/volume/edk2_guids.tsv` lists names, types and GUIDs of modules from [EDK II](https://github.com/tianocore/edk2), which is licensed under BSD-2-Clause-Patent. `romi notices` prints the licence, which is also in [NOTICE](NOTICE).
