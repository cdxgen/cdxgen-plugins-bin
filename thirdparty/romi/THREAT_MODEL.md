# romi threat model

A firmware image is hostile input. It is a tree of length fields and compressed payloads, and whoever built the image controls all of them. Images come from vendor download sites, from devices under investigation, and from incident response. This document says what romi defends against, how, and what it leaves to others.

## What is trusted

The romi binary, its command line, and the system it runs on are trusted. The bytes of the image are not, including every name, size, link target, checksum and embedded SBOM in it. The report repeats facts from the image, so a consumer has to treat the strings in a report as untrusted too.

## Hostile images

**Memory safety.** Every romi crate forbids `unsafe` code. Reads go through a cursor that checks bounds, and a length is compared with its parent before a slice is taken. The release build aborts on a panic, so a parser bug ends the process and cannot continue with wrong state. A panic is always treated as a bug.

**Exhaustion.** The limits below apply to any input. Reaching one adds a named diagnostic to the node where it happened and sets `stats.complete` to `false`, so a partial result never looks complete. The walk continues with the next part, except after `node-limit` and `time-limit`, which end it.

| Limit | Default | Option | Diagnostic |
| --- | --- | --- | --- |
| Input size | 4 GiB | `--max-input` | the command fails |
| Nesting depth of nodes | 64 | `--max-depth` | `depth-limit` |
| One decompressed payload | 256 MiB | `--max-section` | `section-budget` |
| All decompressed payloads, and separately all file contents | 4 GiB | `--max-total` | `input-budget` |
| Expansion factor of payloads above 16 MiB | 1000 | `--max-ratio` | `ratio-limit` |
| Nodes in the report, and about 256 MiB of text and decoded SBOMs | 1,000,000 | `--max-nodes` | `node-limit` |
| Items in one structure, such as tags or directory entries | per format | none | `item-limit` |
| Run time | 300 s | `--max-time` | `time-limit` |
| Bytes written by `extract` | 8 GiB | `--max-extract` | `extract-budget` |

Decompressors write through these budgets in small steps. Those that take the size of their window from the input are given a cap for it, because a 13-byte LZMA header can otherwise ask for 4 GiB. The time limit is checked between steps, so a run can exceed it by the length of one step.

The input is read into memory, and one payload of each nesting level is held decompressed at the same time. An operator who scans many untrusted images should also set a memory limit for the process.

**Misleading images.** A parser reports what it reads and adds a diagnostic for what it cannot read. It does not fill gaps with guesses. Parts found by searching unknown data carry a `carved` confidence. A checksum that does not match is reported, and the data is still described, because damaged and modified images are exactly the interesting ones.

## Extraction

`romi extract` writes only below a directory that it creates, or that was empty. The rules are:

- A path with a `..` component or a NUL byte is refused (`unsafe-path`). Leading slashes are dropped.
- Symbolic links are created last, after all files, so nothing can be written through one. Their targets are rewritten so that following a link cannot leave the extracted filesystem. The report keeps the original target, and `unsafe-link` marks targets that pointed outside.
- Devices, FIFOs and sockets are not created (`special-file`).
- Set-user-id, set-group-id and sticky bits are dropped, and owners are not applied.
- A file never replaces another one. The first readable one of two entries with the same path is kept (`duplicate-entry`). On systems that ignore case this also covers names that differ only in case, except that a file wins over a link, because links are created last.

These rules assume that nobody else can write to the destination during the run. Extracted files are still hostile: romi does not make an executable from an image safe to run.

## Secrets

Firmware can hold keys and passwords. The report contains names, sizes, hashes and identifying strings, but not the contents of files, of UEFI variables other than the Secure Boot databases, or of bootloader variables outside a short list of harmless ones. Kernel command lines, boot arguments and boot scripts are reported, with the values of settings whose names suggest a secret (such as `password`, `psk` or `token`) replaced by `***`. That goes by name only: a secret that is passed without such a name is reported as it is. `romi extract` does write file contents, because that is its purpose, so its output deserves the same protection as the image.

## Signatures and SBOMs

romi reports certificates, signatures, and whether a stored digest matches the data. It does not decide whether a key is trustworthy, does not check revocation, and does not call an image authentic. An SBOM found in an image is a claim by whoever built the image.

## Running romi

romi needs to read one file and, for `extract` or `--output`, to write to the named place. It opens no network connections, starts no processes, reads no configuration files and never runs code from an image. `scripts/egress-test.js` checks that it makes no connections and looks up no names. cdxgen runs romi as a child process, inside its sandbox when the sandbox is on.

## Dependencies

romi uses pure Rust crates for decompression, hashing, JSON and argument parsing, and links no system libraries. Some of these crates contain `unsafe` code of their own, which the limits above do not cover. The `codecs` fuzz target feeds hostile data to every decompressor through the same function that the parsers use.

## Fuzzing

`fuzz/` has a target for each family of formats, one for all of them together, and one for the decompressors. Every pull request that changes romi runs each target briefly, and a scheduled run takes longer. A crash fails the run and uploads the input that caused it. Each crash that is fixed gets a regression test.
