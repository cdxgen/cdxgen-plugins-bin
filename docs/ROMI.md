# romi: what is inside a firmware image

Firmware is usually one opaque file. romi, the ROM inspector, opens it and reports what it holds: the volumes and modules of UEFI firmware, the stages of coreboot, microcode and vendor firmware, bootloaders, kernels, the files of embedded Linux filesystems, and any SBOM that the vendor put in the image. For the software it can identify it gives a name, a version when the image states one, and the evidence.

Use it to answer questions such as: does this BIOS update contain the network boot driver of an advisory? Which U-Boot and kernel does this router run? Does this image carry an SBOM, and does it match the contents?

cdxgen resolves a custom build through `ROMI_CMD`. romi can also be used on its own, as below.

## Install

```bash
cd thirdparty/romi
cargo build --release
target/release/romi --help
```

romi is written in Rust, needs no system libraries, and is a single binary of about 2.5 MB. [thirdparty/romi/README.md](https://github.com/cdxgen/cdxgen-plugins-bin/blob/main/thirdparty/romi/README.md) covers its development.

## Commands

```
romi scan <IMAGE>                    describe an image as JSON
romi extract <IMAGE> --dest <DIR>    also write modules, files and SBOMs to a new directory
romi formats                         list the supported formats
romi notices                         print the licences of included data
```

`--output <FILE>` writes the report to a file, and `--pretty` indents it. `scan` never writes anything else. `extract` refuses a directory that already has files in it.

## What it reads

| Family | Formats | What romi reads, and the limits |
| --- | --- | --- |
| UEFI firmware | firmware volumes (`uefi-volume`), executables (`pe`, `te`), update capsules (`uefi-capsule`) | Files and sections, including compressed ones, module names and versions, Authenticode signers and digests. Unknown section types, compression methods and volume file systems are reported and not read. |
| coreboot and vendor flash | `cbfs`, `fmap`, `intel-flash`, `intel-csme`, `intel-fsp`, `amd-psp`, `option-rom`, `intel-microcode`, `amd-microcode` | Files, regions, directories, versions and checksums. Huffman-compressed CSME modules are listed only. An ME region without a known partition table is not read. CBFS hashes made with SHA-1 are not checked. |
| Trust | UEFI and AMI variable stores (`uefi-variables`), certificates (`x509`) | Variable names, sizes and hashes, and the content of signature databases. Certificates and signers are described. No signature is verified. |
| Boot and kernels | `linux-kernel`, `u-boot`, `u-boot-env`, `fit`, `uimage`, `device-tree`, `fip`, `op-tee`, `trx`, `android-boot`, `android-sparse`, `openwrt-metadata`, `barebox`, `grub`, `opensbi`, `skiboot` | Versions, headers, hashes and the parts inside. barebox, GRUB, OpenSBI and skiboot are only recognized by their version strings. FIT signatures and the OpenWrt image checksum are not checked. Unknown boot header versions and compression methods are not read. |
| Compressed data | `gzip`, `xz`, `lzma`, `zstd`, `bzip2`, `lz4`, `lzop` | The content and any data after it. Inside a filesystem only files that look like boot material are opened. |
| Flash filesystems | `jffs2`, `ubi`, `ubifs`, `yaffs2` | Files of JFFS2 and UBIFS, and UBI volumes. YAFFS2 is only recognized. Encrypted UBIFS files are not read, and JFFS2 Rubin compression is not supported. |
| Disks and disk filesystems | partition tables (`gpt`, `mbr`), `ext`, `fat` | Partitions, gaps and files of ext2 to ext4 and FAT12 to FAT32. exFAT is only recognized. The ext journal is not replayed, encrypted files are not read, and some ext features stop the listing. |
| Archives and read-only filesystems | `squashfs`, `cpio`, `tar`, `erofs`, `cramfs`, `romfs` | Files with their metadata. Vendor and big-endian 4.0 SquashFS, SquashFS before version 3 and some EROFS features are recognized and not listed. |
| SBOMs | `uswid`, `coswid`, `cyclonedx`, `spdx` | The document and its main facts. CycloneDX and SPDX are read as JSON only. Signed tags are not verified. |

`romi formats` prints the exact list for a build, and the [attribute reference](https://github.com/cdxgen/cdxgen-plugins-bin/blob/main/thirdparty/romi/JSON_ATTRIBUTE_REFERENCE.md) says what is reported for each. Data that romi does not know is searched for the start of known formats. A part found that way has a `carved` field with the confidence of the match, and the bytes between parts are reported as `padding` or `unknown`. Small alignment gaps inside CBFS, CPIO and tar are the exception: data hidden there is not reported.

## The report

```json
{
  "schema": "romi/1",
  "romi": { "version": "4.8.0", "databases": { "edk2Guids": "..." } },
  "input": { "name": "QEMU_EFI.fd", "size": 2097152, "sha256": "..." },
  "nodes": [],
  "identities": [],
  "sboms": [],
  "diagnostics": [],
  "stats": { "complete": true, "nodes": 566 }
}
```

`nodes` is the tree of the image. The `id` of a node is its path in the tree and `parent` names the node around it. A node that holds compressed data has `compression`, `decodedSize` and `decodedSha256`, and the offsets of its children count from the start of the decompressed data.

`identities` names software. A UEFI module looks like this:

```json
{
  "node": "0.1.18.0.1.0.64",
  "subject": "module",
  "name": "UefiPxeBcDxe",
  "version": "edk2-2024.02",
  "group": "NetworkPkg",
  "confidence": 0.9,
  "evidence": [
    {
      "source": "guid-database",
      "technique": "hash-comparison",
      "confidence": 0.5,
      "value": "B95E9FDA-26DE-48D2-8807-1F9107AC5E3A is UefiPxeBcDxe ..."
    }
  ]
}
```

The confidence is that of the best evidence. A build path in the debug data of a module says more than its GUID, because vendors reuse GUIDs for modules that they changed. The evidence techniques have the names that CycloneDX uses. When two sources disagree about a name, the diagnostic `identity-conflict` says so.

`sboms` holds SBOMs from the image, decoded for CoSWID and as they are for SPDX and CycloneDX. They are claims of whoever built the image.

## When something could not be read

`stats.complete` is `false` when a limit kept romi from reading a part of the image. Damage and unsupported formats do not change it, so look at `diagnostics` as well: each problem is there with a code, the node and a message, and each code belongs to a category:

| Category | Meaning |
| --- | --- |
| `limit-reached` | A limit on size, depth, expansion, count or time stopped part of the scan |
| `parse-failed` | The data is damaged or does not follow its format |
| `unsupported` | romi knows the format but cannot read this variant, or the data is encrypted |
| `skipped-for-safety` | `extract` refused to write something, such as a path that leaves the directory |
| `finding` | The image contradicts itself, for example a signature whose digest does not match |

The limits suit images of up to 4 GiB and can be changed with options such as `--max-section` and `--max-time`. The [threat model](https://github.com/cdxgen/cdxgen-plugins-bin/blob/main/thirdparty/romi/THREAT_MODEL.md) lists them.

## What romi will not do

romi does not check signatures cryptographically. It reports certificates, signers and whether a stored digest matches the data, and leaves the question of trust to the reader.

It does not look for vulnerabilities. A module being in a release of EDK II says nothing about which fixes the vendor applied. The report gives the names and versions that a vulnerability lookup needs.

It does not decrypt anything. Encrypted capsules, volumes and files are reported as `encrypted`.

It does not list the packages of a filesystem. `romi extract --select filesystems` unpacks the filesystem, and cdxgen or trivy-cdxgen can then read its package database.

It leaves out secrets. The contents of files, most UEFI variables, and most bootloader variables are never in the report, only names, sizes and hashes. `extract` does write the contents of files.

[Lesson 12](LESSON12.md) follows one driver from an advisory into a real image.
