# Lesson 12: Find a vulnerable driver in a firmware image

## Learning objective

Scan a real UEFI firmware image with romi, find the network boot driver that the PixieFail advisories describe, judge the evidence for its name and version, and unpack the module for a closer look.

## Pre-requisites

- romi built:

```bash
cd thirdparty/romi
cargo build --release
export PATH="$PWD/target/release:$PATH"
```

- `jq`, and Docker to download the image. The firmware is the one that Ubuntu ships for virtual Arm machines. Nothing in it is executed.

```bash
mkdir -p /tmp/firmware
docker run --rm -v /tmp/firmware:/out ubuntu:24.04 sh -c '
  apt-get update -qq && cd /tmp && apt-get download qemu-efi-aarch64 &&
  dpkg-deb -x qemu-efi-aarch64_*.deb x && cp x/usr/share/qemu-efi-aarch64/QEMU_EFI.fd /out/'
```

The numbers below come from package version 2024.02-2ubuntu0.10. A later update of the package gives slightly different ones.

## Why this image

In January 2024, Quarkslab published PixieFail, nine vulnerabilities in the network stack that EDK II uses to boot over the network (CVE-2023-45229 to CVE-2023-45237). EDK II is the base of most commercial UEFI firmware, so the question for any device is the same: does its firmware contain that network stack, and from which release? A file name such as `BIOS_1.23.bin` does not say. The modules inside do.

## Scan it

```bash
romi scan /tmp/firmware/QEMU_EFI.fd --output /tmp/firmware/report.json
jq '.stats' /tmp/firmware/report.json
```

```json
{
  "complete": true,
  "nodes": 566,
  "decodedBytes": 9047440,
  "entryBytes": 0,
  "formats": {
    "composite": 1,
    "ffs-file": 118,
    "ffs-section": 306,
    "padding": 2,
    "pe": 99,
    "te": 10,
    "uefi-volume": 2,
    "unknown": 28
  },
  "diagnostics": {}
}
```

Read `complete` and `diagnostics` first. No limit was reached and nothing was damaged, so no part of the image is hidden. The 28 `unknown` nodes are data that romi has no parser for, such as fonts and pictures. The 2 MB file holds 9 MB of modules, because one volume contains a second, compressed one.

## Find the driver

`UefiPxeBcDxe` is the EDK II driver for network boot.

```bash
jq '.identities[] | select(.name == "UefiPxeBcDxe")' /tmp/firmware/report.json
```

The answer names the module, its version `edk2-2024.02`, its package `NetworkPkg`, a confidence of 0.9, and four pieces of evidence:

| Source | Confidence | What it says |
| --- | --- | --- |
| `debug-path` | 0.9 | The build path in the debug data of the program, `/build/edk2-Y5IMbl/edk2-2024.02/.../NetworkPkg/UefiPxeBcDxe/...` |
| `ui-section` | 0.6 | The name that the firmware file gives itself |
| `guid-database` | 0.5 | The GUID of the file is that of `UefiPxeBcDxe` in every EDK II release since 2019 |
| `pe-header` | 0.1 | The program is a UEFI boot service driver for 64-bit Arm |

All of them agree, and the version comes from the strongest one. Vendor firmware often has no debug paths. Then the GUID and the name still identify the module, and the version stays empty. romi does not guess it.

List the rest of the network stack the same way:

```bash
jq -r '.identities[] | select(.group == "NetworkPkg") | [.name, .version, .confidence] | @tsv' \
  /tmp/firmware/report.json
```

## What the version does and does not tell

EDK II fixed seven of the nine vulnerabilities in February 2024, in time for the 2024.02 release, and the other two, CVE-2023-45236 and CVE-2023-45237, in May 2024. Ubuntu, like other distributions and vendors, applies fixes to an older release without changing the number in the build path. So `edk2-2024.02` means that two fixes have to be looked up in the changelog of the package, not that the module is vulnerable. The report proves that the driver is present and names where it comes from. Whether it is fixed is a question for the vendor's advisory, or for an analysis of the module itself.

## See where it is

The `node` of the identity is a path in the tree. This prints each step from the image to the driver:

```bash
jq -r '(.identities[] | select(.name == "UefiPxeBcDxe").node) as $path
  | .nodes[] | select(.id as $id | $path == $id or ($path | startswith($id + ".")))
  | [.id, .format, .size, .compression // "-", .name // "-"] | @tsv' /tmp/firmware/report.json
```

The output runs from the image through a volume, a file and a section with compressed data to the inner volume that holds the driver. An offset in a report is relative to the parent node, because the inner parts have no place of their own in the original file.

## Unpack the module

```bash
romi extract /tmp/firmware/QEMU_EFI.fd --dest /tmp/firmware/unpacked --select modules \
  --output /tmp/firmware/extract.json
ls /tmp/firmware/unpacked/modules | grep UefiPxeBcDxe
```

The file is the PE program without its wrapping, ready for a disassembler. Its name starts with the node `id`, and `extractedTo` in the report connects the two. Treat extracted files as hostile: romi has unpacked them, not checked them.

## Cleaning up

```bash
rm -r /tmp/firmware
```
