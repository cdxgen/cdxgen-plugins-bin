# romi JSON attribute reference

This file describes the `romi/1` report that `romi scan` writes. The JSON schema in `schemas/romi-1.schema.json` defines the fields outside `attributes`. The attributes of a node depend on its format and are listed here. An attribute is left out when the data does not state it.

A node can carry attributes of two tables, on purpose. A container sets attributes on a child (for example `partition`, `flash-region`, `fmap-area`, `cbfs-file`, a FIT image, a FIP entry, or a certificate in a signature list). If the content of the child is then recognized as another format, `format` changes to that format and the attributes of the container stay.

Attribute names follow a few rules. `version` is the version of software or firmware, and `formatVersion` the version of a file format. `byteOrder` is `little` or `big`. Flags and other bit fields are hexadecimal strings that start with `0x`. A few names have a different meaning in different formats, and the format id tells which: `type`, `attributes`, `imageType`, `imageId`, `imageSize`, `variant`, `revision`, `compressionType` and `flags`.

## 1. Report fields

| Field | JSON type | Meaning |
| --- | --- | --- |
| `schema` | string | Always `romi/1`. |
| `romi` | object | `version` of romi and `databases`, the versions of embedded data such as the EDK II module list. |
| `input` | object | `name` (file name without directory), `size` in bytes and `sha256` of the input. |
| `nodes` | array | The parts of the image, as a tree given by `id` and `parent`. |
| `identities` | array | Software that nodes are or contain. |
| `sboms` | array | SBOM documents and tags found in the image. |
| `diagnostics` | array | What could not be read, or deserves attention. |
| `stats` | object | Totals for the scan. |

### Nodes

| Field | JSON type | Meaning |
| --- | --- | --- |
| `id` | string | Position in the tree. `0` is the input and `0.2` its third child. Always present. |
| `parent` | string | The `id` of the node around this one. |
| `kind` | string | `image`, `region`, `volume`, `file`, `section`, `filesystem`, `entry`, `variable` or `blob`. Always present. |
| `format` | string | A format id or name from this file. Always present. |
| `name` | string | The name that the container or the data gives the node. |
| `offset` | integer | Offset in the data of the parent. It counts in the decompressed data when the parent has a `compression`. |
| `size` | integer | Size in bytes. Always present. |
| `sha256` | string | SHA-256 of the bytes of the node. |
| `compression` | string | `gzip`, `zlib`, `deflate`, `lzma`, `lzma-x86`, `xz`, `lz4`, `zstd`, `bzip2`, `brotli`, `lzo`, `efi`, `tiano` or `rtime`. |
| `decodedSize` | integer | Size of the decompressed data. Present with `compression`. |
| `decodedSha256` | string | SHA-256 of the decompressed data. Present with `compression`. |
| `carved` | string | `low`, `medium` or `high`. Present when romi found the node by searching, not because the parent declares it. |
| `extractedTo` | string | Path below the extraction directory. |
| `attributes` | object | Facts that depend on the format. Left out when empty. |

### Identities

An identity has `node`, `subject` (`module`, `program`, `library` or `firmware`), `name`, `confidence` (0 to 1) and `evidence`, and can have `version`, `group`, `purl` and `cpe`. Each item of `evidence` has `source`, `technique`, `confidence` and `value`, and can have `offset`, which counts in the data of the node.

### SBOMs, diagnostics and stats

An item of `sboms` has `node`, `format` (`coswid`, `cyclonedx` or `spdx`), `size` and `sha256`, and can have `specVersion` and `document`. An item of `diagnostics` has `code`, `category`, `node`, `count` (how often the code occurred on the node) and `message` (of the first occurrence). `stats` has `complete` (false when a limit left a part unread), `nodes`, `decodedBytes`, `entryBytes`, `formats` (nodes for each format) and `diagnostics` (occurrences for each code).

## 2. Diagnostic codes

### `limit-reached`

| Code | When it occurs |
| --- | --- |
| `depth-limit` | Nodes are nested more deeply than allowed. |
| `section-budget` | One payload decompresses to more than allowed. |
| `input-budget` | All payloads together add up to more than allowed. |
| `ratio-limit` | A payload expands by a larger factor than allowed. |
| `node-limit` | The report holds as many nodes as allowed, and the walk ends. |
| `item-limit` | A structure lists more items than romi reads, and the rest of it is left out. |
| `time-limit` | The scan took as long as allowed, and the walk ends. |
| `extract-budget` | Extraction wrote as many bytes as allowed. |

### `parse-failed`

| Code | When it occurs |
| --- | --- |
| `truncated` | A length or offset points past the end of its parent. |
| `malformed` | A structure contradicts its format. |
| `checksum-mismatch` | A stored checksum or hash does not match the data. |
| `decompression-failed` | Compressed data cannot be decompressed. |
| `sbom-malformed` | An embedded SBOM cannot be decoded. |
| `signature-malformed` | A certificate or signature cannot be decoded. |
| `cycle` | A structure refers back to itself. |

### `unsupported`

| Code | When it occurs |
| --- | --- |
| `compression-unsupported` | The compression method is not supported. |
| `section-unsupported` | A section type or its GUID, or a kind of archive entry, is not supported. |
| `filesystem-unsupported` | A filesystem is recognized but its files are not listed. |
| `format-unsupported` | A format or version of it is recognized but not parsed. |
| `encrypted` | The data is encrypted. |

### `skipped-for-safety`

| Code | When it occurs |
| --- | --- |
| `unsafe-path` | Extraction refused a path that leaves the destination. |
| `unsafe-link` | Extraction changed a link that pointed outside the filesystem. |
| `special-file` | Extraction does not create devices, FIFOs or sockets. |
| `duplicate-entry` | Extraction kept the first of two entries with the same path. |
| `extract-failed` | Extraction could not write a file on this system. |

### `finding`

| Code | When it occurs |
| --- | --- |
| `identity-conflict` | Two sources give different names for the same module. |
| `digest-mismatch` | The digest in a signature does not match the signed data. |

## 3. Attributes of filesystem entries

A path in a filesystem or archive is a node of kind `entry`. Its format is `entry` until the content of the file is recognized, then it is the recognized format, and the attributes below stay. `size` is the size of the content, or 0 for anything that is not a file.

| Name | JSON type | Meaning |
| --- | --- | --- |
| `type` | string | `file`, `directory`, `symlink`, `char-device`, `block-device`, `fifo` or `socket`. |
| `path` | string | Path in the filesystem. The root is `/`. A file that no directory lists has a path below `.orphan-N` or `.orphan-inode-N`. |
| `mode` | string | Permission bits as four octal digits. Absent when the filesystem stores none. |
| `uid` | integer | Owner. |
| `gid` | integer | Group. |
| `target` | string | Target of a symbolic link. |
| `pathHex` | string | The bytes of a path that is not UTF-8. |
| `declaredSize` | integer | The size the filesystem states, when the content could not be read or has another size. |

Each filesystem adds some of the following attributes to its entries.

| Name | JSON type | Formats | Meaning |
| --- | --- | --- | --- |
| `inode` | integer | `ext`, `ubifs`, `jffs2`, `squashfs`, `cpio`, `erofs` | Inode number. |
| `links` | integer | `ext`, `ubifs`, `jffs2`, `squashfs`, `cpio`, `erofs` | Number of hard links, when above 1 and the entry is not a directory. |
| `deviceMajor` | integer | all except `fat` | Major number of a device. |
| `deviceMinor` | integer | all except `fat` | Minor number of a device. |
| `securityCapability` | string | `ext`, `ubifs`, `jffs2`, `squashfs`, `tar`, `erofs` | The Linux file capability as hexadecimal. |
| `encrypted` | boolean | `ext` | The file or its name is encrypted. |
| `fatAttributes` | array | `fat` | Any of `readOnly`, `hidden`, `system`, `archive`. |
| `orphan` | boolean | `ubifs`, `jffs2` | True for a file that no directory lists. |
| `xattrs` | object | `ubifs`, `jffs2` | Extended attributes by name. A value is a string, or an object with `hex`. |
| `contentFrom` | string | `cpio` | Name of the hard link that holds the content. |
| `hardLinkTo` | string | `tar` | Path that a hard link points to. |
| `executable` | boolean | `romfs` | True when the file can be executed. romfs has no `mode`, `uid` or `gid`. |

## 4. Formats

"Children" below means nodes that the format opens.

### UEFI volumes and capsules

#### `uefi-volume`

A UEFI firmware volume.

| Name | JSON type | Meaning |
| --- | --- | --- |
| `fileSystem` | string | File system GUID of the volume header. |
| `fileSystemName` | string | `ffs1`, `ffs2`, `ffs3` or `nv-data`, when the GUID is one of these. |
| `revision` | integer | Revision of the volume header. |
| `attributes` | string | Volume attributes as hexadecimal. |
| `volumeLength` | integer | Length the header states. |
| `blockMap` | array | Objects with `count` and `size`. |
| `volumeName` | string | Volume name GUID, when the volume has one. |

Children: `ffs-file` nodes, or a region with the variable store or the content of an unknown file system.

#### `ffs-file`

A file in a firmware volume. Only complete files are opened.

| Name | JSON type | Meaning |
| --- | --- | --- |
| `guid` | string | File GUID. |
| `type` | string | `raw`, `freeform`, `security-core`, `pei-core`, `dxe-core`, `peim`, `driver`, `combined-peim-driver`, `application`, `smm`, `firmware-volume-image`, `combined-smm-dxe`, `smm-core`, `standalone-mm`, `standalone-mm-core`, `oem`, `debug`, `pad`, `ffs-reserved` or `unknown`. |
| `typeCode` | string | File type byte as hexadecimal. |
| `attributes` | string | File attributes byte as hexadecimal. |
| `state` | string | `header-invalid`, `deleted`, `marked-for-update`, `data-valid`, `header-valid`, `header-construction` or `none`. |

#### `ffs-section`

A section of a firmware file.

| Name | JSON type | Meaning |
| --- | --- | --- |
| `type` | string | `compression`, `guid-defined`, `disposable`, `pe32`, `pic`, `te`, `dxe-depex`, `version`, `user-interface`, `compatibility16`, `firmware-volume-image`, `freeform-subtype-guid`, `raw`, `pei-depex`, `mm-depex` or `unknown`. |
| `typeCode` | string | Section type byte as hexadecimal. |
| `userInterfaceName` | string | Module name from a user interface section. |
| `buildNumber` | integer | Build number of a version section. |
| `version` | string | Module version from a version section. |
| `expression` | array | Operations of a dependency expression, as strings. |
| `subType` | string | GUID of a freeform subtype section. |
| `uncompressedLength` | integer | Stated size of a compression section after decompression. |
| `compressionType` | integer | Compression method byte of a compression section. |
| `guid` | string | GUID of a GUID-defined section. |
| `attributes` | string | Attributes of a GUID-defined section as hexadecimal. |

EFI, Tiano, LZMA, LZMA with x86 filter and Brotli are read. Other section types give `section-unsupported`, and other compression gives `compression-unsupported`.

#### `pe` and `te`

`pe` is a PE/COFF executable and `te` is a UEFI Terse Executable. A `.sbom` section of an image is opened as CoSWID.

| Name | JSON type | Meaning |
| --- | --- | --- |
| `imageType` | string | `pe32`, `pe32+` or `te`. |
| `machine` | string | `ia32`, `x86-64`, `arm`, `thumb`, `armnt`, `aarch64`, `ia64`, `ebc`, `riscv32`, `riscv64`, `riscv128`, `loongarch32`, `loongarch64` or `unknown`. |
| `machineCode` | string | Machine field as hexadecimal. |
| `subsystem` | string | `native`, `windows-gui`, `windows-console`, `efi-application`, `efi-boot-service-driver`, `efi-runtime-driver`, `efi-rom` or `unknown`. |
| `subsystemCode` | integer | Subsystem field. |
| `timestamp` | integer | COFF timestamp in Unix seconds, when not zero. |
| `sections` | array | Section names. |
| `debugPath` | string | Path of the debug file in the debug data. |
| `signatures` | array | Authenticode signatures (only `pe`). See below. |
| `authenticodeSha256` | string | Authenticode SHA-256 of a signed image. |
| `digestMatches` | boolean | Whether the signed digest matches the image, when romi could compare it. |

An item of `signatures` has `revision` and `certificateType` (strings), and can have `nested` (boolean), `structureValid` (boolean), `contentType` (string), `contentSize` (integer), `digestAlgorithms` (array), `signers` (array), `certificates` (array), `certificateCount` and `signerCount` (integers, when a list is cut), `digestAlgorithm`, `digest`, `computedDigest` (strings), `digestMatches` and `messageDigestMatches` (booleans). A signer has `issuer` and `serialNumber`, or `subjectKeyIdentifier`, then `digestAlgorithm`, `signatureAlgorithm`, and can have `messageDigest`, `signingTime` and `timestamped`. A certificate has the attributes of `x509`, or `sha256Fingerprint` and `error` when it cannot be read. romi compares digests and never verifies a signature.

#### `uefi-capsule`

A UEFI update capsule, including vendor wrappers.

| Name | JSON type | Meaning |
| --- | --- | --- |
| `capsuleGuid` | string | Capsule GUID. |
| `headerSize` | integer | Size of the capsule header. |
| `flags` | string | Capsule flags as hexadecimal. |
| `flagNames` | array | Any of `persistAcrossReset`, `populateSystemTable`, `initiateReset`. |
| `imageSize` | integer | Size the header states. |
| `wrapper` | string | `fmp`, `efi`, `intel`, `lenovo`, `toshiba`, `ami-aptio` or `platform`. |
| `signed` | boolean | AMI Aptio capsules: whether the capsule is of the signed kind. |
| `romImageOffset` | integer | AMI Aptio capsules: offset of the ROM image. |
| `romLayoutOffset` | integer | AMI Aptio capsules: offset of the ROM layout. |
| `fmpVersion` | integer | Version of the FMP capsule header. |
| `embeddedDriverCount` | integer | Number of drivers in an FMP capsule. |
| `payloadItemCount` | integer | Number of payloads in an FMP capsule. |

Children: `capsule-body`, `fmp-driver` and `fmp-payload`.

#### `capsule-body` and `fmp-driver`

`capsule-body` is the content of a capsule that is not an FMP capsule, and `fmp-driver` is a driver that an FMP capsule carries. They have no attributes of their own.

#### `fmp-payload`

One payload of an FMP capsule.

| Name | JSON type | Meaning |
| --- | --- | --- |
| `headerVersion` | integer | Version of the payload header. |
| `imageTypeId` | string | GUID of the image type. |
| `imageIndex` | integer | Image index. |
| `imageSize` | integer | Size of the update image. |
| `vendorCodeSize` | integer | Size of the vendor code. |
| `hardwareInstance` | string | Hardware instance as hexadecimal (header version 2 and later). |
| `imageCapsuleSupport` | string | Support flags as hexadecimal (header version 3). |
| `monotonicCount` | integer | Monotonic count of the authentication header. |
| `certificateRevision` | string | Revision of the authentication certificate, as hexadecimal. |
| `certificateType` | string | Type of the authentication certificate, as hexadecimal. |
| `certificateTypeGuid` | string | GUID of the certificate type. |
| `signature` | object | The PKCS#7 data: `contentType`, `contentSize`, `digestAlgorithms`, `signers`, `certificates` and, when a list is cut, `certificateCount` and `signerCount`. Not verified. |
| `dependency` | array | Operations of the dependency expression, as strings. |
| `firmwareVersion` | string | Version from the payload header, as hexadecimal. |
| `lowestSupportedVersion` | string | Lowest version that may replace it, as hexadecimal. |

### coreboot and vendor flash

#### `cbfs` and `cbfs-file`

`cbfs` is a coreboot file system. `cbfs-file` is one of its files.

| Name | JSON type | Format | Meaning |
| --- | --- | --- | --- |
| `fileCount` | integer | `cbfs` | Number of files. |
| `mainboardVendor` | string | `cbfs` | Mainboard vendor from the build configuration. |
| `mainboardPartNumber` | string | `cbfs` | Mainboard part number. |
| `gitRevision` | string | `cbfs` | Git revision of the build. |
| `corebootVersion` | string | `cbfs` | coreboot version. |
| `headerOffset` | integer | `cbfs-file` | Offset of the file header in the file system. |
| `typeCode` | string | `cbfs-file` | File type as hexadecimal. |
| `type` | string | `cbfs-file` | `deleted`, `empty`, `bootblock`, `cbfs-header`, `ecbfs-mcache`, `legacy-stage`, `stage`, `payload`, `fit-payload`, `option-rom`, `boot-splash`, `raw`, `vsa`, `mbi`, `microcode`, `intel-fit`, `fsp`, `mrc`, `mma`, `efi`, `struct`, `amdfw`, `cmos-default`, `spd`, `mrc-cache` or `cmos-layout`. Absent for other types. |
| `length` | integer | `cbfs-file` | Length of the file data. |
| `compressionType` | string | `cbfs-file` | `lzma`, `lz4`, `zstd` or `type N`. |
| `decompressedSize` | integer | `cbfs-file` | Stated size after decompression. |
| `position` | integer | `cbfs-file` | Position attribute. |
| `alignment` | integer | `cbfs-file` | Alignment attribute, or the alignment in a master header. |
| `loadAddress` | string | `cbfs-file` | Load address of a stage, as hexadecimal. |
| `entryOffset` | string | `cbfs-file` | Entry offset of a stage, as hexadecimal. |
| `entryAddress` | string | `cbfs-file` | Entry address of a payload or an old stage, as hexadecimal. |
| `memorySize` | integer | `cbfs-file` | Memory size of a stage. |
| `unknownAttributes` | array | `cbfs-file` | Tags of attributes that romi does not know, as strings. |
| `hashAlgorithm` | string | `cbfs-file` | `sha1`, `sha256`, `sha512`, `sha224`, `sha384` or `type N`. |
| `hash` | string | `cbfs-file` | Stored hash. |
| `hashMatches` | boolean | `cbfs-file` | Whether the hash matches. Not set for `sha1` or unknown types, which are not checked. |
| `headerPointer` | integer | `cbfs-file` | The relative pointer to the master header. |
| `masterHeaderVersion` | string | `cbfs-file` | Version of a master header, as hexadecimal. |
| `flashSize` | integer | `cbfs-file` | Flash size in a master header. |
| `bootblockSize` | integer | `cbfs-file` | Boot block size in a master header. |
| `filesOffset` | integer | `cbfs-file` | Offset of the files in a master header. |
| `architecture` | string | `cbfs-file` | `x86`, `arm`, `aarch64`, `mips`, `riscv` or `ppc64`. |
| `segmentCount` | integer | `cbfs-file` | Number of segments of a payload. |

Children of a file: `stage-data`, `payload-segment` or the content of the file.

#### `stage-data` and `payload-segment`

`stage-data` is the data of a stage in the old format and has no attributes. `payload-segment` is a segment of a coreboot payload, named `code`, `data`, `bss` or `parameters`.

| Name | JSON type | Meaning |
| --- | --- | --- |
| `loadAddress` | string | Load address as hexadecimal. |
| `memorySize` | integer | Size in memory. |
| `compressionType` | string | `lzma`, `lz4`, `zstd` or `type N`. |

#### `fmap` and `fmap-area`

`fmap` is a flash image with a flash map. `fmap-area` is one of its areas.

| Name | JSON type | Format | Meaning |
| --- | --- | --- | --- |
| `fmapOffset` | integer | `fmap` | Offset of the flash map. |
| `fmapVersion` | string | `fmap` | Version of the map format. |
| `fmapName` | string | `fmap` | Name of the map. |
| `base` | string | `fmap` | Base address as hexadecimal. |
| `areaCount` | integer | `fmap` | Number of areas. |
| `intelDescriptor` | boolean | `fmap` | Whether an Intel flash descriptor is in the image. |
| `flashOffset` | string | `fmap-area` | Offset in the flash, as hexadecimal. |
| `flags` | string | `fmap-area` | Area flags as hexadecimal. |
| `flagNames` | array | `fmap-area` | Any of `static`, `compressed`, `readOnly`, `preserve`. |
| `fill` | string | `fmap-area` | The byte, when the area is erased. |

#### `intel-flash` and `flash-region`

`intel-flash` is a flash image with an Intel flash descriptor. `flash-region` is one of its regions.

| Name | JSON type | Format | Meaning |
| --- | --- | --- | --- |
| `signatureOffset` | integer | `intel-flash` | Offset of the descriptor signature. |
| `descriptorGeneration` | string | `intel-flash` | `legacy` or `current`. |
| `componentCount` | integer | `intel-flash` | Number of flash chips. |
| `componentDensity` | array | `intel-flash` | Sizes of the chips, as integers. |
| `regions` | array | `intel-flash` | Objects with `name`, `offset` and `size`. |
| `masterAccess` | array | `intel-flash` | Objects with `name`, `read` and `write` (access masks as strings). |
| `region` | string | `flash-region` | `descriptor`, `bios`, `me`, `gbe`, `pdr`, `devExp1`, `bios2`, `microcode`, `ec`, `devExp2`, `ie`, `tgbe1`, `tgbe2`, `reserved1`, `reserved2` or `ptt`. |
| `descriptorSize` | integer | `flash-region` | Size of the descriptor, on the descriptor region. |
| `fill` | string | `flash-region` | The byte, when the region is erased. |

#### `intel-csme`, `csme-partition-table` and `csme-partition`

`intel-csme` is Intel management engine firmware, found by its partition table (`$FPT`) or a code partition directory (`$CPD`). `csme-partition-table` is the table and has no attributes. `csme-partition` is a partition. Huffman-compressed modules are listed and not decompressed.

| Name | JSON type | Format | Meaning |
| --- | --- | --- | --- |
| `tableOffset` | integer | `intel-csme` | Offset of the partition table. |
| `tableVersion` | string | `intel-csme` | Table version as hexadecimal. |
| `entryCount` | integer | `intel-csme` | Number of table entries. |
| `toolVersion` | string | `intel-csme` | Version of the tool that built the image. |
| `checksumValid` | boolean | `intel-csme` | Whether the table checksum holds. |
| `emptyPartitions` | array | `intel-csme` | Names of partitions without data. |
| `overlappingPartitions` | array | `intel-csme` | Partitions that overlap others, as `name@0x..+0x..`. |
| `owner` | string | `csme-partition` | Owner from the table. |
| `csmePartitionType` | integer | `csme-partition` | Type number from the table flags. |
| `empty` | boolean | `csme-partition` | True when the partition is erased. |
| `directoryVersion` | integer | `intel-csme`, `csme-partition` | Version of the code partition directory. |
| `directoryName` | string | `intel-csme`, `csme-partition` | Name in the directory. |
| `modules` | array | `intel-csme`, `csme-partition` | Objects with `name`, `offset`, `length` and `huffman`. |
| `version` | string | `intel-csme`, `csme-partition` | Firmware version in the manifest. |
| `manifestVersion` | string | `intel-csme`, `csme-partition` | Version of the manifest header, as hexadecimal. |
| `vendor` | string | `intel-csme`, `csme-partition` | Vendor id as hexadecimal. |
| `date` | string | `intel-csme`, `csme-partition` | Date in the manifest, as `YYYY-MM-DD`. |
| `securityVersion` | integer | `intel-csme`, `csme-partition` | Security version number. |

#### `intel-fsp`

An Intel Firmware Support Package component.

| Name | JSON type | Meaning |
| --- | --- | --- |
| `headerLength` | integer | Length of the information header. |
| `headerRevision` | integer | Revision of the header. |
| `specificationVersion` | string | FSP specification version. |
| `imageId` | string | Image id. |
| `imageRevision` | string | Image revision. |
| `imageSize` | integer | Size of the component. |
| `imageBase` | string | Base address as hexadecimal. |
| `imageAttributes` | string | Image attributes as hexadecimal. |
| `componentAttributes` | string | Component attributes as hexadecimal. |
| `component` | string | `FSP-T`, `FSP-M`, `FSP-S`, `FSP-I` or `FSP-O`. |
| `releaseBuild` | boolean | Release build, not debug. |
| `officialRelease` | boolean | Official release. |
| `configurationOffset` | integer | Offset of the configuration data. |
| `configurationSize` | integer | Size of the configuration data. |
| `producerId` | string | Producer of the extended header. |
| `producerRevision` | integer | Revision of the producer data. |

#### `intel-microcode`

Intel CPU microcode, one update or a file of several. In a file of several, each update is a child.

| Name | JSON type | Meaning |
| --- | --- | --- |
| `updateCount` | integer | Number of updates in a file of several. |
| `processorSignature` | string | CPUID signature as hexadecimal. |
| `familyModelStepping` | string | Family, model and stepping. |
| `revision` | string | Update revision as hexadecimal. |
| `date` | string | Date of the update, as `YYYY-MM-DD`. |
| `platformFlags` | string | Platform flags as hexadecimal. |
| `dataSize` | integer | Size of the data. |
| `totalSize` | integer | Size of the update. |
| `checksum` | string | Stored checksum as hexadecimal. |
| `checksumValid` | boolean | Whether the checksum holds. |
| `extendedSignatures` | array | Objects with `processorSignature`, `familyModelStepping` and `platformFlags`. |

#### `amd-microcode`, `amd-microcode-equivalence` and `amd-microcode-patch`

`amd-microcode` is a microcode container or a bare patch. `amd-microcode-equivalence` is the equivalence table of a container and has no attributes. `amd-microcode-patch` is a patch.

| Name | JSON type | Meaning |
| --- | --- | --- |
| `equivalenceCount` | integer | Entries of the equivalence table (container). |
| `patchCount` | integer | Number of patches (container). |
| `patchLevel` | string | Patch level as hexadecimal. |
| `date` | string | Date as `YYYY-MM-DD`, when it is a valid date. |
| `rawDate` | string | Date field as hexadecimal, when it is not a valid date. |
| `loaderId` | string | Loader id. |
| `processorRevisionId` | string | Processor revision id. |
| `cpuid` | string | CPUID of the processor revision. |
| `equivalentCpuIds` | array | CPUIDs that the equivalence table maps to the patch, as strings. |

#### `amd-psp`, `amd-firmware-structure`, `amd-psp-directory` and `amd-psp-entry`

`amd-psp` is AMD platform firmware. `amd-firmware-structure` is the embedded firmware structure and has no attributes. `amd-psp-directory` is a directory and `amd-psp-entry` an entry of it.

| Name | JSON type | Format | Meaning |
| --- | --- | --- | --- |
| `embeddedFirmwareOffset` | string | `amd-psp` | Offset of the embedded firmware structure, as hexadecimal. |
| `flashOffset` | string | `amd-psp` | Offset of the image in the flash, as hexadecimal. |
| `imcFirmware` | string | `amd-psp` | Pointer in the structure, as hexadecimal. |
| `gecFirmware` | string | `amd-psp` | Pointer, as above. |
| `xhciFirmware` | string | `amd-psp` | Pointer, as above. |
| `promontoryFirmware` | string | `amd-psp` | Pointer, as above. |
| `pspDirectory` | string | `amd-psp` | Pointer to a PSP directory. |
| `newPspDirectory` | string | `amd-psp` | Pointer to a newer PSP directory. |
| `backupPspDirectory` | string | `amd-psp` | Pointer to a backup PSP directory. |
| `bios0Directory` | string | `amd-psp` | Pointer to a BIOS directory. |
| `bios1Directory` | string | `amd-psp` | Pointer to a BIOS directory. |
| `bios2Directory` | string | `amd-psp` | Pointer to a BIOS directory. |
| `bios3Directory` | string | `amd-psp` | Pointer to a BIOS directory. |
| `agesaVersions` | array | `amd-psp` | AGESA version strings found in the image. |
| `level` | integer | `amd-psp-directory` | Directory level. |
| `checksum` | string | `amd-psp-directory` | Stored checksum as hexadecimal. |
| `additionalInfo` | string | `amd-psp-directory` | Additional information word as hexadecimal. |
| `additionalInfoVersion` | integer | `amd-psp-directory` | Version of that word. |
| `addressMode` | integer | `amd-psp-directory` | How entry addresses are read. |
| `entryCount` | integer | `amd-psp-directory` | Number of entries. |
| `entriesWithoutData` | array | `amd-psp-directory` | Objects with `entryType` and `value` (strings). |
| `entries` | array | `amd-psp-directory` | Combo directories: objects with `idSelect` (integer), `id` and `address` (strings). |
| `entryType` | string | `amd-psp-entry` | Entry type as hexadecimal. |
| `typeName` | string | `amd-psp-entry` | Name of the type, when known. |
| `directory` | string | `amd-psp-entry` | `bios` or `psp`. |
| `directoryOffset` | string | `amd-psp-entry` | Offset of the directory, as hexadecimal. |
| `subProgram` | integer | `amd-psp-entry` | Sub-program. |
| `flags` | string | `amd-psp-entry` | Entry flags as hexadecimal. |
| `size` | integer | `amd-psp-entry` | Size the directory states. |
| `location` | string | `amd-psp-entry` | Address as hexadecimal. |
| `destination` | string | `amd-psp-entry` | Load address as hexadecimal. |
| `signedSize` | integer | `amd-psp-entry` | Signed size from the file header. |
| `encrypted` | boolean | `amd-psp-entry` | Whether the file header says it is encrypted. |
| `signatureType` | integer | `amd-psp-entry` | Signature type number. |
| `uncompressedSize` | integer | `amd-psp-entry` | Size from the file header. |
| `compressedSize` | integer | `amd-psp-entry` | Packed size from the file header. |
| `compressed` | boolean | `amd-psp-entry` | True for a compressed BIOS binary. |

#### `option-rom`, `option-rom-image` and `efi-driver`

`option-rom` is a PCI expansion ROM, `option-rom-image` one of its images, and `efi-driver` the EFI executable of an image (no attributes).

| Name | JSON type | Format | Meaning |
| --- | --- | --- | --- |
| `vendorId` | string | `option-rom`, `option-rom-image` | PCI vendor id as hexadecimal. |
| `deviceId` | string | `option-rom`, `option-rom-image` | PCI device id as hexadecimal. |
| `imageCount` | integer | `option-rom` | Number of images. |
| `classCode` | string | `option-rom-image` | PCI class code as hexadecimal. |
| `pcirRevision` | integer | `option-rom-image` | Revision of the PCI data structure. |
| `codeRevision` | string | `option-rom-image` | Revision of the code, as hexadecimal. |
| `codeType` | integer | `option-rom-image` | Code type number. |
| `codeTypeName` | string | `option-rom-image` | `x86`, `open-firmware`, `hp-pa-risc` or `efi`. |
| `lastImage` | boolean | `option-rom-image` | Whether this is the last image. |
| `subsystem` | string | `option-rom-image` | EFI subsystem, with the names of `pe`. |
| `subsystemCode` | integer | `option-rom-image` | EFI subsystem number. |
| `machine` | string | `option-rom-image` | EFI machine type, with the names of `pe`. |
| `machineCode` | string | `option-rom-image` | EFI machine type as hexadecimal. |
| `compressionType` | integer | `option-rom-image` | EFI ROM compression type. Only none and EFI compression are read. |
| `efiImageHeaderOffset` | integer | `option-rom-image` | Offset of the EFI image. |

### Trust

#### `uefi-variables`, `uefi-variable`, `ftw-working-block` and `ftw-spare`

`uefi-variables` is an EDK II variable store or an AMI NVAR store. `uefi-variable` is one variable. `ftw-working-block` and `ftw-spare` are the fault tolerant write areas behind an EDK II store. The content of a variable is not in the report, only its size and hash, except for signature databases (`PK`, `KEK`, `db`, `dbx`, `dbt`, `dbr` and their defaults).

| Name | JSON type | Format | Meaning |
| --- | --- | --- | --- |
| `storeType` | string | `uefi-variables` | `edk2-authenticated`, `edk2` or `ami-nvar`. |
| `storeSize` | integer | `uefi-variables` | Size in the store header (EDK II). |
| `storeFormat` | string | `uefi-variables` | Format byte as hexadecimal (EDK II). |
| `storeState` | string | `uefi-variables` | State byte as hexadecimal (EDK II). |
| `variableCount` | integer | `uefi-variables` | Number of variables. |
| `guidCount` | integer | `uefi-variables` | Number of GUIDs in an NVAR store. |
| `storeSignature` | string | `uefi-variables` | First 16 bytes, as hexadecimal, of a store of no known type. |
| `vendorGuid` | string | `uefi-variable` | Vendor GUID. |
| `state` | string | `uefi-variable` | EDK II: `deleted`, `in-deleted-transition`, `added`, `header-valid-only` or `unwritten`. NVAR: `invalid`, `invalid-link`, `superseded` or `added`. |
| `stateValue` | string | `uefi-variable` | EDK II state byte as hexadecimal. |
| `attributes` | string | `uefi-variable` | EDK II attributes as hexadecimal. |
| `attributeNames` | array | `uefi-variable` | EDK II: `nonVolatile`, `bootServiceAccess`, `runtimeAccess`, `hardwareErrorRecord`, `authenticatedWriteAccess`, `timeBasedAuthenticatedWriteAccess`, `appendWrite`, `enhancedAuthenticatedAccess`. NVAR: `runtime`, `asciiName`, `guid`, `dataOnly`, `extendedHeader`, `hardwareErrorRecord`, `authenticatedWrite`, `valid`. |
| `nvarAttributes` | string | `uefi-variable` | NVAR attributes byte as hexadecimal. |
| `checksumValid` | boolean | `uefi-variable` | Whether the NVAR entry checksum holds, when it has one. |
| `monotonicCount` | integer | `uefi-variable` | Monotonic count (authenticated store). |
| `authenticationTime` | string | `uefi-variable` | Time of the authenticated write, in RFC 3339 form. It has no zone when the variable states none. |
| `publicKeyIndex` | integer | `uefi-variable` | Public key index. |
| `dataSize` | integer | `uefi-variable` | Size of the content. |
| `dataSha256` | string | `uefi-variable` | SHA-256 of the content. |
| `signatureCount` | integer | `uefi-variable` | Entries in a signature database. |
| `signatureTypes` | array | `uefi-variable` | Objects with `type`, `count` and `samples`. A sample has `owner`, and `value` or `size`, and can have `revocationTime`. |
| `valid` | boolean | `ftw-working-block` | The block is marked valid. |
| `invalidated` | boolean | `ftw-working-block` | The block is marked invalid. |
| `writeQueueSize` | integer | `ftw-working-block` | Size of the write queue. |
| `crc32` | string | `ftw-working-block` | Stored CRC-32. |
| `crc32Matches` | boolean | `ftw-working-block` | Whether it matches. |
| `erased` | boolean | `ftw-spare` | Whether the spare area is erased. |

Certificates in signature databases become `x509` children.

#### `x509`

An X.509 certificate in DER form. It is only read where the container says the data is a certificate. Nothing is verified.

| Name | JSON type | Meaning |
| --- | --- | --- |
| `subject` | string | Subject. |
| `issuer` | string | Issuer. |
| `serialNumber` | string | Serial number. |
| `notBefore` | string | Start of validity, in RFC 3339 form. |
| `notAfter` | string | End of validity, in RFC 3339 form. |
| `publicKeyAlgorithm` | string | Algorithm of the public key. |
| `signatureAlgorithm` | string | Algorithm of the signature. |
| `sha256Fingerprint` | string | SHA-256 of the certificate. |
| `isCa` | boolean | Whether it is a certificate authority. |
| `publicKeySize` | integer | Key size in bits. |
| `publicExponent` | string | RSA public exponent. |
| `publicKeyCurve` | string | Elliptic curve. |
| `pathLength` | integer | Path length constraint. |
| `signatureOwner` | string | Owner GUID, on a certificate from a signature database. |
| `deleted` | boolean | Set on a certificate from a signature database: whether the variable is deleted or superseded. |

### Boot and kernels

#### `linux-kernel`

A Linux kernel image: a raw image for arm64, RISC-V or Arm, a bzImage, an EFI zboot image or an ELF. Children: the compressed `payload`, appended device trees and `kernel-config`.

| Name | JSON type | Meaning |
| --- | --- | --- |
| `release` | string | Release from the version banner. |
| `builder` | string | User and host of the build. |
| `compiler` | string | Compiler from the banner. |
| `linker` | string | Linker from the banner. |
| `build` | string | Build number and date from the banner. |
| `arch` | string | `arm64`, `riscv`, `arm` or `x86`. |
| `textOffset` | string | Text offset as hexadecimal. |
| `imageSize` | integer | Image size in the header. |
| `byteOrder` | string | `little` or `big`, from an arm64 or RISC-V header. |
| `formatVersion` | string | Version of the RISC-V image header, such as `0.2`. |
| `pageSize` | integer | Page size in bytes from an arm64 header. Absent when the header states none. |
| `bootProtocol` | string | x86 boot protocol version. |
| `setupSize` | integer | Size of the x86 setup code. |
| `kernelVersion` | string | Version string of the x86 header. |
| `payloadOffset` | integer | Offset of the x86 payload. |
| `payloadLength` | integer | Length of the x86 payload. |
| `signatureSize` | integer | Size of an appended module signature. Not verified. |
| `container` | string | `efi-zboot` or `elf`. |
| `declaredCompression` | string | Compression that the zboot header names. |
| `elfMachine` | integer | ELF machine number. |
| `entryPoint` | string | ELF entry point as hexadecimal. |

A kernel whose compressed payload is not found or not supported gives `compression-unsupported`.

#### `kernel-config`

The configuration built into a kernel.

| Name | JSON type | Meaning |
| --- | --- | --- |
| `builtIn` | integer | Options set to `y`. |
| `modules` | integer | Options set to `m`. |

#### `u-boot`, `u-boot-env`, `barebox`, `grub`, `opensbi` and `skiboot`

`u-boot` is U-Boot and its SPL or TPL stages, `u-boot-env` a U-Boot environment with a CRC-32, and `barebox`, `grub`, `opensbi` and `skiboot` are recognized by version strings only.

| Name | JSON type | Format | Meaning |
| --- | --- | --- | --- |
| `version` | string | `u-boot`, `barebox`, `grub`, `opensbi`, `skiboot` | The first version string. For `u-boot` the order is U-Boot proper, SPL, TPL. |
| `versions` | array | `u-boot`, `barebox`, `grub`, `opensbi`, `skiboot` | All version strings, when they differ. At most 8 lines are read for each program or stage. |
| `stages` | array | `u-boot` | Any of `u-boot`, `spl`, `tpl`. |
| `environmentSize` | integer | `u-boot-env` | Size of the environment. |
| `redundant` | boolean | `u-boot-env` | Whether the format has a redundancy flag. |
| `checksumByteOrder` | string | `u-boot-env` | `little` or `big`, for the stored CRC. |
| `variableNames` | array | `u-boot-env` | Names of all variables. |
| `variables` | object | `u-boot-env` | Values of `arch`, `board`, `bootargs`, `bootcmd`, `ver` and `version` only, with secrets masked. |

#### `op-tee`

An OP-TEE image with a header. Children: `pager` and `paged`.

| Name | JSON type | Meaning |
| --- | --- | --- |
| `headerVersion` | integer | Header version. |
| `arch` | string | `arm` or `arm64`. |
| `flags` | string | Header flags as hexadecimal. |
| `loadAddress` | string | Load address as hexadecimal. |

#### `fip`

A Trusted Firmware-A firmware image package. Its entries are children named after their type. The first table is on the package, the second on each entry.

| Name | JSON type | Meaning |
| --- | --- | --- |
| `serialNumber` | string | Table of contents serial number as hexadecimal. |
| `flags` | string | Table flags as hexadecimal. |

| Name | JSON type | Meaning |
| --- | --- | --- |
| `typeUuid` | string | UUID of the entry type. |
| `description` | string | Description of a known UUID. |
| `tocFlags` | string | Entry flags as hexadecimal. |

#### `fit`

A U-Boot flattened image tree. Its images are children. The first table is on the `fit` node, the second on each image.

| Name | JSON type | Meaning |
| --- | --- | --- |
| `description` | string | Description of the image tree. |
| `timestamp` | integer | Creation time in Unix seconds. |
| `defaultConfiguration` | string | Default configuration. |
| `configurations` | array | Objects with `name` and, when present, `description`, `kernel`, `ramdisk`, `firmware`, `script`, `fdt`, `loadables`, `compatible`, `fpga` and `signatures`. |

| Name | JSON type | Meaning |
| --- | --- | --- |
| `description` | string | Description of the image. |
| `imageType` | string | The `type` property. |
| `arch` | string | Architecture. |
| `os` | string | Operating system. |
| `declaredCompression` | string | The `compression` property. |
| `loadAddress` | string | Load address as hexadecimal. |
| `entryPoint` | string | Entry point as hexadecimal. |
| `hashes` | array | Objects with `algorithm` and, when present, `value` and `verified`. |
| `signatures` | array | Objects with any of `algorithm`, `keyNameHint`, `padding`, `signerName`, `signerVersion`, `timestamp`, `signedImages` and `valueSize`. |

CRC-32, MD5, SHA-1 and SHA-2 hashes are checked. Signatures are listed and not verified.

#### `device-tree`

A flattened device tree.

| Name | JSON type | Meaning |
| --- | --- | --- |
| `formatVersion` | integer | Format version. |
| `totalSize` | integer | Size in the header. |
| `model` | string | Board model. |
| `compatible` | array | Compatible strings. |
| `serialNumber` | string | Serial number property. |
| `bootargs` | string | Kernel command line, with secrets masked. |
| `verificationKeys` | array | Public keys for FIT verification: objects with `name` and, when present, `required`, `algorithm` and `keyNameHint`. |

#### `uimage`

A U-Boot legacy image. Header and data CRCs are checked. The images of a multi-file image are children.

| Name | JSON type | Meaning |
| --- | --- | --- |
| `imageName` | string | Image name. |
| `os` | string or integer | Operating system name, or the code when unknown. |
| `arch` | string or integer | Architecture name, or the code. |
| `imageType` | string or integer | Image type name, or the code. |
| `declaredCompression` | string or integer | Compression name, or the code. |
| `timestamp` | integer | Creation time in Unix seconds. |
| `loadAddress` | string | Load address as hexadecimal. |
| `entryPoint` | string | Entry point as hexadecimal. |
| `dataSize` | integer | Size of the data. |

#### `trx`

A Broadcom TRX firmware image. Children are its partitions.

| Name | JSON type | Meaning |
| --- | --- | --- |
| `formatVersion` | integer | TRX version. |
| `flags` | string | Flags as hexadecimal. |
| `imageSize` | integer | Length in the header. |
| `headerSize` | integer | Header size. |

#### `openwrt-metadata`

The metadata that OpenWrt appends to an image. The stated CRC-32 covers the image in front of it and is not checked.

| Name | JSON type | Meaning |
| --- | --- | --- |
| `imageCrc32` | string | Stated CRC-32. |
| `metadataVersion` | string | Version of the metadata format. |
| `compatVersion` | string | Compatibility version. |
| `supportedDevices` | array | Device names. |
| `target` | string | Build target. |
| `board` | string | Board. |
| `revision` | string | Source revision. |

#### `android-boot` and `bootconfig`

An Android boot or vendor boot image. Children: `kernel`, `ramdisk`, `second`, `recovery-dtbo`, `dtb`, `signature`, vendor ramdisks and `bootconfig`. The first table is on the image and its vendor ramdisks, the second on the `bootconfig` child.

| Name | JSON type | Meaning |
| --- | --- | --- |
| `variant` | string | `vendor` for a vendor boot image. |
| `headerVersion` | integer | Header version. |
| `pageSize` | integer | Page size in bytes. |
| `headerSize` | integer | Header size, when the version states it. |
| `osVersion` | string | Android version. |
| `osPatchLevel` | string | Security patch level as `YYYY-MM`. |
| `kernelAddress` | string | Load address as hexadecimal. |
| `ramdiskAddress` | string | Load address. |
| `secondAddress` | string | Load address. |
| `tagsAddress` | string | Address of the kernel tags. |
| `dtbAddress` | string | Load address of the device tree. |
| `boardName` | string | Board name. |
| `commandLine` | string | Kernel command line, with secrets masked. |
| `imageId` | string | Id field as hexadecimal (versions 0 to 2). |
| `ramdiskType` | string or integer | On a vendor ramdisk child: `none`, `platform`, `recovery`, `dlkm` or the code. |

| Name | JSON type | Meaning |
| --- | --- | --- |
| `parameters` | array | Lines of the boot configuration, with secrets masked. |

#### `android-sparse`

An Android sparse image. Its child is the expanded image.

| Name | JSON type | Meaning |
| --- | --- | --- |
| `blockSize` | integer | Block size. |
| `totalBlocks` | integer | Blocks of the expanded image. |
| `totalChunks` | integer | Number of chunks. |
| `rawSize` | integer | Size of the expanded image. |

### Compressed data

`gzip`, `xz`, `lzma`, `zstd`, `bzip2`, `lz4` and `lzop` are compressed streams. The content is a child, and data after the streams is another child. Inside a filesystem only files that look like boot material are opened.

| Name | JSON type | Formats | Meaning |
| --- | --- | --- | --- |
| `members` | integer | all | Number of streams, when above 1. |
| `compressedSize` | integer | all | Size of the compressed streams, when data follows them. |
| `appendedSize` | integer | all | Size the build appended after a stream. |
| `trailingPadding` | integer | all | Padding bytes after the streams. |
| `trailingOffset` | integer | all | Offset of other data after the streams. |
| `modified` | integer | `gzip`, `lzop` | Modification time in Unix seconds. |
| `originalName` | string | `gzip`, `lzop` | Original file name. |
| `check` | string | `xz` | `none`, `crc32`, `crc64` or `sha256`. |
| `properties` | string | `lzma` | Properties as `lcN lpN pbN`. |
| `dictionarySize` | integer | `lzma` | Dictionary size. |
| `statedSize` | integer | `lzma`, `zstd` | Size the header states. |
| `blockSize` | integer | `bzip2` | Block size. |
| `variant` | string | `lz4` | `frame` or `legacy`. |
| `lzopVersion` | string | `lzop` | Version of lzop that wrote the file, as hexadecimal. |

### Flash filesystems

#### `jffs2`

A JFFS2 filesystem. zlib, LZMA, LZO and rtime data are read. Rubin and copy compression and unknown node types are not.

| Name | JSON type | Meaning |
| --- | --- | --- |
| `byteOrder` | string | `little` or `big`. |
| `nodes` | integer | Number of nodes. |
| `obsoleteNodes` | integer | Obsolete nodes. |
| `cleanMarkers` | integer | Clean markers. |
| `summaryNodes` | integer | Summary nodes. |
| `eraseBlockSize` | integer | Distance between the first two clean markers. |
| `unlinkedInodes` | integer | Inodes that no directory entry names. |

#### `yaffs2`

A YAFFS2 filesystem image. It is recognized only: files are not listed.

| Name | JSON type | Meaning |
| --- | --- | --- |
| `byteOrder` | string | `little` or `big`. |
| `chunkSize` | integer | Chunk size. |
| `spareSize` | integer | Spare size. |
| `firstObject` | string | Name of the first object. |
| `firstObjectType` | integer | Type of the first object. |

#### `ubi` and `ubi-volume`

`ubi` is a UBI image and `ubi-volume` one of its volumes.

| Name | JSON type | Format | Meaning |
| --- | --- | --- | --- |
| `eraseBlockSize` | integer | `ubi` | Erase block size. |
| `vidHeaderOffset` | integer | `ubi` | Offset of the volume id header. |
| `dataOffset` | integer | `ubi` | Offset of the data. |
| `imageSequence` | integer | `ubi` | Image sequence number. |
| `formatVersion` | integer | `ubi` | UBI version. |
| `eraseBlocks` | integer | `ubi` | Number of erase blocks. |
| `maxEraseCount` | integer | `ubi` | Highest erase count. |
| `erasedBlocks` | integer | `ubi` | Erased blocks. |
| `freeBlocks` | integer | `ubi` | Free blocks. |
| `badBlocks` | integer | `ubi` | Bad blocks. |
| `supersededBlocks` | integer | `ubi` | Older copies of logical blocks. |
| `fastmap` | boolean | `ubi` | A fastmap is present. |
| `otherInternalVolumes` | integer | `ubi` | Internal volumes that romi does not know. |
| `volumeId` | integer | `ubi-volume` | Volume id. |
| `volumeType` | string or integer | `ubi-volume` | `dynamic`, `static` or the code. |
| `lebSize` | integer | `ubi-volume` | Logical erase block size. |
| `mappedBlocks` | integer | `ubi-volume` | Mapped blocks. |
| `reservedBlocks` | integer | `ubi-volume` | Reserved blocks. |
| `alignment` | integer | `ubi-volume` | Alignment. |
| `autoresize` | boolean | `ubi-volume` | The volume grows on first boot. |
| `updateMarker` | boolean | `ubi-volume` | An update was not finished. |

#### `ubifs`

A UBIFS filesystem. Encrypted files are not read.

| Name | JSON type | Meaning |
| --- | --- | --- |
| `lebSize` | integer | Logical erase block size. |
| `lebCount` | integer | Number of blocks. |
| `maxLebCount` | integer | Largest number of blocks. |
| `minIoSize` | integer | Smallest I/O size. |
| `formatVersion` | integer | Format version. |
| `defaultCompression` | string or integer | `none`, `lzo`, `zlib`, `zstd` or the code. |
| `keyHash` | string or integer | `r5`, `test` or the code. |
| `uuid` | string | Filesystem UUID. |
| `authenticated` | boolean | The filesystem is authenticated. |
| `encrypted` | boolean | The filesystem uses encryption. |
| `commitNumber` | integer | Commit number of the master node. |
| `journalNodes` | integer | Journal nodes that were replayed. |
| `encryptedEntries` | integer | Entries hidden by encryption. |

### Disks and disk filesystems

#### `gpt`, `mbr` and `partition`

`gpt` and `mbr` are disks with a partition table. Each partition is a `partition` node until its content is recognized. Gaps are searched.

| Name | JSON type | Format | Meaning |
| --- | --- | --- | --- |
| `backupHeader` | string | `gpt` | `valid`, `missing` or `damaged`. |
| `diskGuid` | string | `gpt` | Disk GUID. |
| `sectorSize` | integer | `gpt` | Sector size. |
| `revision` | string | `gpt` | Header revision as hexadecimal. |
| `hybridMbr` | boolean | `gpt` | The disk also has a hybrid MBR. |
| `diskSignature` | string | `mbr` | Disk signature as hexadecimal. |
| `extendedPartitions` | array | `mbr` | Objects with `firstLba` and `sectors`. |
| `partitionNumber` | integer | `partition` | Partition number. |
| `typeGuid` | string | `partition` | GPT type GUID. |
| `uniqueGuid` | string | `partition` | GPT partition GUID. |
| `firstLba` | integer | `partition` | First sector. |
| `lastLba` | integer | `partition` | Last sector (GPT). |
| `typeName` | string | `partition` | Name of a known type. |
| `partitionFlags` | string | `partition` | GPT attribute bits as hexadecimal. |
| `partitionType` | string | `partition` | MBR type byte as hexadecimal. |
| `sectors` | integer | `partition` | Number of sectors (MBR). |
| `bootable` | boolean | `partition` | The MBR marks it active. |

#### `ext`

An ext2, ext3 or ext4 filesystem. The journal is not replayed. Compression, journal devices, `dirdata` and unknown incompatible features give `filesystem-unsupported`. Encrypted content is not read.

| Name | JSON type | Meaning |
| --- | --- | --- |
| `variant` | string | `ext2`, `ext3` or `ext4`. |
| `blockSize` | integer | Block size. |
| `blocks` | integer | Number of blocks. |
| `inodes` | integer | Number of inodes. |
| `inodeSize` | integer | Inode size. |
| `uuid` | string | Filesystem UUID. |
| `features` | array | Feature names. Unknown bits are written as `compat:0x..` and the like. |
| `label` | string | Volume label. |
| `lastMounted` | string | Last mount point. |
| `createdTime` | integer | Creation time in Unix seconds. |
| `needsRecovery` | boolean | The journal needs replay. |

#### `fat`

A FAT12, FAT16 or FAT32 filesystem. exFAT is recognized only.

| Name | JSON type | Meaning |
| --- | --- | --- |
| `variant` | string | `fat12`, `fat16`, `fat32` or `exfat`. |
| `sectorSize` | integer | Sector size. |
| `clusterSize` | integer | Cluster size. |
| `clusters` | integer | Number of clusters. |
| `volumeId` | string | Volume serial number as hexadecimal. |
| `oemName` | string | OEM name. |
| `label` | string | Volume label. |

### Archives and read-only filesystems

#### `squashfs`

A SquashFS filesystem. Version 4.0 little endian and 3.x are listed. Vendor magics, big-endian 4.0 and versions before 3 are recognized only.

| Name | JSON type | Meaning |
| --- | --- | --- |
| `formatVersion` | string | `major.minor`. |
| `byteOrder` | string | `little` or `big`. |
| `magic` | string | A vendor magic. |
| `blockSize` | integer | Block size. |
| `compressors` | array | One of `gzip`, `lzma`, `lzo`, `xz`, `lz4`, `zstd` or `type N`. |
| `createdTime` | integer | Creation time in Unix seconds. |
| `inodes` | integer | Number of inodes. |

#### `cpio`

A cpio archive in the newc, crc or odc format. Checksums of the crc format are checked.

| Name | JSON type | Meaning |
| --- | --- | --- |
| `variant` | string | `newc`, `crc` or `odc`. |
| `archiveCount` | integer | Number of archives that follow each other. |

#### `tar`

A tar archive. Inside a filesystem only files named `*.tar` are opened. Sparse PAX 0.0 and 0.1 files are not read, and unknown entry types are skipped.

| Name | JSON type | Meaning |
| --- | --- | --- |
| `variant` | string | `gnu`, `ustar` or `v7`. |

#### `erofs`

An EROFS filesystem. Some features, other devices, 48-bit images and the metadata box are not read.

| Name | JSON type | Meaning |
| --- | --- | --- |
| `blockSize` | integer | Block size. |
| `inodes` | integer | Number of inodes. |
| `createdTime` | integer | Build time in Unix seconds. |
| `label` | string | Volume label. |
| `uuid` | string | Filesystem UUID. |
| `compressors` | array | Any of `lz4`, `lzma`, `deflate`, `zstd`, when the image lists its compression settings. |

#### `cramfs`

A CramFS filesystem. The CRC-32 of version 2 is checked. Direct block pointers are not supported.

| Name | JSON type | Meaning |
| --- | --- | --- |
| `byteOrder` | string | `little` or `big`. |
| `blockSize` | integer | Block size. |
| `compressors` | array | `zlib`. |
| `formatVersion` | integer | 2 when the superblock declares version 2. |
| `edition` | integer | Edition number. |
| `inodes` | integer | Number of inodes. |
| `label` | string | Volume name. |

#### `romfs`

A ROMFS filesystem. Header checksums are checked.

| Name | JSON type | Meaning |
| --- | --- | --- |
| `label` | string | Volume name. |

### SBOMs

#### `uswid` and `uswid-payload`

`uswid` is a uSWID container. `uswid-payload` is its payload until it is read as the SBOM format inside; it has no attributes. zlib, XZ and LZMA payloads are read.

| Name | JSON type | Meaning |
| --- | --- | --- |
| `headerVersion` | integer | uSWID header version. |
| `headerSize` | integer | Header size. |
| `payloadSize` | integer | Payload size. |
| `flags` | string | Flags as hexadecimal. |
| `sourceGuid` | string | GUID of the source. |
| `payloadFormat` | string | `coswid`, `cyclonedx` or `spdx`. |
| `payloadCompression` | string | `none`, `zlib`, `xz`, `lzma` or `unknown`. |

#### `coswid`

A CoSWID tag or a container of tags. The decoded tag is in `sboms`. Signatures are not verified.

| Name | JSON type | Meaning |
| --- | --- | --- |
| `tagId` | string | Tag id. |
| `softwareName` | string | Software name. |
| `softwareVersion` | string | Software version. |
| `signed` | boolean | The tag is wrapped in a COSE signature. |
| `coseAlgorithm` | integer | COSE algorithm number. |
| `tagCount` | integer | Number of tags in a container; each is a child. |

#### `cyclonedx` and `spdx`

CycloneDX and SPDX documents in JSON (SPDX 2 and 3).

| Name | JSON type | Meaning |
| --- | --- | --- |
| `specVersion` | string | Specification version. |
| `documentName` | string | Name of the document. |
| `serialNumber` | string | Serial number. |
| `componentCount` | integer | Number of components or packages. |

## 5. Special format names

`composite` is a node with no format of its own in which the search found known parts. A node of kind `blob` then becomes a `region`. It has no attributes of its own.

`padding` is a gap that consists of one repeated byte.

| Name | JSON type | Meaning |
| --- | --- | --- |
| `fill` | string | The repeated byte as hexadecimal. |

`unknown` is data that no parser recognizes. It can carry attributes of its container.

| Name | JSON type | Meaning |
| --- | --- | --- |
| `unallocated` | boolean | A part of a disk that no partition covers. |

`entry` is a path in a filesystem whose content is not a known format. Its attributes are those of section 3.
