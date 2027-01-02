# cdxgen Trivy Wrapper

This directory contains the cdxgen-specific Trivy wrapper used to build the `trivy-cdxgen-*` binaries. It is a fork of the [Trivy](https://github.com/aquasecurity/trivy) main.go entry point, customized for cdxgen's SBOM generation workflow.

## What is Customized

Compared to the stock `cmd/trivy/main.go`, this wrapper is intentionally optimized for the way `cdxgen` calls Trivy. The changes are minimal and focused on SBOM output quality rather than vulnerability scanning behavior.

### Command Restriction

The wrapper exposes only two commands:

- `rootfs` - scan an unpacked root filesystem
- `version` - print version information

All other Trivy commands (config, secret, misconfig, license, etc.) are removed to reduce binary size and attack surface.

There is no `image` command. cdxgen extracts container images itself and
scans the resulting directory with `rootfs`; the `image` command this wrapper
used to carry never scanned anything, because it lacked Trivy's image flag
group and so always failed with "no image sources supplied". Without it, the
registry, Docker, containerd and Podman clients, and the language analyzers
only image scans enabled, are not linked.

### Linked Trivy Subset

Removing the commands is not enough on its own: Trivy's core packages import
its misconfiguration, vulnerability, Kubernetes and client/server stacks for a
handful of constants and types, so a plain build of this wrapper links almost
all of Trivy. The release binaries are built so that only the scan pipeline
the wrapper runs is linked (see [Slim Build](#slim-build)):

- the CLI and scan runner are the wrapper's own (`main.go`, `runner.go`), in
  place of `pkg/commands` and `pkg/commands/artifact`, which wire in every
  Trivy subcommand;
- only the analyzers the wrapper can enable are registered (`analyzers.go`),
  in place of `pkg/fanal/analyzer/all`;
- `overlay` replaces the packages that linked the rest.

Every flag, environment variable and `trivy.yaml` key `rootfs` accepted
before is still accepted. The options that would select a code path
the binary no longer carries fail with an explicit error instead of scanning
some other way: `--server` (client/server mode), a `redis://` cache backend,
`--sbom-sources`, `--output plugin=...`, `--download-java-db-only` and the
`TRIVY_EXPERIMENTAL_RPM_ARCHIVE` variable, which makes upstream scan `.rpm`
files; a failing command prints its error to stderr. The git commit and remote of a scanned directory are not read,
since the CycloneDX output has no place for them. Result filtering
(`.trivyignore`, `--ignore-policy`, `--vex`) no longer runs: an SBOM-only scan
has no findings for it to filter. Misconfiguration, secret, license and
vulnerability scanning were already forced off, WASM modules in
`~/.trivy/modules` are no longer loaded, and `version` reports only the Trivy
version: the wrapper never reads the vulnerability DB, Java DB or checks
bundle whose metadata upstream prints there. That version is the Trivy release
pinned in `go.mod` with a `-cdx` suffix (`0.77.0-cdx`), since the binary is
this patched wrapper rather than Trivy itself.

### Default Output Format

The `rootfs` command defaults to CycloneDX SBOM output instead of Trivy's default vulnerability report format. This eliminates the need for users to specify `--format cyclonedx` on every invocation.

### Offline Operation

The wrapper forces offline, no-update, no-progress operation. This means:

- No network access is made to check for updates
- No progress bars are displayed
- The binary is suitable for air-gapped environments

The [helper egress test](../../.github/workflows/egress-test.yml) runs `rootfs` under safer-exec with the network disabled and fails on any attempt to use it.

### Language Package Limitation

Language package collection is limited to Go modules and Go binaries. This is because cdxgen handles other language ecosystems through its own analyzers (golem for Go, rusi for Rust, etc.). The package manager scan (OS-level packages) is retained as it provides critical SBOM data.

Trivy drops the Go modules of a program that a dpkg, rpm or apk package owns, because the advisories of the distribution cover it. An SBOM has to name the modules that are compiled into a program, so the wrapper keeps them, whatever `--detection-priority` says. In the hardened images of Traefik and Prometheus, an OS package owns every Go program, and no module was listed before. Each module carries the path of its program in the `aquasecurity:trivy:FilePath` property. A module that is in two programs is listed once for each, and cdxgen merges the two into one component with both paths.

### Temporary Files

Trivy unpacks package databases into a `trivy-*` directory below the system's temporary directory. The wrapper removes its own when it ends, also after a failed scan and when it receives SIGINT or SIGTERM. It leaves the directories of other scans alone. After SIGKILL the directory stays behind.

### Output Suppression

Noisy output (debug logs, progress indicators) is suppressed unless `--debug` is passed. This keeps the SBOM output clean and machine-parseable.

### Warnings for Programs

The exit status is 0 when a scan succeeds, also when a part of the result is missing. Every warning that means an incomplete result is therefore written to stderr twice: as a normal log line, and as a line for programs in this format:

```text
cdxgen-warning: <code> <JSON object>
```

For example:

```text
cdxgen-warning: package-database-incomplete {"err":"error during importing header: ...","file_path":"var/lib/rpm/rpmdb.sqlite","message":"An rpm database could not be read completely, packages are missing"}
```

The line starts with the prefix, ends with a line break and contains no other one. `--quiet` turns the log off, but not these lines. The object always has a `message` for people. Other fields depend on the warning: `file_path` is relative to the root filesystem, `package` is a package name, `err` the reason. They can come from the scanned image, so a reader must not trust them, and they are cut after 400 bytes. The same warning is written once, and there are at most 20 lines for one code, then one that says that further ones are left out. New codes and fields can be added. A program should treat a code it does not know as an incomplete result too.

| Code                          | Meaning                                                                                     |
| ----------------------------- | ------------------------------------------------------------------------------------------- |
| `package-database-unreadable` | No package could be read from a database, or only without its metadata.                     |
| `package-database-incomplete` | Some packages of a database are missing, because their entries or a part of it are damaged. |
| `package-files-missing`       | A package is reported, but not its files, or not the commands among them.                   |
| `dependencies-incomplete`     | Some dependencies between OS packages are missing, because there were too many to look up.  |
| `path-lookup-limit`           | The scan needed too many path lookups, so commands, files or dependencies can be missing.  |

[trustinspector](../trustinspector/README.md) writes lines of the same format.

### OS Package Enrichment

OS package components are enriched with additional metadata that cdxgen uses for compliance-grade SBOM output:

- Package manager capability/provide metadata (APK, DPKG, RPM)
- Installed command names and paths
- Installed file counts and file paths
- Package trust-state metadata (architecture, origin, source, status, vendor)
- Libc variant for distros published per libc (see apk-tools 3.x below)
- Native CycloneDX supplier population from maintainer metadata when available
- OS lifecycle metadata (OS family, OS name, end-of-life date, extended support status)

When the wrapper output is consumed by cdxgen, maintainer/vendor trust metadata is further promoted into native CycloneDX component fields such as `authors` and `manufacturer` when that can be done without overwriting differing existing values.

#### Files of Packages from Other Vendors

Trivy lists the installed files of a package only when it takes the package to be the distribution's own. For rpm it compares the vendor with a fixed list, which leaves out Mageia, Anolis OS and openEuler as well as third-party repositories such as Docker's. For dpkg it leaves out maintainers on a list of third parties. After the scan, `osfiles.go` reads the files of every package that Trivy lists none for, and derives the commands, counts and ghost files from them in the same way.

- rpm files come from all databases that Trivy looks for: Berkeley DB, ndb and sqlite, in `/usr/lib/sysimage/rpm` and `/var/lib/rpm`, and `/usr/share/rpm/rpmdb.sqlite`. As for other rpm packages, the list includes directories.
- An rpm package that is installed for several architectures in the same version, such as `glibc.x86_64` and `glibc.i686`, has its files read by the wrapper too. Trivy gives all of them the files of the first one.
- dpkg files come from the `md5sums` file of the package, which Trivy reads too. It has no directories, symbolic links or conffiles. Only for a package without a usable `md5sums` file does the wrapper read the `.list` file, and it leaves out the directories.
- dpkg packages installed for several architectures in the same version are a single component in Trivy, with the architecture and the files of only one of them. The wrapper adds the files of the others and leaves the component as it is.
- apk packages always have their files, since Trivy has no such list for them.

The scanned files are untrusted. Package databases are read only if they are regular files that no symbolic link inside the root filesystem leads to, which is how Trivy finds them. For rpm and dpkg alike, the wrapper lists at most 2 million files and 256 MiB of paths by itself. It reads each dpkg file list once, however many packages name it, and only if it has at most 32 MiB, with 512 MiB for all lists of a scan. A single status file may have 512 MiB. It reports a package that would exceed this without its files, and logs a warning.

Whether an installed file is a command depends on the file that its path leads to. The wrapper follows symbolic links as a process with that root directory would: an absolute link such as `/bin/bash -> /usr/bin/bash` starts again at the root filesystem, and no link leads to a file of the host. It remembers where each link leads, so a link is followed once in a scan. After 5 million path lookups, which only a hostile image needs, it logs a warning and leaves out the commands and files it can no longer check.

A malformed rpm database could make go-rpmdb panic, loop forever or use up the memory, and a single malformed package made Trivy drop all of them. `overlay/patches/malformed-rpm-databases.patch` adds the missing checks for Berkeley DB, ndb and the package headers. Malformed entries are left out with a warning, and so are the packages behind a fault that SQLite reports. A package with an unusable file list is reported without its files. Only the slim build has this patch.

A file that disappears during the scan, such as the `-shm` file that SQLite keeps beside a database in use, made Trivy stop without a result. `overlay/patches/walker-vanished-files.patch` leaves such a file out. Only the slim build has this patch.

#### Several Package Databases

An image can list its dpkg packages twice, in `/var/lib/dpkg/status` and in one file for each package below `/var/lib/dpkg/status.d`. The Debian based Docker Hardened Images do. Trivy resolves the dependencies within each file, so the copies from `status.d` have none, and it keeps the copy that a randomly ordered Go map returns first. About one scan in eight therefore reported no dependencies at all. `overlay/patches/dpkg-status-files.patch` resolves them over the packages of all files and leaves one entry for a package, with the maintainer, source, status and files of both copies. Distroless images, which have `status.d` only, get their dependencies this way too.

`overlay/patches/stable-results.patch` makes two other results repeatable. When a root filesystem has more than one rpm or apk database, the copy of a package in the path that sorts first is kept (`/usr/lib/sysimage/rpm` before `/var/lib/rpm`). When files such as `/etc/debian_version` and `/etc/os-release` name different systems, the answer no longer depends on which of them is read first: Debian and Red Hat give way to any other system, and Debian to Red Hat. Only the slim build has these patches.

#### Dependencies between OS Packages

Trivy reads the `Depends` field of dpkg by package name, and gives an rpm requirement only one of the packages that list it in their provides. That leaves out `Pre-Depends`, virtual packages, and files that another rpm owns. `bash` in `debian:12` had no dependency on `libc6`, for example. After the scan, `dependencies.go` resolves the same databases again and adds what is missing. It works for recognised and other distributions alike and removes nothing but the dependency of a package on itself, which Trivy reports for an apk package that needs something it provides. Otherwise Trivy's graph is left as it is, so a package that the operating system component lists stays there, even if another package is now found to need it.

- **dpkg:** `Depends` and `Pre-Depends` are read, and weak fields such as `Recommends` are not. For `a | b`, every installed alternative counts, as in Trivy, whatever version the relation asks for. A virtual package follows the rules of dpkg: a dependency with a version needs a `Provides` entry with a fitting version, and the architecture has to fit, including `:any` and `Multi-Arch`.
- **rpm:** every installed package that provides a capability counts, and so does every package that owns a required file, also when the two paths lead there through a symbolic link such as `/bin`. This is what `rpm -q --whatprovides` and `dnf repoquery --installed` answer. Rich dependencies such as `(a if b)` are evaluated, and `b` is not a dependency then. Versions of capabilities are not compared, because go-rpmdb does not read them. With two versions of a package installed side by side, such as two kernels, a dependency can therefore lead to both.
- **apk** dependencies come from Trivy alone.

A hostile database can name one capability in thousands of packages. The wrapper makes at most 500,000 lookups in one scan and then logs a warning. What it found until then, and everything Trivy reported, is kept.

### Names for Other Distributions

Trivy knows a fixed list of distributions. It reads the packages of any other one too, but reports the operating system as `none` and gives the packages no purl. `distro.go` adds the names after the scan, from `ID` and `VERSION_ID` in os-release:

- The operating system gets the ID as its name and family, and `VERSION_ID` as its version.
- A package gets the purl `pkg:<type>/<ID>/<name>@<version>?arch=<arch>&distro=<ID>-<VERSION_ID>`, plus `epoch` and `modularitylabel` where it has them. The type is `rpm`, `deb` or `apk`, after the package database. `ID_LIKE` is not used, because the packages are not those of the distribution it names.
- Vendors that vulnerability feeds spell in another way get that spelling. Red Hat Hardened Images have the ID `hummingbird`, and Red Hat names their packages `pkg:rpm/redhat/<name>@<version>?distro=hummingbird-<VERSION_ID>` in its advisories, so the wrapper does too.

Packages of OpenWrt and the systems built on it get no purl. cdxgen reads their package databases itself, because Trivy reads no opkg database and not all of their apk packages.

For a distribution that Trivy recognises, Trivy's names stay as they are. This includes those it recognises by a file other than os-release, such as Devuan and Kali, which have `etc/debian_version` and are reported as Debian.

An OS analyzer would be the more obvious place, but Trivy merges the answers of all its analyzers. One that reports any ID would replace the Debian or Red Hat that another one found.

cdxgen names these packages itself when the wrapper does not, and the rules in both must stay the same. os-release belongs to the scanned image, so links are resolved inside the root filesystem, an `ID` with characters that os-release(5) does not allow is ignored, and a `VERSION_ID` that a purl cannot carry is left out of the `distro` qualifier. The properties `PkgID`, `PkgType`, `Class` and `Type` keep the values Trivy set, so `PkgType` is still `none`.

#### Docker Hardened Images

Newer Docker Hardened Images have the ID `dhi`. Docker rebuilds most of their packages and publishes its own advisories for them, as `pkg:apk/dhi/<name>` and `pkg:deb/dhi/<name>`. Other packages come from Alpine or Debian unchanged, either in the image of Docker or because a derived image installed them. The wrapper tells them apart by the maintainer in the package database: a package whose maintainer is `Docker Hardened Images <dhi@docker.com>` gets the namespace `dhi` and `distro=dhi-<VERSION_ID>`, and any other one gets `alpine` or `debian`. Images based on Debian contain `etc/debian_version`, so Trivy recognises them as Debian. They are the one case where the wrapper replaces a name that Trivy chose.

The maintainer tells who built a package, not whether Docker's advisories cover it. Docker also covers the unchanged packages in the images it publishes, and [asks scanners](https://github.com/docker-hardened-images/advisories/blob/main/integration/upcoming-id-dhi/docs/offline-scanning.md) to find those by the image layers, which a root filesystem does not have. For these packages, the purl leads to the advisories of Alpine or Debian instead.

Images that still have the ID `alpine` or `debian` are reported as Alpine or Debian, even where Docker built the packages, because their advisories use those names.

### apk-tools 3.x and Alpaquita Linux

Trivy's apk analyzer reads the installed-package database from `lib/apk/db/installed` and `usr/lib/apk/db/installed`, the apk-tools 2.x locations. apk-tools 3.x, shipped by BellSoft Alpaquita Linux, keeps the same paragraph text format at `var/lib/apk/db/installed`, and Alpaquita's os-release `ID` is not one Trivy maps to an OS family, so both its packages and its OS went undetected.

The wrapper adds:

- an apk analyzer for `var/lib/apk/db/installed`, so apk-tools 3.x packages, their licenses, dependencies, installed files and checksums are collected
- an OS analyzer for `etc/alpaquita-release`, so the OS is reported as family `alpaquita` with the release channel as its version
- purl normalization to `pkg:apk/alpaquita/<name>@<version>?arch=<arch>&distro=alpaquita-<channel>`, matching the shape Trivy emits for every other apk distro

The apk-tools 2.x paths are left to Trivy's own analyzer, so an image carrying both layouts is never counted twice.

#### Channels and libc variants

Alpaquita ships a rolling channel (`stream`) and LTS channels (`23`, `25`), each served from its own apk repository at `packages.bell-sw.com/alpaquita/<libc>/<channel>/core`, with its own package versions. The channel is therefore part of the `distro` qualifier — `distro=alpaquita-stream`, `distro=alpaquita-23` — never a flat vendor-only value.

The libc variant is orthogonal to the channel: every channel is published twice, for `musl` and for `glibc`, and the two builds of a package share its name and version (a stream image has `busybox 1.38.0-r2` either way). It is recorded as a `PackageLibc` property read from `LIBC_TYPE` in os-release, and deliberately kept out of the `distro` qualifier, which carries release channels only.

No `distro_name` qualifier is emitted: Alpaquita has no `VERSION_CODENAME`, so there is no codename to name.

## Usage

### Build a Local Test Binary

Build a local test binary from this directory, the same way the release binaries are built:

```bash
make local
```

### Generate a CycloneDX SBOM from an Unpacked Root Filesystem

```bash
./build/trivy-cdxgen-local rootfs --output result.cdx.json /path/to/rootfs
```

The exact local command used during regression validation was:

```bash
./build/trivy-cdxgen-local rootfs --debug --output "$OUT" "$ROOTFS"
```

## Examples

### Scan an Exported Image Rootfs

Pull the test image, export it with `docker`, unpack it, and run the local wrapper against the extracted rootfs:

```bash
docker pull alpine:latest
CID="trivy-cdxgen-docker-test"
ROOTFS="$(mktemp -d /tmp/docker-rootfs.XXXXXX)"
TAR="$(mktemp /tmp/docker-rootfs.XXXXXX.tar)"
docker create --name "$CID" alpine:latest
docker export "$CID" > "$TAR"
tar -xf "$TAR" -C "$ROOTFS"
./build/trivy-cdxgen-local rootfs --debug --output docker-backend.cdx.json "$ROOTFS"
docker rm -f "$CID"
```

### Scan a Local Rootfs Directory Directly

```bash
./build/trivy-cdxgen-local rootfs --output rootfs.cdx.json /tmp/rootfs
```

## Optional Enrichment Knobs

These environment variables control extra SBOM metadata:

### TRIVY_CDXGEN_INCLUDE_OS_CAPABILITIES

**Default:** `true`

Emits `Capability` properties for supported APK, DPKG, and RPM rootfs scans. When disabled, capability metadata is omitted from the SBOM output.

### TRIVY_CDXGEN_INCLUDE_OS_COMMANDS

**Default:** `true`

Emits `InstalledCommand` and `InstalledCommandPath` properties for OS packages. When disabled, command metadata is omitted.

### TRIVY_CDXGEN_INCLUDE_OS_FILES

**Default:** `true`

Emits one `InstalledFile` property per file installed by each OS package. This can significantly increase the intermediate Trivy SBOM size on full root filesystems, but it enables cdxgen to materialize package-owned file child components accurately. When disabled, file-level metadata is omitted.

For rpm packages, a path that the package marks as `%ghost` also gets a `GhostInstalledFile` property. The rpm database then records only that the package owns the path. The content is not in the package, and the file may be absent from the root filesystem. For example, `glibc` owns `/etc/ld.so.cache`, but `ldconfig` writes it. The path is still listed as an `InstalledFile` and still counts towards `InstalledFileCount`. No other package format gets this property.

## Build Notes

The wrapper builds with the Go release that `go.mod` names, or a newer one. It
needs no experiment or toolchain setting:

```bash
go build -o build/trivy-cdxgen-full .
```

### Slim Build

A plain `go build` produces a working binary that links nearly all of Trivy:
372 modules and 164 MB for linux-amd64. The Makefile targets instead build
through an overlay, which links 60 modules and takes 17 MB:

```bash
go mod vendor
go run ./overlay    # writes .overlay/overlay.json
go build -mod=vendor -overlay=.overlay/overlay.json .
```

Go refuses `-overlay` replacements for files inside `GOMODCACHE`, which is why
the build vendors first. `vendor/` itself is never modified. The `overlay`
directory holds three kinds of replacement, from the easiest to maintain to the
hardest:

- `overlay/packages/<import path>` replaces a whole package. It holds the few
  names that the remaining code still uses, and returns an error or nothing
  where upstream would do work the wrapper never asks for.
- `overlay/_files/<import path>/<file>.go` replaces one file of a package that
  is otherwise kept. The underscore keeps the Go tool from building these
  files on their own.
- `overlay/patches/*.patch` are unified diffs, for a file that is mostly kept.
  Each starts with a description of what it changes and the reason.

Replacements are ordinary Go code. When an upgrade makes Trivy use a name that
a replacement lacks, the compiler reports it. A replacement whose package or
file is gone, and a patch whose context does not match exactly once, stop
`go run ./overlay`.

One cut matters beyond its own size. `text/template` finds methods by name
through reflection, and a reachable caller makes the Go linker keep every
exported method of every reachable type. `go build -ldflags=-dumpdep` shows
whether one is back, as an edge into
`text/template.(*state).evalField <ReflectMethod>`.

`make test` runs the tests twice, against upstream Trivy and against the slim
build. Three tests watch the overlay:

- `overlay/upstream` compares the values in `overlay/packages` with the Trivy
  packages they stand in for.
- `TestEnabledAnalyzersMatchUpstream` passes in both runs only if
  `analyzers.go` registers exactly the analyzers upstream would run for
  cdxgen's options.
- `TestLinkedModules` compares the modules of the slim build with
  `overlay/modules.txt`, so a new dependency does not slip in, and reports a
  replaced package that nothing imports any more.

To upgrade Trivy, change the version in `go.mod`, run `go mod tidy` and
`make test`, and fix what they report. Run `make modules` to accept a changed
module list, and review the difference: a large new module is usually an import
that another small replacement can cut.

### RPM Database Reader

go-rpmdb reads `rpmdb.sqlite` files with `modernc.org/sqlite`, which is SQLite
itself, translated to Go. It takes about 4 MB of the binary. A small reader for
this one table took its place for a while, but SQLite accepts files that the
format description does not allow, such as a cell pointer with extra high bits.
One changed byte could then hide packages that every other tool still sees. The
tests in `sqlite_test.go` damage databases at random places and compare the
result with what SQLite reads.

SQLite never opens the scanned file. It works on a private copy in the temporary
directory of the scan, together with a copy of the write-ahead log
(`rpmdb.sqlite-wal`) if there is one. So nothing is written to the scanned tree,
the tree can be read-only, and no lock is needed while another process uses the
database, which matters for Photon and its database in WAL mode. Each copy is
limited to 1 GiB. A log that is a symbolic link or too large is left out with a
warning. A rollback journal is never copied, because it can name a file of the
host that SQLite would then delete.

The schema belongs to the scanned image too. `Packages` has to be a real table
with a stored `blob` column, and its rows may not be larger than the file, so
that an endless view or rows that share their pages cannot keep the scan busy.
