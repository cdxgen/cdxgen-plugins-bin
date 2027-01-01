# trivy-cdxgen: container and rootfs OS package inventory

trivy-cdxgen is a fork of [Trivy](https://github.com/aquasecurity/trivy) with a cdxgen-specific entry point, built from the pinned source in `thirdparty/trivy`. Trivy is best known as a vulnerability scanner. This build repurposes its OS package analyzers for one job: producing CycloneDX SBOMs of unpacked root filesystems, offline, with compliance-grade enrichment.

cdxgen invokes it for Docker and OCI image scans, after extracting the image layers itself, and for rootfs scans when the binary is present. A custom build can be wired in with `TRIVY_CMD`.

## What the fork changes

The wrapper keeps upstream's analyzers and strips everything cdxgen does not need. Compared to stock `cmd/trivy/main.go`:

Only two commands survive: `rootfs` for an unpacked filesystem, and `version`. The image, config, secret, misconfiguration, and license scanning commands are removed, which reduces both binary size and the surface area to keep compatible across upstream releases.

`rootfs` defaults to CycloneDX output, so no flag is needed per invocation. Operation is forced offline: no update checks, no progress bars, which makes the binary suitable for air-gapped builds. Noisy output is suppressed unless `--debug` is passed. Language package collection is limited to Go modules and Go binaries, because cdxgen covers other ecosystems with its own analyzers: golem for Go source, rusi for Rust, sourcekitten for Swift, dosai for .NET.

## Binary size

Removing commands is not enough to shrink the binary: Trivy's core packages import its misconfiguration, vulnerability, Kubernetes and client/server stacks for a handful of constants and types, so a plain build links almost all of Trivy. The wrapper runs its own scan pipeline in place of Trivy's `pkg/commands`, registers only the analyzers it can enable, and builds through `thirdparty/trivy/overlay`, a set of small replacements for the packages that link the rest. It also reads `rpmdb.sqlite` files with a small driver of its own instead of a complete SQL engine. The darwin-arm64 binary is about 13 MB instead of 157 MB, and the packages it reports are the same. The [wrapper README](../thirdparty/trivy/README.md) describes the mechanism and the steps for a Trivy upgrade.

## OS package enrichment

The point of the fork is the metadata attached to each OS package component, which cdxgen promotes into the final BOM:

Capability and provides metadata from the package manager for supported APK, DPKG, and RPM scans. Installed command names and paths. One installed-file record per file a package places on disk, with counts. Trust-state metadata: architecture, origin, source, status, and vendor. Native CycloneDX supplier population from maintainer metadata, promoted into `authors` and `manufacturer` fields where that does not overwrite differing existing values. OS lifecycle facts: family, name, end-of-life date, and extended support status.

Three environment variables control the enrichment, all defaulting to on:

| Variable                               | Emits                                                     |
| -------------------------------------- | --------------------------------------------------------- |
| `TRIVY_CDXGEN_INCLUDE_OS_CAPABILITIES` | Capability properties for supported APK, DPKG, RPM scans  |
| `TRIVY_CDXGEN_INCLUDE_OS_COMMANDS`     | InstalledCommand and InstalledCommandPath properties      |
| `TRIVY_CDXGEN_INCLUDE_OS_FILES`        | one InstalledFile property per installed file per package |

For rpm packages, `TRIVY_CDXGEN_INCLUDE_OS_FILES` also emits one GhostInstalledFile property per path that the package marks as `%ghost`. The package owns such a path but does not contain its content. For example, `glibc` owns `/etc/ld.so.cache`, but `ldconfig` writes it. The path is still listed as an InstalledFile, so a consumer that needs to know what a package really installed should leave out the paths that carry both properties.

Upstream Trivy lists files only for packages of the distributions it knows, and not for packages of third-party repositories. The wrapper reads the file lists of the others from the rpm and dpkg databases, so that packages of Mageia, Anolis OS, openEuler or the Docker repository have the same file, command and ghost file properties. The [wrapper README](../thirdparty/trivy/README.md) describes where they come from and the limits that apply.

The file inventory can produce large BOMs on desktop images. That is the intended behavior, and the switch exists for the scans where it is not.

## Distributions that Trivy does not know

Upstream Trivy reads the packages of distributions it does not know, such as Mageia, openEuler, Anolis OS or Red Hat Hardened Images, but reports the operating system as `none` and gives the packages no purl. The wrapper names both after the `ID` and `VERSION_ID` in os-release, for example `pkg:rpm/mageia/bash@5.2.15-2.mga9?arch=x86_64&distro=mageia-9`. The output for distributions that Trivy recognises does not change.

Two vendors publish advisories under names that need more than the ID. Packages of Red Hat Hardened Images, whose ID is `hummingbird`, are named `pkg:rpm/redhat/...?distro=hummingbird-<VERSION_ID>`. In Docker Hardened Images with the ID `dhi`, packages that Docker built are named `pkg:apk/dhi/...` or `pkg:deb/dhi/...`, and packages that come from Alpine or Debian unchanged keep the name of that distribution. The [wrapper README](../thirdparty/trivy/README.md) has the rules and their limits.

## apk-tools 3.x and Alpaquita Linux

Upstream Trivy reads the apk database from the apk-tools 2.x locations, `lib/apk/db/installed` and `usr/lib/apk/db/installed`. apk-tools 3.x, shipped by BellSoft Alpaquita Linux, keeps the same format at `var/lib/apk/db/installed`, and Alpaquita's os-release ID is not one Trivy maps to a family, so both its packages and its OS went undetected. The wrapper adds an apk analyzer for the new path and an OS analyzer for `etc/alpaquita-release`, and normalizes purls to the `pkg:apk/alpaquita/<name>@<version>?arch=<arch>&distro=alpaquita-<channel>` shape Trivy uses for every other apk distro. The 2.x paths are left to upstream's analyzer, so an image carrying both layouts is never counted twice.

Alpaquita's rolling and LTS channels each serve their own repository, so the channel is part of the `distro` qualifier, never a flat vendor value. The libc variant, musl or glibc, is recorded as a `PackageLibc` property read from `LIBC_TYPE` in os-release and deliberately kept out of the qualifier.

## Direct usage

Build a local binary and scan an unpacked rootfs:

```bash
cd thirdparty/trivy
make local
./build/trivy-cdxgen-local rootfs --output result.cdx.json /path/to/rootfs
```

To check an exported image:

```bash
docker create --name tc alpine:latest
docker export tc > alpine.tar
mkdir rootfs && tar -xf alpine.tar -C rootfs
./build/trivy-cdxgen-local rootfs --output rootfs.cdx.json ./rootfs
docker rm -f tc
```

## Platforms

linux-amd64, linux-arm64, linuxmusl-amd64, linuxmusl-arm64, linux-riscv64, linux-arm, windows-arm64, darwin-arm64, darwin-amd64, and ppc64.

## What it will not do

It does not pull or unpack container images; cdxgen does that and hands it the root filesystem. It does not scan for vulnerabilities, misconfigurations, secrets, or licenses. Those commands were removed on purpose. It does not analyze language dependencies beyond Go modules and binaries. Treat it as an OS package inventory engine that speaks CycloneDX natively.
