# Building and publishing

This page is the reference for the build system. For a guided walkthrough with expected output, see [Lesson 7](LESSON7.md).

## Prerequisites

| Tool                  | Needed for                            |
| --------------------- | ------------------------------------- |
| Go 1.27+              | golem, trustinspector, trivy-cdxgen   |
| Rust stable toolchain | rusi, cdxui, cdxrs, romi              |
| JDK 21+ and GraalVM   | kosi (Gradle build and native images) |
| Swift 5.9+ (macOS)    | sourcekitten (macOS packages only)    |
| Node.js 20+           | metadata generation and check scripts |
| upx                   | compression in the Linux packages     |

## Full local build

```bash
./build.sh
```

The script cleans and recreates `plugins/<helper>` directories, runs each helper's `make all` (or reuses an existing `build/` output when present), then runs every `packages/<platform>/build-<platform>.sh` to assemble the platform packages. Three checks follow, and all must pass:

```bash
bash scripts/check-plugin-coverage.sh packages/<platform> ...
node scripts/check-go-build-info.js  plugins packages/*/plugins
bash scripts/check-package-size.sh   packages/<platform> ...
```

Coverage runs first on purpose. A package can be under its size limit and still be missing a plugin; shipping the package without golem is the worse outcome, so the gate that catches it runs before the one that measures bytes.

Coverage looks for each binary under the exact name cdxgen runs (`plugin_binary_name` in `scripts/plugin-platform-support.sh`, which mirrors cdxgen's resolver) and checks that `plugins-manifest.json` points at the same file. cdxgen builds the name from the host and never lists the directory, so a binary under any other name is as good as missing: the musl packages once shipped dosai as `plugins/dosai/dosai`, which cdxgen never found.

The Linux packaging scripts compress each binary through `scripts/pack-plugin-binary.sh`, which runs UPX on everything except Go programs. UPX hides the module list and the function table that Go embeds in a program, and vulnerability scanners read both to tell whether a Go advisory applies. The script recognises a Go program by its contents. `check-go-build-info.js` then reads each packaged golem, trivy and trustinspector with `go version -m` and fails if one cannot be read. It needs the go command but no network access.

## Per-helper builds

Each custom helper builds from its own directory:

```bash
cd thirdparty/golem && make all          # Go cross-builds into build/
cd thirdparty/rusi && make all           # cargo cross-builds into build/
cd thirdparty/kosi && make all           # Gradle build, GraalVM native images
cd thirdparty/cdxrs && make all
cd thirdparty/cdxui && make all
cd thirdparty/trustinspector && make all
cd thirdparty/romi && make all
```

kosi is the Gradle outlier: `make all` drives the Gradle build and stages the GraalVM native images, `make native` builds the image for the host platform alone, and the architecture-independent `kosi-portable.jar` is published as a release asset rather than packed into the platform packages. The shared memory-safety contract has its own test suite that needs nothing but Node.js:

```bash
node --test scripts/memsafe/memsafe.test.js
```

Every Makefile emits the same artifact convention into `build/`:

```
build/<helper>-<platform-tuple>
build/<helper>-<platform-tuple>.sha256
```

The platform tuple matches the directory names under `packages/`: `linux-amd64`, `linux-arm64`, `linuxmusl-amd64`, `linuxmusl-arm64`, `linux-riscv64`, `linux-arm`, `linux-ppc64le`, `darwin-arm64`, `darwin-amd64`, `windows-amd64`, `windows-arm64`. Not every helper supports every tuple; the coverage script is the source of truth for which binaries each platform package must contain.

Some helpers also produce a CycloneDX SBOM of themselves:

```bash
cd thirdparty/rusi && make sbom
```

## Staging

`scripts/stage-built-plugins.sh` copies each helper's `build/` output into `plugins/<helper>/`, normalizes permissions, and produces the provenance files:

- `sbom-postbuild.cdx.json`, the post-build CycloneDX inventory of the helpers
- `plugins-manifest.json`, with generated-at, package identity, and per-helper purl, version, hash, binary path, and SBOM reference

Regenerate metadata alone with:

```bash
node scripts/generate-metadata.js ./plugins
```

The manifest is data only. cdxgen parses it to attribute helper identity in `metadata.tools`; it never executes anything the manifest names beyond the binaries it would have resolved anyway.

## Publishing

Three channels are published from CI, and they are expected to move in this order:

1. This repository's platform packages, because cdxgen pins cdxrs by major version and falls back to JavaScript with a single log line on a mismatch. When a cdxrs release changes the major, publish here before releasing cdxgen.
2. GitHub Releases receive the raw binaries with `.sha256` sidecars, for example `golem-linuxmusl-amd64` and `golem-linuxmusl-amd64.sha256`.
3. GHCR receives ORAS artifacts, one tag per binary:

```bash
bash scripts/publish-helper-oras.sh <helper> <platform-tuple>
# produces ghcr.io/cdxgen/cdxgen-plugins-bin:<helper>-<tuple>
# with checksum and, where built, an SBOM attachment
```

## CI workflows

| Workflow                    | Job                                                                |
| --------------------------- | ------------------------------------------------------------------ |
| `test.yml`                  | repository-level checks, script tests                              |
| `native-builds.yml`         | cross-platform builds of the custom helpers                        |
| `release.yml`               | staged release: packaging, coverage, size, npm, releases, ORAS     |
| `golem-e2e.yml`             | end-to-end golem analysis against sample Go projects               |
| `go-test.yml`               | Go helper unit tests (golem, trustinspector, trivy-cdxgen)         |
| `kosi-test.yml`             | kosi Gradle build, corpus ratchet and golden gates                 |
| `kosi-eap.yml`              | kosi against the Kotlin EAP compiler, tracked but not releasing    |
| `cdxrs-test.yml`            | cdxrs unit and integration tests                                   |
| `cdxui-test.yml`            | cdxui checks                                                       |
| `romi-test.yml`             | romi tests on Linux, macOS and Windows, and its fuzz targets       |
| `rusi-test.yml`             | rusi test suite, with the rolling nightly job for the wrapper      |
| `trivy-cdxgen-sbom-e2e.yml` | trivy-cdxgen SBOM assertions against sample images and rootfs      |
| `docs.yml`                  | deploys the documentation site                                     |
| `verify-actions-lock.yml`   | verifies workflow actions against `.github/workflows/actions.lock` |

The workflows pin their third-party actions through `actions.lock`, so a tag reference in a workflow must match the locked release; `verify-actions-lock` is the gate that keeps a stray `uses:` from drifting. The rusi suite runs a matrix over stable, beta, the pinned releases 1.100.0 and 1.101.0, a pinned nightly and the rolling nightly, and the rolling nightly gates the required check: the embedded rustc wrapper compiles against a moving compiler, so a break should surface in CI the day the nightly changes, not in a user's terminal weeks later.

## Troubleshooting builds

- A missing tuple in `build/` almost always means a missing cross-toolchain target. For Rust, `rustup target add <tuple>`; for Go, the toolchain cross-compiles out of the box.
- If `check-package-size.sh` fails after a new helper landed, first run `check-plugin-coverage.sh`. New coverage frequently explains the size delta.
- The trivy fork builds with its own `go.mod` in `thirdparty/trivy`; do not hoist it into a parent module, the pinning to upstream trivy is intentional.
