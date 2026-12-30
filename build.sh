#!/usr/bin/env bash
set -e

# The Rust tools take their version from Cargo.toml, not package.json; a
# release bump that missed one fails here, before anything is built.
node ./scripts/check-versions.js

rm -rf plugins/trivy plugins/osquery plugins/dosai plugins/sourcekitten
rm -rf plugins/trustinspector plugins/golem plugins/rusi plugins/cdxui plugins/cdxrs plugins/romi plugins/kosi
mkdir -p plugins/osquery plugins/dosai plugins/trustinspector plugins/golem plugins/rusi plugins/cdxui plugins/cdxrs plugins/romi plugins/kosi

for plug in trivy trustinspector golem rusi kosi cdxui cdxrs romi
do
    mkdir -p plugins/$plug
    pushd thirdparty/$plug
    # `find -print -quit` exits 0 whether or not it matched, so the presence
    # test has to look at what it PRINTED, not at its status.
    if { [[ "$plug" == "rusi" ]] || [[ "$plug" == "cdxui" ]] || [[ "$plug" == "cdxrs" ]] || [[ "$plug" == "romi" ]] || [[ "$plug" == "kosi" ]]; } && [[ -n "$(find build -maxdepth 1 -type f -name "${plug}-*" ! -name '*.sha256' -print -quit 2>/dev/null)" ]]; then
        make sbom
    else
        make all
    fi
    chmod +x build/*
    cp -rf build/* ../../plugins/$plug/
    rm -rf build
    popd
done

./plugins/trivy/trivy-cdxgen-linux-amd64 -v

for flavours in windows-amd64 linux-amd64 linux-arm64 linuxmusl-amd64 linuxmusl-arm64 linux-riscv64 linux-arm windows-arm64 darwin-arm64 darwin-amd64 ppc64
do
    chmod +x packages/$flavours/build-$flavours.sh
    pushd packages/$flavours
    ./build-$flavours.sh
    popd
done

# Coverage before size: a package missing a plugin can still be under the size
# limit, and shipping one is the worse outcome.
bash ./scripts/check-plugin-coverage.sh \
    packages/windows-amd64 \
    packages/linux-amd64 \
    packages/linux-arm64 \
    packages/linuxmusl-amd64 \
    packages/linuxmusl-arm64 \
    packages/linux-riscv64 \
    packages/linux-arm \
    packages/windows-arm64 \
    packages/darwin-arm64 \
    packages/darwin-amd64 \
    packages/ppc64

# plugins/ holds the programs published to GitHub releases and GHCR.
node ./scripts/check-go-build-info.js plugins packages/*/plugins

bash ./scripts/check-package-size.sh \
    packages/windows-amd64 \
    packages/linux-amd64 \
    packages/linux-arm64 \
    packages/linuxmusl-amd64 \
    packages/linuxmusl-arm64 \
    packages/linux-riscv64 \
    packages/linux-arm \
    packages/windows-arm64 \
    packages/darwin-arm64 \
    packages/darwin-amd64 \
    packages/ppc64
