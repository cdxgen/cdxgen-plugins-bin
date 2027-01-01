#!/usr/bin/env bash
set -e

# The Rust tools take their version from Cargo.toml, not package.json; a
# release bump that missed one fails here, before anything is built.
node ./scripts/check-versions.js

# The longest builds come first, so that none of them is left to run alone.
flavours=(linux-arm64 linux-amd64 linuxmusl-amd64 linuxmusl-arm64 linux-arm linux-riscv64 ppc64 windows-amd64 windows-arm64 darwin-arm64 darwin-amd64)
parallel_jobs="${BUILD_JOBS:-$(getconf _NPROCESSORS_ONLN)}"
log_dir="$(mktemp -d)"
trap 'rm -rf "$log_dir"' EXIT
export log_dir

# A flavour script starts by removing what it staged before, so it can run
# again when one of its downloads fails.
build_flavour() {
    cd "packages/$1" && RETRY_ATTEMPTS="${RETRY_ATTEMPTS:-3}" bash ../../scripts/retry.sh "./build-$1.sh"
}

check_flavour_size() {
    bash ./scripts/check-package-size.sh "packages/$1"
}

# Runs one step for one flavour with its output in a file of its own. A failure
# leaves a marker and is reported by for_each_flavour.
run_logged() {
    local started=$SECONDS
    if ("$1" "$2") > "$log_dir/$2.log" 2>&1; then
        echo "$1 $2: done after $((SECONDS - started))s"
    else
        echo "$1 $2: FAILED after $((SECONDS - started))s"
        touch "$log_dir/$2.failed"
    fi
}
export -f build_flavour check_flavour_size run_logged

# Runs a step for every flavour, a few at a time, then prints the logs one
# after the other. Every flavour finishes before a failure stops the build.
for_each_flavour() {
    local step="$1" flavour failed=""
    rm -f "${log_dir:?}"/*
    # shellcheck disable=SC2016 # expanded by the inner shell
    printf '%s\n' "${flavours[@]}" | xargs -n 1 -P "$parallel_jobs" bash -c 'run_logged "$1" "$2"' _ "$step"
    for flavour in "${flavours[@]}"; do
        if [[ -n "${GITHUB_ACTIONS:-}" ]]; then
            echo "::group::$step $flavour"
        else
            echo "===== $step $flavour ====="
        fi
        # A log without a final newline must not swallow the line after it.
        cat "$log_dir/$flavour.log" || touch "$log_dir/$flavour.failed"
        echo
        if [[ -n "${GITHUB_ACTIONS:-}" ]]; then
            echo "::endgroup::"
        fi
        if [[ -e "$log_dir/$flavour.failed" ]]; then
            failed="$failed $flavour"
        fi
    done
    if [[ -n "$failed" ]]; then
        echo "Error: $step failed for:$failed" >&2
        return 1
    fi
}

rm -rf plugins/trivy plugins/osquery plugins/dosai plugins/sourcekitten
rm -rf plugins/trustinspector plugins/golem plugins/rusi plugins/cdxui plugins/cdxrs plugins/romi plugins/kosi
mkdir -p plugins/osquery plugins/dosai plugins/trustinspector plugins/golem plugins/rusi plugins/cdxui plugins/cdxrs plugins/romi plugins/kosi

for plug in trivy trustinspector golem rusi kosi cdxui cdxrs romi
do
    mkdir -p plugins/$plug
    pushd thirdparty/$plug
    # Binaries that are already in build/ are packaged as they are. CI builds
    # them in separate jobs (.github/actions/build-*), together with the SBOM.
    # `find -print -quit` exits 0 whether or not it matched, so the presence
    # test has to look at what it PRINTED, not at its status.
    if [[ -z "$(find build -maxdepth 1 -type f -name "${plug}-*" ! -name '*.sha256' -print -quit 2>/dev/null)" ]]; then
        make all
    elif [[ ! -s "build/sbom-${plug}-postbuild.cdx.json" ]]; then
        make sbom
    fi
    chmod +x build/*
    cp -Rf build/* ../../plugins/$plug/
    rm -rf build
    popd
done

upx -9 --lzma ./plugins/trivy/trivy-cdxgen-linux-amd64
./plugins/trivy/trivy-cdxgen-linux-amd64 -v

# The flavours do not depend on each other: each reads plugins/ and writes only
# to its own packages/<flavour>. Most of their time is UPX, which uses one CPU.
chmod +x packages/*/build-*.sh
for_each_flavour build_flavour

# Coverage before size: a package missing a plugin can still be under the size
# limit, and shipping one is the worse outcome.
bash ./scripts/check-plugin-coverage.sh "${flavours[@]/#/packages/}"

for_each_flavour check_flavour_size
