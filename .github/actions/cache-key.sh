#!/usr/bin/env bash
set -euo pipefail

# Computes the cache key of a prebuilt helper from everything that decides its
# content, and writes `key` to $GITHUB_OUTPUT.
#
# Usage:
#   cache-key.sh <name> <tools> <tracked path>...
#
# <tools> is a comma-separated list of build tools whose version is not fixed by
# the tracked files: rust-stable, cargo-zigbuild, zig, cdxgen, go, java. The
# versions found for zig and cdxgen are written to $GITHUB_OUTPUT as `zig` and
# `cdxgen`, so that the build installs the same version that the key names.

name="$1"
tools="$2"
shift 2

work_dir="$(mktemp -d)"
trap 'rm -rf "$work_dir"' EXIT
inputs="$work_dir/inputs"

fetch() {
  curl --fail --silent --show-error --location --proto '=https' \
    --retry 5 --retry-all-errors --connect-timeout 30 \
    --speed-limit 1024 --speed-time 60 \
    -o "$work_dir/response" "$1"
}

# Records one tool version. An answer that does not look like a version stops
# the job, because it would give different toolchains the same key.
record() {
  local tool="$1" version="$2" pattern="$3"
  if [[ ! "$version" =~ $pattern ]]; then
    echo "::error::no usable version found for $tool: '$version'"
    exit 1
  fi
  echo "$tool $version" >> "$inputs"
}

readonly RELEASE='^[0-9]+\.[0-9]+\.[0-9]+$'

cd "$GITHUB_WORKSPACE"

# Git already has a hash of the content of every tracked file and directory.
git ls-tree HEAD -- "$@" > "$inputs"
if [[ "$(wc -l < "$inputs")" -ne "$#" ]]; then
  echo "::error::not every path of the cache key is tracked: $*"
  exit 1
fi

compiler="$(cc --version)"
{
  echo "runner $RUNNER_OS $RUNNER_ARCH ${ImageOS:-}"
  echo "cc ${compiler%%$'\n'*}"
} >> "$inputs"

IFS=',' read -r -a tool_list <<< "$tools"
for tool in "${tool_list[@]}"; do
  case "$tool" in
    rust-stable)
      # The checksum of the channel manifest changes with every stable release.
      fetch https://static.rust-lang.org/dist/channel-rust-stable.toml.sha256
      record "$tool" "$(cut -d ' ' -f 1 "$work_dir/response")" '^[0-9a-f]{64}$'
      ;;
    cargo-zigbuild)
      fetch https://index.crates.io/ca/rg/cargo-zigbuild
      record "$tool" "$(jq -rs 'map(select(.yanked | not)) | last.vers' "$work_dir/response")" "$RELEASE"
      ;;
    zig)
      fetch https://ziglang.org/download/index.json
      version="$(jq -r 'keys | map(select(test("^[0-9]+\\.[0-9]+\\.[0-9]+$"))) | max_by(split(".") | map(tonumber))' "$work_dir/response")"
      record "$tool" "$version" "$RELEASE"
      echo "zig=$version" >> "$GITHUB_OUTPUT"
      ;;
    cdxgen)
      fetch https://registry.npmjs.org/@cdxgen/cdxgen/latest
      version="$(jq -r .version "$work_dir/response")"
      record "$tool" "$version" "$RELEASE"
      echo "cdxgen=$version" >> "$GITHUB_OUTPUT"
      ;;
    go)
      record "$tool" "$(go env GOVERSION)" '^go[0-9]'
      ;;
    java)
      java -version 2> "$work_dir/response"
      record "$tool" "$(head -n 2 "$work_dir/response" | tail -n 1)" 'build'
      ;;
    *)
      echo "::error::unknown tool: $tool"
      exit 1
      ;;
  esac
done

cat "$inputs"
digest="$(shasum -a 256 "$inputs" | cut -d ' ' -f 1)"
echo "key=$name-$RUNNER_OS-$RUNNER_ARCH-$digest" >> "$GITHUB_OUTPUT"
