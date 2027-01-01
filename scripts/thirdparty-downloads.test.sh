#!/usr/bin/env bash
set -euo pipefail

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=/dev/null
source "$script_dir/thirdparty-downloads.sh"

asset_filename=""
asset_url=""
asset_sha256=""

resolve_asset dosai-linux-amd64
[[ "$asset_filename" == "Dosai-linux-amd64" ]]
[[ "$asset_url" == "https://github.com/owasp-dep-scan/dosai/releases/download/v${DOSAI_VERSION}/Dosai-linux-amd64" ]]
[[ "$asset_sha256" == "383d964d47b1c78246990b8c502e0a4d57c2674b6244c2b7eade9ffcfb0559e7" ]]

resolve_asset dosai-windows-amd64
[[ "$asset_filename" == "Dosai.exe" ]]
[[ "$asset_url" == "https://github.com/owasp-dep-scan/dosai/releases/download/v${DOSAI_VERSION}/Dosai.exe" ]]
[[ "$asset_sha256" == "493cb837842b3412c2e8b1a2b4d7685061517fe045c1efc2a3e4aede0fb425b1" ]]

# Every pinned dosai platform resolves, and a hash that no longer matches
# the pinned release is caught before it ships: the assertions below each
# name the hash re-derived from the v${DOSAI_VERSION} release assets, so a
# future bump that forgets to re-derive one platform fails right here.
resolve_asset dosai-linux-arm
[[ "$asset_filename" == "Dosai-linux-arm" ]]
[[ "$asset_sha256" == "bcf785f7e361034e991e8581d3971d5b545195503e347b0d7f6f8d0be0733b48" ]]

resolve_asset dosai-linux-arm64
[[ "$asset_filename" == "Dosai-linux-arm64" ]]
[[ "$asset_sha256" == "a452a7c0c46cbbf2224b732b9cd5dd19cd14a40395c39b181d4b2442b7f04f9b" ]]

resolve_asset dosai-linuxmusl-amd64
[[ "$asset_filename" == "Dosai-linux-musl-x64" ]]
[[ "$asset_sha256" == "2896875282878046fadca9c7ad5505d1ea59a67287e20320972fa36b46a63333" ]]

resolve_asset dosai-linuxmusl-arm64
[[ "$asset_filename" == "Dosai-linux-musl-arm64" ]]
[[ "$asset_sha256" == "6d4df2c6112a65da89e7b0938abbb5d85cc6084752ccdd9648a1d4bb451d6e49" ]]

resolve_asset dosai-darwin-amd64
[[ "$asset_filename" == "Dosai-osx-x64" ]]
[[ "$asset_sha256" == "a1ad0a44161fb86102b0327d06b92702ec122237c8cdffade22efa695d7f0d71" ]]

resolve_asset dosai-darwin-arm64
[[ "$asset_filename" == "Dosai-osx-arm64" ]]
[[ "$asset_sha256" == "444824984fd0af0d6d9085fc07913703617cc04c66f1c1d8b59fe0782044223f" ]]

resolve_asset dosai-windows-arm64
[[ "$asset_filename" == "Dosai-windows-arm64.exe" ]]
[[ "$asset_sha256" == "ccb236924d4204b4f16624d1d71229f42502595335a4a41e334580fc9fa91d21" ]]

resolve_asset upx-linux-amd64
[[ "$asset_filename" == "upx-${UPX_VERSION}-amd64_linux.tar.xz" ]]
[[ "$asset_url" == "https://github.com/upx/upx/releases/download/v${UPX_VERSION}/upx-${UPX_VERSION}-amd64_linux.tar.xz" ]]
[[ "$asset_sha256" == "a559745c9de96101f77cab4a71c396556181b748fcade73e51cc5a6268dcecad" ]]

resolve_asset upx-linux-arm64
[[ "$asset_filename" == "upx-${UPX_VERSION}-arm64_linux.tar.xz" ]]
[[ "$asset_sha256" == "e227cff8f0458b9754c9fa8747d094237b34be0ad5466d6fc89d7cee542963a8" ]]

# verify_sha256 is the gate the download path rides on; prove it fails a
# wrong hash rather than trusting the assertions above to cover it. It runs
# in a subshell because it exits on mismatch — the exit is the behaviour
# under test, and it must not take the test script with it.
wrong_hash_fixture="$(mktemp "${TMPDIR:-/tmp}/wrong-hash.XXXXXX")"
echo "not the pinned asset" > "$wrong_hash_fixture"
if (verify_sha256 "$wrong_hash_fixture" "0000000000000000000000000000000000000000000000000000000000000000") 2>/dev/null; then
  echo "verify_sha256 accepted a wrong hash" >&2
  exit 1
fi
[[ ! -f "$wrong_hash_fixture" ]]

# The fake curl records its arguments and writes "damaged" for the first
# DAMAGED_COUNT calls, and "intact" after that.
fetch_dir="$(mktemp -d)"
trap 'rm -rf "$fetch_dir"' EXIT
mkdir "$fetch_dir/bin"
cat > "$fetch_dir/bin/curl" <<'EOF'
#!/usr/bin/env bash
printf '%s\n' "$*" >> "$CURL_LOG"
[[ -z "${CURL_STATUS:-}" ]] || exit "$CURL_STATUS"
content=intact
[[ "$(wc -l < "$CURL_LOG")" -gt "$DAMAGED_COUNT" ]] || content=damaged
while [[ "$1" != "-o" ]]; do shift; done
printf '%s' "$content" > "$2"
EOF
chmod +x "$fetch_dir/bin/curl"
export CURL_LOG="$fetch_dir/curl.log"
printf 'intact' > "$fetch_dir/expected"
intact_sha256="$(sha256_file "$fetch_dir/expected")"

fetch_with_fake_curl() {
  : > "$CURL_LOG"
  (PATH="$fetch_dir/bin:$PATH" fetch_verified https://example.com/file "$fetch_dir/out" "$intact_sha256") 2>/dev/null
}
DAMAGED_COUNT=0 fetch_with_fake_curl
[[ "$(wc -l < "$CURL_LOG")" -eq 1 ]]
for option in --fail "--proto =https" --retry-all-errors --retry-max-time --connect-timeout --speed-limit --speed-time --max-time; do
  grep -q -- "$option" "$CURL_LOG"
done

DAMAGED_COUNT=2 fetch_with_fake_curl
[[ "$(wc -l < "$CURL_LOG")" -eq 3 ]]
[[ "$(cat "$fetch_dir/out")" == intact ]]

if DAMAGED_COUNT=99 fetch_with_fake_curl; then
  echo "a file with a wrong checksum was accepted" >&2
  exit 1
fi
[[ "$(wc -l < "$CURL_LOG")" -eq 3 ]]
[[ ! -e "$fetch_dir/out" ]]

# curl has already retried when it reports a failure, so it runs only once.
if CURL_STATUS=28 fetch_with_fake_curl; then
  echo "a failed download was accepted" >&2
  exit 1
fi
[[ "$(wc -l < "$CURL_LOG")" -eq 1 ]]

zig_index_fixture="$(mktemp "${TMPDIR:-/tmp}/zig-index.XXXXXX.json")"
trap 'rm -rf "$zig_index_fixture" "$wrong_hash_fixture" "$fetch_dir"' EXIT
cat > "$zig_index_fixture" <<'EOF'
{
  "master": {
	"x86_64-linux": {
	  "tarball": "https://ziglang.org/builds/zig-x86_64-linux-master.tar.xz",
	  "shasum": "master"
	}
  },
  "0.14.1": {
	"x86_64-linux": {
	  "tarball": "https://ziglang.org/download/0.14.1/zig-x86_64-linux-0.14.1.tar.xz",
	  "shasum": "1111111111111111111111111111111111111111111111111111111111111111"
	}
  },
  "0.15.0": {
	"x86_64-linux": {
	  "tarball": "https://ziglang.org/download/0.15.0/zig-x86_64-linux-0.15.0.tar.xz",
	  "shasum": "2222222222222222222222222222222222222222222222222222222222222222"
	},
	"aarch64-linux": {
	  "tarball": "https://ziglang.org/download/0.15.0/zig-aarch64-linux-0.15.0.tar.xz",
	  "shasum": "3333333333333333333333333333333333333333333333333333333333333333"
	}
  }
}
EOF

resolve_zig_download "$zig_index_fixture" linux-amd64 latest
[[ "$asset_filename" == "zig-x86_64-linux-0.15.0.tar.xz" ]]
[[ "$asset_url" == "https://ziglang.org/download/0.15.0/zig-x86_64-linux-0.15.0.tar.xz" ]]
[[ "$asset_sha256" == "2222222222222222222222222222222222222222222222222222222222222222" ]]

resolve_zig_download "$zig_index_fixture" linux-arm64 0.15.0
[[ "$asset_filename" == "zig-aarch64-linux-0.15.0.tar.xz" ]]
[[ "$asset_url" == "https://ziglang.org/download/0.15.0/zig-aarch64-linux-0.15.0.tar.xz" ]]
[[ "$asset_sha256" == "3333333333333333333333333333333333333333333333333333333333333333" ]]

# build.ps1 downloads the same releases for the Windows CI build. Its pins
# once fell behind these (dosai 4.0.0, upx 5.2.0), so that job tested an
# older dosai than the packages shipped.
ps1_value() {
  sed -n "s/^\\\$$1 = \"\\(.*\\)\"\$/\\1/p" "$script_dir/../build.ps1"
}
expect_ps1() {
  local actual
  actual="$(ps1_value "$1")"
  if [[ "$actual" != "$2" ]]; then
    echo "build.ps1 sets \$$1 to '$actual', expected '$2' as in thirdparty-downloads.sh" >&2
    exit 1
  fi
}
expect_ps1 upxVersion "$UPX_VERSION"
expect_ps1 osqueryVersion "$OSQUERY_VERSION"
expect_ps1 dosaiVersion "$DOSAI_VERSION"
resolve_asset osquery-windows-amd64
expect_ps1 osqueryArchiveSha256 "$asset_sha256"
resolve_asset dosai-windows-amd64
expect_ps1 dosaiArchiveSha256 "$asset_sha256"

echo "thirdparty-downloads helper test passed"
