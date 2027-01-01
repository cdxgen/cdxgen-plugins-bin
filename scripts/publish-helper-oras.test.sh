#!/usr/bin/env bash
set -euo pipefail

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
helper_script="$script_dir/publish-helper-oras.sh"

tmpdir="$(mktemp -d)"
trap 'rm -rf "$tmpdir"' EXIT

fake_bin_dir="$tmpdir/bin"
mkdir -p "$fake_bin_dir"
log_file="$tmpdir/oras.log"
# The fake fails FAIL_COUNT times for the tag FAIL_TAG and accepts the rest.
cat > "$fake_bin_dir/oras" <<EOF
#!/usr/bin/env bash
printf '%s\n' "\$*" >> "$log_file"
if [[ -n "\${FAIL_TAG:-}" && "\$2" == *":\$FAIL_TAG" ]] &&
  [[ "\$(grep -c -- ":\$FAIL_TAG " "$log_file")" -le "\$FAIL_COUNT" ]]; then
  echo "Error: manifest blob unknown: blob unknown to registry" >&2
  exit 3
fi
EOF
chmod +x "$fake_bin_dir/oras"

export PATH="$fake_bin_dir:$PATH"
export RETRY_DELAY=0
export RETRY_ATTEMPTS=3

tool_dir="$tmpdir/plugins/golem"
mkdir -p "$tool_dir"
printf 'binary-content' > "$tool_dir/golem-linuxmusl-amd64"
printf 'deadbeef\n' > "$tool_dir/golem-linuxmusl-amd64.sha256"
printf '{"bomFormat":"CycloneDX"}\n' > "$tool_dir/sbom-golem-postbuild.cdx.json"
printf 'windows-binary' > "$tool_dir/golem-windows-amd64.exe"
printf 'beadfeed\n' > "$tool_dir/golem-windows-amd64.exe.sha256"

bash "$helper_script" ghcr.io/cdxgen/cdxgen-plugins-bin "$tool_dir" 'golem-*'

log_contents="$(cat "$log_file")"

[[ "$log_contents" == *"--artifact-type application/vnd.cdxgen.plugins.helper.v1"* ]]
[[ "$log_contents" == *"ghcr.io/cdxgen/cdxgen-plugins-bin:golem-linuxmusl-amd64"* ]]
[[ "$log_contents" == *"$tool_dir/golem-linuxmusl-amd64:application/octet-stream"* ]]
[[ "$log_contents" == *"$tool_dir/golem-linuxmusl-amd64.sha256:text/plain"* ]]
[[ "$log_contents" == *"$tool_dir/sbom-golem-postbuild.cdx.json:application/vnd.cyclonedx+json"* ]]
[[ "$log_contents" == *"ghcr.io/cdxgen/cdxgen-plugins-bin:golem-windows-amd64"* ]]
[[ "$log_contents" == *"$tool_dir/golem-windows-amd64.exe:application/octet-stream"* ]]
[[ "$(wc -l < "$log_file")" -eq 2 ]]

# The argument list of a push is part of the published format.
expected_push="push ghcr.io/cdxgen/cdxgen-plugins-bin:golem-linuxmusl-amd64 --artifact-type application/vnd.cdxgen.plugins.helper.v1 $tool_dir/golem-linuxmusl-amd64:application/octet-stream $tool_dir/golem-linuxmusl-amd64.sha256:text/plain $tool_dir/sbom-golem-postbuild.cdx.json:application/vnd.cyclonedx+json"
grep -Fxq -- "$expected_push" "$log_file"

# A push that fails once is repeated and the run succeeds.
: > "$log_file"
FAIL_TAG=golem-linuxmusl-amd64 FAIL_COUNT=1 \
  bash "$helper_script" ghcr.io/cdxgen/cdxgen-plugins-bin "$tool_dir" 'golem-*' 2>/dev/null
[[ "$(grep -c ':golem-linuxmusl-amd64 ' "$log_file")" -eq 2 ]]
[[ "$(grep -c ':golem-windows-amd64 ' "$log_file")" -eq 1 ]]

# A tag that never succeeds is named, and the tags after it are still pushed.
: > "$log_file"
if FAIL_TAG=golem-linuxmusl-amd64 FAIL_COUNT=99 \
  bash "$helper_script" ghcr.io/cdxgen/cdxgen-plugins-bin "$tool_dir" 'golem-*' 2>"$tmpdir/stderr"; then
  echo "a tag that could not be pushed did not fail the run" >&2
  exit 1
fi
[[ "$(grep -c ':golem-linuxmusl-amd64 ' "$log_file")" -eq 3 ]]
[[ "$(grep -c ':golem-windows-amd64 ' "$log_file")" -eq 1 ]]
grep -q '^1 of 2 tags could not be pushed .*: golem-linuxmusl-amd64$' "$tmpdir/stderr"

expect_failure() {
  local expected="$1"
  shift
  if bash "$helper_script" repo "$@" 2>"$tmpdir/stderr"; then
    echo "expected a failure with: $expected" >&2
    exit 1
  fi
  grep -Fq -- "$expected" "$tmpdir/stderr"
}
expect_failure "No helper binaries matched nothing-*" "$tool_dir" 'nothing-*'
expect_failure "Tool directory not found" "$tmpdir/absent" 'golem-*'
printf 'jar' > "$tool_dir/kosi-portable.jar"
expect_failure "Missing SHA-256 sidecar" "$tool_dir" 'kosi-*'
printf 'feed\n' > "$tool_dir/kosi-portable.jar.sha256"
bash "$helper_script" repo "$tool_dir" 'kosi-*'
grep -q '^push repo:kosi-portable ' "$log_file"

echo "publish-helper-oras helper test passed"
