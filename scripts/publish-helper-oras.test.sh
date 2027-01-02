#!/usr/bin/env bash
set -euo pipefail

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
helper_script="$script_dir/publish-helper-oras.sh"

tmpdir="$(mktemp -d)"
trap 'rm -rf "$tmpdir"' EXIT

fake_bin_dir="$tmpdir/bin"
mkdir -p "$fake_bin_dir"
log_file="$tmpdir/oras.log"
export TAGS="$tmpdir/tags"
mkdir "$TAGS"
# The fake registry is a directory with one manifest for each tag. The fake
# fails FAIL_COUNT times for the push of the tag FAIL_TAG and accepts the rest.
# FETCH_ERROR is the answer to every lookup.
cat > "$fake_bin_dir/oras" <<EOF
#!/usr/bin/env bash
printf '%s\n' "\$*" >> "$log_file"
if [[ -n "\${FAIL_TAG:-}" && "\$2" == *":\$FAIL_TAG" ]] &&
  [[ "\$(grep -c -- "^push .*:\$FAIL_TAG " "$log_file")" -le "\$FAIL_COUNT" ]]; then
  echo "Error: manifest blob unknown: blob unknown to registry" >&2
  exit 3
fi
case "\$1" in
  push)
    version="\${6#*=}"
    printf '{"annotations":{"org.opencontainers.image.version":"%s"}}' "\$version" > "\$TAGS/\${2##*:}"
    ;;
  tag) cp "\$TAGS/\${2##*:}" "\$TAGS/\$3" ;;
  manifest)
    if [[ -n "\${FETCH_ERROR:-}" ]]; then
      echo "\$FETCH_ERROR" >&2
      exit 1
    fi
    if ! cat "\$TAGS/\${3##*:}" 2>/dev/null; then
      echo "Error response from registry: failed to fetch the content of \"\$3\": \$3: not found" >&2
      exit 1
    fi
    ;;
esac
EOF
chmod +x "$fake_bin_dir/oras"

export PATH="$fake_bin_dir:$PATH"
export RETRY_DELAY=0
export RETRY_ATTEMPTS=3
export HELPER_VERSION=4.8.1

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
[[ "$(grep -c "^push " "$log_file")" -eq 2 ]]

# The argument list of a push is part of the published format.
expected_push="push ghcr.io/cdxgen/cdxgen-plugins-bin:golem-linuxmusl-amd64-4.8.1 --artifact-type application/vnd.cdxgen.plugins.helper.v1 --annotation org.opencontainers.image.version=4.8.1 $tool_dir/golem-linuxmusl-amd64:application/octet-stream $tool_dir/golem-linuxmusl-amd64.sha256:text/plain $tool_dir/sbom-golem-postbuild.cdx.json:application/vnd.cyclonedx+json"
grep -Fxq -- "$expected_push" "$log_file"

# A push that fails once is repeated and the run succeeds.
: > "$log_file"
FAIL_TAG=golem-linuxmusl-amd64-4.8.1 FAIL_COUNT=1 \
  bash "$helper_script" ghcr.io/cdxgen/cdxgen-plugins-bin "$tool_dir" 'golem-*' 2>/dev/null
[[ "$(grep -c '^push .*:golem-linuxmusl-amd64-4.8.1 ' "$log_file")" -eq 2 ]]
[[ "$(grep -c '^push .*:golem-windows-amd64-4.8.1 ' "$log_file")" -eq 1 ]]

# A tag that never succeeds is named, and the tags after it are still pushed.
: > "$log_file"
if FAIL_TAG=golem-linuxmusl-amd64-4.8.1 FAIL_COUNT=99 \
  bash "$helper_script" ghcr.io/cdxgen/cdxgen-plugins-bin "$tool_dir" 'golem-*' 2>"$tmpdir/stderr"; then
  echo "a tag that could not be pushed did not fail the run" >&2
  exit 1
fi
[[ "$(grep -c '^push .*:golem-linuxmusl-amd64-4.8.1 ' "$log_file")" -eq 3 ]]
[[ "$(grep -c '^push .*:golem-windows-amd64-4.8.1 ' "$log_file")" -eq 1 ]]
grep -q '^1 of 2 tags could not be pushed .*: golem-linuxmusl-amd64-4.8.1$' "$tmpdir/stderr"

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
grep -q '^push repo:kosi-portable-4.8.1 ' "$log_file"

# The tag without a version follows the newest release only.
rm "$tool_dir"/golem-windows*
versions() {
  (cd "$TAGS" && for tag in golem-*; do echo "$tag $(grep -o '[0-9][0-9.]*[0-9]\|dev' "$tag")"; done)
}
publish() {
  : > "$log_file"
  HELPER_VERSION="$1" bash "$helper_script" repo "$tool_dir" 'golem-*' >"$tmpdir/stdout" 2>"$tmpdir/stderr"
}
rm "${TAGS:?}"/*
publish 4.9.0
publish 4.8.1
grep -Fq 'repo:golem-linuxmusl-amd64 stays at 4.9.0' "$tmpdir/stdout"
publish dev
[[ "$(versions)" == "golem-linuxmusl-amd64 4.9.0
golem-linuxmusl-amd64-4.8.1 4.8.1
golem-linuxmusl-amd64-4.9.0 4.9.0
golem-linuxmusl-amd64-dev dev" ]]
publish 4.10.0
[[ "$(versions)" == *"golem-linuxmusl-amd64 4.10.0"* ]]
# Older releases did not state their version.
echo '{"layers":[]}' > "$TAGS/golem-linuxmusl-amd64"
publish 4.8.1
[[ "$(versions)" == *"golem-linuxmusl-amd64 4.8.1"* ]]

# A tag that cannot be read stays where it is, and the run fails.
if FETCH_ERROR='Error response from registry: recognizable error message not found: GET "x": response status code 502: Bad Gateway' publish 4.11.0; then
  echo "a tag was moved without a look at it" >&2
  exit 1
fi
[[ "$(versions)" == *"golem-linuxmusl-amd64 4.8.1"* ]]
grep -q '^1 of 1 tags could not be pushed to repo: golem-linuxmusl-amd64$' "$tmpdir/stderr"

# Without HELPER_VERSION it is the version of the release.
: > "$log_file"
(unset HELPER_VERSION; bash "$helper_script" repo "$tool_dir" 'golem-*' >/dev/null)
release_version="$(node -p 'JSON.parse(require("node:fs").readFileSync(process.argv[1])).version' "$script_dir/../package.json")"
grep -q "^push repo:golem-linuxmusl-amd64-$release_version " "$log_file"

echo "publish-helper-oras helper test passed"
