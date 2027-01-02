#!/usr/bin/env bash
set -euo pipefail

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
verify_script="$script_dir/verify-release.sh"

tmpdir="$(mktemp -d)"
trap 'rm -rf "$tmpdir"' EXIT

fake_bin_dir="$tmpdir/bin"
mkdir -p "$fake_bin_dir" "$tmpdir/manifests"
export CALL_LOG="$tmpdir/calls.log"
export MANIFESTS="$tmpdir/manifests"
export ASSETS_JSON="$tmpdir/assets.json"

# Each fake refuses every call that is not a read. LAG makes the first lookups
# answer as if the release had not reached the registry yet.
cat > "$fake_bin_dir/npm" <<'EOF'
#!/usr/bin/env bash
echo "npm $*" >> "$CALL_LOG"
[[ "$1" == view || "$*" == "pack --dry-run --json "* ]] || exit 9
if [[ -n "${NPM_BROKEN:-}" ]]; then
  echo "npm error code ECONNRESET" >&2
  exit 1
fi
if [[ "$1" == pack ]]; then
  printf '[{"integrity":"sha512-%s"}]\n' "$(cat content)"
  exit 0
fi
if [[ "$2" == *absent* || "$(wc -l < "$CALL_LOG")" -le "${LAG:-0}" ]]; then
  echo "npm error code E404" >&2
  exit 1
fi
echo "sha512-A"
EOF
cat > "$fake_bin_dir/oras" <<'EOF'
#!/usr/bin/env bash
echo "oras $*" >> "$CALL_LOG"
[[ "$1 $2" == "manifest fetch" ]] || exit 9
[[ "$(wc -l < "$CALL_LOG")" -gt "${LAG:-0}" ]] || exit 1
cat "$MANIFESTS/${3##*:}" 2>/dev/null
EOF
cat > "$fake_bin_dir/gh" <<'EOF'
#!/usr/bin/env bash
echo "gh $*" >> "$CALL_LOG"
[[ "$1 $2" == "release view" ]] || exit 9
[[ "$(wc -l < "$CALL_LOG")" -gt "${LAG:-0}" ]] || exit 1
jq -r "${@: -1}" "$ASSETS_JSON"
EOF
chmod +x "$fake_bin_dir"/*
export PATH="$fake_bin_dir:$PATH"
export RETRY_DELAY=0
export RETRY_ATTEMPTS=3

run() {
  : > "$CALL_LOG"
  status=0
  bash "$verify_script" "$@" >"$tmpdir/stdout" 2>"$tmpdir/stderr" || status=$?
}
calls() {
  wc -l < "$CALL_LOG" | tr -d ' '
}
sha256() {
  shasum -a 256 "$1" | cut -d' ' -f1
}

for name in one two absent-a absent-b; do
  mkdir "$tmpdir/$name"
  printf '{"name":"@scope/%s","version":"1.2.3"}\n' "$name" > "$tmpdir/$name/package.json"
  echo A > "$tmpdir/$name/content"
done
run npm "$tmpdir/one" "$tmpdir/two"
[[ "$status" -eq 0 && "$(calls)" -eq 4 ]]
LAG=1 run npm "$tmpdir/one" "$tmpdir/two"
[[ "$status" -eq 0 && "$(calls)" -eq 5 ]]
# Packages of two builds.
echo B > "$tmpdir/two/content"
run npm "$tmpdir/one" "$tmpdir/two"
[[ "$status" -ne 0 ]]
grep -q '^1 of 2 npm items are not verified:$' "$tmpdir/stderr"
grep -q '^  @scope/two@1.2.3: npm has the content of another build$' "$tmpdir/stderr"
run npm "$tmpdir/absent-a" "$tmpdir/one" "$tmpdir/absent-b" "$tmpdir/nowhere"
[[ "$status" -ne 0 ]]
grep -q '^3 of 4 npm items are not verified:$' "$tmpdir/stderr"
grep -q '^  @scope/absent-a@1.2.3: not on the npm registry$' "$tmpdir/stderr"
grep -q '^  @scope/absent-b@1.2.3: not on the npm registry$' "$tmpdir/stderr"
grep -q '^  .*/nowhere: its name and version could not be read$' "$tmpdir/stderr"
NPM_BROKEN=1 run npm "$tmpdir/one"
[[ "$status" -ne 0 ]]
grep -q '^  @scope/one@1.2.3: its state on npm could not be determined$' "$tmpdir/stderr"

tool_dir="$tmpdir/tools"
mkdir "$tool_dir"
for name in kosi-linux-amd64 kosi-windows-amd64.exe kosi-portable.jar; do
  printf '%s' "$name" > "$tool_dir/$name"
  printf 'x\n' > "$tool_dir/$name.sha256"
  tag="${name%.exe}"
  printf '{"layers":[{"digest":"sha256:%s"},{"digest":"sha256:0"}]}' "$(sha256 "$tool_dir/$name")" \
    > "$MANIFESTS/${tag%.jar}"
  cp "$MANIFESTS/${tag%.jar}" "$MANIFESTS/${tag%.jar}-4.8.1"
done
export HELPER_VERSION=4.8.1
run ghcr ghcr.io/o/r "$tool_dir" 'kosi-*'
[[ "$status" -eq 0 && "$(calls)" -eq 6 ]]
grep -Fxq 'oras manifest fetch ghcr.io/o/r:kosi-portable' "$CALL_LOG"
grep -Fxq 'oras manifest fetch ghcr.io/o/r:kosi-portable-4.8.1' "$CALL_LOG"
LAG=2 run ghcr ghcr.io/o/r "$tool_dir" 'kosi-*'
[[ "$status" -eq 0 && "$(calls)" -eq 8 ]]
# The tag without a version can hold a newer release, and no older one.
newer='{"layers":[],"annotations":{"org.opencontainers.image.version":"VERSION"}}'
echo "${newer/VERSION/4.10.0}" > "$MANIFESTS/kosi-portable"
run ghcr ghcr.io/o/r "$tool_dir" 'kosi-*'
[[ "$status" -eq 0 ]]
echo "${newer/VERSION/4.8.0}" > "$MANIFESTS/kosi-portable"
run ghcr ghcr.io/o/r "$tool_dir" 'kosi-*'
[[ "$status" -ne 0 ]]
grep -q '^  ghcr.io/o/r:kosi-portable: no layer has the digest ' "$tmpdir/stderr"
rm "$MANIFESTS/kosi-portable" "$MANIFESTS/kosi-portable-4.8.1"
printf 'rebuilt' > "$tool_dir/kosi-linux-amd64"
run ghcr ghcr.io/o/r "$tool_dir" 'kosi-*'
[[ "$status" -ne 0 ]]
grep -q '^2 of 3 ghcr items' "$tmpdir/stderr"
grep -q '^  ghcr.io/o/r:kosi-portable-4.8.1: the manifest could not be fetched$' "$tmpdir/stderr"
grep -q "^  ghcr.io/o/r:kosi-linux-amd64-4.8.1: no layer has the digest sha256:$(sha256 "$tool_dir/kosi-linux-amd64") " "$tmpdir/stderr"
run ghcr ghcr.io/o/r "$tool_dir" 'nothing-*'
[[ "$status" -ne 0 && "$(calls)" -eq 0 ]]

files=("$tool_dir/kosi-linux-amd64" "$tool_dir/kosi-windows-amd64.exe" "$tool_dir/kosi-portable.jar")
# asset <file> [digest], where the digest defaults to the right one.
asset() {
  printf '{"name":"%s","size":%d,"digest":"%s"}' "${1##*/}" "$(wc -c < "$1")" "${2-sha256:$(sha256 "$1")}"
}
printf '{"isDraft":false,"assets":[%s,%s,%s]}' "$(asset "${files[0]}")" "$(asset "${files[1]}")" "$(asset "${files[2]}")" > "$ASSETS_JSON"
LAG=1 run assets v1 "${files[@]}"
[[ "$status" -eq 0 && "$(calls)" -eq 3 ]]
cp "$ASSETS_JSON" "$tmpdir/complete.json"
sed 's/"isDraft":false/"isDraft":true/' "$tmpdir/complete.json" > "$ASSETS_JSON"
run assets v1 "${files[@]}"
[[ "$status" -ne 0 ]]
grep -q '^  release v1 is a draft, which nobody can download$' "$tmpdir/stderr"
cp "$tmpdir/complete.json" "$ASSETS_JSON"
LAG=99 run assets v1 "${files[@]}"
[[ "$status" -ne 0 ]]
grep -q '^  release v1 could not be read' "$tmpdir/stderr"
printf '{"isDraft":false,"assets":[%s,%s]}' "$(asset "${files[0]}" sha256:bad)" "$(asset "${files[1]}" "")" > "$ASSETS_JSON"
run assets v1 "${files[@]}"
[[ "$status" -ne 0 ]]
grep -q '^  kosi-linux-amd64: release v1 has size 7, digest sha256:bad, expected digest sha256:' "$tmpdir/stderr"
grep -q '^  kosi-windows-amd64.exe: release v1 has size 22, digest unknown, ' "$tmpdir/stderr"
grep -q '^  kosi-portable.jar: not in release v1$' "$tmpdir/stderr"

for arguments in "" "npm" "ghcr repo dir" "assets v1" "other x"; do
  # shellcheck disable=SC2086
  run $arguments
  [[ "$status" -ne 0 && "$(calls)" -eq 0 ]]
done

echo "verify-release test passed"
