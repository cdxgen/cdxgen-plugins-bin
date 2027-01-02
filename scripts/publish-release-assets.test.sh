#!/usr/bin/env bash
set -euo pipefail

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
publish_script="$script_dir/publish-release-assets.sh"

tmpdir="$(mktemp -d)"
trap 'rm -rf "$tmpdir"' EXIT

fake_bin_dir="$tmpdir/bin"
mkdir -p "$fake_bin_dir"
export GH_LOG="$tmpdir/gh.log"
export RELEASE="$tmpdir/release"

# The fake release is a directory of assets. VIEW_FAILURES makes the first views
# fail with a server error. An upload that includes BAD_FILE fails UPLOAD_FAILURES
# times. CONCURRENT_CREATE makes creation fail because the release then exists.
# The release is a draft while DRAFT exists. LATEST is the latest release, and
# there is none without it.
export DRAFT="$tmpdir/draft"
cat > "$fake_bin_dir/gh" <<'EOF'
#!/usr/bin/env bash
echo "$*" >> "$GH_LOG"
case "$2" in
  view)
    if [[ "$3" == --json ]]; then
      [[ -n "${LATEST:-}" ]] || { echo "release not found" >&2; exit 1; }
      echo "$LATEST"
      exit 0
    fi
    if [[ "$(grep -c '^release view' "$GH_LOG")" -le "${VIEW_FAILURES:-0}" ]]; then
      echo "HTTP 502: Bad Gateway" >&2
      exit 1
    fi
    if [[ ! -d "$RELEASE" ]]; then
      echo "release not found" >&2
      exit 1
    fi
    if [[ "$*" == *"--json isDraft"* ]]; then
      [[ -e "$DRAFT" ]] && echo true || echo false
    fi
    [[ "$*" == *"--json assets"* ]] || exit 0
    for asset in "$RELEASE"/*; do
      [[ -f "$asset" ]] || continue
      digest="\"sha256:$(shasum -a 256 "$asset" | cut -d' ' -f1)\""
      [[ -z "${NO_DIGEST:-}" ]] || digest=null
      printf '{"name":"%s","size":%d,"digest":%s}\n' "${asset##*/}" "$(wc -c < "$asset")" "$digest"
    done | jq -s '{assets: .}' | jq -r "${@: -1}"
    ;;
  create)
    mkdir "$RELEASE"
    [[ "$*" != *" --draft "* ]] || touch "$DRAFT"
    [[ -z "${CONCURRENT_CREATE:-}" ]] || exit 1
    ;;
  edit)
    rm "$DRAFT"
    ;;
  upload)
    if [[ "$* " == *"/${BAD_FILE:-none} "* ]] &&
      [[ "$(grep -c "^release upload .*/$BAD_FILE " "$GH_LOG")" -le "${UPLOAD_FAILURES:-0}" ]]; then
      echo "HTTP 500" >&2
      exit 1
    fi
    shift 3
    for file in "$@"; do
      [[ "$file" == --clobber ]] || cp "$file" "$RELEASE/"
    done
    ;;
esac
EOF
chmod +x "$fake_bin_dir/gh"
export PATH="$fake_bin_dir:$PATH"
export RETRY_DELAY=0
export RETRY_ATTEMPTS=3

mkdir "$tmpdir/files"
files=()
for number in 01 02 03 04 05 06 07 08 09 10 11 12; do
  printf 'content %s' "$number" > "$tmpdir/files/tool-$number"
  files+=("$tmpdir/files/tool-$number")
done

run() {
  : > "$GH_LOG"
  status=0
  bash "$publish_script" "$@" >"$tmpdir/stdout" 2>"$tmpdir/stderr" || status=$?
}
count() {
  grep -c "^release $1" "$GH_LOG" || true
}

# A missing release is created, and twelve files go up in two batches.
run v1 "${files[@]}"
[[ "$status" -eq 0 && "$(count upload)" -eq 2 ]]
grep -Fxq 'release create v1 --draft --verify-tag --generate-notes' "$GH_LOG"
# It becomes public after the last file.
[[ "$(tail -n 1 "$GH_LOG")" == 'release edit v1 --draft=false --latest=true' ]]
[[ "$(grep -c '^release upload v1 .* --clobber$' "$GH_LOG")" -eq 2 ]]
diff -r "$tmpdir/files" "$RELEASE"

# A second run has nothing to do.
run v1 "${files[@]}"
[[ "$status" -eq 0 && "$(count upload)" -eq 0 && "$(count create)" -eq 0 && "$(count edit)" -eq 0 ]]

# Different content of the same size is uploaded again, and nothing else is.
printf 'CONTENT 03' > "$RELEASE/tool-03"
rm "$RELEASE/tool-12"
run v1 "${files[@]}"
[[ "$status" -eq 0 && "$(count upload)" -eq 1 ]]
grep -Fxq "release upload v1 $tmpdir/files/tool-03 $tmpdir/files/tool-12 --clobber" "$GH_LOG"
diff -r "$tmpdir/files" "$RELEASE"

# Without a digest an asset cannot be compared, so it is uploaded again, once.
NO_DIGEST=1 run v1 "${files[0]}"
[[ "$status" -eq 0 && "$(count upload)" -eq 1 ]]

# After a failed batch only its own files are sent again, one by one.
rm -r "$RELEASE"
BAD_FILE=tool-02 UPLOAD_FAILURES=2 run v1 "${files[@]}"
[[ "$status" -eq 0 && "$(count upload)" -eq 13 ]]
diff -r "$tmpdir/files" "$RELEASE"

# A file that never goes up is named, and the others are all there.
rm -r "$RELEASE"
BAD_FILE=tool-02 UPLOAD_FAILURES=99 run v1 "${files[@]}"
[[ "$status" -ne 0 ]]
[[ "$(tail -n 1 "$tmpdir/stderr")" == "  $tmpdir/files/tool-02" ]]
grep -q '^1 of 12 files could not be uploaded' "$tmpdir/stderr"
[[ "$(find "$RELEASE" -type f | wc -l)" -eq 11 ]]
[[ -e "$DRAFT" && "$(count edit)" -eq 0 ]]

# The next run completes the draft and publishes it. The newest release stays
# the latest one.
LATEST=v1.10.0 run v1.9.0 "${files[@]}"
[[ "$status" -eq 0 && "$(count create)" -eq 0 && "$(count upload)" -eq 1 && ! -e "$DRAFT" ]]
[[ "$(tail -n 1 "$GH_LOG")" == 'release edit v1.9.0 --draft=false --latest=false' ]]
touch "$DRAFT"
LATEST=v1.8.9 run v1.9.0 "${files[@]}"
[[ "$status" -eq 0 && "$(tail -n 1 "$GH_LOG")" == 'release edit v1.9.0 --draft=false --latest=true' ]]

# A server error is not taken for a missing release.
VIEW_FAILURES=2 run v1 "${files[@]}"
[[ "$status" -eq 0 && "$(count create)" -eq 0 ]]
VIEW_FAILURES=99 run v1 "${files[@]}"
[[ "$status" -ne 0 && "$(count create)" -eq 0 && "$(count upload)" -eq 0 ]]

rm -r "$RELEASE"
CONCURRENT_CREATE=1 run v1 "${files[0]}"
[[ "$status" -eq 0 && "$(count create)" -eq 1 && -f "$RELEASE/tool-01" ]]

# Bad arguments are all reported before GitHub is contacted.
mkdir "$tmpdir/other"
cp "${files[0]}" "$tmpdir/other/"
run v1 "${files[0]}" "$tmpdir/other/tool-01" "$tmpdir/absent-a" "$tmpdir/absent-b"
[[ "$status" -ne 0 && ! -s "$GH_LOG" ]]
grep -q 'File not found: .*/absent-a$' "$tmpdir/stderr"
grep -q 'File not found: .*/absent-b$' "$tmpdir/stderr"
grep -q '^More than one file is named: tool-01$' "$tmpdir/stderr"
run v1
[[ "$status" -ne 0 && ! -s "$GH_LOG" ]]

echo "publish-release-assets test passed"
