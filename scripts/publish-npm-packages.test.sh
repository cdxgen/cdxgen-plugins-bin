#!/usr/bin/env bash
set -euo pipefail

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
publish_script="$script_dir/publish-npm-packages.sh"

tmpdir="$(mktemp -d)"
trap 'rm -rf "$tmpdir"' EXIT

fake_bin_dir="$tmpdir/bin"
mkdir -p "$fake_bin_dir"
export NPM_LOG="$tmpdir/npm.log"
export REGISTRY="$tmpdir/registry"

# The fake registry is a file of published specs, each with its integrity, which
# stands for the file "content" of a package. VIEW_FAILURES makes the first
# lookups fail with a network error. PUBLISH_FAILURES makes the first publishes
# of BAD_PACKAGE fail, and with LOST_RESPONSE the failing publish still lands.
# LATEST is the version that has the tag "latest".
cat > "$fake_bin_dir/npm" <<'EOF'
#!/usr/bin/env bash
spec_here() { node -p 'const p = JSON.parse(require("fs").readFileSync("package.json")); p.name + "@" + p.version'; }
integrity_here() { echo "sha512-$(shasum -a 256 < content | cut -d' ' -f1)"; }
case "$1" in
  view)
    if [[ "$3" == dist-tags.latest ]]; then
      echo "${LATEST:-}"
      exit 0
    fi
    [[ "$3" == dist.integrity ]] || exit 9
    echo "view $2" >> "$NPM_LOG"
    if [[ "$(grep -c '^view ' "$NPM_LOG")" -le "${VIEW_FAILURES:-0}" ]]; then
      echo "npm error code ECONNRESET" >&2
      exit 1
    fi
    if grep -Fq -- "$2 " "$REGISTRY"; then
      grep -F -- "$2 " "$REGISTRY" | cut -d' ' -f2
    elif [[ -z "${EMPTY_WHEN_ABSENT:-}" ]]; then
      printf 'npm error code E404\nnpm error 404 No match found\n' >&2
      exit 1
    fi
    ;;
  *)
    if [[ "$*" == "pack --dry-run --json "* ]]; then
      printf '[{"integrity":"%s"}]\n' "$(integrity_here)"
      exit 0
    fi
    spec="$(spec_here)"
    echo "$* $spec" >> "$NPM_LOG"
    [[ "$*" != *--dry-run* ]] || exit 0
    if [[ "$spec" == "${BAD_PACKAGE:-}"@* ]] &&
      [[ "$(grep -c "^publish .* $spec\$" "$NPM_LOG")" -le "${PUBLISH_FAILURES:-0}" ]]; then
      [[ -z "${LOST_RESPONSE:-}" ]] || echo "$spec $(integrity_here)" >> "$REGISTRY"
      echo "npm error code E500" >&2
      exit 1
    fi
    echo "$spec $(integrity_here)" >> "$REGISTRY"
    ;;
esac
EOF
chmod +x "$fake_bin_dir/npm"
export PATH="$fake_bin_dir:$PATH"
export RETRY_DELAY=0
export RETRY_ATTEMPTS=3

for name in one two three; do
  mkdir -p "$tmpdir/$name"
  printf '{"name":"@scope/%s","version":"1.2.3"}\n' "$name" > "$tmpdir/$name/package.json"
  echo "build A" > "$tmpdir/$name/content"
done
build() {
  local name
  for name in one two three; do echo "build $1" > "$tmpdir/$name/content"; done
}
built_a="sha512-$(echo "build A" | shasum -a 256 | cut -d' ' -f1)"

# run <registry> <args...>; environment variables steer the fake.
run() {
  printf '%s\n' "$1" > "$REGISTRY"
  shift
  rerun "$@"
}
# The registry stays as the previous run left it.
rerun() {
  : > "$NPM_LOG"
  status=0
  bash "$publish_script" "$@" >"$tmpdir/stdout" 2>"$tmpdir/stderr" || status=$?
}
publishes() {
  grep -c "^publish --provenance --access=public @scope/$1@1.2.3\$" "$NPM_LOG" || true
}

# Only the version that the registry lacks is published.
run "@scope/one@1.2.3 $built_a" "$tmpdir/one" "$tmpdir/two"
[[ "$status" -eq 0 && "$(publishes one)" -eq 0 && "$(publishes two)" -eq 1 ]]
grep -q '@scope/one@1.2.3 is already published' "$tmpdir/stdout"

EMPTY_WHEN_ABSENT=1 run "" "$tmpdir/one"
[[ "$status" -eq 0 && "$(publishes one)" -eq 1 ]]

# A lookup that fails is repeated. While it fails, nothing is published, and the
# package does not count as done.
VIEW_FAILURES=2 run "" "$tmpdir/one"
[[ "$status" -eq 0 && "$(publishes one)" -eq 1 && "$(grep -c '^view' "$NPM_LOG")" -eq 4 ]]
VIEW_FAILURES=99 run "" "$tmpdir/one"
[[ "$status" -ne 0 && "$(publishes one)" -eq 0 ]]
grep -q '^1 of 1 packages could not be checked, so nothing is published: @scope/one@1.2.3$' "$tmpdir/stderr"

BAD_PACKAGE=@scope/one PUBLISH_FAILURES=1 run "" "$tmpdir/one"
[[ "$status" -eq 0 && "$(publishes one)" -eq 2 ]]

# A publish that landed without a response is not repeated.
BAD_PACKAGE=@scope/one PUBLISH_FAILURES=1 LOST_RESPONSE=1 run "" "$tmpdir/one"
[[ "$status" -eq 0 && "$(publishes one)" -eq 1 ]]

# The remaining platform packages are published after one fails, and the failed
# one is named. The last package needs the others, so it waits for the rerun.
all=("$tmpdir/one" "$tmpdir/two" "$tmpdir/three")
BAD_PACKAGE=@scope/one PUBLISH_FAILURES=99 run "" "${all[@]}"
[[ "$status" -ne 0 && "$(publishes one)" -eq 3 && "$(publishes two)" -eq 1 && "$(publishes three)" -eq 0 ]]
grep -Fq "2 of 3 packages failed: @scope/one@1.2.3 @scope/three@1.2.3" "$tmpdir/stderr"
rerun "${all[@]}"
[[ "$status" -eq 0 && "$(publishes one)" -eq 1 && "$(publishes two)" -eq 0 && "$(publishes three)" -eq 1 ]]
rerun --check "${all[@]}"
[[ "$status" -eq 0 && "$(grep -vc '^view' "$NPM_LOG")" -eq 0 ]]

# A second build of the version publishes nothing, whatever is missing, and the
# first build can still be finished.
BAD_PACKAGE=@scope/two PUBLISH_FAILURES=99 run "" "${all[@]}"
build B
for mode in "" --check; do
  rerun ${mode:+"$mode"} "${all[@]}"
  [[ "$status" -ne 0 && "$(grep -vc '^view' "$NPM_LOG")" -eq 0 ]]
  grep -Fq "1 of 3 packages are on npm with the content of another build, so nothing is published: @scope/one@1.2.3" "$tmpdir/stderr"
done
rerun --dry-run "${all[@]}"
[[ "$status" -eq 0 ]]
build A
rerun "${all[@]}"
[[ "$status" -eq 0 && "$(sort "$REGISTRY" | grep -c " $built_a\$")" -eq 3 ]]

# A directory without a package stops the run before anything is published.
run "" "$tmpdir/one" "$tmpdir/absent"
[[ "$status" -ne 0 && "$(publishes one)" -eq 0 ]]

# An older release does not take the tag "latest", which npm would refuse.
LATEST=1.10.0 run "" "$tmpdir/one"
[[ "$status" -eq 0 ]]
grep -Fxq 'publish --provenance --access=public --tag release-1.2 @scope/one@1.2.3' "$NPM_LOG"
LATEST=1.2.2 run "" "$tmpdir/one"
[[ "$status" -eq 0 && "$(publishes one)" -eq 1 ]]

# A dry run never publishes.
VIEW_FAILURES=1 run "@scope/one@1.2.3 $built_a" --dry-run "$tmpdir/one" "$tmpdir/two"
[[ "$status" -eq 0 ]]
[[ "$(grep -v '^view' "$NPM_LOG")" == $'pack --dry-run @scope/one@1.2.3\npublish --dry-run @scope/two@1.2.3' ]]
VIEW_FAILURES=99 run "" --dry-run "$tmpdir/one"
[[ "$status" -ne 0 && "$(grep -vc '^view' "$NPM_LOG")" -eq 0 ]]

run "" --dry-run
[[ "$status" -ne 0 ]]
run "" --dryrun "$tmpdir/one"
[[ "$status" -ne 0 && ! -s "$NPM_LOG" ]]

echo "publish-npm-packages test passed"
