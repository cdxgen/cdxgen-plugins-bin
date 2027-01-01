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

# The fake registry is a file of published specs. VIEW_FAILURES makes the first
# lookups fail with a network error. PUBLISH_FAILURES makes the first publishes
# of BAD_PACKAGE fail, and with LOST_RESPONSE the failing publish still lands.
cat > "$fake_bin_dir/npm" <<'EOF'
#!/usr/bin/env bash
spec_here() { node -p 'const p = JSON.parse(require("fs").readFileSync("package.json")); p.name + "@" + p.version'; }
case "$1" in
  view)
    echo "view $2" >> "$NPM_LOG"
    if [[ "$(grep -c '^view ' "$NPM_LOG")" -le "${VIEW_FAILURES:-0}" ]]; then
      echo "npm error code ECONNRESET" >&2
      exit 1
    fi
    if grep -Fxq -- "$2" "$REGISTRY"; then
      echo "${2##*@}"
    elif [[ -z "${EMPTY_WHEN_ABSENT:-}" ]]; then
      printf 'npm error code E404\nnpm error 404 No match found\n' >&2
      exit 1
    fi
    ;;
  *)
    spec="$(spec_here)"
    echo "$* $spec" >> "$NPM_LOG"
    [[ "$*" != *--dry-run* ]] || exit 0
    if [[ "$spec" == "${BAD_PACKAGE:-}"@* ]] &&
      [[ "$(grep -c "^publish .* $spec\$" "$NPM_LOG")" -le "${PUBLISH_FAILURES:-0}" ]]; then
      [[ -z "${LOST_RESPONSE:-}" ]] || echo "$spec" >> "$REGISTRY"
      echo "npm error code E500" >&2
      exit 1
    fi
    echo "$spec" >> "$REGISTRY"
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
done

# run <published specs> <args...>; environment variables steer the fake.
run() {
  : > "$NPM_LOG"
  printf '%s\n' "$1" > "$REGISTRY"
  shift
  status=0
  bash "$publish_script" "$@" >"$tmpdir/stdout" 2>"$tmpdir/stderr" || status=$?
}
publishes() {
  grep -c "^publish --provenance --access=public @scope/$1@1.2.3\$" "$NPM_LOG" || true
}

# Only the version that the registry lacks is published.
run "@scope/one@1.2.3" "$tmpdir/one" "$tmpdir/two"
[[ "$status" -eq 0 && "$(publishes one)" -eq 0 && "$(publishes two)" -eq 1 ]]
grep -q '@scope/one@1.2.3 is already published' "$tmpdir/stdout"

EMPTY_WHEN_ABSENT=1 run "" "$tmpdir/one"
[[ "$status" -eq 0 && "$(publishes one)" -eq 1 ]]

# A lookup that fails is repeated. While it fails, nothing is published, and the
# package does not count as done.
VIEW_FAILURES=2 run "" "$tmpdir/one"
[[ "$status" -eq 0 && "$(publishes one)" -eq 1 && "$(grep -c '^view' "$NPM_LOG")" -eq 3 ]]
VIEW_FAILURES=99 run "" "$tmpdir/one"
[[ "$status" -ne 0 && "$(publishes one)" -eq 0 ]]
grep -q 'packages failed: @scope/one@1.2.3$' "$tmpdir/stderr"

BAD_PACKAGE=@scope/one PUBLISH_FAILURES=1 run "" "$tmpdir/one"
[[ "$status" -eq 0 && "$(publishes one)" -eq 2 ]]

# A publish that landed without a response is not repeated.
BAD_PACKAGE=@scope/one PUBLISH_FAILURES=1 LOST_RESPONSE=1 run "" "$tmpdir/one"
[[ "$status" -eq 0 && "$(publishes one)" -eq 1 ]]

# The remaining packages are published after one fails, and the failed ones are
# named, including a directory without a package.
BAD_PACKAGE=@scope/one PUBLISH_FAILURES=99 run "" "$tmpdir/one" "$tmpdir/absent" "$tmpdir/two" "$tmpdir/three"
[[ "$status" -ne 0 && "$(publishes one)" -eq 3 && "$(publishes two)" -eq 1 && "$(publishes three)" -eq 1 ]]
grep -Fq "2 of 4 packages failed: @scope/one@1.2.3 $tmpdir/absent" "$tmpdir/stderr"

# A dry run never publishes.
VIEW_FAILURES=1 run "@scope/one@1.2.3" --dry-run "$tmpdir/one" "$tmpdir/two"
[[ "$status" -eq 0 ]]
[[ "$(grep -v '^view' "$NPM_LOG")" == $'pack --dry-run @scope/one@1.2.3\npublish --dry-run @scope/two@1.2.3' ]]
VIEW_FAILURES=99 run "" --dry-run "$tmpdir/one"
[[ "$status" -ne 0 && "$(grep -vc '^view' "$NPM_LOG")" -eq 0 ]]

run "" --dry-run
[[ "$status" -ne 0 ]]
run "" --dryrun "$tmpdir/one"
[[ "$status" -ne 0 && ! -s "$NPM_LOG" ]]

echo "publish-npm-packages test passed"
