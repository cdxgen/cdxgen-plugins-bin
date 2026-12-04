#!/usr/bin/env bash
# fetch-jdk-foreign.sh — fetch the jdk-foreign corpus arm into the shared
# corpus cache: a SPARSE, DEPTH-LIMITED checkout of the openjdk/jdk
# repository at a pinned GA tag, carrying only test/jdk/java/foreign, the
# tree the FFM rules' negative control reads (corpus.toml, tier `jdk`,
# slug jdk-foreign). The cache lands at .corpus-cache/jdk-foreign/ — the
# directory every repo tier shares — with its HEAD at the commit the
# manifest pins, which is what lets `kosi bench --tier jdk` materialize the
# arm without a full clone (a full openjdk/jdk clone is gigabytes; this
# fetch is a few megabytes of test sources).
#
# The pin resolves BEFORE anything is fetched: `git ls-remote` peels the
# GA tag to its commit, and a pin that resolves to nothing (a typo, a tag
# renamed upstream) or a remote that cannot be reached fails the script
# with exit 2 before the cache is touched. The resolved commit must also
# equal corpus.toml's pinned sha for the slug — a manifest and a cache that
# disagree would send the bench off to a full clone, so the disagreement is
# a refusal here, not a surprise later.
#
# Usage:
#   scripts/fetch-jdk-foreign.sh                     # fetch the pinned GA tag
#   scripts/fetch-jdk-foreign.sh --tag <pin>         # resolve a different tag
#   scripts/fetch-jdk-foreign.sh --force             # replace an off-sha cache
#
# Flags:
#   --tag <pin>        the tag to resolve (default: the pinned GA tag below)
#   --repo <url>       the repository (default: https://github.com/openjdk/jdk);
#                      a file:// URL or local path makes the fetch offline, which
#                      is how the no-network tests drive this script
#   --cache-root <dir> where <slug>/ lands (default: <repo root>/.corpus-cache);
#                      the bench reads only <repo root>/.corpus-cache/<slug>, so
#                      any other root is for tests of this script
#   --manifest <file>  the corpus manifest holding the pinned sha
#                      (default: <repo root>/corpus.toml)
#   --force            replace an existing cache even when its HEAD is not the
#                      resolved commit
#
# Exit codes: 0 fetched (or already present) at the pinned commit; 2 usage
# error or refused pin (nothing fetched).
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

# The pinned GA tag and the manifest sha it must resolve to. Both move
# together when the pin is advanced: the tag here, the commit in corpus.toml,
# and the script refuses a fetch where the two disagree.
slug="jdk-foreign"
default_pin="jdk-25-ga"
sparse_dir="test/jdk/java/foreign"
repo_url="https://github.com/openjdk/jdk"
manifest_file="$repo_root/corpus.toml"
cache_root="$repo_root/.corpus-cache"
pin="$default_pin"
force=0

usage() {
  cat <<'USAGE'
fetch-jdk-foreign.sh — fetch the jdk-foreign corpus arm: a sparse,
depth-limited checkout of openjdk/jdk at a pinned GA tag, only
test/jdk/java/foreign, into .corpus-cache/jdk-foreign.

Usage:
  scripts/fetch-jdk-foreign.sh [--tag <pin>] [--repo <url>] [--force]
      [--cache-root <dir>] [--manifest <file>]

Exit codes: 0 fetched (or already present) at the pinned commit; 2 usage
error or refused pin.
USAGE
}

while [ $# -gt 0 ]; do
  case "$1" in
    --help|-h)
      usage
      exit 0
      ;;
    --tag)
      [ $# -ge 2 ] || { echo "fetch-jdk-foreign.sh: --tag needs a value" >&2; usage >&2; exit 2; }
      pin="$2"
      shift 2
      ;;
    --repo)
      [ $# -ge 2 ] || { echo "fetch-jdk-foreign.sh: --repo needs a value" >&2; usage >&2; exit 2; }
      repo_url="$2"
      shift 2
      ;;
    --cache-root)
      [ $# -ge 2 ] || { echo "fetch-jdk-foreign.sh: --cache-root needs a value" >&2; usage >&2; exit 2; }
      cache_root="$2"
      shift 2
      ;;
    --manifest)
      [ $# -ge 2 ] || { echo "fetch-jdk-foreign.sh: --manifest needs a value" >&2; usage >&2; exit 2; }
      manifest_file="$2"
      shift 2
      ;;
    --force)
      force=1
      shift
      ;;
    *)
      echo "fetch-jdk-foreign.sh: unknown argument '$1'" >&2
      usage >&2
      exit 2
      ;;
  esac
done

cache="$cache_root/$slug"
[ -n "$cache" ] || { echo "fetch-jdk-foreign.sh: cache directory resolved empty, refusing" >&2; exit 2; }

# 1. Resolve the pin to a COMMIT (peeling an annotated GA tag with ^{}), and
#    refuse cleanly when it resolves to nothing. Nothing has been fetched at
#    this point; a typo'd pin must not cost a clone. `refs/tags/<pin>` alone
#    would return the TAG object sha for an annotated tag, which is not what
#    the working tree lands on, so the peeled line wins and the plain line is
#    the lightweight-tag fallback.
if ! ls_out="$(git ls-remote --tags "$repo_url" "refs/tags/$pin" "refs/tags/$pin^{}" 2>&1)"; then
  echo "fetch-jdk-foreign.sh: cannot reach $repo_url to resolve pin '$pin'; refusing (git output below)" >&2
  printf '%s\n' "$ls_out" | sed 's/^/  /' >&2
  exit 2
fi
commit="$(printf '%s\n' "$ls_out" | awk '/\^\{\}$/ { print $1; exit }')"
if [ -z "$commit" ]; then
  commit="$(printf '%s\n' "$ls_out" | awk -v ref="refs/tags/$pin" '$2 == ref { print $1; exit }')"
fi
if [ -z "$commit" ]; then
  echo "fetch-jdk-foreign.sh: pin '$pin' resolves to no tag in $repo_url; refusing (the manifest pin and this script's --tag must both move together)" >&2
  exit 2
fi

# 2. The manifest pin must agree. Read the sha out of corpus.toml for this
#    slug the way warm-corpus-classpath.sh reads its pins: records flush at
#    the NEXT [[fixtures]] table, because a table's repo/sha lines follow its
#    slug line.
if [ ! -f "$manifest_file" ]; then
  echo "fetch-jdk-foreign.sh: manifest '$manifest_file' not found; refusing" >&2
  exit 2
fi
manifest_sha="$(awk '
  function flush() { if (slug_s == "'"$slug"'") print sha_s }
  /^\[\[fixtures\]\]/ { flush(); slug_s=""; sha_s="" }
  /^[ \t]*slug[ \t]*=/ { v=$0; sub(/^[^=]*=/, "", v); gsub(/[" \t]/, "", v); slug_s=v }
  /^[ \t]*sha[ \t]*=/  { v=$0; sub(/^[^=]*=/, "", v); gsub(/[" \t]/, "", v); sha_s=v }
  END { flush() }
' "$manifest_file")"
if [ -z "$manifest_sha" ]; then
  echo "fetch-jdk-foreign.sh: no '$slug' entry with a pinned sha in '$manifest_file'; refusing" >&2
  exit 2
fi
if [ "$manifest_sha" != "$commit" ]; then
  echo "fetch-jdk-foreign.sh: refusing: pin '$pin' resolves to $commit but '$manifest_file' pins $manifest_sha for $slug." >&2
  echo "  Update corpus.toml's sha (and this script's default pin) together, or pass --tag matching the manifest." >&2
  exit 2
fi

# 3. A cache already at the commit WITH the sparse directory needs nothing;
#    an off-sha cache is a refusal unless --force said otherwise (the bench
#    would re-clone behind a silently stale cache, so the stale state is
#    never quiet). A cache at the right commit whose sparse directory has
#    been deleted is repaired in place with the sparse-checkout step below.
if [ -d "$cache/.git" ] && [ "$force" != 1 ]; then
  head_sha="$(git -C "$cache" rev-parse HEAD 2>/dev/null || true)"
  if [ "$head_sha" != "$commit" ]; then
    echo "fetch-jdk-foreign.sh: refusing: $cache exists at ${head_sha:-an unreadable HEAD}, not $commit; pass --force to replace it" >&2
    exit 2
  fi
  if [ -d "$cache/$sparse_dir" ]; then
    echo "fetch-jdk-foreign.sh: cache already at $commit: $cache"
    exit 0
  fi
  echo "fetch-jdk-foreign.sh: cache at $commit lacks $sparse_dir; fetching it again"
  force=1
fi
if [ "$force" = 1 ] && [ -d "$cache" ]; then
  rm -rf "$cache"
fi

# 4. The fetch itself: depth 1 at the tag, blob-filtered so only the cone's
#    blobs download, then the cone narrowed to the foreign test directory.
mkdir -p "$cache_root"
if ! git clone --quiet --depth 1 --branch "$pin" --filter=blob:none --sparse \
    "$repo_url" "$cache"; then
  echo "fetch-jdk-foreign.sh: refusing: the depth-1 sparse clone at pin '$pin' failed (git output above)" >&2
  exit 2
fi
if ! git -C "$cache" sparse-checkout set "$sparse_dir"; then
  echo "fetch-jdk-foreign.sh: refusing: sparse-checkout of $sparse_dir failed (git output above)" >&2
  exit 2
fi
fetched_sha="$(git -C "$cache" rev-parse HEAD 2>/dev/null || true)"
if [ "$fetched_sha" != "$commit" ]; then
  echo "fetch-jdk-foreign.sh: refusing: the clone of tag '$pin' is at ${fetched_sha:-an unreadable HEAD}, not the resolved commit $commit (the tag moved during the fetch)" >&2
  exit 2
fi

# 5. Verify the layout the arm promises. A checkout without the directory is
#    a fetch that fetched the wrong thing (a moved upstream path, a sparse
#    mismatch); the arm must refuse rather than analyse an empty tree.
if [ ! -d "$cache/$sparse_dir" ]; then
  echo "fetch-jdk-foreign.sh: refusing: the fetched tree carries no $sparse_dir (sparse-checkout mismatch)" >&2
  exit 2
fi
files="$(find "$cache/$sparse_dir" -type f \( -name '*.java' -o -name '*.kt' \) | wc -l | tr -d ' ')"
echo "fetch-jdk-foreign.sh: fetched $slug at $commit ($files source file(s) under $sparse_dir)"
echo "fetch-jdk-foreign.sh: manifest sha matches: $manifest_sha"
