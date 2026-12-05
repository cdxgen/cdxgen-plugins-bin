#!/usr/bin/env bash
# jdk-foreign-assert.sh — run the jdk-foreign corpus arm and assert the
# negative-control property: the run FAILS when any memory-safety finding at
# or above the entry's `min_gated_confidence` (medium for this arm) appears
# on the JDK foreign test sources, naming the
# offending rule ids and files as false-positive candidates (issue 187's
# done-when). Findings the entry lists under `known_findings` (deliberate
# misuse in the JDK's own negative tests) are not counted, and an entry that
# no longer fires fails the run as stale. The assertion itself lives in the corpus runner: the entry's
# `max_high_findings = 0` is enforced by the bench row (modules/kosi-corpus
# NegativeControlGate, read in BenchRunner.runSlot), so this script is the
# runner that drives it: it fetches the pin if the cache is missing, then
# runs the same bench the `jdkForeign` gradle task runs, and the bench's
# exit code is the assertion's verdict.
#
# The arm is LOCAL-ONLY (the JVM arms split, issue 189): nothing in CI runs
# this tier. A cache fetched by scripts/fetch-jdk-foreign.sh satisfies the
# bench's pinned-sha check; a missing cache is fetched first, and a fetch
# that cannot resolve the pin refuses with exit 2 before anything runs.
#
# Usage:
#   scripts/jdk-foreign-assert.sh                    # fetch if needed, run, assert
#   scripts/jdk-foreign-assert.sh --no-fetch         # refuse if the cache is missing
#
# The bench reads the arm from <repo root>/.corpus-cache/jdk-foreign only, so
# this script offers no way to point it elsewhere.
#
# Exit codes: 0 the arm carried no finding at the gated confidence beyond its known findings; 1 the bench
# failed (expectations, including the negative-control gate); 2 usage error
# or refused; anything else the underlying gradle/bench exit code.
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

slug="jdk-foreign"
sparse_dir="test/jdk/java/foreign"
cache_root="$repo_root/.corpus-cache"
fetch=1

usage() {
  cat <<'USAGE'
jdk-foreign-assert.sh — run the jdk-foreign corpus arm and fail when any
memory-safety finding at or above the entry's min_gated_confidence (medium)
appears on the JDK foreign tests, apart from the entry's known_findings, and
when a known finding stops firing.

Usage:
  scripts/jdk-foreign-assert.sh [--no-fetch]

Exit codes: 0 clean; 1 the bench failed (the gate names rule ids and files);
2 usage error or refused.
USAGE
}

while [ $# -gt 0 ]; do
  case "$1" in
    --help|-h)
      usage
      exit 0
      ;;
    --no-fetch)
      fetch=0
      shift
      ;;
    *)
      echo "jdk-foreign-assert.sh: unknown argument '$1'" >&2
      usage >&2
      exit 2
      ;;
  esac
done

cache="$cache_root/$slug"

# The arm needs the sparse checkout, not just any directory: a cache without
# the foreign test tree would measure nothing and the assertion would pass
# vacuously. Refuse and name the fetch script rather than analyse an empty
# tree (the R73 lesson: a silent measurement of nothing is worse than a
# refusal).
if [ ! -d "$cache/$sparse_dir" ]; then
  if [ "$fetch" = 1 ]; then
    echo "jdk-foreign-assert.sh: no cache with $sparse_dir under $cache_root; fetching the pin first"
    bash "$repo_root/scripts/fetch-jdk-foreign.sh"
    if [ ! -d "$cache/$sparse_dir" ]; then
      echo "jdk-foreign-assert.sh: refusing: the fetch left no $sparse_dir under $cache" >&2
      exit 2
    fi
  else
    echo "jdk-foreign-assert.sh: refusing: $cache carries no $sparse_dir; run scripts/fetch-jdk-foreign.sh first" >&2
    exit 2
  fi
fi

# The bench run is the assertion. A finding at or above the entry's gated
# confidence, past the entry's ceiling, fails the row, and the bench fails the build, printing the gate's
# lines: rule id, file, line.
cd "$repo_root"
if ./gradlew jdkForeign --console=plain; then
  echo "jdk-foreign-assert.sh: PASS: no memory-safety finding at the gated confidence on the jdk-foreign arm"
else
  status=$?
  echo "jdk-foreign-assert.sh: FAILED: the arm's bench exited $status (gate violations above name the rule ids and files)" >&2
  exit "$status"
fi
