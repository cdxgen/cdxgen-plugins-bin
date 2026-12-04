#!/bin/sh
# fetch-x-tools-arm.sh fetches the labelled vet-analyzer testdata of
# golang.org/x/tools, the suites whose // want comments say which lines must
# be flagged, for manual triage of the labelled arm the memory-safety plan
# describes. The commit is the tag golem's own go.mod requires, so the
# triaged sources and golem's dependency cannot drift apart.
#
# Nothing in the test suite or the gates invokes this script. The comparison
# harness runs offline over the local corpus (internal/vetarm, documents in
# testdata/arms/), and the labelled suites are read in place only when
# someone chooses to score them.
#
# The script needs the network when it runs; that is its point.
#
# Usage: scripts/fetch-x-tools-arm.sh <destination-directory>

set -eu

# The v0.50.0 tag of golang.org/x/tools; go.mod requires v0.50.0 and go.sum
# carries the same version. Verify a fetched tree against this commit.
COMMIT=265dd1a6ecf0ee85548c7a8d1787d25fc5675e06

if [ "$#" -ne 1 ]; then
    echo "usage: $0 <destination-directory>" >&2
    exit 2
fi
dest=$1
mkdir -p "$dest"

url="https://github.com/golang/tools/archive/${COMMIT}.tar.gz"
echo "fetching ${url}"
# Both members hold the analyzers' labelled fixtures: unsafeptr's uintptr
# round-trip table and cgocall's pointer-passing cases, each with the // want
# comments a triage scores golem's corpus against.
curl -fsSL "$url" | tar -xz -C "$dest" --strip-components=1 \
    "tools-${COMMIT}/go/analysis/passes/unsafeptr/testdata" \
    "tools-${COMMIT}/go/analysis/passes/cgocall/testdata"

echo "wrote ${dest}/go/analysis/passes/unsafeptr/testdata"
echo "wrote ${dest}/go/analysis/passes/cgocall/testdata"
echo "Score the // want comments against testdata/arms/vet-comparison.md, the committed record of the run this triage feeds."
