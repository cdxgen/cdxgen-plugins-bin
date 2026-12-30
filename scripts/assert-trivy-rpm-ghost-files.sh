#!/usr/bin/env bash
# Checks that the GhostInstalledFile properties of a trivy-cdxgen SBOM name the
# same paths as the %ghost entries of the rpm database it was made from. The
# second argument is a file with the output of this query:
#
#   rpm -qa --qf '[%{=NAME}@%{=VERSION}-%{=RELEASE}.%{=ARCH}|%{FILENAMES}|%{FILEFLAGS:fflags}\n]'
#
# Every package has to come from the distribution's vendor, because Trivy does
# not list the files of third-party packages.
set -euo pipefail
export LC_ALL=C

if [[ $# -ne 2 ]]; then
  echo "Usage: $0 SBOM_JSON RPM_FILE_LIST" >&2
  exit 2
fi

workdir="$(mktemp -d)"
trap 'rm -rf "$workdir"' EXIT

# Prints "<package id>|<path>" for every property with the given name.
sbom_paths() {
  jq -r --arg name "aquasecurity:trivy:$2" '.components[]
    | ([.properties[]? | select(.name == "aquasecurity:trivy:PkgID") | .value][0]) as $id
    | .properties[]? | select(.name == $name) | "\($id)|\(.value)"' "$1" | sort -u
}

awk -F'|' '{ print $1 "|" $2 }' "$2" | sort -u > "$workdir/rpm-files"
awk -F'|' '$3 ~ /g/ { print $1 "|" $2 }' "$2" | sort -u > "$workdir/rpm-ghosts"
sbom_paths "$1" InstalledFile > "$workdir/sbom-files"
sbom_paths "$1" GhostInstalledFile > "$workdir/sbom-ghosts"

if [[ ! -s "$workdir/rpm-ghosts" ]]; then
  echo "The rpm file list has no ghost paths, so there is nothing to compare" >&2
  exit 1
fi

for kind in files ghosts; do
  if ! diff "$workdir/rpm-$kind" "$workdir/sbom-$kind" > "$workdir/diff"; then
    echo "The $kind of the rpm database (<) and the SBOM (>) differ:" >&2
    head -n 20 "$workdir/diff" >&2
    exit 1
  fi
done
echo "The SBOM marks all $(wc -l < "$workdir/rpm-ghosts") ghost paths among $(wc -l < "$workdir/rpm-files") installed files"
