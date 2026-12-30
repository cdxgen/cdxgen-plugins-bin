#!/usr/bin/env bash
#
# Compress plugin binaries in place with UPX, except Go programs.
#
# Usage:
#   pack-plugin-binary.sh <binary> [<binary> ...]
#
# UPX hides the module list and the function table that Go embeds in a program.
# Vulnerability scanners read both to tell whether a Go advisory applies, so Go
# programs ship as the compiler wrote them. A Go program is recognised by its
# contents, so a new Go helper needs no entry here.
# scripts/check-go-build-info.js checks the finished packages.
set -euo pipefail

if [[ $# -lt 1 ]]; then
  echo "Usage: pack-plugin-binary.sh <binary> [<binary> ...]" >&2
  exit 1
fi

for file in "$@"; do
  if [[ ! -f "$file" ]]; then
    echo "Error: binary not found: $file" >&2
    exit 1
  fi
  # The marker debug/buildinfo looks for at the start of a program's build info.
  if LC_ALL=C grep -qaF $'\xff Go buildinf:' "$file"; then
    echo "Not packing $file: scanners must be able to read a Go program"
    continue
  fi
  # upx declines some binaries, such as those it cannot shrink. They ship
  # unpacked.
  upx -9 --lzma "$file" || true
done
