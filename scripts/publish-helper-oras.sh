#!/usr/bin/env bash
set -euo pipefail

readonly HELPER_ARTIFACT_TYPE="application/vnd.cdxgen.plugins.helper.v1"
readonly HELPER_BINARY_MEDIA_TYPE="application/octet-stream"
readonly HELPER_CHECKSUM_MEDIA_TYPE="text/plain"
readonly HELPER_SBOM_MEDIA_TYPE="application/vnd.cyclonedx+json"

HELPER_SCRIPTS_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
readonly HELPER_SCRIPTS_DIR
# shellcheck source=/dev/null
source "$HELPER_SCRIPTS_DIR/retry.sh"

print_usage() {
  cat <<'EOF'
Usage:
  publish-helper-oras.sh <repository> <tool-dir> [binary-glob]

Examples:
  publish-helper-oras.sh ghcr.io/cdxgen/cdxgen-plugins-bin ./plugins/golem 'golem-*'
  publish-helper-oras.sh ghcr.io/cdxgen/cdxgen-plugins-bin ./thirdparty/trustinspector/build 'trustinspector-cdxgen-linuxmusl-*'

Every push is retried; RETRY_ATTEMPTS and RETRY_DELAY are described in retry.sh.
EOF
}

# Prints the path of every helper binary, one per line, leaving out the
# checksum and SBOM files that sit next to them.
list_helper_binaries() {
  local tool_dir="$1"
  local binary_glob="$2"

  if [[ ! -d "$tool_dir" ]]; then
    echo "Tool directory not found: $tool_dir" >&2
    return 1
  fi
  find "$tool_dir" -maxdepth 1 -type f -name "$binary_glob" \
    ! -name '*.sha256' ! -name '*.json' -print | LC_ALL=C sort
}

helper_tag() {
  local tag="${1##*/}"
  tag="${tag%.exe}"
  # The portable jar fallback is tagged by tool name alone, the same way the
  # native-builds cache tags it; an OCI tag may hold a dot, but two spellings
  # of one artifact is how a puller ends up with neither.
  printf '%s\n' "${tag%.jar}"
}

publish_artifacts() {
  local repository="$1"
  local tool_dir="$2"
  local binary_glob="${3:-*}"
  local sbom_file=""
  local binaries binary_path sha_path tag
  local found=0
  local failed_tags=()

  binaries="$(list_helper_binaries "$tool_dir" "$binary_glob")"

  if ! command -v oras >/dev/null 2>&1; then
    echo "oras CLI is required but was not found in PATH" >&2
    exit 1
  fi

  sbom_file="$(find "$tool_dir" -maxdepth 1 -type f -name 'sbom-*.cdx.json' -print -quit || true)"

  while IFS= read -r binary_path; do
    [[ -n "$binary_path" ]] || continue
    found=$((found + 1))
    sha_path="${binary_path}.sha256"
    tag="$(helper_tag "$binary_path")"

    if [[ ! -f "$sha_path" ]]; then
      echo "Missing SHA-256 sidecar for $binary_path" >&2
      exit 1
    fi

    local oras_args=(
      push "${repository}:${tag}"
      --artifact-type "${HELPER_ARTIFACT_TYPE}"
      "${binary_path}:${HELPER_BINARY_MEDIA_TYPE}"
      "${sha_path}:${HELPER_CHECKSUM_MEDIA_TYPE}"
    )

    if [[ -n "$sbom_file" ]]; then
      oras_args+=("${sbom_file}:${HELPER_SBOM_MEDIA_TYPE}")
    fi

    echo "Pushing ${repository}:${tag}"
    if ! retry_command oras "${oras_args[@]}"; then
      echo "Could not push ${repository}:${tag}" >&2
      failed_tags+=("$tag")
    fi
  done <<<"$binaries"

  if [[ "$found" -eq 0 ]]; then
    echo "No helper binaries matched ${binary_glob} in ${tool_dir}" >&2
    exit 1
  fi

  if [[ "${#failed_tags[@]}" -gt 0 ]]; then
    echo "${#failed_tags[@]} of ${found} tags could not be pushed to ${repository}: ${failed_tags[*]}" >&2
    exit 1
  fi
}

main() {
  if [[ $# -lt 2 || $# -gt 3 ]]; then
    print_usage >&2
    exit 1
  fi

  publish_artifacts "$1" "$2" "${3:-*}"
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
  main "$@"
fi
