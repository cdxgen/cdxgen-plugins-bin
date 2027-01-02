#!/usr/bin/env bash
set -euo pipefail

readonly HELPER_ARTIFACT_TYPE="application/vnd.cdxgen.plugins.helper.v1"
readonly HELPER_BINARY_MEDIA_TYPE="application/octet-stream"
readonly HELPER_CHECKSUM_MEDIA_TYPE="text/plain"
readonly HELPER_SBOM_MEDIA_TYPE="application/vnd.cyclonedx+json"
readonly HELPER_VERSION_ANNOTATION="org.opencontainers.image.version"

HELPER_SCRIPTS_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
readonly HELPER_SCRIPTS_DIR
# shellcheck source=/dev/null
source "$HELPER_SCRIPTS_DIR/retry.sh"
# shellcheck source=/dev/null
source "$HELPER_SCRIPTS_DIR/version-order.sh"

print_usage() {
  cat <<'EOF'
Usage:
  publish-helper-oras.sh <repository> <tool-dir> [binary-glob]

Examples:
  publish-helper-oras.sh ghcr.io/cdxgen/cdxgen-plugins-bin ./plugins/golem 'golem-*'
  publish-helper-oras.sh ghcr.io/cdxgen/cdxgen-plugins-bin ./thirdparty/trustinspector/build 'trustinspector-cdxgen-linuxmusl-*'

Every helper gets a tag with the version, such as golem-linux-amd64-4.8.1. The
tag without a version moves to it unless it holds a newer version, so finishing
an older release does not take it back.

The version comes from package.json. Set HELPER_VERSION=dev to publish helpers
that belong to no release: they get the tag golem-linux-amd64-dev, and the tag
without a version stays where it is.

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

helper_version() {
  if [[ -n "${HELPER_VERSION:-}" ]]; then
    printf '%s\n' "$HELPER_VERSION"
  else
    node -p 'JSON.parse(require("node:fs").readFileSync(process.argv[1], "utf8")).version' \
      "$HELPER_SCRIPTS_DIR/../package.json"
  fi
}

# Prints the version that a manifest states, or nothing when it states none.
manifest_version() {
  node -e '
    const { annotations = {} } = JSON.parse(process.argv[1]);
    console.log(annotations[process.argv[2]] ?? "");
  ' "$1" "$HELPER_VERSION_ANNOTATION"
}

# One attempt at moving the tag without a version. Only a registry that says
# that the tag does not exist is taken to have none.
move_plain_tag() {
  local repository="$1"
  local tag="$2"
  local version="$3"
  local error_file manifest error_text held
  local status=0

  error_file="$(mktemp)" || return 1
  manifest="$(oras manifest fetch "${repository}:${tag}" 2>"$error_file")" || status=$?
  error_text="$(cat "$error_file")"
  rm -f "$error_file"
  if [[ "$status" -eq 0 ]]; then
    held="$(manifest_version "$manifest")" || return 1
    if version_is_newer "$held" "$version"; then
      echo "${repository}:${tag} stays at ${held}, which is newer than ${version}"
      return 0
    fi
  elif [[ ! "$error_text" =~ (:\ not\ found|manifest\ unknown|name\ unknown)[[:space:]]*$ ]]; then
    echo "Could not read ${repository}:${tag}: ${error_text}" >&2
    return 1
  fi
  oras tag "${repository}:${tag}-${version}" "$tag"
}

publish_artifacts() {
  local repository="$1"
  local tool_dir="$2"
  local binary_glob="${3:-*}"
  local sbom_file=""
  local binaries binary_path sha_path tag version
  local found=0
  local failed_tags=()

  binaries="$(list_helper_binaries "$tool_dir" "$binary_glob")"
  version="$(helper_version)"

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
      push "${repository}:${tag}-${version}"
      --artifact-type "${HELPER_ARTIFACT_TYPE}"
      --annotation "${HELPER_VERSION_ANNOTATION}=${version}"
      "${binary_path}:${HELPER_BINARY_MEDIA_TYPE}"
      "${sha_path}:${HELPER_CHECKSUM_MEDIA_TYPE}"
    )

    if [[ -n "$sbom_file" ]]; then
      oras_args+=("${sbom_file}:${HELPER_SBOM_MEDIA_TYPE}")
    fi

    echo "Pushing ${repository}:${tag}-${version}"
    if ! retry_command oras "${oras_args[@]}"; then
      echo "Could not push ${repository}:${tag}-${version}" >&2
      failed_tags+=("$tag-$version")
    elif [[ "$version" != "dev" ]] && ! retry_command move_plain_tag "$repository" "$tag" "$version"; then
      echo "Could not move ${repository}:${tag} to ${version}" >&2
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
