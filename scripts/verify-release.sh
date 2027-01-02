#!/usr/bin/env bash
set -euo pipefail

VERIFY_SCRIPTS_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
readonly VERIFY_SCRIPTS_DIR
# The publishing scripts provide the lookups, so that both sides agree on tags,
# package versions and asset digests. Each of them also provides retry_command.
# shellcheck source=/dev/null
source "$VERIFY_SCRIPTS_DIR/publish-helper-oras.sh"
# shellcheck source=/dev/null
source "$VERIFY_SCRIPTS_DIR/publish-npm-packages.sh"
# shellcheck source=/dev/null
source "$VERIFY_SCRIPTS_DIR/publish-release-assets.sh"

# The items that have not passed yet and the problem found with each of them.
UNVERIFIED=()
PROBLEMS=()
RELEASE_LISTING=""

print_usage() {
  cat <<'EOF'
Usage:
  verify-release.sh npm <package-dir>...
  verify-release.sh ghcr <repository> <tool-dir> <binary-glob>
  verify-release.sh assets <tag> <file>...

Checks that a release is complete and changes nothing. Items that fail are
checked again, because a registry can take a while to show a new version;
RETRY_ATTEMPTS and RETRY_DELAY are described in retry.sh.

The npm packages must have the content of their directories, so that a release
with packages of two builds does not pass. HELPER_VERSION is described in
publish-helper-oras.sh.
EOF
}

# The check functions take the mode's target and one item, and print a problem
# on stdout when they fail.
check_npm_package() {
  local spec state
  if ! spec="$(npm_package_spec "$2")"; then
    echo "$2: its name and version could not be read"
    return 1
  fi
  if ! state="$(npm_package_state "$2" "$spec")"; then
    echo "$spec: its state on npm could not be determined"
    return 1
  fi
  if [[ "$state" == "different" ]]; then
    echo "$spec: npm has the content of another build"
    return 1
  fi
  if [[ "$state" != "published" ]]; then
    echo "$spec: not on the npm registry"
    return 1
  fi
}

# Succeeds when a layer of the manifest has the digest.
manifest_has_layer() {
  node -e '
    const { layers = [] } = JSON.parse(process.argv[1]);
    process.exit(layers.some((layer) => layer.digest === process.argv[2]) ? 0 : 1);
  ' "$1" "$2" 2>/dev/null
}

# The tag with the version must hold the file. So must the one without, unless it
# holds a newer version.
check_helper_tag() {
  local version plain_reference reference digest manifest held
  version="$(helper_version)" || return 1
  plain_reference="$1:$(helper_tag "$2")"
  digest="sha256:$(sha256_file "$2")"
  for reference in "${plain_reference}-${version}" "$plain_reference"; do
    if [[ "$version" == "dev" && "$reference" == "$plain_reference" ]]; then
      continue
    fi
    if ! manifest="$(oras manifest fetch "$reference")"; then
      echo "$reference: the manifest could not be fetched"
      return 1
    fi
    if manifest_has_layer "$manifest" "$digest"; then
      continue
    fi
    if [[ "$reference" == "$plain_reference" ]] && held="$(manifest_version "$manifest" 2>/dev/null)" &&
      version_is_newer "$held" "$version"; then
      continue
    fi
    echo "$reference: no layer has the digest $digest of $2"
    return 1
  done
}

check_release_asset() {
  local name record found
  name="${2##*/}"
  if ! record="$(release_asset_record "$2")"; then
    echo "$2: the local file could not be read"
    return 1
  fi
  if grep -Fxq -- "$record" <<<"$RELEASE_LISTING"; then
    return 0
  fi
  found="$(NAME="$name" awk -F '\t' '$1 == ENVIRON["NAME"] { print "size " $2 ", digest " ($3 == "" ? "unknown" : $3) }' <<<"$RELEASE_LISTING")"
  if [[ -z "$found" ]]; then
    echo "$name: not in release $1"
  else
    echo "$name: release $1 has ${found}, expected digest ${record##*$'\t'}"
  fi
  return 1
}

# One pass over the unverified items, which leaves only the failing ones.
verify_remaining_items() {
  local check="$1"
  local target="$2"
  local item problem
  local draft
  local failing=()

  PROBLEMS=()
  if [[ "$check" == "check_release_asset" ]]; then
    if ! draft="$(release_is_draft "$target")"; then
      PROBLEMS=("release $target could not be read, so none of its assets are verified")
      return 1
    fi
    if [[ "$draft" != "false" ]]; then
      PROBLEMS=("release $target is a draft, which nobody can download")
      return 1
    fi
    if ! RELEASE_LISTING="$(list_release_assets "$target")"; then
      PROBLEMS=("release $target could not be read, so none of its assets are verified")
      return 1
    fi
  fi
  for item in "${UNVERIFIED[@]}"; do
    if ! problem="$("$check" "$target" "$item")"; then
      failing+=("$item")
      PROBLEMS+=("$problem")
    fi
  done
  UNVERIFIED=(${failing[@]+"${failing[@]}"})
  if [[ "${#UNVERIFIED[@]}" -gt 0 ]]; then
    echo "${#UNVERIFIED[@]} items not verified yet, starting with ${PROBLEMS[0]}" >&2
    return 1
  fi
}

main() {
  local mode="${1:-}"
  local check target binaries binary_path total

  case "$mode" in
    npm)
      [[ $# -ge 2 ]] || { print_usage >&2; exit 1; }
      check=check_npm_package
      target=npm
      shift
      UNVERIFIED=("$@")
      ;;
    ghcr)
      [[ $# -eq 4 ]] || { print_usage >&2; exit 1; }
      check=check_helper_tag
      target="$2"
      binaries="$(list_helper_binaries "$3" "$4")"
      if [[ -z "$binaries" ]]; then
        echo "No helper binaries matched $4 in $3" >&2
        exit 1
      fi
      while IFS= read -r binary_path; do
        UNVERIFIED+=("$binary_path")
      done <<<"$binaries"
      ;;
    assets)
      [[ $# -ge 3 ]] || { print_usage >&2; exit 1; }
      check=check_release_asset
      target="$2"
      shift 2
      check_asset_files "$@"
      UNVERIFIED=("$@")
      ;;
    *)
      print_usage >&2
      exit 1
      ;;
  esac

  total="${#UNVERIFIED[@]}"
  if ! retry_command verify_remaining_items "$check" "$target"; then
    echo "${#UNVERIFIED[@]} of ${total} ${mode} items are not verified:" >&2
    printf '  %s\n' "${PROBLEMS[@]}" >&2
    exit 1
  fi
  echo "All ${total} ${mode} items are verified"
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
  main "$@"
fi
