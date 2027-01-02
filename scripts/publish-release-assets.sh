#!/usr/bin/env bash
set -euo pipefail

readonly RELEASE_UPLOAD_BATCH_SIZE=10
RELEASE_SCRIPTS_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
readonly RELEASE_SCRIPTS_DIR
# shellcheck source=/dev/null
source "$RELEASE_SCRIPTS_DIR/retry.sh"
# shellcheck source=/dev/null
source "$RELEASE_SCRIPTS_DIR/version-order.sh"
# This provides sha256_file.
# shellcheck source=/dev/null
source "$RELEASE_SCRIPTS_DIR/thirdparty-downloads.sh"

# The files that still have to be uploaded and, at the same index, the line that
# list_release_assets prints for each one once it is uploaded.
PENDING_FILES=()
PENDING_RECORDS=()

print_usage() {
  cat <<'EOF'
Usage:
  publish-release-assets.sh <tag> <file>...

Creates the GitHub release for the tag if there is none and uploads the files,
leaving out those that the release already holds with the same size and digest.
A new release is a draft until it holds all the files, and is published then. So
is a draft that exists already.

GitHub calls are retried; RETRY_ATTEMPTS and RETRY_DELAY are described in
retry.sh. Outside a clone of the repository, set GH_REPO.
EOF
}

# Prints "name<TAB>size<TAB>digest" for every asset of the release.
list_release_assets() {
  gh release view "$1" --json assets \
    --jq '.assets[] | [.name, (.size | tostring), (.digest // "")] | @tsv'
}

# Prints the line that list_release_assets gives for an identical asset.
release_asset_record() {
  local file_path="$1"
  local size digest
  size="$(wc -c <"$file_path")" || return 1
  digest="$(sha256_file "$file_path")" || return 1
  printf '%s\t%s\tsha256:%s\n' "${file_path##*/}" "$((size))" "$digest"
}

# Reports every missing file and every name that occurs twice, since a release
# holds only one asset of a given name.
check_asset_files() {
  local file_path duplicates
  local problems=0

  for file_path in "$@"; do
    if [[ ! -f "$file_path" ]]; then
      echo "File not found: $file_path" >&2
      problems=1
    fi
  done
  duplicates="$(for file_path in "$@"; do printf '%s\n' "${file_path##*/}"; done | LC_ALL=C sort | uniq -d)"
  if [[ -n "$duplicates" ]]; then
    echo "More than one file is named: ${duplicates//$'\n'/, }" >&2
    problems=1
  fi
  return "$problems"
}

ensure_release() {
  local tag="$1"
  local error_text

  if error_text="$(gh release view "$tag" --json tagName 2>&1 >/dev/null)"; then
    return 0
  fi
  if [[ "$error_text" != *"release not found"* ]]; then
    echo "Could not read release ${tag}: ${error_text}" >&2
    return 1
  fi
  if gh release create "$tag" --draft --verify-tag --generate-notes; then
    return 0
  fi
  # Another job may have created the release in the meantime.
  gh release view "$tag" --json tagName >/dev/null 2>&1
}

# Prints "true" for a release that only the maintainers can see.
release_is_draft() {
  gh release view "$1" --json isDraft --jq .isDraft
}

# One attempt at making a draft public. It becomes the latest release, unless a
# newer one is.
publish_draft_release() {
  local tag="$1"
  local draft latest
  local is_latest=true

  draft="$(release_is_draft "$tag")" || return 1
  if [[ "$draft" == "false" ]]; then
    return 0
  fi
  if ! latest="$(gh release view --json tagName --jq .tagName 2>&1)"; then
    if [[ "$latest" != *"release not found"* ]]; then
      echo "Could not read the latest release: ${latest}" >&2
      return 1
    fi
  elif version_is_newer "$latest" "$tag"; then
    is_latest=false
  fi
  echo "Publishing the draft of release $tag"
  gh release edit "$tag" --draft=false --latest="$is_latest"
}

# Removes the files that the release already holds from the pending list.
drop_uploaded_files() {
  local tag="$1"
  local listing index
  local files=()
  local records=()

  listing="$(list_release_assets "$tag")" || return 1
  for ((index = 0; index < ${#PENDING_FILES[@]}; index++)); do
    if grep -Fxq -- "${PENDING_RECORDS[index]}" <<<"$listing"; then
      echo "Already uploaded: ${PENDING_FILES[index]##*/}"
    else
      files+=("${PENDING_FILES[index]}")
      records+=("${PENDING_RECORDS[index]}")
    fi
  done
  PENDING_FILES=(${files[@]+"${files[@]}"})
  PENDING_RECORDS=(${records[@]+"${records[@]}"})
}

# One pass over the pending files. Files whose upload fails stay pending.
upload_pending_files() {
  local tag="$1"
  local batch_size="$2"
  local index
  local files=()
  local records=()

  drop_uploaded_files "$tag" || return 1
  for ((index = 0; index < ${#PENDING_FILES[@]}; index += batch_size)); do
    if ! gh release upload "$tag" "${PENDING_FILES[@]:index:batch_size}" --clobber; then
      files+=("${PENDING_FILES[@]:index:batch_size}")
      records+=("${PENDING_RECORDS[@]:index:batch_size}")
    fi
  done
  PENDING_FILES=(${files[@]+"${files[@]}"})
  PENDING_RECORDS=(${records[@]+"${records[@]}"})
  [[ "${#PENDING_FILES[@]}" -eq 0 ]]
}

main() {
  if [[ $# -lt 2 || "$1" == -* ]]; then
    print_usage >&2
    exit 1
  fi

  local tag="$1"
  local file_path record
  shift

  check_asset_files "$@"
  for file_path in "$@"; do
    record="$(release_asset_record "$file_path")"
    PENDING_FILES+=("$file_path")
    PENDING_RECORDS+=("$record")
  done

  if ! retry_command ensure_release "$tag"; then
    echo "Release $tag does not exist and could not be created" >&2
    exit 1
  fi

  # Whatever the batches leave behind is sent file by file, so that one file
  # that cannot be uploaded does not hold back the others in its batch.
  if ! upload_pending_files "$tag" "$RELEASE_UPLOAD_BATCH_SIZE"; then
    echo "${#PENDING_FILES[@]} files are left after the first pass, uploading them one by one" >&2
    if ! retry_command upload_pending_files "$tag" 1; then
      echo "${#PENDING_FILES[@]} of $# files could not be uploaded to release ${tag}:" >&2
      printf '  %s\n' "${PENDING_FILES[@]}" >&2
      exit 1
    fi
  fi
  echo "Release $tag holds all $# files"

  if ! retry_command publish_draft_release "$tag"; then
    echo "Release $tag is still a draft and could not be published" >&2
    exit 1
  fi
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
  main "$@"
fi
