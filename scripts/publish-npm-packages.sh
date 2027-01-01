#!/usr/bin/env bash
set -euo pipefail

NPM_SCRIPTS_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
readonly NPM_SCRIPTS_DIR
# shellcheck source=/dev/null
source "$NPM_SCRIPTS_DIR/retry.sh"

print_usage() {
  cat <<'EOF'
Usage:
  publish-npm-packages.sh [--dry-run] <package-dir>...

Publishes every package whose version is not on the npm registry yet, so it can
be run again after a partial failure. --dry-run publishes nothing.

Registry calls are retried; RETRY_ATTEMPTS and RETRY_DELAY are described in
retry.sh.
EOF
}

# Prints name@version for a package directory.
npm_package_spec() {
  local package_dir="$1"
  if [[ ! -f "$package_dir/package.json" ]]; then
    echo "No package.json in package directory: $package_dir" >&2
    return 1
  fi
  (
    cd "$package_dir" && node -e '
      const { name, version } = JSON.parse(require("node:fs").readFileSync("package.json", "utf8"));
      if (!name || !version) {
        throw new Error("package.json has no name or no version");
      }
      console.log(name + "@" + version);
    '
  )
}

# Prints "published" or "absent". Any answer that settles neither, such as a
# network failure, is an error, so that it is never taken for one of the two.
npm_version_state() {
  local spec="$1"
  local error_file output error_text
  local status=0

  error_file="$(mktemp)" || return 1
  output="$(npm view "$spec" version --prefer-online --loglevel=error 2>"$error_file")" || status=$?
  error_text="$(cat "$error_file")"
  rm -f "$error_file"

  if [[ "$status" -eq 0 && -n "$output" && "$output" == "${spec##*@}" ]]; then
    echo published
  elif [[ "$status" -eq 0 && -z "$output" ]]; then
    # Some npm versions answer this way when the package exists without the
    # requested version.
    echo absent
  elif [[ "$status" -ne 0 && "$error_text" =~ (^|[[:space:]])code\ E404([[:space:]]|$) ]]; then
    echo absent
  else
    echo "The npm registry gave no clear answer about ${spec}: ${error_text:-$output}" >&2
    return 1
  fi
}

# One attempt at publishing. The registry is asked first on every attempt, and
# again after a failed publish, because a publish can succeed even though its
# response is lost.
publish_if_absent() {
  local package_dir="$1"
  local spec="$2"
  local state
  local status=0

  state="$(npm_version_state "$spec")" || return 1
  if [[ "$state" == "published" ]]; then
    echo "$spec is already published, skipping it"
    return 0
  fi

  echo "Publishing $spec"
  (cd "$package_dir" && npm publish --provenance --access=public) || status=$?
  if [[ "$status" -eq 0 ]]; then
    return 0
  fi

  state="$(npm_version_state "$spec")" || return "$status"
  if [[ "$state" == "published" ]]; then
    echo "$spec is on the registry although npm publish reported a failure"
    return 0
  fi
  return "$status"
}

# npm rejects a dry-run publish of a version that the registry already has, so
# the tarball of a published version is checked with npm pack instead.
check_without_publishing() {
  local package_dir="$1"
  local spec="$2"
  local state

  state="$(retry_command npm_version_state "$spec")" || return 1
  if [[ "$state" == "published" ]]; then
    echo "$spec is already published; checking the tarball with npm pack --dry-run"
    (cd "$package_dir" && npm pack --dry-run)
  else
    echo "$spec is not published; checking it with npm publish --dry-run"
    (cd "$package_dir" && npm publish --dry-run)
  fi
}

main() {
  local dry_run=false
  local package_dirs=()
  local failed=()
  local argument package_dir spec

  for argument in "$@"; do
    case "$argument" in
      --dry-run)
        dry_run=true
        ;;
      -*)
        print_usage >&2
        exit 1
        ;;
      *)
        package_dirs+=("$argument")
        ;;
    esac
  done
  if [[ "${#package_dirs[@]}" -eq 0 ]]; then
    print_usage >&2
    exit 1
  fi

  for package_dir in "${package_dirs[@]}"; do
    if ! spec="$(npm_package_spec "$package_dir")"; then
      failed+=("$package_dir")
    elif [[ "$dry_run" == true ]]; then
      check_without_publishing "$package_dir" "$spec" || failed+=("$spec")
    else
      retry_command publish_if_absent "$package_dir" "$spec" || failed+=("$spec")
    fi
  done

  if [[ "${#failed[@]}" -gt 0 ]]; then
    echo "${#failed[@]} of ${#package_dirs[@]} packages failed: ${failed[*]}" >&2
    exit 1
  fi
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
  main "$@"
fi
