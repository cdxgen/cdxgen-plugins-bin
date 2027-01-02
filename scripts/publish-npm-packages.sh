#!/usr/bin/env bash
set -euo pipefail

NPM_SCRIPTS_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
readonly NPM_SCRIPTS_DIR
# shellcheck source=/dev/null
source "$NPM_SCRIPTS_DIR/retry.sh"
# shellcheck source=/dev/null
source "$NPM_SCRIPTS_DIR/version-order.sh"

print_usage() {
  cat <<'EOF'
Usage:
  publish-npm-packages.sh [--dry-run|--check] <package-dir>...

Publishes every package whose version is not on the npm registry yet, so it can
be run again after a partial failure. The last directory is published only when
all the others are there.

A version on npm cannot be replaced. If the registry has one with other content
than its directory, which happens when a tag is built a second time, the script
stops before it publishes anything, because the release would hold packages of
two builds.

  --check    only looks for such a version, and publishes nothing
  --dry-run  checks that the packages can be published, and publishes nothing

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

# Prints the integrity of a version on the registry, or nothing when it is not
# there. Any answer that settles neither, such as a network failure, is an error,
# so that it is never taken for one of the two.
npm_published_integrity() {
  local spec="$1"
  local error_file output error_text
  local status=0

  error_file="$(mktemp)" || return 1
  output="$(npm view "$spec" dist.integrity --prefer-online --loglevel=error 2>"$error_file")" || status=$?
  error_text="$(cat "$error_file")"
  rm -f "$error_file"

  if [[ "$status" -eq 0 && "$output" == sha512-* ]]; then
    echo "$output"
  elif [[ "$status" -eq 0 && -z "$output" ]]; then
    # Some npm versions answer this way when the package exists without the
    # requested version.
    return 0
  elif [[ "$status" -eq 0 || ! "$error_text" =~ (^|[[:space:]])code\ E404([[:space:]]|$) ]]; then
    echo "The npm registry gave no clear answer about ${spec}: ${error_text:-$output}" >&2
    return 1
  fi
}

# Prints the integrity of the tarball that npm makes of a directory. It is the
# same for the same files and the same version of Node.js.
npm_local_integrity() {
  local listing
  listing="$(cd "$1" && npm pack --dry-run --json --loglevel=error)" || return 1
  node -e '
    const [{ integrity }] = Object.values(JSON.parse(require("node:fs").readFileSync(0, "utf8")));
    if (!integrity) {
      throw new Error("npm pack gave no integrity");
    }
    console.log(integrity);
  ' <<<"$listing"
}

# Prints "absent", "published", or "different" when the registry has the version
# with other content than the directory.
npm_package_state() {
  local package_dir="$1"
  local spec="$2"
  local published built

  published="$(npm_published_integrity "$spec")" || return 1
  if [[ -z "$published" ]]; then
    echo absent
    return 0
  fi
  if ! built="$(npm_local_integrity "$package_dir")"; then
    echo "npm pack failed for $package_dir" >&2
    return 1
  fi
  if [[ "$published" == "$built" ]]; then
    echo published
  else
    echo different
  fi
}

# Publishes a version that the registry does not have. npm gives the tag
# "latest" to what is published without a tag, and refuses that for a version
# that is older than the newest one.
publish_package() {
  local package_dir="$1"
  local spec="$2"
  local name="${spec%@*}"
  local version="${spec##*@}"
  local newest arguments
  local status=0

  arguments=(publish --provenance --access=public)
  newest="$(npm view "$name" dist-tags.latest --prefer-online --loglevel=error 2>/dev/null)" || newest=""
  if version_is_newer "$newest" "$version"; then
    arguments+=(--tag "release-${version%.*}")
  fi
  echo "Publishing $spec"
  (cd "$package_dir" && npm "${arguments[@]}") || status=$?
  return "$status"
}

# One attempt at publishing. The registry is asked first on every attempt, and
# again after a failed publish, because a publish can succeed even though its
# response is lost.
publish_if_absent() {
  local package_dir="$1"
  local spec="$2"
  local state
  local status=0

  state="$(npm_package_state "$package_dir" "$spec")" || return 1
  if [[ "$state" == "absent" ]]; then
    publish_package "$package_dir" "$spec" || status=$?
    if [[ "$status" -eq 0 ]]; then
      return 0
    fi
    state="$(npm_package_state "$package_dir" "$spec")" || return "$status"
    if [[ "$state" == "published" ]]; then
      echo "$spec is on the registry although npm publish reported a failure"
    fi
  elif [[ "$state" == "published" ]]; then
    echo "$spec is already published, skipping it"
  fi
  if [[ "$state" == "different" ]]; then
    echo "$spec is on the registry with other content" >&2
    return 1
  fi
  [[ "$state" == "published" ]] || return "$status"
}

# npm rejects a dry-run publish of a version that the registry already has, so
# the tarball of a published version is checked with npm pack instead. Between
# releases the content of a published version differs, which is no problem here.
check_without_publishing() {
  local package_dir="$1"
  local spec="$2"
  local published

  published="$(retry_command npm_published_integrity "$spec")" || return 1
  if [[ -n "$published" ]]; then
    echo "$spec is already published; checking the tarball with npm pack --dry-run"
    (cd "$package_dir" && npm pack --dry-run)
  else
    echo "$spec is not published; checking it with npm publish --dry-run"
    (cd "$package_dir" && npm publish --dry-run)
  fi
}

# Looks at every package before the first one is published, and stops unless it
# is certain that the registry has none of another build.
check_same_build() {
  local package_dir spec state
  local unclear=()
  local different=()

  for package_dir in "$@"; do
    if ! spec="$(npm_package_spec "$package_dir")"; then
      unclear+=("$package_dir")
    elif ! state="$(retry_command npm_package_state "$package_dir" "$spec")"; then
      unclear+=("$spec")
    elif [[ "$state" == "different" ]]; then
      different+=("$spec")
    fi
  done

  if [[ "${#unclear[@]}" -gt 0 ]]; then
    echo "${#unclear[@]} of $# packages could not be checked, so nothing is published: ${unclear[*]}" >&2
  fi
  if [[ "${#different[@]}" -gt 0 ]]; then
    echo "${#different[@]} of $# packages are on npm with the content of another build, so nothing is published: ${different[*]}" >&2
    echo "npm cannot replace a version. Finish the release with the files of the run that started it (gh run rerun <run-id> --failed), or release a new version." >&2
  fi
  [[ "${#unclear[@]}" -eq 0 && "${#different[@]}" -eq 0 ]]
}

main() {
  local mode=publish
  local package_dirs=()
  local failed=()
  local argument package_dir spec index

  for argument in "$@"; do
    case "$argument" in
      --dry-run | --check)
        mode="${argument#--}"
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

  if [[ "$mode" != "dry-run" ]]; then
    check_same_build "${package_dirs[@]}" || exit 1
    echo "npm has no package of another build"
  fi
  [[ "$mode" != "check" ]] || return 0

  for ((index = 0; index < ${#package_dirs[@]}; index++)); do
    package_dir="${package_dirs[index]}"
    if ! spec="$(npm_package_spec "$package_dir")"; then
      failed+=("$package_dir")
    elif [[ "$mode" == "dry-run" ]]; then
      check_without_publishing "$package_dir" "$spec" || failed+=("$spec")
    elif [[ "${#failed[@]}" -gt 0 && "$index" -eq $((${#package_dirs[@]} - 1)) ]]; then
      echo "$spec is not published, because packages it needs are missing" >&2
      failed+=("$spec")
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
