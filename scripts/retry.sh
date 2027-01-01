#!/usr/bin/env bash
set -euo pipefail

# Runs a command until it succeeds. Scripts can also source this file and call
# retry_command with one of their own functions.

print_retry_usage() {
  cat <<'EOF'
Usage:
  retry.sh <command> [args...]

Environment:
  RETRY_ATTEMPTS  how many times to run the command (default 5)
  RETRY_DELAY     seconds to wait after the first failure; the wait doubles
                  after each further failure, up to 120 seconds (default 10)
EOF
}

retry_log() {
  if [[ -n "${GITHUB_ACTIONS:-}" ]]; then
    echo "::warning::$1" >&2
  else
    echo "$1" >&2
  fi
}

# Only the command name is logged, because an argument may hold a secret. The
# command reads from /dev/null: input consumed by a failed attempt could not be
# replayed, and a caller's `while read` loop must not lose its remaining lines.
retry_command() {
  local attempts="${RETRY_ATTEMPTS:-5}"
  local delay="${RETRY_DELAY:-10}"
  local command_name="${1##*/}"
  local attempt=1
  local status=0

  if [[ ! "$attempts" =~ ^[1-9][0-9]*$ ]]; then
    echo "RETRY_ATTEMPTS must be a positive whole number" >&2
    return 2
  fi
  if [[ ! "$delay" =~ ^(0|[1-9][0-9]*)$ ]]; then
    echo "RETRY_DELAY must be a whole number of seconds" >&2
    return 2
  fi

  while true; do
    if "$@" </dev/null; then
      return 0
    else
      status=$?
    fi
    if [[ "$attempt" -ge "$attempts" ]]; then
      retry_log "${command_name} failed with status ${status} (attempt ${attempt} of ${attempts}), giving up"
      return "$status"
    fi
    if [[ "$delay" -gt 120 ]]; then
      delay=120
    fi
    retry_log "${command_name} failed with status ${status} (attempt ${attempt} of ${attempts}), trying again in ${delay}s"
    if [[ "$delay" -gt 0 ]]; then
      sleep "$delay"
    fi
    delay=$((delay * 2))
    attempt=$((attempt + 1))
  done
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
  if [[ $# -eq 0 ]]; then
    print_retry_usage >&2
    exit 2
  fi
  retry_command "$@"
fi
