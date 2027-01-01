#!/usr/bin/env bash
set -euo pipefail

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
retry_script="$script_dir/retry.sh"

tmpdir="$(mktemp -d)"
trap 'rm -rf "$tmpdir"' EXIT
unset GITHUB_ACTIONS

fake_bin_dir="$tmpdir/bin"
mkdir -p "$fake_bin_dir"
export CALL_LOG="$tmpdir/calls.log"
export SLEEP_LOG="$tmpdir/sleeps.log"
cat > "$fake_bin_dir/flaky" <<'EOF'
#!/usr/bin/env bash
printf '%s\n' "$#:$*" >> "$CALL_LOG"
[[ "$(wc -l < "$CALL_LOG")" -gt "$FAIL_COUNT" ]] || exit 7
EOF
cat > "$fake_bin_dir/sleep" <<'EOF'
#!/usr/bin/env bash
printf '%s\n' "$1" >> "$SLEEP_LOG"
EOF
chmod +x "$fake_bin_dir/flaky" "$fake_bin_dir/sleep"
export PATH="$fake_bin_dir:$PATH"

run() {
  : > "$CALL_LOG"
  : > "$SLEEP_LOG"
  status=0
  bash "$retry_script" "$@" 2>"$tmpdir/stderr" || status=$?
  calls="$(wc -l < "$CALL_LOG" | tr -d ' ')"
}

# A command that works runs once, with its arguments intact and no message.
FAIL_COUNT=0 run flaky "two words" ""
[[ "$status" -eq 0 && "$calls" -eq 1 ]]
[[ "$(cat "$CALL_LOG")" == "2:two words " ]]
[[ ! -s "$tmpdir/stderr" ]]

FAIL_COUNT=2 run flaky
[[ "$status" -eq 0 && "$calls" -eq 3 ]]
[[ "$(tr '\n' ' ' < "$SLEEP_LOG")" == "10 20 " ]]

# The exit status of the command survives, and no argument is logged.
FAIL_COUNT=99 run "$fake_bin_dir/flaky" --token secret-value
[[ "$status" -eq 7 && "$calls" -eq 5 ]]
[[ "$(wc -l < "$tmpdir/stderr")" -eq 5 ]]
grep -q '^flaky failed with status 7 (attempt 5 of 5), giving up$' "$tmpdir/stderr"
if grep -q 'secret-value\|::warning::' "$tmpdir/stderr"; then
  echo "unexpected text in the log" >&2
  exit 1
fi

GITHUB_ACTIONS=true FAIL_COUNT=1 RETRY_DELAY=0 run flaky
[[ "$status" -eq 0 && ! -s "$SLEEP_LOG" ]]
grep -q '^::warning::flaky failed' "$tmpdir/stderr"

# The wait doubles and stops growing at 120 seconds.
FAIL_COUNT=99 RETRY_ATTEMPTS=5 RETRY_DELAY=50 run flaky
[[ "$(tr '\n' ' ' < "$SLEEP_LOG")" == "50 100 120 120 " ]]

RETRY_ATTEMPTS=0 FAIL_COUNT=0 run flaky
[[ "$status" -eq 2 && "$calls" -eq 0 ]]
RETRY_DELAY=soon FAIL_COUNT=0 run flaky
[[ "$status" -eq 2 && "$calls" -eq 0 ]]
run
[[ "$status" -eq 2 ]]

# The command does not consume the input of a surrounding loop.
iterations=0
while IFS= read -r _; do
  "$retry_script" cat
  iterations=$((iterations + 1))
done <<<$'one\ntwo'
[[ "$iterations" -eq 2 ]]

echo "retry test passed"
