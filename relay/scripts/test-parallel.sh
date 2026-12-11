#!/usr/bin/env bash
# Runs the relay's test binaries side by side. `cargo test` runs its binaries one after another,
# and most of their time is spent waiting (child processes, sockets, the sidecars' pacing), so
# the suite took six minutes in CI on a runner that sat mostly idle.
#
# Each binary still runs whole, in a process of its own, with libtest's own threads: what one
# binary's tests share (a static, a port set, a fixture built once) is shared as it was. The
# binaries whose tests time processes by the wall clock run after the others, one at a time, and
# the doctests last, as `cargo test` runs them.
#
#   scripts/test-parallel.sh --features test-hooks,host --locked
#
# The arguments are cargo's (the build), not libtest's, and select no targets: the doctests are
# run with the same ones (`--doc` takes no `--test`). TEST_JOBS: binaries at once (default: the
# CPUs). TEST_TIMEOUT: the longest one binary may run (default 20m), so that a test that hangs
# still ends with its output. Each binary's output is printed whole when it ends; the failed ones
# are named again at the end, and the exit status is 1 when any failed. Linux (GNU coreutils,
# util-linux's flock, jq): CI and the dev container.
set -euo pipefail

for tool in jq flock nproc timeout; do
  command -v "$tool" >/dev/null || {
    echo "test-parallel: needs $tool" >&2
    exit 2
  }
done

cd "$(dirname "$0")/.."

jobs="${TEST_JOBS:-$(nproc)}"
out="$(mktemp -d)"
trap 'rm -rf "$out"' EXIT

cargo test "$@" --no-run --message-format=json-render-diagnostics >"$out/build.json"

# the slowest first, so that they do not start last and run on alone; the rest in build order
slow=(sgw equivalence builtin_jira builtin_confluence sekimore_relay agent_setup webui api_server
  builtin_redmine list_paging)
# alone, after the others: start-gateway.sh's restart loop is timed in seconds (a SIGTERM obeyed
# within 3 s, three starts in 7 s), which a runner busy with the other binaries did not keep to
alone=(gateway_start)
jq -r 'select(.reason == "compiler-artifact" and .profile.test and .executable != null)
  | .executable' "$out/build.json" | sort -u >"$out/all"
if [ ! -s "$out/all" ]; then
  echo "test-parallel: the build named no test binary" >&2
  exit 2
fi
{
  for name in "${slow[@]}"; do
    grep -E "/${name}-[0-9a-f]+$" "$out/all" || true
  done
  grep -vE "/($(IFS='|'; echo "${slow[*]}" "${alone[*]}" | tr ' ' '|'))-[0-9a-f]+$" "$out/all" || true
} >"$out/order"
for name in "${alone[@]}"; do
  grep -E "/${name}-[0-9a-f]+$" "$out/all" || true
done >"$out/alone"

# the two lists still hold every binary, once
if [ "$(sort "$out/order" "$out/alone")" != "$(cat "$out/all")" ]; then
  echo "test-parallel: the run order lost or repeated a binary" >&2
  diff <(sort "$out/order" "$out/alone") "$out/all" >&2 || true
  exit 2
fi
echo "test-parallel: $(wc -l <"$out/order") binaries, $jobs at once; then $(wc -l <"$out/alone") alone"

run_one() {
  local exe="$1" dir="$2" log rc=0 start
  log="$dir/$(basename "$exe").log"
  start=$SECONDS
  echo "---- $(basename "$exe") started"
  # --foreground: the binary stays in this process group, so that a Ctrl-C reaches it and what it
  # started; on a timeout only the binary itself is stopped. stdin closed: several binaries at once
  # cannot share the terminal
  timeout --foreground --kill-after=30s "${TEST_TIMEOUT:-20m}" "$exe" >"$log" 2>&1 </dev/null ||
    rc=$?
  case "$rc" in
    124 | 137) echo "test-parallel: stopped after ${TEST_TIMEOUT:-20m}" >>"$log" ;;
  esac
  # whole, not interleaved with another binary's
  flock "$dir/print.lock" sh -c 'echo "$1"; cat "$2"' _ \
    "==== $(basename "$exe") (exit $rc, $((SECONDS - start)) s)" "$log"
  [ "$rc" -eq 0 ] || echo "$exe" >>"$dir/failed"
  echo "$exe" >>"$dir/ran"
}
export -f run_one

# its own status says nothing the files do not; what counts is that every binary ran (below)
xargs -a "$out/order" -P "$jobs" -I{} bash -c 'run_one "$1" "$2"' _ {} "$out" || true
while read -r exe; do
  run_one "$exe" "$out" </dev/null
done <"$out/alone"
if [ "$(sort "$out/ran" 2>/dev/null)" != "$(cat "$out/all")" ]; then
  echo "test-parallel: not every test binary ran" >&2
  exit 2
fi

cargo test "$@" --doc || echo "the doctests" >>"$out/failed"

if [ -s "$out/failed" ]; then
  echo "test-parallel: failed:" >&2
  sed 's|^|  |' "$out/failed" >&2
  exit 1
fi
