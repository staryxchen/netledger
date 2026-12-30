#!/usr/bin/env bash
# Offline behavioral tests for completions/netledger.bash.
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd -P)"
bash_completion="${repo_root}/completions/netledger.bash"

tmp="$(mktemp -d)"
cleanup() {
  rm -rf "$tmp"
}
trap cleanup EXIT

mkdir -p "${tmp}/subdir" "${tmp}/otherdir"
: >"${tmp}/hosts"
: >"${tmp}/config.toml"

# Simulate Bash's default COMP_WORDBREAKS splitting where '=' is a separate word in COMP_WORDS.
# shellcheck source=SCRIPTDIR/../../completions/netledger.bash
source "$bash_completion"

# Stub network interfaces and compopt for deterministic offline assertions.
_netledger_interfaces() {
  printf '%s\n' eth0 wg0
}

COMPOPT_CALLS=()
compopt() {
  COMPOPT_CALLS+=("$*")
}

run_complete() {
  local cword="$1"
  shift
  COMPREPLY=()
  COMPOPT_CALLS=()
  COMP_WORDS=("$@")
  COMP_CWORD="$cword"
  _netledger
}

reply_has() {
  local needle="$1" item
  for item in "${COMPREPLY[@]}"; do
    if [[ "$item" == "$needle" ]]; then
      return 0
    fi
  done
  return 1
}

assert_reply_contains() {
  local label="$1"
  local needle="$2"
  if ! reply_has "$needle"; then
    echo "error: [${label}] expected COMPREPLY to contain '${needle}', got: (${COMPREPLY[*]})" >&2
    exit 1
  fi
}

assert_reply_not_contains() {
  local label="$1"
  local needle="$2"
  if reply_has "$needle"; then
    echo "error: [${label}] expected COMPREPLY not to contain '${needle}', got: (${COMPREPLY[*]})" >&2
    exit 1
  fi
}

assert_reply_empty() {
  local label="$1"
  if ((${#COMPREPLY[@]} != 0)); then
    echo "error: [${label}] expected empty COMPREPLY, got: (${COMPREPLY[*]})" >&2
    exit 1
  fi
}

assert_compopt_filenames() {
  local label="$1"
  local expected="$2"
  local seen=0 call
  for call in "${COMPOPT_CALLS[@]}"; do
    if [[ "$call" == "-o filenames" ]]; then
      seen=1
      break
    fi
  done
  if ((seen != expected)); then
    echo "error: [${label}] expected compopt -o filenames=${expected}, got calls: (${COMPOPT_CALLS[*]})" >&2
    exit 1
  fi
}

# 1. Default COMP_WORDBREAKS '=' splitting: --config=, --config=/path/ho, --output=, --data-dir=, --interface=, --days=
(
  cd "$tmp"
  run_complete 3 netledger status --config "="
  assert_reply_contains "split --config=" "hosts"
  assert_reply_contains "split --config=" "subdir"
  assert_reply_not_contains "split --config=" "--json"
  assert_compopt_filenames "split --config=" 1
)

run_complete 4 netledger status --config "=" "${tmp}/ho"
assert_reply_contains "split --config=partial" "${tmp}/hosts"
assert_reply_not_contains "split --config=partial" "--json"
assert_compopt_filenames "split --config=partial" 1

run_complete 4 netledger metrics --output "=" "${tmp}/co"
assert_reply_contains "split --output=partial" "${tmp}/config.toml"
assert_compopt_filenames "split --output=partial" 1

run_complete 4 netledger init --data-dir "=" "${tmp}/sub"
assert_reply_contains "split --data-dir=partial" "${tmp}/subdir"
assert_reply_not_contains "split --data-dir=partial" "${tmp}/hosts"
assert_compopt_filenames "split --data-dir=partial" 1

run_complete 3 netledger status --interface "="
assert_reply_contains "split --interface=" "eth0"
assert_reply_contains "split --interface=" "wg0"
assert_compopt_filenames "split --interface=" 0

run_complete 4 netledger status --interface "=" "et"
assert_reply_contains "split --interface=partial" "eth0"
assert_reply_not_contains "split --interface=partial" "wg0"
assert_compopt_filenames "split --interface=partial" 0

run_complete 3 netledger history --days "="
assert_reply_empty "split --days="

run_complete 4 netledger history --days "=" "7"
assert_reply_empty "split --days=7"

run_complete 3 netledger history --weeks "="
assert_reply_empty "split --weeks="

run_complete 4 netledger history --weeks "=" "4"
assert_reply_empty "split --weeks=4"

run_complete 3 netledger history --years "="
assert_reply_empty "split --years="

run_complete 4 netledger history --years "=" "2"
assert_reply_empty "split --years=2"

# 2. Single-word --option=value (when '=' is removed from COMP_WORDBREAKS)
run_complete 2 netledger status "--config=${tmp}/ho"
assert_reply_contains "single-word --config=partial" "--config=${tmp}/hosts"
assert_compopt_filenames "single-word --config=partial" 1

run_complete 2 netledger init "--data-dir=${tmp}/sub"
assert_reply_contains "single-word --data-dir=partial" "--data-dir=${tmp}/subdir"
assert_compopt_filenames "single-word --data-dir=partial" 1

run_complete 2 netledger status "--interface=et"
assert_reply_contains "single-word --interface=partial" "--interface=eth0"
assert_compopt_filenames "single-word --interface=partial" 0

run_complete 2 netledger history "--days=7"
assert_reply_empty "single-word --days=7"

run_complete 2 netledger history "--weeks=4"
assert_reply_empty "single-word --weeks=4"

run_complete 2 netledger history "--years=2"
assert_reply_empty "single-word --years=2"

# 3. Global option followed by subcommand recognition (split '=' and space-separated)
run_complete 4 netledger --config "=" "${tmp}/hosts" ""
assert_reply_contains "global split --config=val <TAB>" "status"
assert_reply_contains "global split --config=val <TAB>" "history"
assert_reply_contains "global split --config=val <TAB>" "help"
assert_compopt_filenames "global split --config=val <TAB>" 0

run_complete 5 netledger --config "=" "${tmp}/hosts" status "--"
assert_reply_contains "global split --config=val status --" "--json"
assert_reply_contains "global split --config=val status --" "--check-quota"
assert_compopt_filenames "global split --config=val status --" 0

run_complete 3 netledger --config "${tmp}/hosts" ""
assert_reply_contains "global --config val <TAB>" "status"
assert_reply_contains "global --config val <TAB>" "metrics"
assert_compopt_filenames "global --config val <TAB>" 0

# 4. Space-separated file/directory completion enables compopt -o filenames, non-file branches do not
run_complete 3 netledger status -c "${tmp}/sub"
assert_reply_contains "space -c dir" "${tmp}/subdir"
assert_compopt_filenames "space -c dir" 1

run_complete 3 netledger init --data-dir "${tmp}/sub"
assert_reply_contains "space --data-dir" "${tmp}/subdir"
assert_reply_not_contains "space --data-dir" "${tmp}/hosts"
assert_compopt_filenames "space --data-dir" 1

run_complete 3 netledger status -i "w"
assert_reply_contains "space -i" "wg0"
assert_compopt_filenames "space -i" 0

run_complete 1 netledger ""
assert_reply_contains "top-level subcommands" "status"
assert_compopt_filenames "top-level subcommands" 0

# 5. help positional argument limit
run_complete 2 netledger help ""
assert_reply_contains "help <TAB>" "status"
assert_reply_contains "help <TAB>" "history"
assert_reply_contains "help <TAB>" "help"
assert_compopt_filenames "help <TAB>" 0

run_complete 2 netledger help "st"
assert_reply_contains "help st<TAB>" "status"
assert_reply_not_contains "help st<TAB>" "history"

run_complete 3 netledger help status ""
assert_reply_empty "help status <TAB>"

run_complete 6 netledger --config "=" "${tmp}/hosts" help status ""
assert_reply_empty "global --config=val help status <TAB>"

run_complete 2 netledger help "-"
assert_reply_contains "help -<TAB>" "-h"
assert_reply_contains "help -<TAB>" "--help"

echo "completions: self-test OK"
