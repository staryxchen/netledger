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

# 6. Mutual exclusion filtering across status, alert, history, and live
# 6a. status: -i/--interface <-> --all, --all <-> --check-quota, --compact <-> --json
run_complete 4 netledger status -i eth0 "-"
assert_reply_not_contains "status -i eth0 -" "-i"
assert_reply_not_contains "status -i eth0 -" "--interface"
assert_reply_not_contains "status -i eth0 -" "--all"
assert_reply_contains "status -i eth0 -" "--check-quota"
assert_reply_contains "status -i eth0 -" "--compact"
assert_reply_contains "status -i eth0 -" "--json"

run_complete 5 netledger status --interface "=" eth0 "--"
assert_reply_not_contains "status --interface=eth0 (split) --" "--interface"
assert_reply_not_contains "status --interface=eth0 (split) --" "--all"
assert_reply_contains "status --interface=eth0 (split) --" "--check-quota"

run_complete 3 netledger status "--interface=eth0" "--"
assert_reply_not_contains "status --interface=eth0 (single) --" "--interface"
assert_reply_not_contains "status --interface=eth0 (single) --" "--all"
assert_reply_contains "status --interface=eth0 (single) --" "--check-quota"

run_complete 3 netledger status --all "-"
assert_reply_not_contains "status --all -" "--all"
assert_reply_not_contains "status --all -" "-i"
assert_reply_not_contains "status --all -" "--interface"
assert_reply_not_contains "status --all -" "--check-quota"
assert_reply_contains "status --all -" "--compact"
assert_reply_contains "status --all -" "--json"

run_complete 3 netledger status --check-quota "--"
assert_reply_not_contains "status --check-quota --" "--check-quota"
assert_reply_not_contains "status --check-quota --" "--all"
assert_reply_contains "status --check-quota --" "--interface"
assert_reply_contains "status --check-quota --" "--compact"
assert_reply_contains "status --check-quota --" "--json"

run_complete 3 netledger status --compact "--"
assert_reply_not_contains "status --compact --" "--compact"
assert_reply_not_contains "status --compact --" "--oneline"
assert_reply_not_contains "status --compact --" "--csv"
assert_reply_not_contains "status --compact --" "--json"
assert_reply_contains "status --compact --" "--all"
assert_reply_contains "status --compact --" "--check-quota"

run_complete 3 netledger status --oneline "--"
assert_reply_not_contains "status --oneline --" "--oneline"
assert_reply_not_contains "status --oneline --" "--compact"
assert_reply_not_contains "status --oneline --" "--csv"
assert_reply_not_contains "status --oneline --" "--json"
assert_reply_contains "status --oneline --" "--all"
assert_reply_contains "status --oneline --" "--check-quota"

run_complete 3 netledger status --csv "--"
assert_reply_not_contains "status --csv --" "--csv"
assert_reply_not_contains "status --csv --" "--compact"
assert_reply_not_contains "status --csv --" "--oneline"
assert_reply_not_contains "status --csv --" "--json"
assert_reply_contains "status --csv --" "--all"
assert_reply_contains "status --csv --" "--check-quota"

run_complete 3 netledger status --json "--"
assert_reply_not_contains "status --json --" "--json"
assert_reply_not_contains "status --json --" "--compact"
assert_reply_not_contains "status --json --" "--oneline"
assert_reply_not_contains "status --json --" "--csv"
assert_reply_contains "status --json --" "--all"

# 6b. alert: --quiet <-> --json
run_complete 3 netledger alert --quiet "--"
assert_reply_not_contains "alert --quiet --" "--quiet"
assert_reply_not_contains "alert --quiet --" "--json"
assert_reply_contains "alert --quiet --" "--estimate"
assert_reply_contains "alert --quiet --" "--fail-on-unhealthy"

run_complete 3 netledger alert --json "--"
assert_reply_not_contains "alert --json --" "--json"
assert_reply_not_contains "alert --json --" "--quiet"
assert_reply_contains "alert --json --" "--estimate"

# 6c. history: -i/--interface <-> --all, --all <-> --by-service
run_complete 4 netledger history -i eth0 "-"
assert_reply_not_contains "history -i eth0 -" "-i"
assert_reply_not_contains "history -i eth0 -" "--interface"
assert_reply_not_contains "history -i eth0 -" "--all"
assert_reply_contains "history -i eth0 -" "--by-service"
assert_reply_contains "history -i eth0 -" "--days"
assert_reply_contains "history -i eth0 -" "--begin"

run_complete 3 netledger history --all "-"
assert_reply_not_contains "history --all -" "--all"
assert_reply_not_contains "history --all -" "-i"
assert_reply_not_contains "history --all -" "--interface"
assert_reply_not_contains "history --all -" "--by-service"
assert_reply_contains "history --all -" "--days"
assert_reply_contains "history --all -" "--json"

run_complete 3 netledger history --by-service "--"
assert_reply_not_contains "history --by-service --" "--by-service"
assert_reply_not_contains "history --by-service --" "--all"
assert_reply_contains "history --by-service --" "--interface"
assert_reply_contains "history --by-service --" "--days"
assert_reply_contains "history --by-service --" "--csv"

run_complete 3 netledger history --csv "--"
assert_reply_not_contains "history --csv --" "--csv"
assert_reply_not_contains "history --csv --" "--json"
assert_reply_contains "history --csv --" "--all"
assert_reply_contains "history --csv --" "--by-service"

run_complete 3 netledger history --json "--"
assert_reply_not_contains "history --json --" "--json"
assert_reply_not_contains "history --json --" "--csv"
assert_reply_contains "history --json --" "--all"
assert_reply_contains "history --json --" "--by-service"

# 6d. history: --days/--weeks/--months/--years mutually exclusive with each other and with --begin/--end/--top
run_complete 4 netledger history --weeks 4 "--"
for excluded in --days --weeks --months --years --begin --end --top; do
  assert_reply_not_contains "history --weeks 4 --" "$excluded"
done
assert_reply_contains "history --weeks 4 --" "--json"
assert_reply_contains "history --weeks 4 --" "--by-service"
assert_reply_contains "history --weeks 4 --" "--all"
assert_reply_contains "history --weeks 4 --" "--interface"

run_complete 5 netledger history --weeks "=" 4 "--"
for excluded in --days --weeks --months --years --begin --end --top; do
  assert_reply_not_contains "history --weeks=4 (split) --" "$excluded"
done
assert_reply_contains "history --weeks=4 (split) --" "--json"

run_complete 3 netledger history "--weeks=4" "--"
for excluded in --days --weeks --months --years --begin --end --top; do
  assert_reply_not_contains "history --weeks=4 (single) --" "$excluded"
done
assert_reply_contains "history --weeks=4 (single) --" "--json"

run_complete 4 netledger history --days 7 "--"
for excluded in --days --weeks --months --years --begin --end --top; do
  assert_reply_not_contains "history --days 7 --" "$excluded"
done

run_complete 4 netledger history --months 3 "--"
for excluded in --days --weeks --months --years --begin --end --top; do
  assert_reply_not_contains "history --months 3 --" "$excluded"
done

run_complete 4 netledger history --years 1 "--"
for excluded in --days --weeks --months --years --begin --end --top; do
  assert_reply_not_contains "history --years 1 --" "$excluded"
done

# Valid combinations: --begin, --end, --top remain combinable with each other
run_complete 4 netledger history --begin 2026-01-01 "--"
for excluded in --begin --days --weeks --months --years; do
  assert_reply_not_contains "history --begin --" "$excluded"
done
assert_reply_contains "history --begin --" "--end"
assert_reply_contains "history --begin --" "--top"
assert_reply_contains "history --begin --" "--json"
assert_reply_contains "history --begin --" "--by-service"

run_complete 5 netledger history --begin "=" 2026-01-01 "--"
for excluded in --begin --days --weeks --months --years; do
  assert_reply_not_contains "history --begin=date (split) --" "$excluded"
done
assert_reply_contains "history --begin=date (split) --" "--end"
assert_reply_contains "history --begin=date (split) --" "--top"

run_complete 3 netledger history "--begin=2026-01-01" "--"
for excluded in --begin --days --weeks --months --years; do
  assert_reply_not_contains "history --begin=date (single) --" "$excluded"
done
assert_reply_contains "history --begin=date (single) --" "--end"
assert_reply_contains "history --begin=date (single) --" "--top"

run_complete 4 netledger history --end 2026-01-31 "--"
for excluded in --end --days --weeks --months --years; do
  assert_reply_not_contains "history --end --" "$excluded"
done
assert_reply_contains "history --end --" "--begin"
assert_reply_contains "history --end --" "--top"

run_complete 4 netledger history --top 10 "--"
for excluded in --top --days --weeks --months --years; do
  assert_reply_not_contains "history --top --" "$excluded"
done
assert_reply_contains "history --top --" "--begin"
assert_reply_contains "history --top --" "--end"

# 6e. live: --stream <-> --json and --mode completion
run_complete 3 netledger live --stream "--"
assert_reply_not_contains "live --stream --" "--stream"
assert_reply_not_contains "live --stream --" "--json"
assert_reply_contains "live --stream --" "--interval"
assert_reply_contains "live --stream --" "--duration"
assert_reply_contains "live --stream --" "--mode"

run_complete 3 netledger live --json "--"
assert_reply_not_contains "live --json --" "--json"
assert_reply_not_contains "live --json --" "--stream"
assert_reply_contains "live --json --" "--interval"
assert_reply_contains "live --json --" "--mode"

run_complete 3 netledger live --mode ""
assert_reply_contains "live --mode <TAB>" "rate"
assert_reply_contains "live --mode <TAB>" "transfer"
assert_compopt_filenames "live --mode <TAB>" 0

run_complete 3 netledger live --mode "="
assert_reply_contains "live --mode= <TAB>" "rate"
assert_reply_contains "live --mode= <TAB>" "transfer"

run_complete 4 netledger live --mode "=" "tr"
assert_reply_contains "live --mode=tr" "transfer"
assert_reply_not_contains "live --mode=tr" "rate"

run_complete 2 netledger live "--mode=ra"
assert_reply_contains "single-word --mode=ra" "--mode=rate"
assert_reply_not_contains "single-word --mode=ra" "--mode=transfer"

# 6f. Edge cases: option-like values after value-taking options must not trigger exclusions
run_complete 4 netledger status --config --compact "--"
assert_reply_contains "status --config --compact --" "--compact"
assert_reply_contains "status --config --compact --" "--json"
assert_reply_not_contains "status --config --compact --" "--config"

run_complete 5 netledger status --config "=" --compact "--"
assert_reply_contains "status --config=--compact (split) --" "--compact"
assert_reply_contains "status --config=--compact (split) --" "--json"

run_complete 4 netledger history -c --weeks "--"
assert_reply_contains "history -c --weeks --" "--weeks"
assert_reply_contains "history -c --weeks --" "--days"
assert_reply_contains "history -c --weeks --" "--begin"
assert_reply_contains "history -c --weeks --" "--end"
assert_reply_contains "history -c --weeks --" "--top"

# 6g. Edge case: current word being completed must not exclude itself
run_complete 2 netledger status "--compact"
assert_reply_contains "status --compact (in-progress)" "--compact"

run_complete 2 netledger history "--weeks"
assert_reply_contains "history --weeks (in-progress)" "--weeks"

# 6h. Edge case: --*=* argument to a preceding value-taking option completes that option's value (e.g. filenames)
: >"${tmp}/--interface=eth0"
(
  cd "$tmp"
  run_complete 3 netledger status --config "--interface=et"
  assert_reply_contains "status --config --interface=et (filename)" "--interface=eth0"
  assert_reply_not_contains "status --config --interface=et (filename)" "eth0"
  assert_compopt_filenames "status --config --interface=et (filename)" 1

  run_complete 3 netledger status --config "--interface=wg"
  assert_reply_empty "status --config --interface=wg (no matching file)"
  assert_compopt_filenames "status --config --interface=wg (no matching file)" 1
)

# 6i. Edge case: -- ends option scanning so subsequent tokens do not trigger exclusions
run_complete 4 netledger status -- --compact "--"
assert_reply_contains "status -- --compact --" "--compact"
assert_reply_contains "status -- --compact --" "--json"

# 7. sample and collect subcommands share option set and filtering behavior
for subcmd in sample collect; do
  run_complete 2 netledger "$subcmd" "-"
  assert_reply_contains "${subcmd} -" "-c"
  assert_reply_contains "${subcmd} -" "--config"
  assert_reply_contains "${subcmd} -" "--quiet"
  assert_reply_contains "${subcmd} -" "-h"
  assert_reply_contains "${subcmd} -" "--help"
  assert_reply_not_contains "${subcmd} -" "--json"

  run_complete 3 netledger "$subcmd" --quiet "-"
  assert_reply_not_contains "${subcmd} --quiet -" "--quiet"
  assert_reply_contains "${subcmd} --quiet -" "--config"
  assert_reply_contains "${subcmd} --quiet -" "--help"

  run_complete 4 netledger "$subcmd" -c "${tmp}/config.toml" "-"
  assert_reply_not_contains "${subcmd} -c file -" "-c"
  assert_reply_not_contains "${subcmd} -c file -" "--config"
  assert_reply_contains "${subcmd} -c file -" "--quiet"

  run_complete 4 netledger "$subcmd" --config --quiet "--"
  assert_reply_not_contains "${subcmd} --config --quiet --" "--config"
  assert_reply_contains "${subcmd} --config --quiet --" "--quiet"
done

echo "completions: self-test OK"
