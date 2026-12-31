#!/usr/bin/env bash
# Offline unit tests for scripts/verify-repo.sh.
set -euo pipefail

script_repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd -P)"
prod="${script_repo_root}/scripts/verify-repo.sh"

# shellcheck source=SCRIPTDIR/common.sh
source "${script_repo_root}/scripts/tests/common.sh"

assert_source_quiet "$prod"
assert_usage_rejects "$prod" extra

# shellcheck source=SCRIPTDIR/../verify-repo.sh
source "$prod"

write_stub() {
  local path="$1"
  local rc="$2"
  local log_file="$3"
  cat >"$path" <<EOF
#!/bin/sh
printf '%s\n' "\$*" >>"${log_file}"
exit ${rc}
EOF
  chmod 0755 "$path"
}

run_completion_check() {
  local root_dir="$1"
  local bin_dir="$2"
  local strict="$3"
  local err_file="$4"
  local rc=0
  set +e
  (
    repo_root="$root_dir"
    PATH="$bin_dir" NETLEDGER_REQUIRE_LINTERS="$strict" check_optional_shell_completions
  ) 2>"$err_file"
  rc=$?
  set -e
  return "$rc"
}

self_test() {
  local tmp fake_repo bin_dir err_file log_file
  tmp="$(mktemp -d)"
  (
    trap 'rm -rf "$tmp"' EXIT
    fake_repo="${tmp}/repo"
    bin_dir="${tmp}/bin"
    err_file="${tmp}/err"
    log_file="${tmp}/calls.log"
    mkdir -p "${fake_repo}/completions" "$bin_dir"

    expect_ok() {
      local label="$1"
      local strict="$2"
      if ! run_completion_check "$fake_repo" "$bin_dir" "$strict" "$err_file"; then
        echo "error: [${label}] expected success" >&2
        cat "$err_file" >&2
        exit 1
      fi
    }

    expect_fail() {
      local label="$1"
      local strict="$2"
      local needle="$3"
      if run_completion_check "$fake_repo" "$bin_dir" "$strict" "$err_file"; then
        echo "error: [${label}] expected failure" >&2
        exit 1
      fi
      if ! grep -Fq -- "$needle" "$err_file"; then
        echo "error: [${label}] expected stderr to contain '${needle}'" >&2
        cat "$err_file" >&2
        exit 1
      fi
    }

    # 1. Missing or empty completion files always fail (non-strict and strict).
    expect_fail "missing zsh completion (non-strict)" 0 "missing or empty completions/_netledger"
    expect_fail "missing zsh completion (strict)" 1 "missing or empty completions/_netledger"

    : >"${fake_repo}/completions/_netledger"
    printf 'complete -c netledger\n' >"${fake_repo}/completions/netledger.fish"
    expect_fail "empty zsh completion" 0 "missing or empty completions/_netledger"

    printf '#compdef netledger\n' >"${fake_repo}/completions/_netledger"
    rm -f "${fake_repo}/completions/netledger.fish"
    expect_fail "missing fish completion (non-strict)" 0 "missing or empty completions/netledger.fish"
    expect_fail "missing fish completion (strict)" 1 "missing or empty completions/netledger.fish"

    : >"${fake_repo}/completions/netledger.fish"
    expect_fail "empty fish completion" 0 "missing or empty completions/netledger.fish"

    # Populate both completion files.
    printf '#compdef netledger\n' >"${fake_repo}/completions/_netledger"
    printf 'complete -c netledger\n' >"${fake_repo}/completions/netledger.fish"

    # 2. Neither zsh nor fish available: non-strict skips, strict fails.
    expect_ok "missing both interpreters (non-strict)" 0
    expect_fail "missing both interpreters (strict)" 1 "zsh is not installed (required by NETLEDGER_REQUIRE_LINTERS=1)"

    # 3. Only zsh available: non-strict runs zsh and skips fish, strict fails on missing fish.
    : >"$log_file"
    write_stub "${bin_dir}/zsh" 0 "$log_file"
    expect_ok "only zsh installed (non-strict)" 0
    if ! grep -Fqx -- "-n ${fake_repo}/completions/_netledger" "$log_file"; then
      echo "error: expected zsh -n invocation" >&2
      cat "$log_file" >&2
      exit 1
    fi
    expect_fail "only zsh installed (strict)" 1 "fish is not installed (required by NETLEDGER_REQUIRE_LINTERS=1)"

    # 4. Only fish available: non-strict runs fish and skips zsh, strict fails on missing zsh.
    rm -f "${bin_dir}/zsh"
    : >"$log_file"
    write_stub "${bin_dir}/fish" 0 "$log_file"
    expect_ok "only fish installed (non-strict)" 0
    if ! grep -Fqx -- "-n ${fake_repo}/completions/netledger.fish" "$log_file"; then
      echo "error: expected fish -n invocation" >&2
      cat "$log_file" >&2
      exit 1
    fi
    expect_fail "only fish installed (strict)" 1 "zsh is not installed (required by NETLEDGER_REQUIRE_LINTERS=1)"

    # 5. Both zsh and fish available and succeeding: strict mode passes and runs both.
    : >"$log_file"
    write_stub "${bin_dir}/zsh" 0 "$log_file"
    write_stub "${bin_dir}/fish" 0 "$log_file"
    expect_ok "both interpreters pass (strict)" 1
    if ! grep -Fqx -- "-n ${fake_repo}/completions/_netledger" "$log_file"; then
      echo "error: expected zsh -n invocation in strict mode" >&2
      cat "$log_file" >&2
      exit 1
    fi
    if ! grep -Fqx -- "-n ${fake_repo}/completions/netledger.fish" "$log_file"; then
      echo "error: expected fish -n invocation in strict mode" >&2
      cat "$log_file" >&2
      exit 1
    fi

    # 6. Non-zero exit from zsh -n or fish -n fails in both modes.
    write_stub "${bin_dir}/zsh" 1 "$log_file"
    write_stub "${bin_dir}/fish" 0 "$log_file"
    expect_fail "zsh -n failure (non-strict)" 0 "zsh syntax check failed for completions/_netledger"
    expect_fail "zsh -n failure (strict)" 1 "zsh syntax check failed for completions/_netledger"

    write_stub "${bin_dir}/zsh" 0 "$log_file"
    write_stub "${bin_dir}/fish" 1 "$log_file"
    expect_fail "fish -n failure (non-strict)" 0 "fish syntax check failed for completions/netledger.fish"
    expect_fail "fish -n failure (strict)" 1 "fish syntax check failed for completions/netledger.fish"
  )
}

self_test

echo "verify-repo: self-test OK"
