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

run_python_check() {
  local root_dir="$1"
  local search_path="$2"
  local strict="$3"
  local err_file="$4"
  local rc=0
  set +e
  (
    repo_root="$root_dir"
    PATH="$search_path" NETLEDGER_REQUIRE_LINTERS="$strict" check_python_syntax
  ) 2>"$err_file"
  rc=$?
  set -e
  return "$rc"
}

test_python_syntax() {
  local tmp fake_repo bin_dir err_file
  tmp="$(mktemp -d)"
  (
    trap 'rm -rf "$tmp"' EXIT
    fake_repo="${tmp}/repo"
    bin_dir="${tmp}/bin"
    err_file="${tmp}/err"
    mkdir -p "${fake_repo}/scripts" "$bin_dir"

    expect_py_ok() {
      local label="$1"
      local search_path="$2"
      local strict="$3"
      if ! run_python_check "$fake_repo" "$search_path" "$strict" "$err_file"; then
        echo "error: [${label}] expected success" >&2
        cat "$err_file" >&2
        exit 1
      fi
    }

    expect_py_fail() {
      local label="$1"
      local search_path="$2"
      local strict="$3"
      local needle="$4"
      if run_python_check "$fake_repo" "$search_path" "$strict" "$err_file"; then
        echo "error: [${label}] expected failure" >&2
        exit 1
      fi
      if ! grep -Fq -- "$needle" "$err_file"; then
        echo "error: [${label}] expected stderr to contain '${needle}'" >&2
        cat "$err_file" >&2
        exit 1
      fi
    }

    # 1. Missing scripts/*.py always fails (non-strict and strict).
    expect_py_fail "missing python scripts (non-strict)" "$bin_dir" 0 "no python scripts found under scripts/"
    expect_py_fail "missing python scripts (strict)" "$bin_dir" 1 "no python scripts found under scripts/"

    # 2. Missing scripts/verify-ebpf-embed.py always fails (non-strict and strict).
    printf 'x = 1\n' >"${fake_repo}/scripts/other.py"
    expect_py_fail "missing verify-ebpf-embed.py (non-strict)" "$bin_dir" 0 "python syntax check did not include scripts/verify-ebpf-embed.py"
    expect_py_fail "missing verify-ebpf-embed.py (strict)" "$bin_dir" 1 "python syntax check did not include scripts/verify-ebpf-embed.py"

    # Populate valid scripts/verify-ebpf-embed.py.
    printf 'def ok() -> int:\n    return 0\n' >"${fake_repo}/scripts/verify-ebpf-embed.py"

    # 3. Missing python3: non-strict skips, strict fails.
    expect_py_ok "missing python3 (non-strict)" "$bin_dir" 0
    expect_py_fail "missing python3 (strict)" "$bin_dir" 1 "python3 is not installed (required by NETLEDGER_REQUIRE_LINTERS=1)"

    # 4. Real python3 checks: valid scripts pass without creating __pycache__,
    #    invalid syntax fails in both non-strict and strict modes.
    if command -v python3 >/dev/null 2>&1; then
      expect_py_ok "valid python scripts (strict)" "$PATH" 1
      if [[ -e "${fake_repo}/scripts/__pycache__" ]]; then
        echo "error: check_python_syntax created scripts/__pycache__" >&2
        exit 1
      fi

      # Syntax error in an additional script under scripts/ fails in both modes.
      printf 'def broken(:\n' >"${fake_repo}/scripts/other.py"
      expect_py_fail "invalid extra python script (non-strict)" "$PATH" 0 "python syntax check failed"
      expect_py_fail "invalid extra python script (strict)" "$PATH" 1 "python syntax check failed"

      # Restore valid extra script and break verify-ebpf-embed.py.
      printf 'x = 1\n' >"${fake_repo}/scripts/other.py"
      printf 'def broken(:\n' >"${fake_repo}/scripts/verify-ebpf-embed.py"
      expect_py_fail "invalid verify-ebpf-embed.py (non-strict)" "$PATH" 0 "python syntax check failed"
      expect_py_fail "invalid verify-ebpf-embed.py (strict)" "$PATH" 1 "python syntax check failed"

      # Restore valid script and verify nullglob state is preserved.
      printf 'def ok() -> int:\n    return 0\n' >"${fake_repo}/scripts/verify-ebpf-embed.py"
      (
        repo_root="$fake_repo"
        shopt -u nullglob
        NETLEDGER_REQUIRE_LINTERS=1 check_python_syntax
        if shopt -q nullglob; then
          echo "error: check_python_syntax left nullglob enabled" >&2
          exit 1
        fi
        shopt -s nullglob
        NETLEDGER_REQUIRE_LINTERS=1 check_python_syntax
        if ! shopt -q nullglob; then
          echo "error: check_python_syntax disabled pre-existing nullglob" >&2
          exit 1
        fi
      )
    elif [[ "${NETLEDGER_REQUIRE_LINTERS:-0}" == "1" ]]; then
      echo "error: python3 is required to run check_python_syntax tests in strict mode" >&2
      exit 1
    fi
  )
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
test_python_syntax

echo "verify-repo: self-test OK"
