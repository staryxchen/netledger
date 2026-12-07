#!/usr/bin/env bash
# Shared assertions for scripts/tests/test-*.sh. Sourced, not executed by verify-repo.sh.

assert_source_quiet() {
  local script="$1"
  local probe work out err rc=0 failed=0
  probe="$(mktemp -d)"
  work="${probe}/work"
  out="${probe}/out"
  err="${probe}/err"
  mkdir -p "$work" "${probe}/tmp"
  set +e
  (
    cd "$work"
    export TMPDIR="${probe}/tmp"
    set -euo pipefail
    opts_before="$(set +o)"
    shopt_before="$(shopt -p)"
    traps_before="$(trap -p EXIT || true)"
    pwd_before="$(pwd -P)"
    set -- --flag-should-remain second
    # shellcheck disable=SC1090
    source "$script"
    opts_after="$(set +o)"
    shopt_after="$(shopt -p)"
    traps_after="$(trap -p EXIT || true)"
    pwd_after="$(pwd -P)"
    if [[ "$pwd_after" != "$pwd_before" ]]; then
      echo "error: sourcing $(basename "$script") changed directory" >&2
      exit 2
    fi
    if [[ "$traps_after" != "$traps_before" ]]; then
      echo "error: sourcing $(basename "$script") installed an EXIT trap" >&2
      exit 3
    fi
    if [[ $# -ne 2 || "$1" != "--flag-should-remain" || "$2" != "second" ]]; then
      echo "error: sourcing $(basename "$script") parsed arguments" >&2
      exit 4
    fi
    if [[ "$opts_after" != "$opts_before" || "$shopt_after" != "$shopt_before" ]]; then
      echo "error: sourcing $(basename "$script") changed shell options" >&2
      exit 5
    fi
    leaked="$(find "$TMPDIR" -mindepth 1 -print)"
    if [[ -n "$leaked" ]]; then
      echo "error: sourcing $(basename "$script") created temporary files" >&2
      printf '%s\n' "$leaked" >&2
      exit 6
    fi
    leaked="$(find "$work" -mindepth 1 -print)"
    if [[ -n "$leaked" ]]; then
      echo "error: sourcing $(basename "$script") created files" >&2
      printf '%s\n' "$leaked" >&2
      exit 7
    fi
    echo SOURCE_OK
  ) >"$out" 2>"$err"
  rc=$?
  set -e
  if ((rc != 0)) || ! grep -F -q SOURCE_OK "$out" || [[ -s "$err" ]]; then
    echo "error: sourcing $(basename "$script") had side effects" >&2
    cat "$out" >&2
    cat "$err" >&2
    failed=1
  fi
  rm -rf "$probe"
  if ((failed != 0)); then
    exit 1
  fi
}

assert_usage_rejects() {
  local script="$1"
  shift
  local out err rc=0 failed=0
  out="$(mktemp)"
  err="$(mktemp)"
  set +e
  bash "$script" "$@" >"$out" 2>"$err"
  rc=$?
  set -e
  if ((rc == 0)); then
    echo "error: expected failure for $(basename "$script") $*" >&2
    cat "$out" >&2
    cat "$err" >&2
    failed=1
  elif ! grep -F -q 'usage:' "$err"; then
    echo "error: expected usage on stderr for $(basename "$script") $*" >&2
    cat "$err" >&2
    failed=1
  elif grep -F -q -- '--self-test' "$err"; then
    echo "error: usage still documents --self-test for $(basename "$script") $*" >&2
    cat "$err" >&2
    failed=1
  elif grep -F -q 'self-test OK' "$out"; then
    echo "error: removed self-test ran for $(basename "$script") $*" >&2
    cat "$out" >&2
    failed=1
  fi
  rm -f "$out" "$err"
  if ((failed != 0)); then
    exit 1
  fi
}
