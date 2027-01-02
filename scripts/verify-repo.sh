#!/usr/bin/env bash
# Offline repository checks. No root and no network.
# Shell/Python syntax, shellcheck, actionlint, scripts/tests, verifier path resolution, and metadata.
usage() {
  echo "usage: $0" >&2
}

cleanup() {
  if [[ -n "${tmp_dir:-}" ]]; then
    rm -rf "$tmp_dir"
  fi
}

die() {
  echo "error: $*" >&2
  exit 1
}

trim_start() {
  local s="$1"
  s="${s#"${s%%[![:space:]]*}"}"
  printf '%s' "$s"
}

trim_end() {
  local s="$1"
  s="${s%"${s##*[![:space:]]}"}"
  printf '%s' "$s"
}

trim() {
  trim_end "$(trim_start "$1")"
}

# First [package] key = "value" assignment. A trailing comment does not match.
read_package_assignment() {
  local file="$1"
  local key="$2"
  local line trimmed rest value in_package=0
  if [[ ! -f "$file" ]]; then
    echo "error: missing ${file}" >&2
    return 1
  fi
  while IFS= read -r line || [[ -n "$line" ]]; do
    trimmed="$(trim "$line")"
    if [[ "$trimmed" == \[* ]]; then
      if [[ "$trimmed" == "[package]" ]]; then
        in_package=1
      else
        in_package=0
      fi
      continue
    fi
    if ((in_package == 0)); then
      continue
    fi
    if [[ "$trimmed" != "$key"* ]]; then
      continue
    fi
    rest="${trimmed#"$key"}"
    if [[ ! "$rest" =~ ^[[:space:]=] ]]; then
      continue
    fi
    rest="$(trim_start "$rest")"
    if [[ "$rest" != =* ]]; then
      continue
    fi
    rest="$(trim "${rest#=}")"
    if [[ ${#rest} -lt 2 || "${rest:0:1}" != '"' || "${rest: -1}" != '"' ]]; then
      continue
    fi
    value="${rest:1:$((${#rest} - 2))}"
    printf '%s\n' "$value"
    return 0
  done <"$file"
  echo "error: missing [package] ${key} in ${file}" >&2
  return 1
}

dump_streams() {
  echo "stdout:" >&2
  cat "$stdout_file" >&2
  echo "stderr:" >&2
  cat "$stderr_file" >&2
}

check_bash_syntax() {
  local script found=0 self_seen=0 tests_seen=0 hook_seen=0 completion_seen=0
  local nullglob_was=0
  local -a scripts=()
  if shopt -q nullglob; then
    nullglob_was=1
  fi
  shopt -s nullglob
  scripts+=("$repo_root"/scripts/*.sh)
  scripts+=("$repo_root"/scripts/tests/*.sh)
  if [[ -f "$repo_root/.githooks/pre-commit" ]]; then
    scripts+=("$repo_root/.githooks/pre-commit")
  fi
  if [[ -f "$repo_root/completions/netledger.bash" ]]; then
    scripts+=("$repo_root/completions/netledger.bash")
  fi
  for script in "${scripts[@]}"; do
    bash -n "$script"
    found=1
    if [[ "$script" == "$repo_root/scripts/verify-repo.sh" ]]; then
      self_seen=1
    fi
    if [[ "$script" == "$repo_root/.githooks/pre-commit" ]]; then
      hook_seen=1
    fi
    if [[ "$script" == "$repo_root/completions/netledger.bash" ]]; then
      completion_seen=1
    fi
    case "$script" in
      "$repo_root"/scripts/tests/*.sh) tests_seen=1 ;;
    esac
  done
  if ((nullglob_was == 0)); then
    shopt -u nullglob
  fi
  if ((found == 0)); then
    die "no shell scripts found under scripts/"
  fi
  if ((self_seen == 0)); then
    die "bash -n did not include scripts/verify-repo.sh"
  fi
  if ((tests_seen == 0)); then
    die "bash -n did not include scripts/tests/*.sh"
  fi
  if ((hook_seen == 0)); then
    die "bash -n did not include .githooks/pre-commit"
  fi
  if ((completion_seen == 0)); then
    die "bash -n did not include completions/netledger.bash"
  fi
}

check_python_syntax() {
  local script embed_seen=0
  local nullglob_was=0
  local -a scripts=()
  if shopt -q nullglob; then
    nullglob_was=1
  fi
  shopt -s nullglob
  scripts+=("$repo_root"/scripts/*.py)
  if ((nullglob_was == 0)); then
    shopt -u nullglob
  fi
  if ((${#scripts[@]} == 0)); then
    die "no python scripts found under scripts/"
  fi
  for script in "${scripts[@]}"; do
    if [[ "$script" == "$repo_root/scripts/verify-ebpf-embed.py" ]]; then
      embed_seen=1
    fi
  done
  if ((embed_seen == 0)); then
    die "python syntax check did not include scripts/verify-ebpf-embed.py"
  fi
  if ! command -v python3 >/dev/null 2>&1; then
    if [[ "${NETLEDGER_REQUIRE_LINTERS:-0}" == "1" ]]; then
      die "python3 is not installed (required by NETLEDGER_REQUIRE_LINTERS=1)"
    fi
    return 0
  fi
  if ! python3 -B -c '
import ast
import sys

for path in sys.argv[1:]:
    with open(path, "r", encoding="utf-8") as fh:
        ast.parse(fh.read(), filename=path)
' "${scripts[@]}"; then
    die "python syntax check failed"
  fi
}

check_shellcheck() {
  local nullglob_was=0
  local -a scripts=()
  if ! command -v shellcheck >/dev/null 2>&1; then
    if [[ "${NETLEDGER_REQUIRE_LINTERS:-0}" == "1" ]]; then
      die "shellcheck is not installed (required by NETLEDGER_REQUIRE_LINTERS=1)"
    fi
    return 0
  fi
  if shopt -q nullglob; then
    nullglob_was=1
  fi
  shopt -s nullglob
  scripts+=("$repo_root"/scripts/*.sh)
  scripts+=("$repo_root"/scripts/tests/*.sh)
  if [[ -f "$repo_root/.githooks/pre-commit" ]]; then
    scripts+=("$repo_root/.githooks/pre-commit")
  fi
  if ((nullglob_was == 0)); then
    shopt -u nullglob
  fi
  if ((${#scripts[@]} == 0)); then
    die "no shell scripts found under scripts/"
  fi
  if [[ ! -f "$repo_root/completions/netledger.bash" ]]; then
    die "shellcheck did not include completions/netledger.bash"
  fi
  scripts+=("$repo_root/completions/netledger.bash")
  shellcheck -x "${scripts[@]}"
}

check_actionlint() {
  local nullglob_was=0
  local -a workflows=()
  if ! command -v actionlint >/dev/null 2>&1; then
    if [[ "${NETLEDGER_REQUIRE_LINTERS:-0}" == "1" ]]; then
      die "actionlint is not installed (required by NETLEDGER_REQUIRE_LINTERS=1)"
    fi
    return 0
  fi
  if shopt -q nullglob; then
    nullglob_was=1
  fi
  shopt -s nullglob
  workflows+=("$repo_root"/.github/workflows/*.yml)
  if ((nullglob_was == 0)); then
    shopt -u nullglob
  fi
  if ((${#workflows[@]} == 0)); then
    die "no workflow files found under .github/workflows/"
  fi
  actionlint "${workflows[@]}"
}

check_workspace_version() {
  local version
  if ! version="$(read_package_assignment "$repo_root/Cargo.toml" version)"; then
    exit 1
  fi
  bash "$repo_root/scripts/check-release-version.sh" "v${version}" "$repo_root"
}

run_self_test() {
  local label="$1"
  local needle="$2"
  shift 2
  : >"$stdout_file"
  : >"$stderr_file"
  if ! "$@" >"$stdout_file" 2>"$stderr_file"; then
    echo "error: ${label} failed" >&2
    dump_streams
    exit 1
  fi
  if ! grep -F -q -- "$needle" "$stdout_file"; then
    echo "error: unexpected self-test output for ${label}:" >&2
    cat "$stdout_file" >&2
    exit 1
  fi
}

run_script_tests() {
  local script found=0
  local nullglob_was=0
  if shopt -q nullglob; then
    nullglob_was=1
  fi
  shopt -s nullglob
  for script in "$repo_root"/scripts/tests/test-*.sh; do
    found=1
    run_self_test "$(basename "$script")" "self-test OK" bash "$script"
  done
  if ((nullglob_was == 0)); then
    shopt -u nullglob
  fi
  if ((found == 0)); then
    die "no scripts/tests/test-*.sh scripts found"
  fi
}

assert_script_resolves_relative_binary() {
  local script_name="$1"
  local scratch physical expected rc=0
  scratch="$(mktemp -d "$tmp_dir/rel.XXXXXX")"
  physical="$(cd "$scratch" && pwd -P)"
  expected="${physical}/missing-bin"
  : >"$stdout_file"
  : >"$stderr_file"
  set +e
  (
    cd "$physical" || exit 1
    bash "$repo_root/scripts/$script_name" missing-bin
  ) >"$stdout_file" 2>"$stderr_file"
  rc=$?
  set -e
  if ((rc == 0)); then
    die "${script_name} should fail for a missing binary"
  fi
  if ! grep -F -q -- "$expected" "$stderr_file"; then
    echo "error: ${script_name} did not resolve the relative binary from the caller cwd." >&2
    echo "error: expected: ${expected}" >&2
    echo "error: stderr:" >&2
    cat "$stderr_file" >&2
    exit 1
  fi
}

assert_script_keeps_absolute_binary_path() {
  local script_name="$1"
  local scratch missing rc=0
  scratch="$(mktemp -d "$tmp_dir/abs.XXXXXX")"
  missing="$(cd "$scratch" && pwd -P)/no-such-netledger"
  : >"$stdout_file"
  : >"$stderr_file"
  set +e
  (
    cd "$repo_root" || exit 1
    bash "$repo_root/scripts/$script_name" "$missing"
  ) >"$stdout_file" 2>"$stderr_file"
  rc=$?
  set -e
  if ((rc == 0)); then
    die "${script_name} should fail for a missing absolute binary"
  fi
  if ! grep -F -q -- "$missing" "$stderr_file"; then
    echo "error: ${script_name} rewrote an absolute binary path." >&2
    echo "error: expected: ${missing}" >&2
    echo "error: stderr:" >&2
    cat "$stderr_file" >&2
    exit 1
  fi
}

check_license() {
  local license header grant disclaimer rel got
  local license_path="$repo_root/LICENSE"
  if [[ ! -f "$license_path" ]]; then
    die "LICENSE is missing"
  fi
  # Keep the newline: command substitution would strip a trailing one.
  header="$(head -c 12 -- "$license_path"; printf x)" || die "read LICENSE"
  if [[ "$header" != $'MIT License\nx' ]]; then
    die "LICENSE is not the MIT text"
  fi
  license="$(<"$license_path")"
  grant='Permission is hereby granted, free of charge'
  disclaimer='THE SOFTWARE IS PROVIDED "AS IS"'
  if [[ "$license" != *"$grant"* ]]; then
    die "LICENSE is missing the MIT grant"
  fi
  if [[ "$license" != *"$disclaimer"* ]]; then
    die "LICENSE is missing the MIT warranty disclaimer"
  fi
  for rel in \
    Cargo.toml \
    netledger-bpf-abi/Cargo.toml \
    netledger-ebpf/Cargo.toml
  do
    if ! got="$(read_package_assignment "$repo_root/$rel" license)"; then
      exit 1
    fi
    if [[ "$got" != "MIT" ]]; then
      die "${rel} license is '${got}', expected MIT"
    fi
  done
}

check_service_unit() {
  local unit="$repo_root/deploy/netledger.service"
  local line trimmed count=0 matched=""
  if [[ ! -f "$unit" ]]; then
    die "missing deploy/netledger.service"
  fi
  while IFS= read -r line || [[ -n "$line" ]]; do
    trimmed="$(trim_start "$line")"
    if [[ "$trimmed" == LimitMEMLOCK=* ]]; then
      count=$((count + 1))
      matched="$line"
    fi
  done <"$unit"
  if ((count != 1)) || [[ "$matched" != "LimitMEMLOCK=8M" ]]; then
    die "deploy/netledger.service LimitMEMLOCK must be exactly LimitMEMLOCK=8M"
  fi
  if grep -F -q 'LimitMEMLOCK=infinity' "$unit"; then
    die "deploy/netledger.service must not set LimitMEMLOCK=infinity"
  fi
  if ! grep -Fqx 'User=netledger' "$unit"; then
    die "deploy/netledger.service is missing User=netledger"
  fi
  if ! grep -Fqx 'MemoryMax=64M' "$unit"; then
    die "deploy/netledger.service is missing MemoryMax=64M"
  fi
}

check_man_page() {
  local man_page="$repo_root/man/netledger.1"
  if [[ ! -s "$man_page" ]]; then
    die "missing or empty man/netledger.1"
  fi
  if command -v mandoc >/dev/null 2>&1; then
    : >"$stdout_file"
    : >"$stderr_file"
    if ! mandoc -Tlint -Wwarning "$man_page" >"$stdout_file" 2>"$stderr_file"; then
      echo "error: mandoc lint failed for man/netledger.1" >&2
      dump_streams
      exit 1
    fi
    return 0
  fi
  if command -v man >/dev/null 2>&1; then
    : >"$stdout_file"
    : >"$stderr_file"
    if ! LC_ALL=C MANROFFSEQ='' MANWIDTH=80 MANPAGER=cat man --warnings -l "$man_page" >/dev/null 2>"$stderr_file"; then
      echo "error: man --warnings failed for man/netledger.1" >&2
      cat "$stderr_file" >&2
      exit 1
    fi
    if [[ -s "$stderr_file" ]]; then
      echo "error: man --warnings emitted warnings for man/netledger.1" >&2
      cat "$stderr_file" >&2
      exit 1
    fi
    return 0
  fi
  if [[ "${NETLEDGER_REQUIRE_LINTERS:-0}" == "1" ]]; then
    die "neither mandoc nor man is installed (required by NETLEDGER_REQUIRE_LINTERS=1)"
  fi
}

check_optional_shell_completions() {
  local zsh_completion="$repo_root/completions/_netledger"
  local fish_completion="$repo_root/completions/netledger.fish"
  if [[ ! -s "$zsh_completion" ]]; then
    die "missing or empty completions/_netledger"
  fi
  if [[ ! -s "$fish_completion" ]]; then
    die "missing or empty completions/netledger.fish"
  fi
  if command -v zsh >/dev/null 2>&1; then
    if ! zsh -n "$zsh_completion"; then
      die "zsh syntax check failed for completions/_netledger"
    fi
  elif [[ "${NETLEDGER_REQUIRE_LINTERS:-0}" == "1" ]]; then
    die "zsh is not installed (required by NETLEDGER_REQUIRE_LINTERS=1)"
  fi
  if command -v fish >/dev/null 2>&1; then
    if ! fish -n "$fish_completion"; then
      die "fish syntax check failed for completions/netledger.fish"
    fi
  elif [[ "${NETLEDGER_REQUIRE_LINTERS:-0}" == "1" ]]; then
    die "fish is not installed (required by NETLEDGER_REQUIRE_LINTERS=1)"
  fi
}

main() {
  if (($# != 0)); then
    usage
    exit 1
  fi

  repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P)"
  cd "$repo_root"

  tmp_dir="$(mktemp -d "${TMPDIR:-/tmp}/netledger-verify-repo.XXXXXX")"
  trap cleanup EXIT

  stdout_file="${tmp_dir}/stdout"
  stderr_file="${tmp_dir}/stderr"

  check_bash_syntax
  check_python_syntax
  check_optional_shell_completions
  check_shellcheck
  check_actionlint
  check_man_page

  check_workspace_version
  run_script_tests

  assert_script_resolves_relative_binary verify-e2e.sh
  assert_script_resolves_relative_binary verify-ebpf.sh
  assert_script_keeps_absolute_binary_path verify-e2e.sh
  assert_script_keeps_absolute_binary_path verify-ebpf.sh

  check_license
  check_service_unit

  echo "verify-repo: OK"
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
  set -euo pipefail
  main "$@"
fi
