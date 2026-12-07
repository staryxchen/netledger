#!/usr/bin/env bash
# Offline repository checks. No root and no network.
# Syntax, release-script self-tests, verifier path resolution, and metadata.
set -euo pipefail

usage() {
  echo "usage: $0" >&2
}

if (($# != 0)); then
  usage
  exit 1
fi

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P)"
cd "$repo_root"

tmp_dir="$(mktemp -d "${TMPDIR:-/tmp}/netledger-verify-repo.XXXXXX")"
cleanup() {
  rm -rf "$tmp_dir"
}
trap cleanup EXIT

stdout_file="${tmp_dir}/stdout"
stderr_file="${tmp_dir}/stderr"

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
  local script found=0 self_seen=0
  local nullglob_was=0
  if shopt -q nullglob; then
    nullglob_was=1
  fi
  shopt -s nullglob
  for script in "$repo_root"/scripts/*.sh; do
    bash -n "$script"
    found=1
    if [[ "$script" == "$repo_root/scripts/verify-repo.sh" ]]; then
      self_seen=1
    fi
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

reject_self_test_args() {
  local script="$1"
  shift
  local rc=0
  : >"$stdout_file"
  : >"$stderr_file"
  set +e
  bash "$script" "$@" >"$stdout_file" 2>"$stderr_file"
  rc=$?
  set -e
  if ((rc == 0)); then
    echo "error: expected failure for $(basename "$script") $*" >&2
    dump_streams
    exit 1
  fi
  if ! grep -F -q 'usage:' "$stderr_file" || ! grep -F -q -- '--self-test' "$stderr_file"; then
    echo "error: expected self-test usage on stderr for $(basename "$script") $*" >&2
    dump_streams
    exit 1
  fi
  if grep -F -q 'self-test OK' "$stdout_file"; then
    die "self-test ran despite extra arguments: $(basename "$script") $*"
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

check_bash_syntax

check_workspace_version
run_self_test \
  "check-release-version --self-test" \
  "check-release-version: self-test OK" \
  bash "$repo_root/scripts/check-release-version.sh" --self-test

run_self_test \
  "build-release --self-test" \
  "build-release: self-test OK" \
  bash "$repo_root/scripts/build-release.sh" --self-test
reject_self_test_args "$repo_root/scripts/build-release.sh" --self-test --smoke
reject_self_test_args "$repo_root/scripts/build-release.sh" --smoke --self-test
reject_self_test_args "$repo_root/scripts/build-release.sh" --self-test --ebpf
reject_self_test_args "$repo_root/scripts/build-release.sh" --ebpf --self-test
reject_self_test_args "$repo_root/scripts/build-release.sh" --self-test dist
reject_self_test_args "$repo_root/scripts/build-release.sh" --self-test -- dist

run_self_test \
  "publish-release --self-test" \
  "publish-release: self-test OK" \
  bash "$repo_root/scripts/publish-release.sh" --self-test
reject_self_test_args "$repo_root/scripts/publish-release.sh" --self-test release

run_self_test \
  "verify-ebpf --self-test" \
  "verify-ebpf: self-test OK" \
  bash "$repo_root/scripts/verify-ebpf.sh" --self-test

assert_script_resolves_relative_binary verify-e2e.sh
assert_script_resolves_relative_binary verify-ebpf.sh
assert_script_keeps_absolute_binary_path verify-e2e.sh
assert_script_keeps_absolute_binary_path verify-ebpf.sh

check_license
check_service_unit

echo "verify-repo: OK"
