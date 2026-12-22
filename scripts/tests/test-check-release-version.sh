#!/usr/bin/env bash
# Offline tests for scripts/check-release-version.sh.
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd -P)"
prod="${repo_root}/scripts/check-release-version.sh"

# shellcheck source=SCRIPTDIR/common.sh
source "${repo_root}/scripts/tests/common.sh"

assert_source_quiet "$prod"
# shellcheck source=SCRIPTDIR/../check-release-version.sh
source "$prod"

write_manifest() {
  local path="$1"
  local version="$2"
  mkdir -p "$(dirname "$path")"
  if [[ -n "$version" ]]; then
    cat > "$path" <<EOF
[package]
name = "example"
version = "${version}"
license = "MIT"

[dependencies]
example-dep = { version = "9.9.9" }
EOF
  else
    cat > "$path" <<EOF
[package]
name = "example"
license = "MIT"

[dependencies]
example-dep = { version = "9.9.9" }
EOF
  fi
}

write_tree() {
  local root="$1"
  local version="$2"
  local abi="$3"
  local ebpf="$4"
  local deploy="$5"
  rm -rf "$root"
  write_manifest "${root}/Cargo.toml" "$version"
  write_manifest "${root}/netledger-bpf-abi/Cargo.toml" "$abi"
  write_manifest "${root}/netledger-ebpf/Cargo.toml" "$ebpf"
  mkdir -p "${root}/docs"
  printf 'intro\nVERSION="%s"\n' "$deploy" > "${root}/docs/deploy.md"
}

self_test() {
  local tmp
  tmp="$(mktemp -d)"
  (
    trap 'rm -rf "$tmp"' EXIT
    local root err
    root="${tmp}/repo"
    err="${tmp}/err"

  expect_ok() {
    local tag="$1"
    if ! check_release_version "$tag" "$root" 2>"$err"; then
      echo "error: self-test expected success for tag ${tag}" >&2
      cat "$err" >&2
      exit 1
    fi
  }

  expect_fail() {
    local tag="$1"
    local needle="$2"
    if check_release_version "$tag" "$root" 2>"$err"; then
      echo "error: self-test expected failure for tag ${tag}" >&2
      exit 1
    fi
    if ! grep -Fq -- "$needle" "$err"; then
      echo "error: self-test failure did not mention '${needle}'" >&2
      cat "$err" >&2
      exit 1
    fi
  }

  write_tree "$root" "0.1.0" "0.1.0" "0.1.0" "v0.1.0"
  expect_ok "v0.1.0"
  expect_fail "v0.2.0" "does not match package version"
  expect_fail "0.1.0" "tag must match"
  expect_fail "vv0.1.0" "tag must match"

  write_tree "$root" "0.1.0+build.1" "0.1.0+build.1" "0.1.0+build.1" "v0.1.0+build.1"
  expect_ok "v0.1.0+build.1"

  write_tree "$root" "0.1.0" "0.1.1" "0.1.0" "v0.1.0"
  expect_fail "v0.1.0" "package versions differ"

  write_tree "$root" "0.1.0" "0.1.0" "0.9.0" "v0.1.0"
  expect_fail "v0.1.0" "package versions differ"

  write_tree "$root" "0.1.0" "0.1.0" "0.1.0" "v0.9.0"
  expect_fail "v0.1.0" "docs/deploy.md VERSION="

  write_tree "$root" "0.2.0-rc.1" "0.2.0-rc.1" "0.2.0-rc.1" "v0.1.0"
  expect_ok "v0.2.0-rc.1"
  write_tree "$root" "0.2.0-rc.1" "0.2.0-rc.1" "0.2.0-rc.1" "v0.2.0-rc.1"
  expect_ok "v0.2.0-rc.1"
  write_tree "$root" "0.1.0" "0.1.0" "0.1.0" "v0.1.0"
  expect_fail "v0.2.0-rc.1" "does not match package version"
  write_tree "$root" "0.2.0-rc.1" "0.2.0-rc.2" "0.2.0-rc.1" "v0.1.0"
  expect_fail "v0.2.0-rc.1" "package versions differ"
  write_tree "$root" "0.2.0-rc.1" "0.2.0-rc.1" "0.2.0-rc.1" "vnot-a-tag"
  expect_fail "v0.2.0-rc.1" "invalid docs/deploy.md VERSION"
  write_tree "$root" "0.2.0-rc.1" "0.2.0-rc.1" "0.2.0-rc.1" "v0.1.0"
  printf 'VERSION="v0.1.0"\n' >> "${root}/docs/deploy.md"
  expect_fail "v0.2.0-rc.1" "exactly one"
  rm -f "${root}/docs/deploy.md"
  expect_fail "v0.2.0-rc.1" "missing ${root}/docs/deploy.md"

  write_tree "$root" "" "0.1.0" "0.1.0" "v0.1.0"
  expect_fail "v0.1.0" "missing [package] version"

  write_tree "$root" "beta" "beta" "beta" "vbeta"
  expect_fail "v0.1.0" "invalid package version"

  write_tree "$root" "0.1.0" "0.1.0" "0.1.0" "v0.1.0"
  printf 'VERSION="v0.1.0"\n' >> "${root}/docs/deploy.md"
  expect_fail "v0.1.0" "exactly one"

  rm -f "${root}/docs/deploy.md"
  expect_fail "v0.1.0" "missing ${root}/docs/deploy.md"
  )
}

self_test
ver="$(read_package_version "$repo_root/Cargo.toml")"
bash "$prod" "v${ver}" "$repo_root"
assert_usage_rejects "$prod" --self-test
assert_usage_rejects "$prod" --self-test extra
assert_usage_rejects "$prod"
assert_usage_rejects "$prod" v0.0.0 extra extra

echo "check-release-version: self-test OK"
