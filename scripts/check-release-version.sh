#!/usr/bin/env bash
# Release tags are "v" plus the shared [package] version, same as
# publish-release.sh. A tag containing "-" is a prerelease (for example
# v0.1.0-rc.1). Stable tags must equal the single VERSION="v..." line in
# docs/deploy.md. Prerelease tags still require that line to exist and be a
# valid tag, but it may stay pinned to the last stable release.

usage() {
  echo "usage: $0 <tag> [repo_root]" >&2
}

read_package_version() {
  local file="$1"
  local line in_package=0 version=""
  if [[ ! -f "$file" ]]; then
    echo "error: missing ${file}" >&2
    return 1
  fi
  while IFS= read -r line || [[ -n "$line" ]]; do
    case "$line" in
      "[package]")
        in_package=1
        ;;
      "["*)
        in_package=0
        ;;
      *)
        if (( in_package == 1 )) && [[ "$line" =~ ^version[[:space:]]*=[[:space:]]*\"([^\"]+)\"[[:space:]]*$ ]]; then
          version="${BASH_REMATCH[1]}"
          break
        fi
        ;;
    esac
  done < "$file"
  if [[ -z "$version" ]]; then
    echo "error: missing [package] version in ${file}" >&2
    return 1
  fi
  if [[ ! "$version" =~ ^[0-9][0-9A-Za-z._+-]*$ ]]; then
    echo "error: invalid package version '${version}' in ${file}" >&2
    return 1
  fi
  printf '%s\n' "$version"
}

read_deploy_tag() {
  local file="$1"
  local line count=0 value=""
  if [[ ! -f "$file" ]]; then
    echo "error: missing ${file}" >&2
    return 1
  fi
  while IFS= read -r line || [[ -n "$line" ]]; do
    if [[ "$line" =~ ^VERSION=\"([^\"]*)\"$ ]]; then
      value="${BASH_REMATCH[1]}"
      count=$((count + 1))
    fi
  done < "$file"
  if (( count != 1 )); then
    echo "error: ${file} must contain exactly one VERSION=\"v...\" line, found ${count}" >&2
    return 1
  fi
  if [[ ! "$value" =~ ^v[0-9][0-9A-Za-z._+-]*$ ]]; then
    echo "error: invalid docs/deploy.md VERSION=${value}" >&2
    return 1
  fi
  printf '%s\n' "$value"
}

check_release_version() {
  local tag="$1"
  local root="$2"
  local root_version abi_version ebpf_version deploy_tag
  if [[ ! "$tag" =~ ^v[0-9][0-9A-Za-z._+-]*$ ]]; then
    echo "error: tag must match ^v[0-9][0-9A-Za-z._+-]*$, got '${tag}'" >&2
    return 1
  fi
  # Callers test this function from `if`, which disables set -e, so a failing
  # read must be checked explicitly or a prerelease tag would continue.
  if ! root_version="$(read_package_version "${root}/Cargo.toml")"; then
    return 1
  fi
  if ! abi_version="$(read_package_version "${root}/netledger-bpf-abi/Cargo.toml")"; then
    return 1
  fi
  if ! ebpf_version="$(read_package_version "${root}/netledger-ebpf/Cargo.toml")"; then
    return 1
  fi
  if [[ "$root_version" != "$abi_version" ]] || [[ "$root_version" != "$ebpf_version" ]]; then
    echo "error: package versions differ: Cargo.toml=${root_version} netledger-bpf-abi/Cargo.toml=${abi_version} netledger-ebpf/Cargo.toml=${ebpf_version}" >&2
    return 1
  fi
  if [[ "$tag" != "v${root_version}" ]]; then
    echo "error: tag ${tag} does not match package version v${root_version}" >&2
    return 1
  fi
  if ! deploy_tag="$(read_deploy_tag "${root}/docs/deploy.md")"; then
    return 1
  fi
  # publish-release.sh marks tags that contain "-" as prereleases.
  if [[ "$tag" != *-* && "$deploy_tag" != "$tag" ]]; then
    echo "error: docs/deploy.md VERSION=${deploy_tag} does not match tag ${tag}" >&2
    return 1
  fi
}

main() {
  if [[ $# -lt 1 || $# -gt 2 ]]; then
    usage
    exit 1
  fi
  if [[ "$1" == -* ]]; then
    usage
    exit 1
  fi
  tag="$1"
  if [[ $# -eq 2 ]]; then
    repo_root="$2"
  else
    repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P)"
  fi
  check_release_version "$tag" "$repo_root"
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
  set -euo pipefail
  main "$@"
fi
