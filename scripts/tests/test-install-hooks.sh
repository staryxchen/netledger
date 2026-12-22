#!/usr/bin/env bash
# Offline tests for scripts/install-hooks.sh and .githooks/pre-commit metadata.
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd -P)"
installer="${repo_root}/scripts/install-hooks.sh"
hook="${repo_root}/.githooks/pre-commit"

# shellcheck disable=SC1091
source "${repo_root}/scripts/tests/common.sh"

if [[ ! -x "$installer" ]]; then
  echo "error: scripts/install-hooks.sh must be executable" >&2
  exit 1
fi

if [[ ! -x "$hook" ]]; then
  echo "error: .githooks/pre-commit must be executable" >&2
  exit 1
fi

assert_usage_rejects "$installer" --help
assert_usage_rejects "$installer" extra

tmp="$(mktemp -d "${TMPDIR:-/tmp}/netledger-install-hooks.XXXXXX")"
cleanup() {
  rm -rf "$tmp"
}
trap cleanup EXIT

out="${tmp}/out"
err="${tmp}/err"

# Outside a Git worktree: must fail cleanly.
non_git="${tmp}/non-git"
mkdir -p "$non_git"
set +e
(
  cd "$non_git"
  GIT_CEILING_DIRECTORIES="$tmp" bash "$installer"
) >"$out" 2>"$err"
rc=$?
set -e
if ((rc == 0)); then
  echo "error: install-hooks.sh should fail outside a Git worktree" >&2
  exit 1
fi
if ! grep -Fq "Git worktree" "$err"; then
  echo "error: unexpected stderr outside Git worktree:" >&2
  cat "$err" >&2
  exit 1
fi

# Inside a fresh Git worktree: installs core.hooksPath=.githooks idempotently.
work_repo="${tmp}/repo"
mkdir -p "${work_repo}/subdir"
git -C "$work_repo" init -q

(
  cd "$work_repo"
  bash "$installer"
) >"$out" 2>"$err"
got="$(git -C "$work_repo" config --local core.hooksPath)"
if [[ "$got" != ".githooks" ]]; then
  echo "error: expected core.hooksPath=.githooks, got '${got}'" >&2
  exit 1
fi
if ! grep -Fq ".githooks" "$out"; then
  echo "error: expected confirmation message mentioning .githooks" >&2
  cat "$out" >&2
  exit 1
fi

# Idempotent when run again from a subdirectory.
(
  cd "${work_repo}/subdir"
  bash "$installer"
) >"$out" 2>"$err"
got="$(git -C "$work_repo" config --local core.hooksPath)"
if [[ "$got" != ".githooks" ]]; then
  echo "error: expected core.hooksPath=.githooks after second run, got '${got}'" >&2
  exit 1
fi

# Inside .git directory (not a worktree): must fail cleanly.
set +e
(
  cd "${work_repo}/.git"
  bash "$installer"
) >"$out" 2>"$err"
rc=$?
set -e
if ((rc == 0)); then
  echo "error: install-hooks.sh should fail inside .git directory" >&2
  exit 1
fi

echo "install-hooks: self-test OK"
