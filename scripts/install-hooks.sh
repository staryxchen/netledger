#!/usr/bin/env bash
# Configure local Git hooks to use the tracked .githooks directory.
set -euo pipefail

usage() {
  echo "usage: $0" >&2
}

if (($# != 0)); then
  usage
  exit 1
fi

inside="$(git rev-parse --is-inside-work-tree 2>/dev/null || true)"
if [[ "$inside" != "true" ]]; then
  echo "error: must be run inside a Git worktree" >&2
  exit 1
fi

repo_root="$(git rev-parse --show-toplevel)"
git -C "$repo_root" config --local core.hooksPath .githooks
echo "Installed Git hooks: core.hooksPath=.githooks"
