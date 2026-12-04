#!/usr/bin/env bash
set -euo pipefail

if (($# != 2)); then
  echo "usage: $0 OUT_DIR BPF_ELF" >&2
  exit 1
fi

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P)"
exec python3 "$repo_root/scripts/verify-ebpf-embed.py" "$1" "$2"
