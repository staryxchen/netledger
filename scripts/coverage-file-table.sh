#!/usr/bin/env bash
# Turn two `cargo llvm-cov --summary-only --json` documents into overall percents
# and a per-file src/*.rs markdown table.
#
# ci.yml copies this script from the head checkout when that tree has it, and
# otherwise from the base checkout, into RUNNER_TEMP.
set -euo pipefail

usage() {
  echo "usage: $0 HEAD_JSON BASE_JSON WORKSPACE OUT_DIR" >&2
}

if [[ $# -ne 4 ]]; then
  usage
  exit 2
fi

head_json=$1
base_json=$2
workspace=${3%/}
out_dir=$4

if [[ -z "$workspace" ]]; then
  echo "error: workspace path is empty" >&2
  exit 2
fi
if [[ ! -f "$head_json" || ! -f "$base_json" ]]; then
  echo "error: coverage json is missing" >&2
  exit 2
fi

prefix="${workspace}/"
mkdir -p "$out_dir"

if ! parsed="$(
  python3 - "$prefix" "$head_json" "$base_json" <<'PY'
import json
import sys

prefix, head_path, base_path = sys.argv[1:4]


def load(path):
    with open(path, encoding="utf-8") as handle:
        return json.load(handle)


def src_file(name):
    if not isinstance(name, str) or not name:
        return None
    rel = name[len(prefix) :] if name.startswith(prefix) else name
    parts = rel.split("/")
    # Nested src/**/*.rs, including upcoming submodule files. Reject `.`, `..`,
    # and empty segments so a path cannot escape the src tree. Paths outside
    # the workspace (and netledger-ebpf/src/...) never start with src/.
    if any(part in ("", ".", "..") for part in parts):
        return None
    if len(parts) < 2 or parts[0] != "src" or not parts[-1].endswith(".rs"):
        return None
    return rel


def rows(doc):
    grouped = {}
    for entry in doc.get("data") or []:
        if not isinstance(entry, dict):
            continue
        for item in entry.get("files") or []:
            if not isinstance(item, dict):
                continue
            rel = src_file(item.get("filename"))
            if rel is None:
                continue
            summary = item.get("summary") if isinstance(item.get("summary"), dict) else {}
            lines = summary.get("lines") if isinstance(summary.get("lines"), dict) else {}
            covered = lines.get("covered") or 0
            count = lines.get("count") or 0
            if isinstance(covered, bool) or not isinstance(covered, (int, float)):
                covered = 0
            if isinstance(count, bool) or not isinstance(count, (int, float)):
                count = 0
            slot = grouped.setdefault(rel, [0, 0])
            slot[0] += covered
            slot[1] += count
    parsed_rows = []
    for file_name, (covered, count) in grouped.items():
        percent = None if count == 0 else (covered * 100) / count
        parsed_rows.append((file_name, covered, count, percent))
    return parsed_rows


def overall(doc, label):
    try:
        percent = doc["data"][0]["totals"]["lines"]["percent"]
    except (KeyError, IndexError, TypeError):
        percent = None
    if isinstance(percent, bool) or not isinstance(percent, (int, float)):
        sys.stderr.write(
            f"error: {label} coverage json is missing totals.lines.percent\n"
        )
        sys.exit(1)
    return percent


def emit(tag, doc):
    print(f"PERCENT\t{tag}\t{json.dumps(overall(doc, tag))}")
    for file_name, covered, count, percent in rows(doc):
        pct = "null" if percent is None else json.dumps(percent)
        print(f"FILE\t{tag}\t{file_name}\t{json.dumps(covered)}\t{json.dumps(count)}\t{pct}")


emit("head", load(head_path))
emit("base", load(base_path))
PY
)"; then
  echo "error: failed to parse coverage json" >&2
  exit 1
fi

declare -A base_cov=() base_cnt=() base_pct=() head_cov=() head_cnt=() head_pct=()
declare -A seen=()
files=()
head_raw=""
base_raw=""

add_file() {
  local name=$1
  if [[ -z "${seen[$name]:-}" ]]; then
    seen[$name]=1
    files+=("$name")
  fi
}

while IFS=$'\t' read -r kind tag file covered count percent; do
  [[ -z "${kind:-}" ]] && continue
  if [[ "$kind" == "PERCENT" ]]; then
    if [[ "$tag" == "head" ]]; then
      head_raw=$file
    elif [[ "$tag" == "base" ]]; then
      base_raw=$file
    fi
    continue
  fi
  if [[ "$kind" != "FILE" ]]; then
    echo "error: unexpected coverage row '$kind'" >&2
    exit 1
  fi
  add_file "$file"
  if [[ "$tag" == "head" ]]; then
    head_cov["$file"]=$covered
    head_cnt["$file"]=$count
    head_pct["$file"]=$percent
  elif [[ "$tag" == "base" ]]; then
    base_cov["$file"]=$covered
    base_cnt["$file"]=$count
    base_pct["$file"]=$percent
  else
    echo "error: unexpected coverage side '$tag'" >&2
    exit 1
  fi
done <<<"$parsed"

if [[ -z "$head_raw" || "$head_raw" == "null" || -z "$base_raw" || "$base_raw" == "null" ]]; then
  echo "error: coverage json is missing totals.lines.percent" >&2
  exit 1
fi

format_pct() {
  awk -v p="$1" 'BEGIN { printf "%.1f%%", p+0 }'
}

cell() {
  local covered=$1 count=$2 percent=$3
  if [[ -z "$count" ]]; then
    printf 'n/a'
  elif [[ "$count" == "0" ]]; then
    printf '0/0'
  else
    printf '%s (%s/%s)' "$(format_pct "$percent")" "$covered" "$count"
  fi
}

diff_cell() {
  local bcnt=$1 hcnt=$2 bp=$3 hp=$4
  if [[ -z "$bcnt" && -n "$hcnt" ]]; then
    printf 'new'
  elif [[ -n "$bcnt" && -z "$hcnt" ]]; then
    printf 'removed'
  elif [[ -z "$bp" || -z "$hp" || "$bp" == "null" || "$hp" == "null" ]]; then
    printf 'n/a'
  else
    awk -v h="$hp" -v b="$bp" 'BEGIN { printf "%+.1f%%", (h+0)-(b+0) }'
  fi
}

format_pct "$head_raw" >"${out_dir}/head.pct"
format_pct "$base_raw" >"${out_dir}/base.pct"

{
  printf '%s\n' '| File | Base | Head | Diff |'
  printf '%s\n' '| --- | --- | --- | --- |'
  if ((${#files[@]} > 0)); then
    mapfile -t sorted < <(printf '%s\n' "${files[@]}" | LC_ALL=C sort)
    for file in "${sorted[@]}"; do
      printf '| %s | %s | %s | %s |\n' \
        "$file" \
        "$(cell "${base_cov[$file]:-}" "${base_cnt[$file]:-}" "${base_pct[$file]:-}")" \
        "$(cell "${head_cov[$file]:-}" "${head_cnt[$file]:-}" "${head_pct[$file]:-}")" \
        "$(diff_cell "${base_cnt[$file]:-}" "${head_cnt[$file]:-}" "${base_pct[$file]:-}" "${head_pct[$file]:-}")"
    done
  fi
} >"${out_dir}/table.md"
