#!/usr/bin/env bash
set -euo pipefail

TARGETS=(
  "linux/amd64:x86_64-unknown-linux-musl"
  "linux/arm64:aarch64-unknown-linux-musl"
)

smoke=false
if [[ "${1:-}" == "--smoke" ]]; then
  smoke=true
  shift
fi

if (( $# > 1 )); then
  echo "usage: $0 [--smoke] [OUT_DIR]" >&2
  exit 1
fi

if (( $# == 1 )); then
  out_dir="$1"
else
  out_dir="dist"
fi

if [[ -z "$out_dir" || "$out_dir" == -* ]]; then
  echo "usage: $0 [--smoke] [OUT_DIR]" >&2
  exit 1
fi

caller_pwd="$(pwd -P)"
case "$out_dir" in
  /*) out_dir_target="$out_dir" ;;
  *) out_dir_target="${caller_pwd}/${out_dir}" ;;
esac

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P)"
cd "$repo_root"

version="${NETLEDGER_VERSION:-dev}"
if [[ -n "${NETLEDGER_COMMIT:-}" ]]; then
  commit="$NETLEDGER_COMMIT"
elif head_sha="$(git rev-parse HEAD 2>/dev/null)"; then
  commit="$head_sha"
  if [[ -n "$(git status --porcelain 2>/dev/null)" ]]; then
    commit="${commit}-dirty"
  fi
else
  commit="unknown"
fi
build_time="${NETLEDGER_BUILD_TIME:-$(TZ=UTC date '+%Y-%m-%dT%H:%M:%SZ')}"

if [[ ! "$version" =~ ^[0-9A-Za-z._+-]+$ ]]; then
  echo "error: NETLEDGER_VERSION must match ^[0-9A-Za-z._+-]+$, got '${version}'" >&2
  exit 1
fi
if [[ ! "$commit" =~ ^([0-9a-fA-F]{7,64}(-dirty)?|unknown)$ ]]; then
  echo "error: NETLEDGER_COMMIT must match ^([0-9a-fA-F]{7,64}(-dirty)?|unknown)$, got '${commit}'" >&2
  exit 1
fi
if [[ ! "$build_time" =~ ^([0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z|unknown)$ ]]; then
  echo "error: NETLEDGER_BUILD_TIME must match UTC RFC3339 or 'unknown', got '${build_time}'" >&2
  exit 1
fi

stage_dir="$(mktemp -d)"
cleanup() {
  rm -rf "$stage_dir"
}
trap cleanup EXIT

sha256_compute() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$@"
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$@"
  else
    echo "error: neither sha256sum nor shasum is installed" >&2
    exit 1
  fi
}

sha256_check() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum -c "$@"
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 -c "$@"
  else
    echo "error: neither sha256sum nor shasum is installed" >&2
    exit 1
  fi
}

built_names=()
for entry in "${TARGETS[@]}"; do
  platform="${entry%%:*}"
  rust_target="${entry#*:}"
  os="${platform%/*}"
  arch="${platform#*/}"
  bin_name="netledger-${os}-${arch}"
  bin_path="${stage_dir}/${bin_name}"

  NETLEDGER_VERSION="$version" \
  NETLEDGER_COMMIT="$commit" \
  NETLEDGER_BUILD_TIME="$build_time" \
  RUSTFLAGS="-C target-feature=+crt-static -C link-self-contained=yes -C linker-flavor=ld.lld -C linker=rust-lld" \
    cargo build --release --locked --target "$rust_target"

  cp "target/${rust_target}/release/netledger" "$bin_path"
  chmod 0755 "$bin_path"

  if command -v readelf >/dev/null 2>&1; then
    case "$arch" in
      amd64) expected_machine="X86-64" ;;
      arm64) expected_machine="AArch64" ;;
      *)
        echo "error: unsupported architecture '${arch}'" >&2
        exit 1
        ;;
    esac

    elf_header="$(LC_ALL=C readelf -h "$bin_path")"
    if ! grep -Eq "Machine:.*${expected_machine}" <<<"$elf_header"; then
      echo "error: ${bin_name} ELF Machine does not match ${expected_machine}" >&2
      exit 1
    fi

    if LC_ALL=C readelf -l "$bin_path" | grep -Eq '^[[:space:]]*INTERP([[:space:]]|$)'; then
      echo "error: ${bin_name} contains an ELF INTERP header and is not statically linked" >&2
      exit 1
    fi
  fi

  built_names+=("$bin_name")
done

mapfile -t sorted_names < <(printf '%s\n' "${built_names[@]}" | LC_ALL=C sort)

(
  cd "$stage_dir"
  sha256_compute "${sorted_names[@]}" > SHA256SUMS
  sha256_check SHA256SUMS >/dev/null
)

if [[ "$smoke" == true && "$(uname -s)" == "Linux" && "$(uname -m)" == "x86_64" ]]; then
  smoke_bin="${stage_dir}/netledger-linux-amd64"
  expected_version="netledger ${version} (commit ${commit}, built ${build_time})"

  got_flag="$("$smoke_bin" --version)"
  if [[ "$got_flag" != "$expected_version" ]]; then
    echo "error: smoke --version output '${got_flag}' did not match '${expected_version}'" >&2
    exit 1
  fi

  got_sub="$("$smoke_bin" version)"
  if [[ "$got_sub" != "$expected_version" ]]; then
    echo "error: smoke version output '${got_sub}' did not match '${expected_version}'" >&2
    exit 1
  fi

  bad_rc=0
  "$smoke_bin" --unknown-flag >/dev/null 2>&1 || bad_rc=$?
  if (( bad_rc != 2 )); then
    echo "error: smoke expected exit code 2 for --unknown-flag, got ${bad_rc}" >&2
    exit 1
  fi
fi

mkdir -p "$out_dir_target"
out_dir_abs="$(cd "$out_dir_target" && pwd -P)"

for name in "${sorted_names[@]}"; do
  tmp_dest="${out_dir_abs}/.${name}.tmp.$$"
  install -m 0755 "${stage_dir}/${name}" "$tmp_dest"
  mv -f "$tmp_dest" "${out_dir_abs}/${name}"
done

tmp_sums="${out_dir_abs}/.SHA256SUMS.tmp.$$"
install -m 0644 "${stage_dir}/SHA256SUMS" "$tmp_sums"
mv -f "$tmp_sums" "${out_dir_abs}/SHA256SUMS"

(
  cd "$out_dir_abs"
  sha256_check SHA256SUMS
)
