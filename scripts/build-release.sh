#!/usr/bin/env bash
_ebpf_toolchain_env="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)/ebpf-toolchain.env"
# shellcheck source=SCRIPTDIR/ebpf-toolchain.env
if ! source "$_ebpf_toolchain_env"; then
  unset _ebpf_toolchain_env
  if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    exit 1
  fi
  return 1
fi
unset _ebpf_toolchain_env

usage() {
  echo "usage: $0 [--smoke] [--ebpf] [--target PLATFORM]... [OUT_DIR]" >&2
  echo "       $0 --bpf-only" >&2
}

cleanup() {
  if [[ -n "${stage_dir:-}" ]]; then
    rm -rf "$stage_dir"
  fi
  if [[ -n "${pending_tmp:-}" ]]; then
    rm -f "$pending_tmp"
  fi
}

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

# Hosts that can execute the static binary they just built. Other machines
# still receive both artifacts; only the version smoke is skipped.
smoke_bin_name() {
  local os="$1"
  local machine="$2"
  if [[ "$os" != "Linux" ]]; then
    return 0
  fi
  case "$machine" in
    x86_64) printf '%s\n' netledger-linux-amd64 ;;
    aarch64 | arm64) printf '%s\n' netledger-linux-arm64 ;;
  esac
}

stage_file() {
  local mode="$1"
  local src="$2"
  local dest="$3"
  pending_tmp="${dest%/*}/.${dest##*/}.tmp.$$"
  install -m "$mode" "$src" "$pending_tmp"
  mv -f "$pending_tmp" "$dest"
  pending_tmp=""
}

package_man_completions() {
  local dest="$1"
  local rel
  local -a entries=(
    "completions/_netledger"
    "completions/netledger.bash"
    "completions/netledger.fish"
    "man/netledger.1"
  )
  for rel in "${entries[@]}"; do
    if [[ ! -f "${repo_root}/${rel}" ]]; then
      echo "error: missing release asset source '${rel}'" >&2
      exit 1
    fi
  done
  local tar_version
  tar_version="$(tar --version 2>/dev/null || true)"
  if grep -qi 'gnu tar' <<<"$tar_version"; then
    LC_ALL=C tar \
      --sort=name \
      --mtime=@0 \
      --owner=0 \
      --group=0 \
      --numeric-owner \
      --mode=0644 \
      -C "$repo_root" \
      -cf - "${entries[@]}" | gzip -n > "$dest"
  else
    LC_ALL=C tar -C "$repo_root" -cf - "${entries[@]}" | gzip -n > "$dest"
  fi
  chmod 0644 "$dest"
}

install_bpf_linker() {
  local dest_dir="$repo_root/target/toolchains/bpf-linker-$BPF_LINKER_VERSION"
  local bin="$dest_dir/bpf-linker"
  if [[ -x "$bin" ]]; then
    BPF_LINKER_BIN="$bin"
    return
  fi
  if ! command -v curl >/dev/null 2>&1; then
    echo "error: curl is required to download bpf-linker ${BPF_LINKER_VERSION}" >&2
    exit 1
  fi
  if ! command -v zstd >/dev/null 2>&1; then
    echo "error: zstd is required to unpack bpf-linker ${BPF_LINKER_VERSION}" >&2
    exit 1
  fi
  if [[ -z "${stage_dir:-}" || ! -d "$stage_dir" ]]; then
    echo "error: stage directory is not available for the bpf-linker download" >&2
    exit 1
  fi
  # A partial download stays in stage_dir so the EXIT trap can remove it.
  local archive="${stage_dir}/bpf-linker-${BPF_LINKER_VERSION}.tar.zst"
  curl -fsSL -o "$archive" "$BPF_LINKER_URL"
  echo "${BPF_LINKER_SHA256}  ${archive}" | sha256_check -
  rm -rf "$dest_dir"
  mkdir -p "$dest_dir"
  zstd -d -c "$archive" | tar -x -C "$dest_dir"
  rm -f "$archive"
  chmod 0755 "$bin"
  if [[ ! -x "$bin" ]]; then
    echo "error: bpf-linker archive did not contain an executable bpf-linker" >&2
    exit 1
  fi
  BPF_LINKER_BIN="$bin"
}

ensure_ebpf_nightly() {
  local toolchains components
  toolchains="$(rustup toolchain list)"
  if ! grep -Eq "^${EBPF_NIGHTLY}(-|$)" <<<"$toolchains"; then
    rustup toolchain install "$EBPF_NIGHTLY" --profile minimal --component rust-src --no-self-update
  fi
  components="$(rustup component list --toolchain "$EBPF_NIGHTLY" --installed)"
  if ! grep -qx "rust-src" <<<"$components"; then
    rustup component add rust-src --toolchain "$EBPF_NIGHTLY"
  fi
}

build_bpf_elf() {
  local linker_dir obj header
  install_bpf_linker
  linker_dir="$(dirname "$BPF_LINKER_BIN")"
  ensure_ebpf_nightly
  obj="$repo_root/target/bpfel-unknown-none/release/netledger-ebpf"
  env -u RUSTFLAGS -u CARGO_ENCODED_RUSTFLAGS \
    PATH="${linker_dir}:${PATH}" \
    CARGO_TARGET_DIR="$repo_root/target" \
    cargo +"$EBPF_NIGHTLY" build \
      --manifest-path "$repo_root/netledger-ebpf/Cargo.toml" \
      --release \
      --locked \
      --target bpfel-unknown-none \
      -Z build-std=core
  if [[ ! -f "$obj" ]]; then
    echo "error: BPF ELF was not produced at ${obj}" >&2
    exit 1
  fi
  if command -v readelf >/dev/null 2>&1; then
    header="$(LC_ALL=C readelf -h "$obj")"
    if ! grep -Eq "Machine:.*(BPF|Linux BPF)" <<<"$header"; then
      echo "error: ${obj} is not a BPF ELF" >&2
      exit 1
    fi
  fi
  BPF_ELF_PATH="$obj"
}

resolve_targets() {
  local spec item
  local -a parts=()
  local want_amd64=false
  local want_arm64=false

  if (($# == 0)); then
    TARGETS=(
      "linux/amd64:x86_64-unknown-linux-musl"
      "linux/arm64:aarch64-unknown-linux-musl"
    )
    return 0
  fi

  for spec in "$@"; do
    if [[ -z "$spec" || "$spec" == ,* || "$spec" == *, || "$spec" == *,,* ]]; then
      echo "error: invalid --target value '${spec}' (allowed: linux/amd64, linux/arm64)" >&2
      return 1
    fi
    IFS=',' read -r -a parts <<<"$spec"
    for item in "${parts[@]}"; do
      case "$item" in
        linux/amd64) want_amd64=true ;;
        linux/arm64) want_arm64=true ;;
        *)
          echo "error: unsupported --target '${item}' (allowed: linux/amd64, linux/arm64)" >&2
          return 1
          ;;
      esac
    done
  done

  TARGETS=()
  if [[ "$want_amd64" == true ]]; then
    TARGETS+=("linux/amd64:x86_64-unknown-linux-musl")
  fi
  if [[ "$want_arm64" == true ]]; then
    TARGETS+=("linux/arm64:aarch64-unknown-linux-musl")
  fi
}

main() {
  smoke=false
  ebpf=false
  bpf_only=false
  requested_targets=()
  while (($# > 0)); do
    case "$1" in
      --smoke)
        smoke=true
        shift
        ;;
      --ebpf)
        ebpf=true
        shift
        ;;
      --bpf-only)
        bpf_only=true
        shift
        ;;
      --target)
        if (($# < 2)) || [[ -z "$2" ]]; then
          echo "error: --target requires a platform value (linux/amd64 or linux/arm64)" >&2
          usage
          exit 1
        fi
        requested_targets+=("$2")
        shift 2
        ;;
      --target=*)
        target_arg="${1#--target=}"
        if [[ -z "$target_arg" ]]; then
          echo "error: --target requires a platform value (linux/amd64 or linux/arm64)" >&2
          usage
          exit 1
        fi
        requested_targets+=("$target_arg")
        shift
        ;;
      --)
        shift
        break
        ;;
      -*)
        usage
        exit 1
        ;;
      *)
        break
        ;;
    esac
  done

  if [[ "$bpf_only" == true ]]; then
    if [[ "$smoke" == true || "$ebpf" == true ]] || ((${#requested_targets[@]} > 0)) || (($# > 0)); then
      echo "error: --bpf-only cannot be combined with --smoke, --ebpf, --target, or OUT_DIR" >&2
      usage
      exit 1
    fi

    repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P)"
    cd "$repo_root"

    stage_dir="$(mktemp -d)"
    pending_tmp=""
    trap cleanup EXIT

    build_bpf_elf
    return 0
  fi

  if ((${#requested_targets[@]} > 0)); then
    if ! resolve_targets "${requested_targets[@]}"; then
      usage
      exit 1
    fi
  else
    resolve_targets
  fi

  if (( $# > 1 )); then
    usage
    exit 1
  fi

  if (( $# == 1 )); then
    out_dir="$1"
  else
    out_dir="dist"
  fi

  if [[ -z "$out_dir" || "$out_dir" == -* ]]; then
    usage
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
  # Cleared after a successful rename. The EXIT trap removes a partial file if install or mv fails.
  pending_tmp=""
  trap cleanup EXIT

  bpf_elf=""
  if [[ "$ebpf" == true ]]; then
    build_bpf_elf
    bpf_elf="$BPF_ELF_PATH"
  fi

  built_names=()
  for entry in "${TARGETS[@]}"; do
    platform="${entry%%:*}"
    rust_target="${entry#*:}"
    os="${platform%/*}"
    arch="${platform#*/}"
    bin_name="netledger-${os}-${arch}"
    bin_path="${stage_dir}/${bin_name}"

    cargo_args=(build --release --locked --target "$rust_target")
    if [[ "$ebpf" == true ]]; then
      cargo_args+=(--features ebpf)
    fi

    NETLEDGER_VERSION="$version" \
    NETLEDGER_COMMIT="$commit" \
    NETLEDGER_BUILD_TIME="$build_time" \
    NETLEDGER_BPF_ELF="$bpf_elf" \
    RUSTFLAGS="-C target-feature=+crt-static -C link-self-contained=yes -C linker-flavor=ld.lld -C linker=rust-lld" \
      cargo "${cargo_args[@]}"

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

      program_headers="$(LC_ALL=C readelf -l "$bin_path")"
      if grep -Eq '^[[:space:]]*INTERP([[:space:]]|$)' <<<"$program_headers"; then
        echo "error: ${bin_name} contains an ELF INTERP header and is not statically linked" >&2
        exit 1
      fi
    fi

    built_names+=("$bin_name")
  done

  man_archive_name="netledger-man-completions.tar.gz"
  package_man_completions "${stage_dir}/${man_archive_name}"
  built_names+=("$man_archive_name")

  mapfile -t sorted_names < <(printf '%s\n' "${built_names[@]}" | LC_ALL=C sort)

  (
    cd "$stage_dir"
    sha256_compute "${sorted_names[@]}" > SHA256SUMS
    sha256_check SHA256SUMS >/dev/null
  )

  smoke_name=""
  if [[ "$smoke" == true ]]; then
    smoke_name="$(smoke_bin_name "$(uname -s)" "$(uname -m)")"
  fi
  if [[ -n "$smoke_name" && -x "${stage_dir}/${smoke_name}" ]]; then
    smoke_bin="${stage_dir}/${smoke_name}"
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

  if [[ "$smoke" == true && "$ebpf" == true ]]; then
    if ! command -v python3 >/dev/null 2>&1; then
      echo "error: python3 is required to verify the embedded BPF ELF during --smoke" >&2
      exit 1
    fi
    if ! command -v readelf >/dev/null 2>&1; then
      echo "error: readelf is required to verify the embedded BPF ELF during --smoke" >&2
      exit 1
    fi
    "$repo_root/scripts/verify-ebpf-embed.sh" "$stage_dir" "$bpf_elf"
  fi

  mkdir -p "$out_dir_target"
  out_dir_abs="$(cd "$out_dir_target" && pwd -P)"

  for name in "${sorted_names[@]}"; do
    case "$name" in
      *.tar.gz) file_mode=0644 ;;
      *) file_mode=0755 ;;
    esac
    stage_file "$file_mode" "${stage_dir}/${name}" "${out_dir_abs}/${name}"
  done
  stage_file 0644 "${stage_dir}/SHA256SUMS" "${out_dir_abs}/SHA256SUMS"

  (
    cd "$out_dir_abs"
    sha256_check SHA256SUMS
  )

}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
  set -euo pipefail
  main "$@"
fi
