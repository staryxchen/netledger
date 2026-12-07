#!/usr/bin/env bash
set -euo pipefail

: "${EBPF_NIGHTLY:=nightly-2026-11-01}"
: "${BPF_LINKER_VERSION:=0.13.0}"
: "${BPF_LINKER_URL:=https://github.com/aya-rs/bpf-linker/releases/download/v0.13.0/bpf-linker-x86_64-unknown-linux-musl.tar.zst}"
: "${BPF_LINKER_SHA256:=0e9b2b30f68898177f1cb6f0ecbfa909a82479473a49a0ef66529fd088e3e410}"

TARGETS=(
  "linux/amd64:x86_64-unknown-linux-musl"
  "linux/arm64:aarch64-unknown-linux-musl"
)

usage() {
  echo "usage: $0 [--smoke] [--ebpf] [OUT_DIR]" >&2
  echo "usage: $0 --self-test" >&2
}

smoke=false
ebpf=false
self_test=false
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
    --self-test)
      self_test=true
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

if [[ "$self_test" == true && ( "$smoke" == true || "$ebpf" == true || $# -ne 0 ) ]]; then
  usage
  exit 1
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
cleanup() {
  rm -rf "$stage_dir"
  if [[ -n "$pending_tmp" ]]; then
    rm -f "$pending_tmp"
  fi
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

self_test_install_bpf_linker_tmpdir() {
  local parent original_stage fakebin archive rc leftovers trap_cmd
  original_stage="${stage_dir:-}"
  parent="$(mktemp -d)"
  if [[ -n "$original_stage" ]]; then
    printf -v trap_cmd 'rm -rf %q %q' "$parent" "$original_stage"
  else
    printf -v trap_cmd 'rm -rf %q' "$parent"
  fi
  trap "$trap_cmd" EXIT
  fakebin="${parent}/bin"
  mkdir -p "$fakebin" "${parent}/stage" "${parent}/repo"
  stage_dir="${parent}/stage"
  repo_root="${parent}/repo"

  cat > "${fakebin}/curl" <<'EOF'
#!/bin/sh
out=""
prev=""
for arg in "$@"; do
  if [ "$prev" = "-o" ]; then
    out=$arg
    prev=""
    continue
  fi
  case "$arg" in
    -o*)
      out=${arg#-o}
      ;;
  esac
  prev=$arg
done
case "$out" in
  "$NETLEDGER_SELF_TEST_STAGE"/*)
    ;;
  *)
    printf 'error: bpf-linker download path is outside the stage directory: %s\n' "$out" >&2
    exit 3
    ;;
esac
printf partial > "$out"
exit 1
EOF
  cat > "${fakebin}/zstd" <<'EOF'
#!/bin/sh
exit 0
EOF
  chmod 0755 "${fakebin}/curl" "${fakebin}/zstd"

  # A conditional around the function disables set -e for the whole call.
  # Run it in a subshell that turns set -e back on, and drop the EXIT trap
  # so the subshell does not delete the partial download before we inspect it.
  set +e
  (
    trap - EXIT
    set -euo pipefail
    NETLEDGER_SELF_TEST_STAGE="$stage_dir" PATH="${fakebin}:${PATH}" install_bpf_linker
  )
  rc=$?
  set -e
  if (( rc == 0 )); then
    echo "error: self-test expected install_bpf_linker to fail" >&2
    exit 1
  fi
  if (( rc == 3 )); then
    echo "error: self-test download path escaped the stage directory" >&2
    exit 1
  fi
  archive="${stage_dir}/bpf-linker-${BPF_LINKER_VERSION}.tar.zst"
  if [[ ! -f "$archive" ]]; then
    echo "error: self-test partial download was not kept in the stage directory" >&2
    exit 1
  fi
  if [[ "$(cat "$archive")" != "partial" ]]; then
    echo "error: self-test partial download contents were unexpected" >&2
    exit 1
  fi
  leftovers="$(find "$parent" -type f ! -path "${fakebin}/*" -print)"
  if [[ "$leftovers" != "$archive" ]]; then
    echo "error: self-test found unexpected download artifacts" >&2
    printf '%s\n' "$leftovers" >&2
    exit 1
  fi
  cleanup
  if [[ -e "$archive" || -d "$stage_dir" ]]; then
    echo "error: self-test stage directory survived cleanup" >&2
    exit 1
  fi
}

self_test_smoke_bin_name() {
  local got
  got="$(smoke_bin_name Linux x86_64)"
  if [[ "$got" != "netledger-linux-amd64" ]]; then
    echo "error: self-test x86_64 smoke binary was '${got}'" >&2
    exit 1
  fi
  got="$(smoke_bin_name Linux aarch64)"
  if [[ "$got" != "netledger-linux-arm64" ]]; then
    echo "error: self-test aarch64 smoke binary was '${got}'" >&2
    exit 1
  fi
  got="$(smoke_bin_name Linux arm64)"
  if [[ "$got" != "netledger-linux-arm64" ]]; then
    echo "error: self-test arm64 smoke binary was '${got}'" >&2
    exit 1
  fi
  got="$(smoke_bin_name Linux riscv64)"
  if [[ -n "$got" ]]; then
    echo "error: self-test unexpected smoke binary for riscv64: '${got}'" >&2
    exit 1
  fi
  got="$(smoke_bin_name Darwin aarch64)"
  if [[ -n "$got" ]]; then
    echo "error: self-test unexpected smoke binary for Darwin: '${got}'" >&2
    exit 1
  fi
}

self_test_stage_file_removes_partial() {
  local parent
  parent="$(mktemp -d)"
  (
    trap 'rm -rf "$parent"' EXIT
    local rc leftovers
    set +e
  (
    trap - EXIT
    set -euo pipefail
    stage_dir="${parent}/stage"
    mkdir -p "$stage_dir" "${parent}/out"
    pending_tmp=""
    trap cleanup EXIT
    install() {
      local target="${@: -1}"
      printf partial >"$target"
      return 1
    }
    stage_file 0755 /dev/null "${parent}/out/netledger-linux-amd64"
  )
  rc=$?
  set -e
  if ((rc == 0)); then
    echo "error: self-test expected stage_file install failure" >&2
    exit 1
  fi
  leftovers="$(find "${parent}/out" -type f -print)"
  if [[ -n "$leftovers" ]]; then
    echo "error: self-test left partial install files after install failure" >&2
    printf '%s\n' "$leftovers" >&2
    exit 1
  fi

  printf kept >"${parent}/out/netledger-linux-amd64"
  set +e
  (
    trap - EXIT
    set -euo pipefail
    stage_dir="${parent}/stage-mv"
    mkdir -p "$stage_dir"
    pending_tmp=""
    trap cleanup EXIT
    install() {
      local target="${@: -1}"
      printf partial >"$target"
    }
    mv() {
      return 1
    }
    stage_file 0755 /dev/null "${parent}/out/netledger-linux-amd64"
  )
  rc=$?
  set -e
  if ((rc == 0)); then
    echo "error: self-test expected stage_file mv failure" >&2
    exit 1
  fi
  if [[ "$(cat "${parent}/out/netledger-linux-amd64")" != "kept" ]]; then
    echo "error: self-test mv failure replaced the destination" >&2
    exit 1
  fi
  leftovers="$(find "${parent}/out" -name '.*.tmp.*' -print)"
  if [[ -n "$leftovers" ]]; then
    echo "error: self-test left partial install files after mv failure" >&2
    printf '%s\n' "$leftovers" >&2
    exit 1
  fi

  rm -f "${parent}/out/netledger-linux-amd64"
  (
    trap - EXIT
    set -euo pipefail
    stage_dir="${parent}/stage-ok"
    mkdir -p "$stage_dir"
    pending_tmp=""
    trap cleanup EXIT
    install() {
      local target="${@: -1}"
      printf ok >"$target"
    }
    mv() {
      command mv "$@"
    }
    stage_file 0644 /dev/null "${parent}/out/SHA256SUMS"
  )
  if [[ "$(cat "${parent}/out/SHA256SUMS")" != "ok" ]]; then
    echo "error: self-test stage_file did not install the destination" >&2
    exit 1
  fi
  leftovers="$(find "${parent}/out" -name '.*.tmp.*' -print)"
  if [[ -n "$leftovers" ]]; then
    echo "error: self-test left temporary files after a successful install" >&2
    printf '%s\n' "$leftovers" >&2
    exit 1
  fi
  )
}

if [[ "$self_test" == true ]]; then
  self_test_smoke_bin_name
  self_test_stage_file_removes_partial
  self_test_install_bpf_linker_tmpdir
  echo "build-release: self-test OK"
  exit 0
fi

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
if [[ -n "$smoke_name" ]]; then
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
  stage_file 0755 "${stage_dir}/${name}" "${out_dir_abs}/${name}"
done
stage_file 0644 "${stage_dir}/SHA256SUMS" "${out_dir_abs}/SHA256SUMS"

(
  cd "$out_dir_abs"
  sha256_check SHA256SUMS
)
