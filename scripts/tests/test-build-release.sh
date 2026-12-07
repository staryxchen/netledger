#!/usr/bin/env bash
# Offline tests for scripts/build-release.sh.
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd -P)"
prod="${repo_root}/scripts/build-release.sh"

# shellcheck disable=SC1091
source "${repo_root}/scripts/tests/common.sh"

assert_source_quiet "$prod"
# shellcheck disable=SC1090
source "$prod"
cleanup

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

self_test_smoke_bin_name
self_test_stage_file_removes_partial
self_test_install_bpf_linker_tmpdir
assert_usage_rejects "$prod" --self-test
assert_usage_rejects "$prod" --self-test --smoke
assert_usage_rejects "$prod" --smoke --self-test
assert_usage_rejects "$prod" --self-test --ebpf
assert_usage_rejects "$prod" --ebpf --self-test
assert_usage_rejects "$prod" --self-test dist
assert_usage_rejects "$prod" --self-test -- dist
assert_usage_rejects "$prod" --not-a-real-flag

echo "build-release: self-test OK"
