#!/usr/bin/env bash
# Offline tests for scripts/build-release.sh.
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd -P)"
prod="${repo_root}/scripts/build-release.sh"
toolchain_env="${repo_root}/scripts/ebpf-toolchain.env"

# shellcheck source=SCRIPTDIR/common.sh
source "${repo_root}/scripts/tests/common.sh"

assert_source_quiet "$prod"
# shellcheck source=SCRIPTDIR/../build-release.sh
source "$prod"
cleanup

self_test_install_bpf_linker_tmpdir() {
  local parent original_stage
  original_stage="${stage_dir:-}"
  parent="$(mktemp -d)"
  (
    trap 'rm -rf "$parent"; if [[ -n "$original_stage" ]]; then rm -rf "$original_stage"; fi' EXIT
    local fakebin archive rc leftovers
    fakebin="${parent}/bin"
  mkdir -p "$fakebin" "${parent}/stage" "${parent}/repo"
  stage_dir="${parent}/stage"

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
    NETLEDGER_SELF_TEST_STAGE="$stage_dir" PATH="${fakebin}:${PATH}" repo_root="${parent}/repo" install_bpf_linker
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
  )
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
      local target="${!#}"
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
      local target="${!#}"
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
      local target="${!#}"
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

self_test_resolve_targets() {
  TARGETS=()
  resolve_targets
  if ((${#TARGETS[@]} != 2)) ||
     [[ "${TARGETS[0]}" != "linux/amd64:x86_64-unknown-linux-musl" ]] ||
     [[ "${TARGETS[1]}" != "linux/arm64:aarch64-unknown-linux-musl" ]]; then
    echo "error: self-test default resolve_targets returned unexpected entries: ${TARGETS[*]}" >&2
    exit 1
  fi

  resolve_targets linux/amd64
  if ((${#TARGETS[@]} != 1)) || [[ "${TARGETS[0]}" != "linux/amd64:x86_64-unknown-linux-musl" ]]; then
    echo "error: self-test linux/amd64 resolve_targets returned: ${TARGETS[*]}" >&2
    exit 1
  fi

  resolve_targets linux/arm64
  if ((${#TARGETS[@]} != 1)) || [[ "${TARGETS[0]}" != "linux/arm64:aarch64-unknown-linux-musl" ]]; then
    echo "error: self-test linux/arm64 resolve_targets returned: ${TARGETS[*]}" >&2
    exit 1
  fi

  resolve_targets linux/arm64,linux/amd64
  if ((${#TARGETS[@]} != 2)) ||
     [[ "${TARGETS[0]}" != "linux/amd64:x86_64-unknown-linux-musl" ]] ||
     [[ "${TARGETS[1]}" != "linux/arm64:aarch64-unknown-linux-musl" ]]; then
    echo "error: self-test comma-separated resolve_targets returned: ${TARGETS[*]}" >&2
    exit 1
  fi

  resolve_targets linux/amd64 linux/amd64
  if ((${#TARGETS[@]} != 1)) || [[ "${TARGETS[0]}" != "linux/amd64:x86_64-unknown-linux-musl" ]]; then
    echo "error: self-test duplicate resolve_targets was not deduplicated: ${TARGETS[*]}" >&2
    exit 1
  fi

  local bad_rc=0
  resolve_targets linux/riscv64 >/dev/null 2>&1 || bad_rc=$?
  if ((bad_rc == 0)); then
    echo "error: self-test expected resolve_targets to reject linux/riscv64" >&2
    exit 1
  fi

  bad_rc=0
  resolve_targets "linux/amd64," >/dev/null 2>&1 || bad_rc=$?
  if ((bad_rc == 0)); then
    echo "error: self-test expected resolve_targets to reject trailing comma" >&2
    exit 1
  fi
}

self_test_target_build_outputs() {
  local parent fakebin out_amd64 out_arm64 out_all host_smoke
  parent="$(mktemp -d)"
  (
    trap 'rm -rf "$parent"' EXIT
    fakebin="${parent}/bin"
    out_amd64="${parent}/out-amd64"
    out_arm64="${parent}/out-arm64"
    out_all="${parent}/out-all"
    mkdir -p "$fakebin"

    cat >"${fakebin}/cargo" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
target=""
prev=""
for arg in "$@"; do
  if [[ "$prev" == "--target" ]]; then
    target="$arg"
    prev=""
    continue
  fi
  prev="$arg"
done
mkdir -p "target/${target}/release"
cat >"target/${target}/release/netledger" <<BIN
#!/usr/bin/env bash
case "\${1:-}" in
  --version|version)
    printf 'netledger %s (commit %s, built %s)\n' "${NETLEDGER_VERSION}" "${NETLEDGER_COMMIT}" "${NETLEDGER_BUILD_TIME}"
    ;;
  *)
    exit 2
    ;;
esac
BIN
chmod 0755 "target/${target}/release/netledger"
EOF

    cat >"${fakebin}/readelf" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
flag="$1"
bin="$2"
if [[ "$flag" == "-h" ]]; then
  case "$bin" in
    *amd64) echo "  Machine:                           Advanced Micro Devices X86-64" ;;
    *arm64) echo "  Machine:                           AArch64" ;;
    *) echo "  Machine:                           Unknown" ;;
  esac
elif [[ "$flag" == "-l" ]]; then
  echo "  LOAD           0x000000 0x0000000000400000"
fi
EOF
    chmod 0755 "${fakebin}/cargo" "${fakebin}/readelf"

    local fake_repo="${parent}/repo"
    mkdir -p "${fake_repo}/scripts" "${fake_repo}/man" "${fake_repo}/completions"
    cp "$prod" "${fake_repo}/scripts/build-release.sh"
    cp "$toolchain_env" "${fake_repo}/scripts/ebpf-toolchain.env"
    cp "${repo_root}/man/netledger.1" "${fake_repo}/man/netledger.1"
    cp "${repo_root}/completions/netledger.bash" "${fake_repo}/completions/netledger.bash"
    cp "${repo_root}/completions/_netledger" "${fake_repo}/completions/_netledger"
    cp "${repo_root}/completions/netledger.fish" "${fake_repo}/completions/netledger.fish"
    chmod 0755 "${fake_repo}/scripts/build-release.sh"

    PATH="${fakebin}:${PATH}" \
      NETLEDGER_VERSION="1.0.0" \
      NETLEDGER_COMMIT="1234567" \
      NETLEDGER_BUILD_TIME="2026-01-01T00:00:00Z" \
      bash "${fake_repo}/scripts/build-release.sh" --smoke --target linux/amd64 "$out_amd64"

    if [[ ! -x "${out_amd64}/netledger-linux-amd64" || -e "${out_amd64}/netledger-linux-arm64" ]]; then
      echo "error: self-test --target linux/amd64 built unexpected binaries" >&2
      exit 1
    fi
    if [[ ! -f "${out_amd64}/netledger-man-completions.tar.gz" || -x "${out_amd64}/netledger-man-completions.tar.gz" ]]; then
      echo "error: self-test --target linux/amd64 archive missing or executable" >&2
      exit 1
    fi
    host_smoke="$(awk '{print $2}' "${out_amd64}/SHA256SUMS" | tr '\n' ' ')"
    if [[ "$host_smoke" != "netledger-linux-amd64 netledger-man-completions.tar.gz " ]]; then
      echo "error: self-test --target linux/amd64 SHA256SUMS had unexpected entries: '${host_smoke}'" >&2
      cat "${out_amd64}/SHA256SUMS" >&2
      exit 1
    fi

    PATH="${fakebin}:${PATH}" \
      NETLEDGER_VERSION="1.0.0" \
      NETLEDGER_COMMIT="1234567" \
      NETLEDGER_BUILD_TIME="2026-01-01T00:00:00Z" \
      bash "${fake_repo}/scripts/build-release.sh" --smoke --target=linux/arm64 "$out_arm64"

    if [[ ! -x "${out_arm64}/netledger-linux-arm64" || -e "${out_arm64}/netledger-linux-amd64" ]]; then
      echo "error: self-test --target=linux/arm64 built unexpected binaries" >&2
      exit 1
    fi
    if [[ ! -f "${out_arm64}/netledger-man-completions.tar.gz" || -x "${out_arm64}/netledger-man-completions.tar.gz" ]]; then
      echo "error: self-test --target=linux/arm64 archive missing or executable" >&2
      exit 1
    fi
    host_smoke="$(awk '{print $2}' "${out_arm64}/SHA256SUMS" | tr '\n' ' ')"
    if [[ "$host_smoke" != "netledger-linux-arm64 netledger-man-completions.tar.gz " ]]; then
      echo "error: self-test --target=linux/arm64 SHA256SUMS had unexpected entries: '${host_smoke}'" >&2
      cat "${out_arm64}/SHA256SUMS" >&2
      exit 1
    fi

    PATH="${fakebin}:${PATH}" \
      NETLEDGER_VERSION="1.0.0" \
      NETLEDGER_COMMIT="1234567" \
      NETLEDGER_BUILD_TIME="2026-01-01T00:00:00Z" \
      bash "${fake_repo}/scripts/build-release.sh" --smoke "$out_all"

    if [[ ! -x "${out_all}/netledger-linux-amd64" || ! -x "${out_all}/netledger-linux-arm64" ]]; then
      echo "error: self-test default build did not produce both binaries" >&2
      exit 1
    fi
    if [[ ! -f "${out_all}/netledger-man-completions.tar.gz" || -x "${out_all}/netledger-man-completions.tar.gz" ]]; then
      echo "error: self-test default build archive missing or executable" >&2
      exit 1
    fi
    host_smoke="$(awk '{print $2}' "${out_all}/SHA256SUMS" | tr '\n' ' ')"
    if [[ "$host_smoke" != "netledger-linux-amd64 netledger-linux-arm64 netledger-man-completions.tar.gz " ]]; then
      echo "error: self-test default SHA256SUMS had unexpected entries: '${host_smoke}'" >&2
      exit 1
    fi

    local archive_entries expected_entries
    archive_entries="$(tar -tzf "${out_all}/netledger-man-completions.tar.gz" | LC_ALL=C sort)"
    expected_entries=$'completions/_netledger\ncompletions/netledger.bash\ncompletions/netledger.fish\nman/netledger.1'
    if [[ "$archive_entries" != "$expected_entries" ]]; then
      echo "error: self-test netledger-man-completions.tar.gz had unexpected entries:" >&2
      printf '%s\n' "$archive_entries" >&2
      exit 1
    fi

    if ! cmp -s "${out_amd64}/netledger-man-completions.tar.gz" "${out_all}/netledger-man-completions.tar.gz"; then
      echo "error: self-test netledger-man-completions.tar.gz is not reproducible across builds" >&2
      exit 1
    fi
  )
}

self_test_bpf_only() {
  local parent fakebin fake_repo linker_dir
  parent="$(mktemp -d)"
  (
    trap 'rm -rf "$parent"' EXIT
    fakebin="${parent}/bin"
    fake_repo="${parent}/repo"
    linker_dir="${fake_repo}/target/toolchains/bpf-linker-${BPF_LINKER_VERSION}"
    mkdir -p "$fakebin" "${fake_repo}/scripts" "${fake_repo}/netledger-ebpf" "$linker_dir"
    cp "$prod" "${fake_repo}/scripts/build-release.sh"
    cp "$toolchain_env" "${fake_repo}/scripts/ebpf-toolchain.env"
    chmod 0755 "${fake_repo}/scripts/build-release.sh"

    cat >"${linker_dir}/bpf-linker" <<'EOF'
#!/usr/bin/env bash
exit 0
EOF
    chmod 0755 "${linker_dir}/bpf-linker"

    cat >"${fakebin}/rustup" <<EOF
#!/usr/bin/env bash
set -euo pipefail
case "\${1:-}" in
  toolchain)
    printf '%s-x86_64-unknown-linux-gnu\n' "${EBPF_NIGHTLY}"
    ;;
  component)
    printf 'rust-src\n'
    ;;
  *)
    exit 1
    ;;
esac
EOF

    cat >"${fakebin}/cargo" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
target=""
prev=""
for arg in "$@"; do
  if [[ "$prev" == "--target" ]]; then
    target="$arg"
    prev=""
    continue
  fi
  prev="$arg"
done
if [[ "$target" != "bpfel-unknown-none" ]]; then
  echo "error: unexpected cargo target '${target}' in --bpf-only mode" >&2
  exit 1
fi
mkdir -p "${CARGO_TARGET_DIR}/bpfel-unknown-none/release"
printf 'fake-bpf-elf\n' >"${CARGO_TARGET_DIR}/bpfel-unknown-none/release/netledger-ebpf"
EOF

    cat >"${fakebin}/readelf" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
if [[ "${1:-}" == "-h" ]]; then
  echo "  Machine:                           Linux BPF - in-kernel virtual machine"
fi
EOF
    chmod 0755 "${fakebin}/rustup" "${fakebin}/cargo" "${fakebin}/readelf"

    PATH="${fakebin}:${PATH}" \
      bash "${fake_repo}/scripts/build-release.sh" --bpf-only

    if [[ ! -f "${fake_repo}/target/bpfel-unknown-none/release/netledger-ebpf" ]]; then
      echo "error: self-test --bpf-only did not produce BPF ELF" >&2
      exit 1
    fi
    if [[ -e "${fake_repo}/dist" ]]; then
      echo "error: self-test --bpf-only unexpectedly created dist/" >&2
      exit 1
    fi
  )
}

self_test_toolchain_env() {
  local work got
  work="$(mktemp -d)"
  (
    trap 'rm -rf "$work"' EXIT
    got="$(
      cd "$work"
      env -u EBPF_NIGHTLY -u BPF_LINKER_VERSION -u BPF_LINKER_URL -u BPF_LINKER_SHA256 \
        bash -euo pipefail -s "$prod" <<'EOF'
source "$1"
printf '%s\n%s\n%s\n%s\n' \
  "$EBPF_NIGHTLY" "$BPF_LINKER_VERSION" "$BPF_LINKER_URL" "$BPF_LINKER_SHA256"
EOF
    )"
    if [[ "$got" != "${EBPF_NIGHTLY}"$'\n'"${BPF_LINKER_VERSION}"$'\n'"${BPF_LINKER_URL}"$'\n'"${BPF_LINKER_SHA256}" ]]; then
      echo "error: self-test sourcing build-release.sh from external cwd did not load ebpf-toolchain.env defaults" >&2
      exit 1
    fi

    got="$(
      cd "$work"
      EBPF_NIGHTLY="nightly-2099-01-01" \
      BPF_LINKER_VERSION="9.9.9" \
      BPF_LINKER_URL="https://example.invalid/bpf-linker.tar.zst" \
      BPF_LINKER_SHA256="deadbeef" \
        bash -euo pipefail -s "$prod" <<'EOF'
source "$1"
printf '%s\n%s\n%s\n%s\n' \
  "$EBPF_NIGHTLY" "$BPF_LINKER_VERSION" "$BPF_LINKER_URL" "$BPF_LINKER_SHA256"
EOF
    )"
    if [[ "$got" != $'nightly-2099-01-01\n9.9.9\nhttps://example.invalid/bpf-linker.tar.zst\ndeadbeef' ]]; then
      echo "error: self-test environment overrides were not preserved by ebpf-toolchain.env" >&2
      exit 1
    fi
  )
}

self_test_toolchain_env
self_test_smoke_bin_name
self_test_stage_file_removes_partial
self_test_install_bpf_linker_tmpdir
self_test_resolve_targets
self_test_target_build_outputs
self_test_bpf_only
assert_usage_rejects "$prod" --self-test
assert_usage_rejects "$prod" --self-test --smoke
assert_usage_rejects "$prod" --smoke --self-test
assert_usage_rejects "$prod" --self-test --ebpf
assert_usage_rejects "$prod" --ebpf --self-test
assert_usage_rejects "$prod" --self-test dist
assert_usage_rejects "$prod" --self-test -- dist
assert_usage_rejects "$prod" --not-a-real-flag
assert_usage_rejects "$prod" --bpf-only --smoke
assert_usage_rejects "$prod" --bpf-only --ebpf
assert_usage_rejects "$prod" --bpf-only --target linux/amd64
assert_usage_rejects "$prod" --bpf-only dist
assert_usage_rejects "$prod" --target
assert_usage_rejects "$prod" --target=
assert_usage_rejects "$prod" --target linux/riscv64
assert_usage_rejects "$prod" --target=linux/riscv64
assert_usage_rejects "$prod" --target linux/amd64,
assert_usage_rejects "$prod" --target ,linux/arm64
assert_usage_rejects "$prod" --target linux/amd64,,linux/arm64
assert_usage_rejects "$prod" --target --smoke

echo "build-release: self-test OK"
