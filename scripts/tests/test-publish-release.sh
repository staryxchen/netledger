#!/usr/bin/env bash
# Offline tests for scripts/publish-release.sh.
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd -P)"
prod="${repo_root}/scripts/publish-release.sh"
publish_script="$prod"

# shellcheck source=SCRIPTDIR/common.sh
source "${repo_root}/scripts/tests/common.sh"

assert_source_quiet "$prod"
# shellcheck source=SCRIPTDIR/../publish-release.sh
source "$prod"
dry_run=false
synthetic_dist_parent=""

self_test_require_initial_notes() {
  local notes="$1"
  if [[ ! -f "$notes" ]]; then
    echo "error: self-test notes file is missing" >&2
    return 1
  fi
  if ! grep -q "Initial release \`${tag}\` from commit \`${sha}\`." "$notes"; then
    echo "error: self-test initial notes heading mismatch" >&2
    return 1
  fi
  if ! grep -F -q -f "$sums_file" "$notes"; then
    echo "error: self-test initial notes are missing SHA256SUMS" >&2
    return 1
  fi
  if ! grep -q "https://github.com/${GITHUB_REPOSITORY}/commits/${tag}" "$notes"; then
    echo "error: self-test initial notes changelog link mismatch" >&2
    return 1
  fi
}

self_test_notes_arg() {
  local prev="" arg
  for arg in "$@"; do
    if [[ "$prev" == "--notes-file" ]]; then
      printf '%s\n' "$arg"
      return 0
    fi
    prev="$arg"
  done
  return 1
}

self_test_git() {
  if [[ "$1" == "ls-remote" ]]; then
    printf '%s\trefs/tags/%s\n' "$sha" "$tag"
    return 0
  fi
  echo "error: self-test unexpected git $*" >&2
  return 1
}

self_test_log_has() {
  local log="$1"
  local pattern="$2"
  grep -q -e "$pattern" "$log"
}

self_test_body_before_upload() {
  local log="$1"
  local body_match upload_match body_line upload_line
  body_match="$(grep -m 1 -n -e '--json body' "$log" || true)"
  upload_match="$(grep -m 1 -n -e 'release upload ' "$log" || true)"
  body_line="${body_match%%:*}"
  upload_line="${upload_match%%:*}"
  if [[ -z "$body_line" || -z "$upload_line" || "$body_line" -ge "$upload_line" ]]; then
    echo "error: self-test read release notes after mutating the release" >&2
    exit 1
  fi
}

self_test_initial_notes_body() {
  local old_sha="$1"
  printf "Initial release \`%s\` from commit \`%s\`.\n\n### SHA256SUMS\n\n\`\`\`text\n%s\n\`\`\`\n\n**Full Changelog**: https://github.com/example/netledger/commits/%s\n" \
    "$tag" "$old_sha" "deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef  stale-binary" "$tag"
}

self_test_initial_notes_detector() {
  (
    tag="v1.2.3"
    repo_slug="example/netledger"
    local sha64="0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
    local body
    body="$(printf "Initial release \`%s\` from commit \`%s\`.\n\n### SHA256SUMS\n\n\`\`\`text\nabc\n\`\`\`\n\n**Full Changelog**: https://github.com/%s/commits/%s\n" "$tag" "$sha64" "$repo_slug" "$tag")"
    if ! is_initial_release_notes "$body"; then
      echo "error: self-test missed 64-char initial notes" >&2
      exit 1
    fi
    body="$(printf "Initial release \`%s\` from commit \`%s\`.\r\n\r\n### SHA256SUMS\r\n\r\n\`\`\`text\r\nabc\r\n\`\`\`\r\n\r\n**Full Changelog**: https://github.com/%s/commits/%s\r\n" "$tag" "$sha64" "$repo_slug" "$tag")"
    if ! is_initial_release_notes "$body"; then
      echo "error: self-test missed CRLF initial notes" >&2
      exit 1
    fi
    if is_initial_release_notes "Initial release \`${tag}\` from commit \`${sha64}\`."; then
      echo "error: self-test treated a heading without checksums as initial notes" >&2
      exit 1
    fi
    body="$(printf "Note\nInitial release \`%s\` from commit \`%s\`.\n### SHA256SUMS\n**Full Changelog**: https://github.com/%s/commits/%s\n" "$tag" "$sha64" "$repo_slug" "$tag")"
    if is_initial_release_notes "$body"; then
      echo "error: self-test treated a later heading as initial notes" >&2
      exit 1
    fi
    body="$(printf "Initial release \`%s\` from commit \`%s\`.\n\n### SHA256SUMS\n\n\`\`\`text\nabc\n\`\`\`\n\n**Full Changelog**: https://github.com/other/repo/commits/%s\n" "$tag" "$sha64" "$tag")"
    if is_initial_release_notes "$body"; then
      echo "error: self-test ignored the repository in the changelog link" >&2
      exit 1
    fi
  )
}

self_test_release_rerun_refreshes_initial_notes() {
  local parent log
  parent="$(mktemp -d)"
  log="${parent}/gh.log"
  create_synthetic_dist "${parent}/dist"
  (
    trap - EXIT
    set -euo pipefail
    export GITHUB_REPOSITORY="example/netledger"
    git() { self_test_git "$@"; }
    mode=release
    tag="v9.9.9"
    sha="0123456789abcdef0123456789abcdef01234567"
    dist_dir="${parent}/dist"
    repo_slug="example/netledger"
    fixture_body="$(self_test_initial_notes_body "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")"
    gh() {
      printf '%s\n' "$*" >>"$log"
      if [[ "$1" == "release" && "$2" == "view" ]]; then
        case "$*" in
          *"--json body"*)
            printf '%s\n' "$fixture_body"
            return 0
            ;;
        esac
        printf '%s\n' "netledger-linux-amd64" "SHA256SUMS" "stale-asset"
        return 0
      fi
      if [[ "$1" == "api" ]]; then
        # A newer stable release must not suppress the notes refresh.
        printf '%s\n' "v0.2.0"
        return 0
      fi
      if [[ "$1" == "release" && "$2" == "upload" ]]; then
        return 0
      fi
      if [[ "$1" == "release" && "$2" == "delete-asset" ]]; then
        return 0
      fi
      if [[ "$1" == "release" && "$2" == "edit" ]]; then
        local notes
        notes="$(self_test_notes_arg "$@")" || {
          echo "error: self-test initial re-run did not refresh notes" >&2
          return 1
        }
        self_test_require_initial_notes "$notes"
        return 0
      fi
      echo "error: self-test unexpected gh $*" >&2
      return 1
    }
    run_publish
  )
  if self_test_log_has "$log" '^api '; then
    echo "error: self-test initial re-run listed releases" >&2
    exit 1
  fi
  self_test_body_before_upload "$log"
  if ! self_test_log_has "$log" 'release upload v9.9.9 '; then
    echo "error: self-test initial re-run did not upload assets" >&2
    exit 1
  fi
  if ! self_test_log_has "$log" 'release delete-asset v9.9.9 stale-asset --yes'; then
    echo "error: self-test initial re-run did not prune the stale asset" >&2
    exit 1
  fi
  if self_test_log_has "$log" 'release delete-asset v9.9.9 SHA256SUMS' || self_test_log_has "$log" 'release delete-asset v9.9.9 netledger-linux-amd64'; then
    echo "error: self-test initial re-run pruned an expected asset" >&2
    exit 1
  fi
  if self_test_log_has "$log" 'release create '; then
    echo "error: self-test initial re-run created a new release" >&2
    exit 1
  fi
  rm -rf "$parent"
}

self_test_release_rerun_preserves_other_notes() {
  local sample parent log
  local -a samples=()
  samples+=("Maintainer notes. Do not replace.")
  samples+=("$(printf '%s\n' "## What's Changed" "* generated by GitHub" "" "**Full Changelog**: https://github.com/example/netledger/compare/v0.1.0...v9.9.9")")
  for sample in "${samples[@]}"; do
    parent="$(mktemp -d)"
    log="${parent}/gh.log"
    create_synthetic_dist "${parent}/dist"
    (
      trap - EXIT
      set -euo pipefail
      export GITHUB_REPOSITORY="example/netledger"
      git() { self_test_git "$@"; }
      mode=release
      tag="v9.9.9"
      sha="0123456789abcdef0123456789abcdef01234567"
      dist_dir="${parent}/dist"
      repo_slug="example/netledger"
      fixture_body="$sample"
      gh() {
        printf '%s\n' "$*" >>"$log"
        if [[ "$1" == "release" && "$2" == "view" ]]; then
          case "$*" in
            *"--json body"*)
              printf '%s\n' "$fixture_body"
              return 0
              ;;
          esac
          printf '%s\n' "old-binary" "SHA256SUMS"
          return 0
        fi
        if [[ "$1" == "api" ]]; then
          # No other release. Preservation must not depend on that list.
          return 0
        fi
        if [[ "$1" == "release" && "$2" == "upload" ]]; then
          return 0
        fi
        if [[ "$1" == "release" && "$2" == "delete-asset" ]]; then
          return 0
        fi
        if [[ "$1" == "release" && "$2" == "edit" ]]; then
          if self_test_notes_arg "$@" >/dev/null; then
            echo "error: self-test rewrote generated or manual notes" >&2
            return 1
          fi
          return 0
        fi
        echo "error: self-test unexpected gh $*" >&2
        return 1
      }
      run_publish
    )
    if self_test_log_has "$log" '^api '; then
      echo "error: self-test notes-preserving re-run listed releases" >&2
      exit 1
    fi
    self_test_body_before_upload "$log"
    if ! self_test_log_has "$log" 'release delete-asset v9.9.9 old-binary --yes'; then
      echo "error: self-test re-run did not prune the stale asset" >&2
      exit 1
    fi
    if self_test_log_has "$log" '--notes-file'; then
      echo "error: self-test re-run refreshed generated or manual notes" >&2
      exit 1
    fi
    rm -rf "$parent"
  done
}

self_test_initial_create_embeds_sums() {
  local parent log
  parent="$(mktemp -d)"
  log="${parent}/gh.log"
  create_synthetic_dist "${parent}/dist"
  (
    trap - EXIT
    set -euo pipefail
    export GITHUB_REPOSITORY="example/netledger"
    git() { self_test_git "$@"; }
    gh() {
      printf '%s\n' "$*" >>"$log"
      if [[ "$1" == "release" && "$2" == "view" ]]; then
        echo "release not found" >&2
        return 1
      fi
      if [[ "$1" == "api" ]]; then
        return 0
      fi
      if [[ "$1" == "release" && "$2" == "create" ]]; then
        local notes
        notes="$(self_test_notes_arg "$@")" || return 1
        self_test_require_initial_notes "$notes"
        return 0
      fi
      echo "error: self-test unexpected gh $*" >&2
      return 1
    }
    mode=release
    tag="v9.9.9"
    sha="0123456789abcdef0123456789abcdef01234567"
    dist_dir="${parent}/dist"
    run_publish
  )
  if grep -q 'release upload ' "$log" || grep -q 'release delete-asset ' "$log"; then
    echo "error: self-test initial create uploaded or pruned before the release existed" >&2
    exit 1
  fi
  rm -rf "$parent"
}

self_test_release_listing_failure_stops() {
  local parent log err rc
  parent="$(mktemp -d)"
  log="${parent}/gh.log"
  err="${parent}/err"
  create_synthetic_dist "${parent}/dist"
  set +e
  (
    trap - EXIT
    set -euo pipefail
    export GITHUB_REPOSITORY="example/netledger"
    git() { self_test_git "$@"; }
    gh() {
      printf '%s\n' "$*" >>"$log"
      if [[ "$1" == "release" && "$2" == "view" ]]; then
        echo "release not found" >&2
        return 1
      fi
      if [[ "$1" == "api" ]]; then
        echo "temporary failure" >&2
        return 1
      fi
      echo "error: self-test unexpected gh $*" >&2
      return 1
    }
    mode=release
    tag="v9.9.9"
    sha="0123456789abcdef0123456789abcdef01234567"
    dist_dir="${parent}/dist"
    run_publish
  ) 2>"$err"
  rc=$?
  set -e
  if ((rc == 0)); then
    echo "error: self-test expected a release listing failure" >&2
    exit 1
  fi
  if ! grep -q 'failed to list releases' "$err"; then
    echo "error: self-test listing failure was not reported" >&2
    cat "$err" >&2
    exit 1
  fi
  if grep -q 'release upload ' "$log" || grep -q 'release edit ' "$log" || grep -q 'release create ' "$log" || grep -q 'release delete-asset ' "$log"; then
    echo "error: self-test changed the release after a listing failure" >&2
    exit 1
  fi
  rm -rf "$parent"
}

self_test_notes_view_failure_stops() {
  local parent log err rc
  parent="$(mktemp -d)"
  log="${parent}/gh.log"
  err="${parent}/err"
  create_synthetic_dist "${parent}/dist"
  set +e
  (
    trap - EXIT
    set -euo pipefail
    export GITHUB_REPOSITORY="example/netledger"
    git() { self_test_git "$@"; }
    gh() {
      printf '%s\n' "$*" >>"$log"
      if [[ "$1" == "release" && "$2" == "view" ]]; then
        case "$*" in
          *"--json body"*)
            echo "temporary failure" >&2
            return 1
            ;;
        esac
        printf '%s\n' "stale-asset"
        return 0
      fi
      echo "error: self-test unexpected gh $*" >&2
      return 1
    }
    mode=release
    tag="v9.9.9"
    sha="0123456789abcdef0123456789abcdef01234567"
    dist_dir="${parent}/dist"
    run_publish
  ) 2>"$err"
  rc=$?
  set -e
  if ((rc == 0)); then
    echo "error: self-test expected a notes view failure" >&2
    exit 1
  fi
  if ! grep -q 'temporary failure' "$err"; then
    echo "error: self-test notes view failure was not reported" >&2
    cat "$err" >&2
    exit 1
  fi
  if grep -q 'release upload ' "$log" || grep -q 'release edit ' "$log" || grep -q 'release create ' "$log" || grep -q 'release delete-asset ' "$log"; then
    echo "error: self-test mutated the release after a notes view failure" >&2
    exit 1
  fi
  rm -rf "$parent"
}

self_test_require_line() {
  local file="$1"
  local line="$2"
  if ! grep -F -x -q "$line" "$file"; then
    echo "error: self-test missing output line: ${line}" >&2
    cat "$file" >&2
    return 1
  fi
}

self_test_assert_no_release_mutations() {
  local log="$1"
  if grep -q -e 'release upload ' -e 'release edit ' -e 'release create ' -e 'release delete-asset ' "$log"; then
    echo "error: self-test dry-run mutated the release" >&2
    cat "$log" >&2
    return 1
  fi
  if grep -q '^git ' "$log"; then
    echo "error: self-test dry-run invoked git" >&2
    cat "$log" >&2
    return 1
  fi
}

self_test_assert_release_query() {
  local line="$1"
  local include_prerelease="$2"
  local repo_slug="$3"
  if grep -q -e '--slurp' <<<"$line"; then
    echo "error: self-test release query used --slurp: ${line}" >&2
    return 1
  fi
  local prefix="api --paginate /repos/${repo_slug}/releases?per_page=100 --jq "
  if [[ "$line" != "$prefix"* ]]; then
    echo "error: self-test release query invocation mismatch: ${line}" >&2
    return 1
  fi
  local expr="${line#"$prefix"}"
  local stable='.[] | select(.draft == false and .prerelease == false and (.tag_name | test("^v[0-9]"))) | "\(.published_at // "0000-00-00T00:00:00Z")\t\(.tag_name)"'
  local pre='.[] | select(.draft == false and (.tag_name | test("^v[0-9]"))) | "\(.published_at // "0000-00-00T00:00:00Z")\t\(.tag_name)"'
  if [[ "$include_prerelease" == true ]]; then
    if [[ "$expr" != "$pre" ]]; then
      echo "error: self-test prerelease query was '${expr}'" >&2
      return 1
    fi
  elif [[ "$expr" != "$stable" ]]; then
    echo "error: self-test stable query was '${expr}'" >&2
    return 1
  fi
}

self_test_cross_page_rows() {
  printf '%s\n' \
    $'0000-00-00T00:00:00Z\tv0.0.1' \
    $'2024-02-01T00:00:00Z\tv1.1.0' \
    $'2024-01-01T00:00:00Z\tv1.0.0' \
    $'2026-04-01T00:00:00Z\tv2.0.0' \
    $'2025-06-01T00:00:00Z\tv1.5.0'
}

self_test_previous_tag_sorted_across_pages() {
  local parent log
  parent="$(mktemp -d)"
  log="${parent}/gh.log"
  (
    trap - EXIT
    set -euo pipefail
    gh() {
      printf '%s\n' "$*" >>"$log"
      if [[ "$1" == "api" ]]; then
        self_test_cross_page_rows
        return 0
      fi
      echo "error: self-test unexpected gh $*" >&2
      return 1
    }
    local got
    got="$(find_previous_release_tag "example/netledger" "v9.9.9" false)"
    if [[ "$got" != "v2.0.0" ]]; then
      echo "error: self-test newest cross-page tag was '${got}', expected v2.0.0" >&2
      exit 1
    fi
    got="$(find_previous_release_tag "example/netledger" "v2.0.0" true)"
    if [[ "$got" != "v1.5.0" ]]; then
      echo "error: self-test next cross-page tag was '${got}', expected v1.5.0" >&2
      exit 1
    fi
  )
  mapfile -t api_lines < <(grep '^api ' "$log")
  if ((${#api_lines[@]} != 2)); then
    echo "error: self-test expected two release queries, got ${#api_lines[@]}" >&2
    cat "$log" >&2
    exit 1
  fi
  self_test_assert_release_query "${api_lines[0]}" false "example/netledger"
  self_test_assert_release_query "${api_lines[1]}" true "example/netledger"
  rm -rf "$parent"
}

# 0000-00-00T00:00:00Z stands in for a null published_at. It must sort below every real timestamp.
self_test_null_published_at_sorts_last() {
  (
    trap - EXIT
    set -euo pipefail
    gh() {
      if [[ "$1" == "api" ]]; then
        printf '%s\n' \
          $'0000-00-00T00:00:00Z\tv0.0.1' \
          $'1999-01-01T00:00:00Z\tv0.0.2'
        return 0
      fi
      echo "error: self-test unexpected gh $*" >&2
      return 1
    }
    local got
    got="$(find_previous_release_tag "example/netledger" "v9.9.9" false)"
    if [[ "$got" != "v0.0.2" ]]; then
      echo "error: self-test null published_at outranked 1999-01-01: '${got}'" >&2
      exit 1
    fi
    got="$(find_previous_release_tag "example/netledger" "v0.0.2" true)"
    if [[ "$got" != "v0.0.1" ]]; then
      echo "error: self-test dropped the null published_at release: '${got}'" >&2
      exit 1
    fi
  )
}

self_test_dry_run_git() {
  printf '%s\n' "git $*" >>"$log"
  echo "error: self-test dry-run invoked git $*" >&2
  return 1
}

self_test_dry_run_missing_release_skips_mutations() {
  local parent log out
  parent="$(mktemp -d)"
  log="${parent}/gh.log"
  out="${parent}/out"
  create_synthetic_dist "${parent}/dist"
  if ! (
    trap - EXIT
    set -euo pipefail
    export GITHUB_REPOSITORY="example/netledger"
    git() { self_test_dry_run_git "$@"; }
    gh() {
      printf '%s\n' "$*" >>"$log"
      if [[ "$1" == "release" && "$2" == "view" ]]; then
        echo "release not found" >&2
        return 1
      fi
      if [[ "$1" == "api" ]]; then
        self_test_cross_page_rows
        return 0
      fi
      echo "error: self-test unexpected gh $*" >&2
      return 1
    }
    mode=release
    tag="v9.9.9"
    sha="0123456789abcdef0123456789abcdef01234567"
    dist_dir="${parent}/dist"
    dry_run=true
    run_publish
  ) >"$out"; then
    echo "error: self-test dry-run of a missing release failed" >&2
    cat "$out" >&2
    exit 1
  fi
  self_test_require_line "$out" "dry-run: validated SHA256SUMS"
  self_test_require_line "$out" "dry-run: release v9.9.9 not found"
  self_test_require_line "$out" "dry-run: previous release v2.0.0"
  self_test_require_line "$out" "dry-run: skipped remote mutations"
  self_test_assert_no_release_mutations "$log"
  local api_line
  api_line="$(grep '^api ' "$log")"
  self_test_assert_release_query "$api_line" false "example/netledger"
  if ! grep -q '^release view ' "$log"; then
    echo "error: self-test dry-run did not view the release" >&2
    exit 1
  fi
  rm -rf "$parent"
}

self_test_dry_run_existing_release_skips_mutations() {
  local parent log out
  parent="$(mktemp -d)"
  log="${parent}/gh.log"
  out="${parent}/out"
  create_synthetic_dist "${parent}/dist"
  if ! (
    trap - EXIT
    set -euo pipefail
    export GITHUB_REPOSITORY="example/netledger"
    git() { self_test_dry_run_git "$@"; }
    gh() {
      printf '%s\n' "$*" >>"$log"
      if [[ "$1" == "release" && "$2" == "view" ]]; then
        case "$*" in
          *"--json body"*)
            printf '%s\n' "Maintainer notes. Do not replace."
            return 0
            ;;
        esac
        printf '%s\n' "stale-asset"
        return 0
      fi
      if [[ "$1" == "api" ]]; then
        self_test_cross_page_rows
        return 0
      fi
      echo "error: self-test unexpected gh $*" >&2
      return 1
    }
    mode=release
    tag="v9.9.9"
    sha="0123456789abcdef0123456789abcdef01234567"
    dist_dir="${parent}/dist"
    dry_run=true
    run_publish
  ) >"$out"; then
    echo "error: self-test dry-run of an existing release failed" >&2
    cat "$out" >&2
    exit 1
  fi
  self_test_require_line "$out" "dry-run: release v9.9.9 exists"
  self_test_require_line "$out" "dry-run: previous release v2.0.0"
  self_test_require_line "$out" "dry-run: skipped remote mutations"
  self_test_assert_no_release_mutations "$log"
  local body_match api_match body_line api_line
  body_match="$(grep -m 1 -n -e '--json body' "$log" || true)"
  api_match="$(grep -m 1 -n -e '^api ' "$log" || true)"
  body_line="${body_match%%:*}"
  api_line="${api_match%%:*}"
  if [[ -z "$body_line" || -z "$api_line" || "$body_line" -ge "$api_line" ]]; then
    echo "error: self-test dry-run listed releases before reading notes" >&2
    cat "$log" >&2
    exit 1
  fi
  rm -rf "$parent"
}

self_test_dry_run_existing_listing_failure_stops() {
  local parent log err rc
  parent="$(mktemp -d)"
  log="${parent}/gh.log"
  err="${parent}/err"
  create_synthetic_dist "${parent}/dist"
  set +e
  (
    trap - EXIT
    set -euo pipefail
    export GITHUB_REPOSITORY="example/netledger"
    git() { self_test_dry_run_git "$@"; }
    gh() {
      printf '%s\n' "$*" >>"$log"
      if [[ "$1" == "release" && "$2" == "view" ]]; then
        case "$*" in
          *"--json body"*)
            printf '%s\n' "Maintainer notes."
            return 0
            ;;
        esac
        printf '%s\n' "stale-asset"
        return 0
      fi
      if [[ "$1" == "api" ]]; then
        echo "temporary failure" >&2
        return 1
      fi
      echo "error: self-test unexpected gh $*" >&2
      return 1
    }
    mode=release
    tag="v9.9.9"
    sha="0123456789abcdef0123456789abcdef01234567"
    dist_dir="${parent}/dist"
    dry_run=true
    run_publish
  ) >"${parent}/out" 2>"$err"
  rc=$?
  set -e
  if ((rc == 0)); then
    echo "error: self-test dry-run expected a release listing failure" >&2
    exit 1
  fi
  if ! grep -q 'failed to list releases' "$err"; then
    echo "error: self-test dry-run listing failure was not reported" >&2
    cat "$err" >&2
    exit 1
  fi
  self_test_assert_no_release_mutations "$log"
  rm -rf "$parent"
}

self_test_dry_run_nightly_skips_push() {
  local parent log out
  parent="$(mktemp -d)"
  log="${parent}/gh.log"
  out="${parent}/out"
  create_synthetic_dist "${parent}/dist"
  if ! (
    trap - EXIT
    set -euo pipefail
    git() { self_test_dry_run_git "$@"; }
    gh() {
      printf '%s\n' "$*" >>"$log"
      if [[ "$1" == "release" && "$2" == "view" ]]; then
        echo "release not found" >&2
        return 1
      fi
      echo "error: self-test unexpected gh $*" >&2
      return 1
    }
    mode=nightly
    tag="nightly"
    sha="0123456789abcdef0123456789abcdef01234567"
    dist_dir="${parent}/dist"
    dry_run=true
    run_publish
  ) >"$out"; then
    echo "error: self-test nightly dry-run failed" >&2
    cat "$out" >&2
    exit 1
  fi
  self_test_require_line "$out" "dry-run: release nightly not found"
  self_test_require_line "$out" "dry-run: skipped remote mutations"
  if grep -q '^api ' "$log"; then
    echo "error: self-test nightly dry-run listed releases" >&2
    exit 1
  fi
  self_test_assert_no_release_mutations "$log"
  rm -rf "$parent"
}

self_test_dry_run_bad_checksum_stops() {
  local parent log err rc
  parent="$(mktemp -d)"
  log="${parent}/gh.log"
  err="${parent}/err"
  mkdir -p "${parent}/dist"
  printf 'bin\n' >"${parent}/dist/netledger-linux-amd64"
  printf '00  netledger-linux-amd64\n' >"${parent}/dist/SHA256SUMS"
  : >"$log"
  set +e
  (
    trap - EXIT
    set -euo pipefail
    git() { self_test_dry_run_git "$@"; }
    gh() {
      printf '%s\n' "$*" >>"$log"
      echo "error: self-test checksum failure invoked gh $*" >&2
      return 1
    }
    mode=release
    tag="v9.9.9"
    sha="0123456789abcdef0123456789abcdef01234567"
    dist_dir="${parent}/dist"
    dry_run=true
    run_publish
  ) 2>"$err"
  rc=$?
  set -e
  if ((rc == 0)); then
    echo "error: self-test dry-run accepted a bad SHA256SUMS" >&2
    exit 1
  fi
  if ! grep -q 'malformed entry in SHA256SUMS' "$err"; then
    echo "error: self-test dry-run checksum failure was not reported" >&2
    cat "$err" >&2
    exit 1
  fi
  if [[ -s "$log" ]]; then
    echo "error: self-test dry-run called gh before checksum validation" >&2
    cat "$log" >&2
    exit 1
  fi
  rm -rf "$parent"
}

self_test_invoke_bare_dry_run() {
  local stub_dir="$1"
  local log="$2"
  local out="$3"
  local err="$4"
  local script="$5"
  local fixture="$6"
  : >"$log"
  : >"$out"
  : >"$err"
  if ! PATH="${stub_dir}:${PATH}" \
    GH_LOG="$log" \
    GH_FIXTURE="$fixture" \
    GITHUB_REPOSITORY="example/netledger" \
    GITHUB_SHA="0123456789abcdef0123456789abcdef01234567" \
    bash "$script" --dry-run >"$out" 2>"$err"; then
    echo "error: self-test --dry-run fixture ${fixture} failed" >&2
    cat "$out" >&2
    cat "$err" >&2
    return 1
  fi
}

self_test_dry_run_cli() {
  local parent log out err script stub_dir api_line
  local -a api_lines=()
  parent="$(mktemp -d)"
  log="${parent}/gh.log"
  out="${parent}/out"
  err="${parent}/err"
  stub_dir="${parent}/bin"
  script="$publish_script"
  mkdir -p "$stub_dir"
  cat >"${stub_dir}/gh" <<'EOF'
#!/bin/sh
printf '%s\n' "$*" >>"$GH_LOG"
if [ "$1" = "api" ]; then
  case " $* " in
    *" --slurp "*)
      echo "error: gh api --slurp is not valid with --jq" >&2
      exit 1
      ;;
  esac
  if [ "${GH_FIXTURE:-none}" = "v-release" ]; then
    printf '2023-01-01T00:00:00Z\tv0.1.0\n'
    printf '2024-05-01T00:00:00Z\tv0.2.0\n'
  fi
  exit 0
fi
if [ "$1" = "release" ] && [ "$2" = "view" ]; then
  tag="$3"
  if [ "$tag" = "v9999.0.0" ]; then
    echo "release not found" >&2
    exit 1
  fi
  if [ "${GH_FIXTURE:-none}" = "v-release" ] && [ "$tag" = "v0.2.0" ]; then
    case " $* " in
      *" --json body "*)
        printf '%s\n' "Existing release notes."
        exit 0
        ;;
    esac
    printf '%s\n' "netledger-linux-amd64"
    exit 0
  fi
  if [ "${GH_FIXTURE:-none}" = "nightly" ] && [ "$tag" = "nightly" ]; then
    case " $* " in
      *" --json body "*)
        printf '%s\n' "Nightly notes."
        exit 0
        ;;
    esac
    printf '%s\n' "SHA256SUMS"
    exit 0
  fi
  echo "release not found" >&2
  exit 1
fi
echo "error: unexpected gh $*" >&2
exit 1
EOF
  cat >"${stub_dir}/git" <<'EOF'
#!/bin/sh
echo "error: dry-run invoked git $*" >&2
exit 1
EOF
  chmod +x "${stub_dir}/gh" "${stub_dir}/git"

  self_test_invoke_bare_dry_run "$stub_dir" "$log" "$out" "$err" "$script" "v-release"
  self_test_require_line "$out" "dry-run: validated SHA256SUMS"
  self_test_require_line "$out" "dry-run: release v9999.0.0 not found"
  self_test_require_line "$out" "dry-run: previous release v0.2.0"
  self_test_require_line "$out" "dry-run: release v0.2.0 exists"
  self_test_require_line "$out" "dry-run: previous release v0.1.0"
  self_test_require_line "$out" "dry-run: skipped remote mutations"
  self_test_assert_no_release_mutations "$log"
  if ! grep -F -q 'release view v0.2.0 --json assets --jq .assets[].name' "$log"; then
    echo "error: self-test existing release dry-run did not view assets" >&2
    cat "$log" >&2
    exit 1
  fi
  if ! grep -F -q 'release view v0.2.0 --json body --jq .body' "$log"; then
    echo "error: self-test existing release dry-run did not read notes" >&2
    cat "$log" >&2
    exit 1
  fi
  mapfile -t api_lines < <(grep '^api ' "$log")
  if ((${#api_lines[@]} != 3)); then
    echo "error: self-test existing release dry-run expected three release queries, got ${#api_lines[@]}" >&2
    cat "$log" >&2
    exit 1
  fi
  self_test_assert_release_query "${api_lines[0]}" false "example/netledger"
  self_test_assert_release_query "${api_lines[1]}" true "example/netledger"
  self_test_assert_release_query "${api_lines[2]}" false "example/netledger"

  self_test_invoke_bare_dry_run "$stub_dir" "$log" "$out" "$err" "$script" "nightly"
  self_test_require_line "$out" "dry-run: release v9999.0.0 not found"
  self_test_require_line "$out" "dry-run: no previous release"
  self_test_require_line "$out" "dry-run: read release notes for nightly"
  self_test_assert_no_release_mutations "$log"
  if ! grep -F -q 'release view nightly --json assets --jq .assets[].name' "$log"; then
    echo "error: self-test nightly dry-run did not view nightly assets" >&2
    cat "$log" >&2
    exit 1
  fi
  if ! grep -F -q 'release view nightly --json body --jq .body' "$log"; then
    echo "error: self-test nightly dry-run did not read nightly notes" >&2
    cat "$log" >&2
    exit 1
  fi

  self_test_invoke_bare_dry_run "$stub_dir" "$log" "$out" "$err" "$script" "none"
  self_test_require_line "$out" "dry-run: release v9999.0.0 not found"
  self_test_require_line "$out" "dry-run: no previous release"
  self_test_require_line "$out" "dry-run: no existing release to read notes from"
  self_test_assert_no_release_mutations "$log"
  if grep -F -q -- '--json body' "$log"; then
    echo "error: self-test empty dry-run read release notes" >&2
    cat "$log" >&2
    exit 1
  fi
  if ! grep -F -q 'release view nightly --json assets --jq .assets[].name' "$log"; then
    echo "error: self-test empty dry-run did not check nightly" >&2
    cat "$log" >&2
    exit 1
  fi

  : >"$log"
  create_synthetic_dist "${parent}/dist"
  if ! PATH="${stub_dir}:${PATH}" \
    GH_LOG="$log" \
    GH_FIXTURE="v-release" \
    GITHUB_REPOSITORY="example/netledger" \
    bash "$script" --dry-run release "v1.2.3-rc.1" \
      "0123456789abcdef0123456789abcdef01234567" "${parent}/dist" >"$out" 2>"$err"; then
    echo "error: self-test --dry-run release failed" >&2
    cat "$out" >&2
    cat "$err" >&2
    exit 1
  fi
  self_test_require_line "$out" "dry-run: release v1.2.3-rc.1 not found"
  self_test_require_line "$out" "dry-run: previous release v0.2.0"
  self_test_require_line "$out" "dry-run: skipped remote mutations"
  self_test_assert_no_release_mutations "$log"
  api_line="$(grep '^api ' "$log")"
  self_test_assert_release_query "$api_line" true "example/netledger"
  : >"$log"
  if PATH="${stub_dir}:${PATH}" GH_LOG="$log" bash "$script" --dry-run release >"$out" 2>"$err"; then
    echo "error: self-test --dry-run accepted a partial argument list" >&2
    exit 1
  fi
  if [[ -s "$log" ]]; then
    echo "error: self-test partial --dry-run called gh" >&2
    cat "$log" >&2
    exit 1
  fi
  if PATH="${stub_dir}:${PATH}" GH_LOG="$log" bash "$script" --dry-run --self-test >"$out" 2>"$err"; then
    echo "error: self-test --dry-run --self-test succeeded" >&2
    exit 1
  fi
  if grep -q 'self-test OK' "$out"; then
    echo "error: self-test --dry-run --self-test ran the offline tests" >&2
    exit 1
  fi
  rm -rf "$parent"
}

self_test_publish() {
  self_test_initial_notes_detector
  self_test_release_rerun_refreshes_initial_notes
  self_test_release_rerun_preserves_other_notes
  self_test_initial_create_embeds_sums
  self_test_release_listing_failure_stops
  self_test_notes_view_failure_stops
  self_test_previous_tag_sorted_across_pages
  self_test_null_published_at_sorts_last
  self_test_dry_run_missing_release_skips_mutations
  self_test_dry_run_existing_release_skips_mutations
  self_test_dry_run_existing_listing_failure_stops
  self_test_dry_run_nightly_skips_push
  self_test_dry_run_bad_checksum_stops
  self_test_dry_run_cli
}

self_test_publish
assert_usage_rejects "$prod" --self-test
assert_usage_rejects "$prod" --self-test release
assert_usage_rejects "$prod" --dry-run --self-test
assert_usage_rejects "$prod" --not-a-real-flag

echo "publish-release: self-test OK"
