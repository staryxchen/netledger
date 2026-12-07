#!/usr/bin/env bash
set -euo pipefail

usage() {
  echo "usage: $0 <nightly|release> <tag> <sha> <dist_dir>" >&2
  echo "usage: $0 --self-test" >&2
}

is_expected_asset() {
  local candidate="$1"
  local item
  for item in "${expected_names[@]}"; do
    if [[ "$item" == "$candidate" ]]; then
      return 0
    fi
  done
  return 1
}

# A re-run uploads with --clobber, which does not delete names that are no longer built.
prune_unexpected_assets() {
  local existing
  if ((${#existing_assets[@]} == 0)); then
    return 0
  fi
  for existing in "${existing_assets[@]}"; do
    if ! is_expected_asset "$existing"; then
      gh release delete-asset "$tag" "$existing" --yes
    fi
  done
}

resolve_repo_slug() {
  if [[ -n "${GITHUB_REPOSITORY:-}" ]]; then
    printf '%s\n' "$GITHUB_REPOSITORY"
    return 0
  fi
  gh repo view --json nameWithOwner --jq '.nameWithOwner'
}

find_previous_release_tag() {
  local repo_slug="$1"
  local current_tag="$2"
  local include_prerelease="$3"
  local jq_expr
  if [[ "$include_prerelease" == true ]]; then
    jq_expr='[.[][] | select(.draft == false and (.tag_name | test("^v[0-9]")))] | sort_by(.published_at) | reverse | .[].tag_name'
  else
    jq_expr='[.[][] | select(.draft == false and .prerelease == false and (.tag_name | test("^v[0-9]")))] | sort_by(.published_at) | reverse | .[].tag_name'
  fi

  local candidates
  if ! candidates="$(gh api --paginate --slurp "/repos/${repo_slug}/releases?per_page=100" --jq "$jq_expr")"; then
    return 1
  fi

  local candidate
  while IFS= read -r candidate; do
    if [[ -n "$candidate" && "$candidate" != "$current_tag" ]]; then
      printf '%s\n' "$candidate"
      return 0
    fi
  done <<<"$candidates"
  return 0
}

write_initial_release_notes() {
  local dest="$1"
  {
    printf 'Initial release `%s` from commit `%s`.\n\n' "$tag" "$sha"
    printf '### SHA256SUMS\n\n```text\n'
    cat "$sums_file"
    printf '```\n\n'
    printf '**Full Changelog**: https://github.com/%s/commits/%s\n' "$repo_slug" "$tag"
  } >"$dest"
}

# Script-generated initial notes embed SHA256SUMS. Recognize that body on its
# own so a newer tag does not hide a re-run of the first release.
is_initial_release_notes() {
  local body="$1"
  local first prefix sha_in_notes changelog
  IFS= read -r first <<<"$body" || true
  first="${first%$'\r'}"
  prefix="Initial release \`${tag}\` from commit \`"
  if [[ "$first" != "$prefix"* || "$first" != *'`.' ]]; then
    return 1
  fi
  sha_in_notes="${first#"$prefix"}"
  sha_in_notes="${sha_in_notes%'`.'}"
  if [[ ! "$sha_in_notes" =~ ^([0-9a-fA-F]{40}|[0-9a-fA-F]{64})$ ]]; then
    return 1
  fi
  if [[ "$body" != *"### SHA256SUMS"* ]]; then
    return 1
  fi
  changelog="**Full Changelog**: https://github.com/${repo_slug}/commits/${tag}"
  if [[ "$body" != *"$changelog"* ]]; then
    return 1
  fi
  return 0
}

run_publish() {
  sums_file="${dist_dir}/SHA256SUMS"
  if [[ ! -d "$dist_dir" || ! -s "$sums_file" ]]; then
    echo "error: missing or empty ${sums_file}" >&2
    exit 1
  fi

  expected_binaries=()
  local line asset_name
  while IFS= read -r line || [[ -n "$line" ]]; do
    if [[ ! "$line" =~ ^[0-9a-fA-F]{64}[[:space:]][[:space:]*]([^/[:space:]]+)$ ]]; then
      echo "error: malformed entry in SHA256SUMS: '${line}'" >&2
      exit 1
    fi
    asset_name="${BASH_REMATCH[1]}"
    if [[ "$asset_name" == "." || "$asset_name" == ".." || "$asset_name" == "SHA256SUMS" ]]; then
      echo "error: invalid asset name in SHA256SUMS: '${asset_name}'" >&2
      exit 1
    fi
    if [[ ! -f "${dist_dir}/${asset_name}" ]]; then
      echo "error: missing asset listed in SHA256SUMS: '${dist_dir}/${asset_name}'" >&2
      exit 1
    fi
    expected_binaries+=("$asset_name")
  done <"$sums_file"

  if ((${#expected_binaries[@]} == 0)); then
    echo "error: SHA256SUMS contains no assets" >&2
    exit 1
  fi

  (
    cd "$dist_dir"
    if command -v sha256sum >/dev/null 2>&1; then
      sha256sum -c SHA256SUMS >/dev/null
    elif command -v shasum >/dev/null 2>&1; then
      shasum -a 256 -c SHA256SUMS >/dev/null
    else
      echo "error: neither sha256sum nor shasum is installed" >&2
      exit 1
    fi
  )

  expected_names=("${expected_binaries[@]}" "SHA256SUMS")
  asset_paths=()
  local name
  for name in "${expected_names[@]}"; do
    asset_paths+=("${dist_dir}/${name}")
  done

  if [[ "$mode" == "release" ]]; then
    local remote_refs remote_sha
    remote_refs="$(git ls-remote origin "refs/tags/${tag}" "refs/tags/${tag}^{}")"
    remote_sha="$(
      awk -v direct="refs/tags/${tag}" -v peeled="refs/tags/${tag}^{}" '
        $2 == peeled { p = $1 }
        $2 == direct { d = $1 }
        END { print (p != "" ? p : d) }
      ' <<<"$remote_refs"
    )"
    if [[ -z "$remote_sha" || "$remote_sha" != "$sha" ]]; then
      echo "error: remote tag ${tag} resolves to '${remote_sha:-missing}', expected '${sha}'" >&2
      exit 1
    fi
  fi

  notes_file=""
  err_file="$(mktemp)"
  cleanup() {
    rm -f "$err_file"
    if [[ -n "$notes_file" ]]; then
      rm -f "$notes_file"
    fi
  }
  trap cleanup EXIT

  release_exists=false
  existing_assets=()
  local view_out err_text
  if view_out="$(gh release view "$tag" --json assets --jq '.assets[].name' 2>"$err_file")"; then
    release_exists=true
    if [[ -n "$view_out" ]]; then
      mapfile -t existing_assets <<<"$view_out"
    fi
  else
    err_text="$(<"$err_file")"
    if grep -Eiq 'release not found' <<<"$err_text"; then
      release_exists=false
    else
      echo "$err_text" >&2
      exit 1
    fi
  fi

  if [[ "$mode" == "nightly" ]]; then
    git push --force origin "${sha}:refs/tags/nightly"

    notes_file="$(mktemp)"
    local built_at
    built_at="$(TZ=UTC date '+%Y-%m-%dT%H:%M:%SZ')"
    {
      printf 'Automated nightly build from commit `%s` (%s).\n\n' "$sha" "$built_at"
      printf '### SHA256SUMS\n\n```text\n'
      cat "$sums_file"
      printf '```\n'
    } >"$notes_file"

    if [[ "$release_exists" == true ]]; then
      gh release upload nightly "${asset_paths[@]}" --clobber
      prune_unexpected_assets
      gh release edit nightly --target "$sha" --prerelease --latest=false --title "Nightly (${sha:0:7})" --notes-file "$notes_file"
    else
      gh release create nightly "${asset_paths[@]}" --verify-tag --prerelease --latest=false --title "Nightly (${sha:0:7})" --notes-file "$notes_file"
    fi
  else
    local prerelease_flag latest_flag include_prerelease
    if [[ "$tag" == *-* ]]; then
      prerelease_flag="--prerelease"
      latest_flag="--latest=false"
      include_prerelease=true
    else
      prerelease_flag="--prerelease=false"
      latest_flag="--latest"
      include_prerelease=false
    fi

    repo_slug="$(resolve_repo_slug)"

    if [[ "$release_exists" == true ]]; then
      # Read notes before upload, prune, or edit. A failed view must not mutate the release.
      local existing_body
      if ! existing_body="$(gh release view "$tag" --json body --jq '.body' 2>"$err_file")"; then
        err_text="$(<"$err_file")"
        if [[ -n "$err_text" ]]; then
          printf '%s\n' "$err_text" >&2
        else
          echo "error: failed to read release notes for ${tag}" >&2
        fi
        exit 1
      fi
      gh release upload "$tag" "${asset_paths[@]}" --clobber
      prune_unexpected_assets
      if is_initial_release_notes "$existing_body"; then
        notes_file="$(mktemp)"
        write_initial_release_notes "$notes_file"
        gh release edit "$tag" "$prerelease_flag" "$latest_flag" --title "$tag" --notes-file "$notes_file"
      else
        gh release edit "$tag" "$prerelease_flag" "$latest_flag" --title "$tag"
      fi
    else
      local prev_tag
      if ! prev_tag="$(find_previous_release_tag "$repo_slug" "$tag" "$include_prerelease")"; then
        echo "error: failed to list releases for ${repo_slug}" >&2
        exit 1
      fi
      if [[ -n "$prev_tag" ]]; then
        gh release create "$tag" "${asset_paths[@]}" --verify-tag "$prerelease_flag" "$latest_flag" --title "$tag" --generate-notes --notes-start-tag "$prev_tag"
      else
        notes_file="$(mktemp)"
        write_initial_release_notes "$notes_file"
        gh release create "$tag" "${asset_paths[@]}" --verify-tag "$prerelease_flag" "$latest_flag" --title "$tag" --notes-file "$notes_file"
      fi
    fi
  fi
}

self_test_setup_dist() {
  local dist="$1"
  mkdir -p "$dist"
  printf 'bin\n' >"${dist}/netledger-linux-amd64"
  (
    cd "$dist"
    if command -v sha256sum >/dev/null 2>&1; then
      sha256sum netledger-linux-amd64 >SHA256SUMS
    elif command -v shasum >/dev/null 2>&1; then
      shasum -a 256 netledger-linux-amd64 >SHA256SUMS
    else
      echo "error: neither sha256sum nor shasum is installed" >&2
      exit 1
    fi
  )
}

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
  printf 'Initial release `%s` from commit `%s`.\n\n### SHA256SUMS\n\n```text\n%s\n```\n\n**Full Changelog**: https://github.com/example/netledger/commits/%s\n' \
    "$tag" "$old_sha" "deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef  stale-binary" "$tag"
}

self_test_initial_notes_detector() {
  (
    tag="v1.2.3"
    repo_slug="example/netledger"
    local sha64="0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
    local body
    body="$(printf 'Initial release `%s` from commit `%s`.\n\n### SHA256SUMS\n\n```text\nabc\n```\n\n**Full Changelog**: https://github.com/%s/commits/%s\n' "$tag" "$sha64" "$repo_slug" "$tag")"
    if ! is_initial_release_notes "$body"; then
      echo "error: self-test missed 64-char initial notes" >&2
      exit 1
    fi
    body="$(printf 'Initial release `%s` from commit `%s`.\r\n\r\n### SHA256SUMS\r\n\r\n```text\r\nabc\r\n```\r\n\r\n**Full Changelog**: https://github.com/%s/commits/%s\r\n' "$tag" "$sha64" "$repo_slug" "$tag")"
    if ! is_initial_release_notes "$body"; then
      echo "error: self-test missed CRLF initial notes" >&2
      exit 1
    fi
    if is_initial_release_notes "Initial release \`${tag}\` from commit \`${sha64}\`."; then
      echo "error: self-test treated a heading without checksums as initial notes" >&2
      exit 1
    fi
    body="$(printf 'Note\nInitial release `%s` from commit `%s`.\n### SHA256SUMS\n**Full Changelog**: https://github.com/%s/commits/%s\n' "$tag" "$sha64" "$repo_slug" "$tag")"
    if is_initial_release_notes "$body"; then
      echo "error: self-test treated a later heading as initial notes" >&2
      exit 1
    fi
    body="$(printf 'Initial release `%s` from commit `%s`.\n\n### SHA256SUMS\n\n```text\nabc\n```\n\n**Full Changelog**: https://github.com/other/repo/commits/%s\n' "$tag" "$sha64" "$tag")"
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
  self_test_setup_dist "${parent}/dist"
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
    self_test_setup_dist "${parent}/dist"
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
  self_test_setup_dist "${parent}/dist"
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
  self_test_setup_dist "${parent}/dist"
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
  self_test_setup_dist "${parent}/dist"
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

self_test_publish() {
  self_test_initial_notes_detector
  self_test_release_rerun_refreshes_initial_notes
  self_test_release_rerun_preserves_other_notes
  self_test_initial_create_embeds_sums
  self_test_release_listing_failure_stops
  self_test_notes_view_failure_stops
}

if [[ "${1:-}" == "--self-test" ]]; then
  if (($# != 1)); then
    usage
    exit 1
  fi
  self_test_publish
  echo "publish-release: self-test OK"
  exit 0
fi

if (($# != 4)); then
  usage
  exit 1
fi

mode="$1"
tag="$2"
sha="$3"
dist_dir="$4"

case "$mode" in
  nightly)
    if [[ "$tag" != "nightly" ]]; then
      echo "error: nightly mode requires tag 'nightly', got '${tag}'" >&2
      exit 1
    fi
    ;;
  release)
    if [[ ! "$tag" =~ ^v[0-9][0-9A-Za-z._+-]*$ ]]; then
      echo "error: release mode requires tag matching ^v[0-9], got '${tag}'" >&2
      exit 1
    fi
    ;;
  *)
    echo "error: mode must be 'nightly' or 'release', got '${mode}'" >&2
    exit 1
    ;;
esac

if [[ ! "$sha" =~ ^([0-9a-f]{40}|[0-9a-f]{64})$ ]]; then
  echo "error: sha must match 40-char SHA-1 or 64-char SHA-256 hex, got '${sha}'" >&2
  exit 1
fi

run_publish
