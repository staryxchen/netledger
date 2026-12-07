#!/usr/bin/env bash
set -euo pipefail

# --dry-run validates checksums and reads release metadata, then skips pushes
# and release mutations. The no-argument form is the CI smoke.
dry_run=false
synthetic_dist_parent=""

usage() {
  echo "usage: $0 <nightly|release> <tag> <sha> <dist_dir>" >&2
  echo "usage: $0 --dry-run [<nightly|release> <tag> <sha> <dist_dir>]" >&2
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

# gh rejects `--slurp` together with `--jq`, and `--paginate` applies `--jq` to
# each page on its own. Emit one published_at<TAB>tag_name row per release and
# sort those rows across pages here. No separate jq binary is required.
# A null published_at must not become the string "null", which sorts above
# real timestamps under LC_ALL=C. Missing times use a sentinel that sorts last.
find_previous_release_tag() {
  local repo_slug="$1"
  local current_tag="$2"
  local include_prerelease="$3"
  local jq_expr
  if [[ "$include_prerelease" == true ]]; then
    jq_expr='.[] | select(.draft == false and (.tag_name | test("^v[0-9]"))) | "\(.published_at // "0000-00-00T00:00:00Z")\t\(.tag_name)"'
  else
    jq_expr='.[] | select(.draft == false and .prerelease == false and (.tag_name | test("^v[0-9]"))) | "\(.published_at // "0000-00-00T00:00:00Z")\t\(.tag_name)"'
  fi

  local candidates
  if ! candidates="$(
    gh api --paginate "/repos/${repo_slug}/releases?per_page=100" --jq "$jq_expr" |
      LC_ALL=C sort -r
  )"; then
    return 1
  fi

  local published_at tag_name
  while IFS=$'\t' read -r published_at tag_name; do
    if [[ -n "$tag_name" && "$tag_name" != "$current_tag" ]]; then
      printf '%s\n' "$tag_name"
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

emit_dry_run_summary() {
  local prev_tag="${1:-}"
  local show_prev="${2:-false}"
  echo "dry-run: validated SHA256SUMS"
  if [[ "$release_exists" == true ]]; then
    echo "dry-run: release ${tag} exists"
  else
    echo "dry-run: release ${tag} not found"
  fi
  if [[ "$show_prev" == true ]]; then
    if [[ -n "$prev_tag" ]]; then
      echo "dry-run: previous release ${prev_tag}"
    else
      echo "dry-run: no previous release"
    fi
  fi
  echo "dry-run: skipped remote mutations"
}

read_release_body() {
  local release_tag="$1"
  local body_err="$2"
  local body err_text
  if ! body="$(gh release view "$release_tag" --json body --jq '.body' 2>"$body_err")"; then
    err_text="$(<"$body_err")"
    if [[ -n "$err_text" ]]; then
      printf '%s\n' "$err_text" >&2
    else
      echo "error: failed to read release notes for ${release_tag}" >&2
    fi
    return 1
  fi
  printf '%s\n' "$body"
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

  # Dry-run does not require the tag to exist. CI smokes this path before the tag is pushed.
  if [[ "$mode" == "release" && "$dry_run" != true ]]; then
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
    if [[ "$dry_run" == true ]]; then
      emit_dry_run_summary
      return 0
    fi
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
    local prev_tag=""

    if [[ "$release_exists" == true ]]; then
      # Read notes before upload, prune, or edit. A failed view must not mutate the release.
      local existing_body
      if ! existing_body="$(read_release_body "$tag" "$err_file")"; then
        exit 1
      fi
      if [[ "$dry_run" == true ]]; then
        if ! prev_tag="$(find_previous_release_tag "$repo_slug" "$tag" "$include_prerelease")"; then
          echo "error: failed to list releases for ${repo_slug}" >&2
          exit 1
        fi
        emit_dry_run_summary "$prev_tag" true
      else
        gh release upload "$tag" "${asset_paths[@]}" --clobber
        prune_unexpected_assets
        if is_initial_release_notes "$existing_body"; then
          notes_file="$(mktemp)"
          write_initial_release_notes "$notes_file"
          gh release edit "$tag" "$prerelease_flag" "$latest_flag" --title "$tag" --notes-file "$notes_file"
        else
          gh release edit "$tag" "$prerelease_flag" "$latest_flag" --title "$tag"
        fi
      fi
    else
      if ! prev_tag="$(find_previous_release_tag "$repo_slug" "$tag" "$include_prerelease")"; then
        echo "error: failed to list releases for ${repo_slug}" >&2
        exit 1
      fi
      if [[ "$dry_run" == true ]]; then
        emit_dry_run_summary "$prev_tag" true
      elif [[ -n "$prev_tag" ]]; then
        gh release create "$tag" "${asset_paths[@]}" --verify-tag "$prerelease_flag" "$latest_flag" --title "$tag" --generate-notes --notes-start-tag "$prev_tag"
      else
        notes_file="$(mktemp)"
        write_initial_release_notes "$notes_file"
        gh release create "$tag" "${asset_paths[@]}" --verify-tag "$prerelease_flag" "$latest_flag" --title "$tag" --notes-file "$notes_file"
      fi
    fi
  fi
}

create_synthetic_dist() {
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
  script="${BASH_SOURCE[0]}"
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

resolve_dry_run_sha() {
  local resolved="${GITHUB_SHA:-}"
  if [[ -z "$resolved" ]]; then
    if ! resolved="$(git rev-parse HEAD)"; then
      echo "error: dry-run could not resolve HEAD" >&2
      return 1
    fi
  fi
  if [[ ! "$resolved" =~ ^([0-9a-f]{40}|[0-9a-f]{64})$ ]]; then
    echo "error: dry-run sha must match 40-char SHA-1 or 64-char SHA-256 hex, got '${resolved}'" >&2
    return 1
  fi
  printf '%s\n' "$resolved"
}

# Subshell so run_publish's EXIT trap removes only its own temp files.
# synthetic_dist_parent stays owned by run_ci_dry_run.
run_ci_dry_run_release() {
  local release_tag="$1"
  local release_sha="$2"
  local release_dist="$3"
  (
    synthetic_dist_parent=""
    run_with_args release "$release_tag" "$release_sha" "$release_dist"
  )
}

# No v* release yet: read nightly notes when that release exists. Any other
# view error fails the smoke. A missing nightly release is a successful skip.
dry_run_read_nightly_notes() {
  local view_err body_err err_text
  view_err="$(mktemp)"
  if gh release view nightly --json assets --jq '.assets[].name' 2>"$view_err" >/dev/null; then
    rm -f "$view_err"
    body_err="$(mktemp)"
    if ! read_release_body "nightly" "$body_err" >/dev/null; then
      rm -f "$body_err"
      return 1
    fi
    rm -f "$body_err"
    echo "dry-run: read release notes for nightly"
    return 0
  fi
  err_text="$(<"$view_err")"
  rm -f "$view_err"
  if grep -Eiq 'release not found' <<<"$err_text"; then
    echo "dry-run: no existing release to read notes from"
    return 0
  fi
  if [[ -n "$err_text" ]]; then
    printf '%s\n' "$err_text" >&2
  else
    echo "error: failed to view nightly release" >&2
  fi
  return 1
}

run_ci_dry_run() {
  local parent sha repo_slug existing_tag
  parent="$(mktemp -d)"
  synthetic_dist_parent="$parent"
  trap 'rm -rf "$synthetic_dist_parent"' EXIT
  create_synthetic_dist "${parent}/dist"
  sha="$(resolve_dry_run_sha)" || exit 1
  repo_slug="$(resolve_repo_slug)"
  export GITHUB_REPOSITORY="$repo_slug"

  # Stable missing tag: same filter as a formal release, and v9999.0.0 is not published.
  run_ci_dry_run_release "v9999.0.0" "$sha" "${parent}/dist"

  if ! existing_tag="$(find_previous_release_tag "$repo_slug" "v9999.0.0" true)"; then
    echo "error: failed to list releases for ${repo_slug}" >&2
    exit 1
  fi
  if [[ -n "$existing_tag" ]]; then
    run_ci_dry_run_release "$existing_tag" "$sha" "${parent}/dist"
    return 0
  fi
  dry_run_read_nightly_notes
}

run_with_args() {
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

if [[ "${1:-}" == "--dry-run" ]]; then
  dry_run=true
  shift
fi

if [[ "$dry_run" == true && $# -eq 0 ]]; then
  run_ci_dry_run
  exit 0
fi

if (($# != 4)); then
  usage
  exit 1
fi

run_with_args "$@"
