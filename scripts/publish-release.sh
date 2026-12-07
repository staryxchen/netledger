#!/usr/bin/env bash

# --dry-run validates checksums and reads release metadata, then skips pushes
# and release mutations. The no-argument form is the CI smoke.

usage() {
  echo "usage: $0 <nightly|release> <tag> <sha> <dist_dir>" >&2
  echo "usage: $0 --dry-run [<nightly|release> <tag> <sha> <dist_dir>]" >&2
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

main() {
  dry_run=false
  synthetic_dist_parent=""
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
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
  set -euo pipefail
  main "$@"
fi
