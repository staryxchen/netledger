## Issue

Closes #

## Summary

- 

## Verification

- [ ] `cargo fmt --check`
- [ ] `cargo clippy --all-targets -- -D warnings`
- [ ] `cargo test --locked`
- [ ] `for f in scripts/*.sh; do bash -n "$f"; done`
- [ ] `./scripts/build-release.sh --smoke dist` (when touching CLI, build, or release flow)

## Checklist

- [ ] Single clean commit, rebased onto latest `main`
- [ ] Updated `docs/design.md` (ADR) if security boundaries, storage format, resource policy, or core tradeoffs changed
- [ ] No private hostnames, public IPs, ports, or credentials in code, docs, tests, or commit messages
