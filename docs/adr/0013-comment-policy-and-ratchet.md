# ADR-0013: Comment policy and the comment ratchet

- Status: Accepted
- Date: 2026-12-09

## Context

Comments rot: they drift from the code they describe, restate it, or excuse a hack nobody comes back to. The 0.11.0 cleanup inventoried 839 comment blocks (see [the comment inventory](https://github.com/44aayush/tf-eu-guard/blob/4f9c76f/docs/comment-cleanup-inventory.md)). Most were deleted; the decisions worth keeping moved into ADR-0001 to ADR-0012. Without a guard, prose comments would grow back.

## Decision

### Allowed comments

Only directives and one-line ADR pointers are allowed:

- Directives matching `ALLOWLIST` in `tools/check_comments.py`: shebang, encoding, `noqa`, `type: ignore`, `pragma`, `fmt: off/on/skip`, tool configuration (`isort`, `pylint`, `mypy`, `pyright`, `ruff`), `checkov:skip=`, `nosec`, `trivy:`, `shellcheck`, `zizmor: ignore`, `hadolint`, Dockerfile parser directives, SPDX and copyright lines.
- Workflow conventions that tests and Dependabot rely on: the version tag after a SHA-pinned `uses:` line, the comment block above `permissions:`, and the comment on a `write` permission line.
- A one-line `# ADR-NNNN` pointer (several IDs may be comma-separated) on code that is easy to violate by accident.

### Four-category rubric

Each prose comment falls into one category:

- **Tautology**: restates the code. Delete it.
- **Excuse**: justifies a hack, a TODO or a "for now". Delete it and file an issue.
- **Stale**: no longer matches the code. Delete it.
- **Decision Record**: a non-obvious decision the code cannot express. Move it to an ADR and optionally leave a pointer if the code is easy to violate by accident.

Decision question: could better code make this comment unnecessary? If yes, it is an Excuse. If it records a constraint the code cannot express, it is a Decision Record.

### Excluded from the policy

- Directives (above).
- Test fixtures under `tests/fixtures` and `examples/`.
- Registry YAML data fields and remediation snippets.
- Docstrings, which are reviewed separately.

### The ratchet

`tools/check_comments.py` counts prose comment lines per file and compares them with `tools/comment-baseline.json`.

- It fails on any increase and on a new file with comments.
- It notes decreases; `--update` lowers the baseline and never raises it.
- `--allow-increase` is the reviewable exception: the baseline diff goes through code review.
- It runs in the CI `lint` job and in `.githooks/pre-commit`, next to ruff and mypy, and in `.githooks/pre-push`.
- The pre-commit hook checks a snapshot of the index, using the checker and baseline in that snapshot, so unstaged edits and untracked files do not change the result. It rejects the commit if the index has no `tools/check_comments.py`.
- The pre-push hook checks a `git archive` snapshot of the tip commit of each pushed ref (earlier commits in the push are not checked), using the checker and baseline in that snapshot, so the checkout the push runs from does not change the result. This runs that commit's `tools/check_comments.py`. Ref deletions are ignored, and a commit without `tools/comment-baseline.json` is skipped with a message. It rejects the push if the commit cannot be resolved, if it has a baseline but no checker, or if the archive, the extraction or the checker fails.
- A hook points to `/delete-comment <path>` only when the checker exits 1 (new comments), not on other failures.

### Linter rules

Ruff `ERA` (commented-out code) and `FIX` (FIXME, TODO, XXX, HACK markers) are enabled in `pyproject.toml`.

## Consequences

- The baseline still holds 56 prose lines: region location labels in `tf_eu_guard/regions.py` and `tests/test_custom_checks.py`, fixture-file labels in `tests/test_registry.py` (`EXPANSION_IDS`), the `GDPR_TITLES` note in `tf_eu_guard/mapping/requirements.py`, the usage header of `install_and_test.sh` and the header of `tools/install-git-hooks.sh`. They may only be removed.
- Tests must not anchor on comment text. `tests/test_action.py` used to; that coupling is gone.
- [The issue drafts](https://github.com/44aayush/tf-eu-guard/blob/4f9c76f/docs/comment-cleanup-issues.md) record the hacks behind the removed Excuse comments. All five were resolved in 0.11.0.
- Changing a ratchet command means changing the CI `lint` job and both git hooks (ADR-0011).
