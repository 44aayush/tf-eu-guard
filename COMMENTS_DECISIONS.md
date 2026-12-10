# Comment cleanup: findings and decisions for the maintainer

Branch: `version_0.11.0` (`version_0.11.0_comments` merged into `version_0.11.0_reviews`).
Date: 2026-12-10. Policy: [ADR-0013](docs/adr/0013-comment-policy-and-ratchet.md).

Each decision below has a recommendation. Tick one option per item (or write your own) and
the follow-up can be done in this branch or a later one.

## Findings at a glance

Line figures compare `4b4877b` (before the merge) with `0c21736`. Category counts are comment
blocks from `docs/comment-cleanup-inventory.md`, which was taken at `d2d3e03`, plus 3 comments
handled in the merge. Blocks and lines are not comparable.

| | Count |
| --- | ---: |
| Comment blocks (839 inventoried, 1,446 lines, plus 3 from the merge) | 842 |
| Tautology deleted | 253 |
| Stale deleted | 19 |
| Excuse deleted, issue drafted | 4 (+1 follow-up from a stale comment) |
| Decision Record moved to ADRs | 359 |
| Excluded (directives, workflow conventions) | 162 |
| Unsure, kept | 45 |
| Lines removed from the 161 in-scope files present before the merge | 1,255 of 37,698 (3.33%) |
| `# ADR-NNNN` pointers | 33 (32 full-line, 1 trailing) |
| Prose comment lines left in `tools/comment-baseline.json` | 56 in 6 files (from 1,266) |

Lines shed in detail: 1,108 comment-only lines removed (net 1,076 after 32 pointer lines),
102 trailing comments removed (3,275 characters of comment text, no lines) and 147 blank
lines (net).

Quality gates on the final tree: ruff, ruff format, mypy and the comment ratchet pass;
`TFEG_RUN_CHECKOV=1 pytest`: 1957 passed, 9 skipped. The comment branch also checked that
Python ASTs and loaded YAML were unchanged by its cleanup (`d2d3e03..ba5e875`).

Things caught during the work:

- `tests/test_action.py` sliced `action.yml` at the comment `# Normalised values`. Deleting
  it failed 20 tests; the test now anchors on the next code line.
- The `regions.py` block about `eu-*` regions was first classified Stale. It records that
  eu-west-2 (London) and eu-central-2 (Zurich) are GDPR third countries despite the `eu-`
  prefix, so it went to ADR-0002 instead of being deleted.
- Opus reviewers checked every ADR against its source comments and the code and fixed 35
  inaccuracies, including one draft that put eu-west-2 on the eu-eea allowlist.

## Decisions needed

### D1. Publish the branch

`version_0.11.0_comments` has since been pushed; `version_0.11.0` has not.

- [ ] Push `version_0.11.0` and open a PR to `main`
- [ ] Keep it local for now

Recommendation: push and open the PR, so CI runs the ratchet step on the merged tree.

### D2. File the drafted issues

`docs/comment-cleanup-issues.md` holds five drafts: the `checkov_runner` compatibility
facade, the double-assigned `check` in `checks/k8s/secrets_in_code.py`, the test-only
`_exit_code_for` alias, the `config.py` / `cli.parser` import cycle, and the overdue
`EUGUARD_GDPR_001` alias.

- [ ] File all five on GitHub (`gh issue create`, labels `tech-debt`, `comment-cleanup`)
- [ ] File a subset: ____
- [ ] Keep them as a document only

Recommendation: file all five. Issue 2 needs a check that Checkov 3.4.5's external-check
loader does not read a module-level `check` before the variable is removed.

### D3. The EUGUARD_GDPR_001 alias

DECISIONS.md #10a kept it "for one release" from 0.8.0; it still ships in 0.10.2.

- [ ] Remove it in 0.11.0 with a CHANGELOG entry
- [ ] Keep it and update DECISIONS.md #10a with a new end date
- [ ] Keep it indefinitely

Recommendation: remove it in 0.11.0. 0.7.x Checkov JSON files are three releases old.

### D4. Decision Records now live in ADRs, not next to the code

359 blocks moved out; only 33 `# ADR-NNNN` pointers mark easy-to-break places. Reviewers
reading a diff no longer see the reasoning beside the line.

- [ ] Keep as is
- [ ] Restore some areas as code-level documentation (for example ADR-0012, test design
      notes, as test docstrings or clearer test names)
- [ ] Add more pointers (name the areas): ____

Recommendation: keep as is, and turn the ADR-0012 notes into test names or docstrings when
those tests are next touched.

### D5. Pointer granularity

Pointers name the ADR (`# ADR-0004`), not the bullet inside it.

- [ ] Keep ADR-level pointers
- [ ] Switch to bullet-level anchors (for example `# ADR-0004#untrusted-output`); needs a
      ratchet allowlist change

Recommendation: keep ADR-level pointers; each ADR lists its decisions by `file::symbol`.

### D6. The 56 comment lines still in the baseline

| Item | Lines | Recommendation |
| --- | ---: | --- |
| Region location labels in `tf_eu_guard/regions.py` (e.g. `"eu-central-1",  # Frankfurt, Germany`) | 29 | Turn into data (a region to location mapping) in a follow-up; this is a code change |
| The same labels in `tests/test_custom_checks.py` | 7 | Remove with the item above |
| Fixture-file labels in `EXPANSION_IDS`, `tests/test_registry.py` | 7 | Make it a dict keyed by fixture file (test-only change) |
| `GDPR_TITLES` note in `tf_eu_guard/mapping/requirements.py` (names only GDPR_002 for Art. 44; GDPR_002..005 all map to it) | 3 | Correct it and move it into ADR-0005 |
| Usage header of `install_and_test.sh` | 9 | Keep as usage text, or move to CONTRIBUTING.md and delete |
| Header line of `tools/install-git-hooks.sh` | 1 | Delete in the next pass |

- [ ] Accept the recommendations
- [ ] Other: ____

### D7. Local pre-commit framework config

The repo has no `.pre-commit-config.yaml`; `.pre-commit-hooks.yaml` is the hook shipped to
users. The ratchet runs in `.githooks/pre-commit`, `.githooks/pre-push` and the CI lint job.

- [ ] Leave it (no local pre-commit framework config)
- [ ] Add a `.pre-commit-config.yaml` with `repo: local` hooks for ruff, mypy and the ratchet

Recommendation: leave it; a second hook system would duplicate `.githooks/`.

### D8. Docstrings (not changed in this pass)

631 docstrings (1,899 lines) were scanned. Seven are clear tautologies:

- `tf_eu_guard/checks/__init__.py`, `tf_eu_guard/mapping/__init__.py`,
  `tf_eu_guard/reporting/__init__.py`: "... module initialization."
- `tf_eu_guard/cli/app.py::main`: "Run the command-line interface."
- `_render` in `auditor_report.py`, `dev_html_report.py`, `security_report.py`:
  "Assemble the complete ... HTML document."

Possibly stale: `tests/test_custom_checks.py::test_k8s_data_residency_is_scoped_out` names
the old `EUGUARD_GDPR_001` (now `EUGUARD_POLICY_001`); the `tests/test_registry_semantics.py`
module docstring cites Checkov 3.3.29 as history.

- [ ] Delete the seven and reword the stale one in a follow-up
- [ ] Leave docstrings alone

Recommendation: delete the seven and reword the stale one.

### D9. Stale text in a code string (out of scope)

The `CHECKOV_BOOTSTRAP` string in `tf_eu_guard/checkov/process.py` still says
"Checkov 3.3.x"; the pin is 3.4.5. It is a string, so this pass did not touch it.

- [ ] Fix it in a follow-up
- [ ] Leave it

Recommendation: fix it with the docstring follow-up.

### D10. ADR claims that could not be verified offline

These are recorded as the comments stated them:

- ADR-0007/0012 (C0057): LocalStack 4.9 is the last community tag that works without an auth
  token (the image is pinned by digest only).
- ADR-0012 (C0025): two Action invocations in one run cannot reuse an artifact name; the
  comment cited upload-artifact v4, and the workflow now pins v7.0.2.
- ADR-0001 (C0532): Checkov's default ignored directories are unchanged in 3.4.5 (checked by
  the classifier, not by the ADR writer).

- [ ] Verify them before merge
- [ ] Accept them as recorded

Recommendation: verify C0025 and C0057; they affect CI behaviour if wrong.

### D11. Keep the inventory in the repo

`docs/comment-cleanup-inventory.md` (839 rows) uses line numbers from `d2d3e03`, so it is a
snapshot, not a living document.

- [ ] Keep it (the ADRs and issues link to it)
- [ ] Remove it after merge and keep only the ADRs

Recommendation: keep it; it is the audit trail for what was deleted.

### D12. Release bookkeeping

A CHANGELOG `[Unreleased]` entry was added; `pyproject.toml` is still 0.10.2.

- [ ] Bump to 0.11.0 in this branch
- [ ] Bump at release time

Recommendation: bump at release time, together with D3.
