---
name: delete-comment
description: >
  Repeat the comment-hygiene pass on a directory or file: inventory every prose
  comment, classify it as Tautology, Excuse, Stale or Decision Record, delete
  the noise, move decisions into ADRs, draft issues for hacks, lower the
  comment ratchet baseline and prove behaviour is unchanged. Invoked as
  /delete-comment <path>. Use when the user asks to remove, clean up or audit
  comments, shrink tools/comment-baseline.json, or move comments into ADRs.
---

# delete-comment: comment-hygiene pass

Invoked as `/delete-comment <path>`. Code should explain itself. Prose comments
are deleted unless they record a constraint the code cannot express; those move
to an ADR in `docs/adr/`. Policy: ADR-0013. The ratchet is
`tools/check_comments.py` with baseline `tools/comment-baseline.json`.

## When to use
- The user asks to clean up, delete, audit or reduce comments in a path.
- The ratchet baseline should shrink, or a new area needs the same pass.
- Comments contain decisions that belong in an ADR.

## Prerequisites
- Repo root, a clean or understood `git status`, dev tools installed (`pip install -e ".[dev]"`).
- A path argument. If none is given, ask for one. Do not default to the whole repo.
- Record the pre-change commit (`git rev-parse HEAD`) for permalinks.
- Do not run `gh issue create`, commit or push unless the user asked for it.

## How to run

### 1. Inventory
```bash
python tools/check_comments.py --list <path>
```
This lists prose comments only; directives are already filtered. Record file,
line and text for each. For non-Python files outside the ratchet scope (README,
docs, TOML, JSON, Markdown code blocks, other languages) do a careful manual
pass with `rg`. Scanned by the tool: `*.py`, shell, YAML, Dockerfile, CODEOWNERS,
.gitignore under tf_eu_guard, tests, tools, .github, .githooks, Dockerfile,
action.yml, install_and_test.sh. A block is a run of consecutive full-line
comments, or one trailing comment. Classify per block.

### 2. Classify
Pick exactly one category per block.

| Category | Test | Action |
| --- | --- | --- |
| Tautology | Restates what the next line of code says | Delete |
| Excuse | Apologises for or explains a hack that better code would remove | Delete, draft an issue |
| Stale | No longer true; verified against the code | Delete |
| Decision Record | Records a constraint the code cannot express | Move to ADR, delete or pointer |
| Excluded | Directive or required text (list below) | Do not touch; list it |
| Unsure | Cannot decide with evidence | Keep; report with a recommendation |

Excuse vs Decision Record: **Could better code make this comment unnecessary?
If yes, Excuse. If it records a constraint the code cannot express, Decision
Record.**

Be conservative with Decision Records. NIS2/GDPR article mappings, fail-closed
residency, the Action's trust boundaries and supply-chain pinning are almost
always Decision Records.

Stale must be verified, not assumed: grep the symbol, flag or file it mentions;
use `git log -S '<text>'` and `git blame`. If it is still unclear, it is
Unsure. Never delete on a guess. Never invent a rationale.

Real examples from this repo (quoted exactly, with original location):

| Category | Example | Location and verdict |
| --- | --- | --- |
| Tautology | `# Header` | above the first console.print in tf_eu_guard/reporting/dev_report.py::generate_dev_report; delete |
| Tautology | `# Boolean inputs accept true/True/TRUE/1/yes/YES (case-insensitive).` | above is_true() in action.yml; delete |
| Excuse | `# Private name kept importable from \`\`tf_eu_guard.cli\`\` for tests.` | above `_exit_code_for = exit_code_for` in tf_eu_guard/cli/__init__.py; delete, issue drafted: drop the test-only alias |
| Stale | `# Runner/CLI/core-module changes can affect every scan path. ROUTED_ALL_TYPES ...` | tools/hook_smoke_dispatch.py; the constant is now ALL_TYPE_PREFIXES; delete |
| Stale | `# Deprecated alias: 0.7.x --checkov-json files carry this ID. ... removed in the next release.` | EUGUARD_GDPR_001 in registry-aws.yaml; promised for 0.9.0, still shipped in 0.10.2; delete |
| Decision Record | `# Any unrecognised value: strictest allowlist.` | tf_eu_guard/residency.py; fail-closed; now `# ADR-0002` |
| Decision Record | `# The container output is untrusted: stop workflow-command processing until the random token is echoed back after the scan.` | action.yml; now `# ADR-0008` |
| Excluded | `# v7.0.1` | after `uses: actions/checkout@<sha>`; keep |
| Excluded | `# fmt: skip` | formatter directive; keep |
| Excluded | the comment above a workflow `permissions:` key | required by tests/test_ci_workflows.py; keep |
| Unsure (kept) | `"eu-central-1",  # Frankfurt, Germany` | tf_eu_guard/regions.py; factual data, not a decision; recommend turning the labels into data rather than deleting |

### 3. Exclusions (do not touch, but list as excluded)
- Shebangs, encoding lines, license/SPDX headers.
- `# noqa`, `# type: ignore`, `# pragma`, `# fmt: off/on/skip`, `#checkov:skip=`, `# nosec`, `# trivy:`.
- shellcheck, zizmor and hadolint directives; Dockerfile parser directives.
- `# vX.Y.Z` after SHA-pinned `uses:` lines.
- Comment blocks directly above workflow `permissions:` and on write-scope entries (required by tests/test_ci_workflows.py).
- Test fixtures: tests/fixtures/, tests/emulator/fixtures/, examples/.
- Registry YAML data: risk, remediation and reason fields, and comments inside remediation snippets.
- Docstrings: report them separately; change only if clearly Tautology or Stale.
- Any comment a test or tool reads. Before deleting, grep tests/ and tools/ for
  the comment text and its neighbours. tests/test_action.py once sliced
  action.yml at a comment.

### 4. Act
- **Tautology / Stale:** delete the comment.
- **Excuse:** delete it AND draft an issue appended to `docs/comment-cleanup-issues.md`
  in the existing format: title, location with permalink, original comment,
  why it is a hack, suggested fix, labels. File it with `gh issue create` only
  if the user authorised that. **Never fix the hack in the same change.**
- **Decision Record:** add it to the matching ADR in `docs/adr/` (see
  `docs/adr/README.md`), or create `NNNN-title.md` with the next free number
  (grouped by theme; add a row to the README table). Each ADR has
  Context / Decision / Consequences plus the verbatim source comments with a
  permalink to the pre-change commit. Anchor by `file::symbol`, never by line
  number. Then delete the comment, or replace it with a one-line `# ADR-NNNN`
  pointer if the decision is easy to violate by accident.
- **Unsure:** keep. Do not touch.

Permalink form: `https://github.com/44aayush/tf-eu-guard/blob/<pre-change-sha>/<file>#L<line>`.

### 5. Never change behaviour
After edits:
```bash
ruff format <touched .py files>
```
- Python: for each touched file compare
  `ast.dump(ast.parse(<git show HEAD:file>))` with the working file. They must be equal
  (comments and docstring-free ASTs; if a docstring was changed, say so).
- YAML: `yaml.safe_load` of HEAD and working file must be equal data.
- Shell: `bash -n <file>`.
- Dockerfile and action.yml: run the related tests (tests/test_action.py and friends).
- Unexpected diff means revert that edit.

### 6. Update the baseline
```bash
python tools/check_comments.py --update
```
It only lowers. **Never use `--allow-increase` in this skill.**

### 7. Quality gates (same as CI lint and tests)
```bash
ruff check .
ruff format --check .
mypy --ignore-missing-imports tf_eu_guard tools
python tools/check_comments.py
pytest
```
Show the results. Do not report done while any gate fails. Check CONTRIBUTING.md,
.githooks/pre-commit and .githooks/pre-push if the gates may have changed.

### 8. Commit (only if the user asked)
Logical commits in the repo's style (`type(scope): subject`, as in
`refactor(tools): delete tautological and stale comments`):
1. one commit per directory for deletions,
2. ADRs and the issues draft (`docs(adr): ...`),
3. the baseline update.
Run the pre-commit hook; do not bypass it. Never push tags.

### 9. Summary report
Compute, do not guess.

| Category | Blocks | Lines |
| --- | ---: | ---: |
| Tautology / Excuse / Stale / Decision Record / Excluded / Unsure | n | n |

Also give the same counts per directory, then:
- (a) comment-only lines removed (`git diff --numstat` plus a comment-line count of removed lines);
- (b) inline trailing comments removed, with characters shed;
- (c) blank lines made redundant (double blanks, blank line after a block opener left behind);
- (d) total removed as a percentage of lines in scope (`wc -l` of in-scope files);
- (e) comment lines left in the baseline and why (Excluded, Unsure, docstrings, out of scope);
- issues drafted or filed; ADRs created or extended;
- Unsure items, each with a recommendation.

## Reference
- `tools/check_comments.py`: `--list`, `--update`, default check; allowlist of directives.
- `docs/adr/README.md`, `docs/adr/0011-developer-tooling-and-smoke-guards.md`: ADR format.
- `docs/comment-cleanup-inventory.md`: inventory table format and real rows.
- `docs/comment-cleanup-issues.md`: issue draft format.
