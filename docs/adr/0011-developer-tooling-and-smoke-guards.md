# ADR-0011: Developer tooling and smoke guards

- Status: Accepted
- Date: 2026-12-09
- Recorded from: in-code comments removed in 0.11.0 (see [the comment inventory](https://github.com/44aayush/tf-eu-guard/blob/4f9c76f/docs/comment-cleanup-inventory.md))

## Context

The repository carries developer tooling that has to stay aligned with CI and with the registries: local pre-commit and pre-push gates, generators and checkers for documented counts and coverage tables, and a smoke check that is also wired into a Claude Code hook. Several of these exist because an earlier failure went unnoticed (hand-typed counts that drifted, a code path that silently returned nothing). The decisions below record how those tools are meant to behave so they are not loosened by accident.

## Decision

### Local quality gate

- **`.githooks/pre-commit::run_check`**: The hook runs the same checks as the CI lint job (`ruff check`, `ruff format --check`, `mypy --ignore-missing-imports tf_eu_guard tools`, `tools/check_comments.py`). The comment check runs the checker from a snapshot of the index on that snapshot; the other checks read the working tree. It is check-only: it does not modify files and does not run the test suite. The development environment is created only when it is missing. The commands must stay identical to the `lint` job in `.github/workflows/ci.yml`; the current commands match. (C0001, C0003)
- **`.githooks/pre-push::check_ref`**: The hook runs only the comment check, on the tip commit of each pushed ref, and fails closed when it cannot check one (ADR-0013). It uses the venv interpreter if there is one and `python3` otherwise, and does not create an environment. (`tests/test_githooks_ratchet.py`)
- **`tests/test_precommit_hook.py::test_uv_development_hook_bootstraps_tools_and_runs_quality_gate`**: The development hook finds the venv interpreter for both layouts: `Scripts/python.exe` on Windows and `bin/python` on POSIX. (C0344)
- **`tests/test_precommit_hook.py::test_uv_development_hook_bootstraps_tools_and_runs_quality_gate`**: The hook is check-only: it must not rewrite files during a commit. (C0345)

### Generated and checked documentation

- **`.github/workflows/ci.yml::test::Check documented mapping counts against the registries`**: Documented mapping counts are checked against the registry files by `tools/check_doc_counts.py`. Hand-typed counts drifted before (historical figures: docs said 38/44/30 while the registries held 116/23/22/24). The counts are regenerated from the registries instead. Today the check verifies AWS 188, Azure 25, GCP 24, Kubernetes 26, total 282. (C0053)
- **`tools/check_doc_counts.py::compute_counts`**: The `tf_gdpr_32` count covers GDPR Art. 32(1) only: cloud entries that cite an "Art. 32" article. The Art. 44-only custom checks have their own row in the README scope table and are counted separately. (C0782)
- **`tools/check_doc_counts.py::CHECKS`**: Each entry is (file, regex, expected, what-it-is). `expected` names one count key per capture group; a tuple means several keys in one documented sentence. The patterns mirror the docs wording, so rewording a documented line requires updating its pattern in the same commit. (C0785) Marked in code with `# ADR-0011`.
- **`tools/check_doc_counts.py::CHECKS`**: The README scope-table patterns are anchored on the row label, so reordering columns cannot silently detach a number from its row. (C0787)
- **`.github/workflows/ci.yml::test::Check Azure/GCP region tables against their snapshots`**: The check runs offline and fails when `tf_eu_guard/regions.py` and `tools/region_snapshots/` disagree. Region table edits therefore go through a reviewed snapshot update. (C0054)
- **`.github/workflows/ci.yml::test::Check regulatory-coverage doc against the registries`**: `docs/regulatory-coverage.md` is generated (requirement-level automated/partial/manual classification). The CI step fails if it drifts from the registries or the requirement inventory. (C0055)

### Checkov coverage triage

- **`tools/checkov_triage.yaml`**: Only reviewed decisions belong in this file; every other unmapped Checkov check is "untriaged". An ID may not be both here and in a registry; `generate_checkov_coverage.py --check` enforces this for `intentionally_unmapped` entries. A `known_stale` entry may still be mapped (see C0806 below). (C0794)
- **`tools/generate_checkov_coverage.py::PROVIDERS`**: The dict maps each provider heading to its tuple of check-ID prefixes. Its order is the order of the per-provider sections in the generated document. (C0799)
- **`tools/generate_checkov_coverage.py::problems`**: A `known_stale` ID may still be mapped in a registry; it only has to be accounted for somewhere. It is flagged only when it is in neither the Checkov catalogue nor the mapped IDs. (C0806)
- **`tools/generate_checkov_coverage.py::stale_ids (tests/test_checkov_coverage.py::test_stale_registry_id_fails_check)`**: Custom (`EUGUARD_*`) and secrets (`CKV_SECRET_*`) IDs are outside the Checkov catalogue prefixes and are not treated as stale. (C0197)
- **`tools/generate_checkov_coverage.py::problems (tests/test_checkov_coverage.py::test_triage_id_absent_from_catalogue_fails)`**: Neither triage list may keep an ID that Checkov no longer defines, unless the ID is still in a registry. A `known_stale` entry for an ID the registry still maps stays allowed. (C0198)

### Smoke guard: baselines and scan contract

- **`.github/workflows/ci.yml::example-scan::Scan Azure/GCP examples`**: Example-scan baselines live in `tools/smoke_baselines.json`, the single source of truth that `tools/smoke_check.py` and the local Claude Code hook read. Counts are updated there, not in the workflow. (C0063)
- **`tools/smoke_check.py (module import of `tf_eu_guard.constants`)`**: The script may run from any directory, so it puts the repo root on `sys.path` (as `conftest.py` does) before importing `SUPPORTED_IAC_TYPES`, the single source of truth for IaC types. (C0832)
- **`tools/hook_smoke_dispatch.py (module import of `tf_eu_guard.constants`)`**: The hook puts the repo root on `sys.path` (as `conftest.py` does) so the IaC-type list has a single source of truth. (C0810)
- **`tools/smoke_check.py::IAC_TYPE_FLAG`**: `terraform` is the CLI default, but the flag is passed explicitly so the invocation is self-documenting in any output. (C0835)
- **`tools/smoke_check.py::_scan`**: The scan uses `--output json`, which prints the versioned JSON object on stdout. The count is the length of its `findings` array, and any other shape raises. Without `--fail-on-*` flags the exit code is 0 even when findings exist. (C0836)
- **`tools/smoke_check.py::check_iac_type`**: This guards against a shipped bug where a code path silently returned nothing. `min` is a floor, so legitimate registry or check growth does not fail the guard. A vulnerable example must always yield at least one finding, even if the baseline `min` was set to 0 (the baselines file's "and > 0" contract). `expected` is reported for context only. (C0837)

### Smoke guard: failure reporting and the Claude Code hook

- **`tools/smoke_check.py::main (tests/test_smoke_check.py::test_main_failure_exits_two)`**: Failure output is multi-line and specific, with counts, and never just "smoke check failed". The script exits 2, which is why Claude Code shows the message to the user. (C0457, C0839)
- **`tools/hook_smoke_dispatch.py::main`**: Malformed hook input is never a finding and must not block the user. (C0821)
- **`tools/hook_smoke_dispatch.py::main`**: The PostToolUse payload is `{"tool_name": ..., "tool_input": {"file_path": ...}, "tool_response": ...}`. Older MultiEdit payloads used `"edits"`, so the hook accepts both shapes. (C0822)
- **`tools/hook_smoke_dispatch.py::main`**: `smoke_check.py` runs once per IaC type. This keeps the "scoped to one `--iac-type`" contract: each check scans only that type's examples. (C0827)
- **`tests/test_hook_smoke_dispatch.py::test_checkov_and_cli_route_to_all_types`**: The test asserts that `types_for_path("tf_eu_guard/cli.py")` is `None`: that module no longer exists (the CLI is now the `tf_eu_guard/cli/` package). (C0326)

## Consequences

- Changing a command in `.githooks/pre-commit` requires the same change in the `lint` job of `.github/workflows/ci.yml`, and the reverse. The comment check also runs in `.githooks/pre-push`.
- Documented counts are not edited by hand. `tools/check_doc_counts.py` fails CI on drift (`tests/test_doc_counts.py::test_check_detects_a_stale_count` shows it catches a stale count). Rewording a documented line means updating its pattern in `CHECKS` in the same commit.
- Region tables, `docs/regulatory-coverage.md` and `docs/checkov-coverage.md` are generated or snapshot-backed. Edit them through their tools and review the snapshot or regenerated output.
- Smoke baselines change only in `tools/smoke_baselines.json`. The vulnerable-example floor stays at least 1 (`tests/test_smoke_check.py::test_vulnerable_zero_fails_even_with_zero_min`).
- Smoke check failures must name the example and the counts and exit 2 (`tests/test_smoke_check.py::test_main_failure_exits_two`).
- The hook dispatcher must exit 0 on malformed input and must keep one `smoke_check.py` run per IaC type. Its routing is covered by `tests/test_hook_smoke_dispatch.py`.
- The pre-commit hook stays check-only and supports both venv layouts (`tests/test_precommit_hook.py`).

## Source comments

<details><summary>C0001 - <code>.githooks/pre-commit:1-4</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/.githooks/pre-commit#L1-L4)

```text
#!/usr/bin/env bash
# Local quality gate. Runs the same checks as the CI lint job (ruff check,
# ruff format --check, mypy) and does not modify files or run the test suite.
# The development environment is created only when it is missing.
```

</details>

<details><summary>C0003 - <code>.githooks/pre-commit:47</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/.githooks/pre-commit#L47)

```text
# Keep these commands identical to the lint job in .github/workflows/ci.yml.
```

</details>

<details><summary>C0053 - <code>.github/workflows/ci.yml:320-321</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/.github/workflows/ci.yml#L320-L321)

```text
# Hand-typed counts in the docs drifted before (stale 38/44/30 next to
# the real 116/23/22/24) — regenerate from the registry files instead.
```

</details>

<details><summary>C0054 - <code>.github/workflows/ci.yml:326-327</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/.github/workflows/ci.yml#L326-L327)

```text
# Offline: fails when tf_eu_guard/regions.py and tools/region_snapshots/
# disagree, so table edits go through a reviewed snapshot update.
```

</details>

<details><summary>C0055 - <code>.github/workflows/ci.yml:332-334</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/.github/workflows/ci.yml#L332-L334)

```text
# docs/regulatory-coverage.md is generated (requirement-level
# automated/partial/manual classification); this fails if it drifts
# from the registries or the requirement inventory.
```

</details>

<details><summary>C0063 - <code>.github/workflows/ci.yml:422-424</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/.github/workflows/ci.yml#L422-L424)

```text
# Baselines live in tools/smoke_baselines.json — the same single
# source of truth tools/smoke_check.py (and the local Claude Code
# hook) read. Update the counts there, not here.
```

</details>

<details><summary>C0197 - <code>tests/test_checkov_coverage.py:52</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tests/test_checkov_coverage.py#L52)

```text
# Custom and secrets IDs are outside the Checkov catalogue prefixes.
```

</details>

<details><summary>C0198 - <code>tests/test_checkov_coverage.py:59-60</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tests/test_checkov_coverage.py#L59-L60)

```text
# Neither list may keep an ID that Checkov no longer defines, unless it is still in a registry
# (a known_stale entry for an ID the registry still maps stays allowed).
```

</details>

<details><summary>C0326 - <code>tests/test_hook_smoke_dispatch.py:41</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tests/test_hook_smoke_dispatch.py#L41)

```text
# module is gone
```

</details>

<details><summary>C0344 - <code>tests/test_precommit_hook.py:89</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tests/test_precommit_hook.py#L89)

```text
# Windows venvs use Scripts/python.exe; POSIX venvs use bin/python.
```

</details>

<details><summary>C0345 - <code>tests/test_precommit_hook.py:92</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tests/test_precommit_hook.py#L92)

```text
# Check-only: the hook must not rewrite files during a commit.
```

</details>

<details><summary>C0457 - <code>tests/test_smoke_check.py:147</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tests/test_smoke_check.py#L147)

```text
# specific, with counts — never just "failed"
```

</details>

<details><summary>C0782 - <code>tools/check_doc_counts.py:52-53</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tools/check_doc_counts.py#L52-L53)

```text
# GDPR Art. 32(1) specifically: cloud entries citing an "Art. 32" article.
# The Art. 44-only custom checks have their own scope-table row.
```

</details>

<details><summary>C0785 - <code>tools/check_doc_counts.py:87-90</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tools/check_doc_counts.py#L87-L90)

```text
#: (file, regex, expected, what-it-is). ``expected`` names one count key per
#: capture group; a tuple means several keys in one documented sentence.
#: Keep in sync with the wording in the docs; if you reword a line, update its
#: pattern here in the same commit.
```

</details>

<details><summary>C0787 - <code>tools/check_doc_counts.py:114-115</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tools/check_doc_counts.py#L114-L115)

```text
# Scope table (row-anchored so column reordering can't silently detach a
# number from its row).
```

</details>

<details><summary>C0794 - <code>tools/checkov_triage.yaml:1-3</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tools/checkov_triage.yaml#L1-L3)

```text
# Triage decisions for Checkov checks the registries do not map.
# Only reviewed decisions belong here; every other unmapped check is "untriaged".
# An ID may not be both here and in a registry (generate_checkov_coverage.py --check).
```

</details>

<details><summary>C0799 - <code>tools/generate_checkov_coverage.py:42</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tools/generate_checkov_coverage.py#L42)

```text
# Prefix -> provider heading. Order is the order of the per-provider sections.
```

</details>

<details><summary>C0806 - <code>tools/generate_checkov_coverage.py:147</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tools/generate_checkov_coverage.py#L147)

```text
# A known_stale ID may still be mapped; it only has to be accounted for somewhere.
```

</details>

<details><summary>C0810 - <code>tools/hook_smoke_dispatch.py:45-46</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tools/hook_smoke_dispatch.py#L45-L46)

```text
# Make the package importable (conftest.py does the same sys.path insert) so
# the IaC-type list has a single source of truth.
```

</details>

<details><summary>C0821 - <code>tools/hook_smoke_dispatch.py:121</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tools/hook_smoke_dispatch.py#L121)

```text
# Malformed hook input is never a finding — don't block the user.
```

</details>

<details><summary>C0822 - <code>tools/hook_smoke_dispatch.py:123-124</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tools/hook_smoke_dispatch.py#L123-L124)

```text
# PostToolUse payload: {"tool_name": ..., "tool_input": {"file_path": ...},
# "tool_response": ...}. Older MultiEdit used "edits"; accept both.
```

</details>

<details><summary>C0827 - <code>tools/hook_smoke_dispatch.py:145-146</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tools/hook_smoke_dispatch.py#L145-L146)

```text
# One smoke_check.py invocation per IaC type (keeps the "scoped to one
# --iac-type" contract: each check only scans that type's examples).
```

</details>

<details><summary>C0832 - <code>tools/smoke_check.py:30-32</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tools/smoke_check.py#L30-L32)

```text
# Importable like the tests are (conftest.py does the same sys.path insert):
# the script may run from anywhere, so make the repo root importable before
# pulling the single source of truth for the supported IaC types.
```

</details>

<details><summary>C0835 - <code>tools/smoke_check.py:40-41</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tools/smoke_check.py#L40-L41)

```text
# CLI flag to pass for each IaC type. "terraform" is the CLI default, but
# pass it explicitly so the invocation is self-documenting in any output.
```

</details>

<details><summary>C0836 - <code>tools/smoke_check.py:71-72</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tools/smoke_check.py#L71-L72)

```text
# --output json prints findings on stdout; exit code 0 without
# --fail-on-* flags even when findings exist.
```

</details>

<details><summary>C0837 - <code>tools/smoke_check.py:103-108</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tools/smoke_check.py#L103-L108)

```text
# Guard against the exact shipped bug: a code path that silently
# returns nothing. min is a floor so legitimate registry/check growth
# doesn't fail the guard; a vulnerable example must always yield at
# least ONE finding, even if the baseline's min was set to 0 (per the
# baselines file's own "and > 0" contract). expected is reported for
# context.
```

</details>

<details><summary>C0839 - <code>tools/smoke_check.py:161-162</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tools/smoke_check.py#L161-L162)

```text
# Multi-line, specific, with counts — never just "smoke check failed".
# Claude Code shows this to the user because we exit 2.
```

</details>
