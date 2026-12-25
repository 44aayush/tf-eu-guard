# ADR-0006: CLI behaviour contracts

- Status: Accepted
- Date: 2026-12-09
- Recorded from: in-code comments removed in 0.11.0 (see [the comment inventory](https://github.com/44aayush/tf-eu-guard/blob/4f9c76f/docs/comment-cleanup-inventory.md))

## Context

The tf-eu-guard CLI runs in CI pipelines and as a pre-commit hook, so exit codes, gating output, report destinations and baseline and waiver handling are contracts that other tooling depends on. Several of these behaviours were recorded only as comments next to the code or its tests. This ADR keeps the reasons for them where a contributor changing the CLI will see them.

## Decision

### Exit codes and error mapping

- **`tf_eu_guard/constants.py::EXIT_OK, EXIT_FINDINGS, EXIT_INVALID_INPUT, EXIT_RUNTIME_FAILURE`**: The documented exit codes let a pipeline tell "the scan found blocking issues" apart from "the tool itself failed to run", which the old binary 0/1 exit conflated. 0: scan ran, no blocking findings. 1: scan ran, blocking findings found (`--fail-on-*` threshold met). 2: invalid invocation or configuration (bad flags, unusable Checkov JSON input, missing scan target, an output destination that cannot be written or encoded). 3: scanner or runtime failure (Checkov crashed or timed out, the shipped registry is malformed or failed to load, unexpected internal error). argparse's own rejection of bad flags also exits 2. (C0600)
- **`tf_eu_guard/cli/errors.py::exit_code_for (RegistryValidationError)`**: The registry ships with the tool, so a malformed registry is a runtime failure (exit 3), not invalid user input. `RegistryValidationError` is a `ValueError` subclass but not an `InvalidInputError`; `exit_code_for` checks it, together with `CheckovRuntimeError`, before the invalid-input types. (C0566) Marked in code with `# ADR-0006`.
- **`tf_eu_guard/cli/errors.py::exit_code_for (UnicodeEncodeError)`**: A `UnicodeEncodeError` outside output writing is an internal bug, not invalid input, so it maps to the runtime failure code. (C0567, C0233)
- **`tf_eu_guard/errors.py::InvalidInputError`**: Input and invocation errors (unsupported `iac_type`, wrong target kind, bad region list, unusable config, waiver, baseline or Checkov JSON input) raise `InvalidInputError`, a `ValueError` subclass, and map to exit 2. `ConfigError`, `BaselineError`, `WaiverError` and `CheckovInputError` derive from it. Any other `ValueError` is an internal bug and maps to exit 3. (C0568)
- **`tf_eu_guard/waivers.py::load_waivers`**: A missing waiver file re-raises `FileNotFoundError` so the existing handler maps it to exit 2. Other `OSError`s and decode errors (`ValueError`, for example `UnicodeDecodeError`) become `WaiverError`. (C0774)

### Scan inputs and defaults

- **`tf_eu_guard/constants.py::SUPPORTED_IAC_TYPES`**: The tuple of scannable IaC types (`terraform`, `terraform_plan`, `kubernetes`) is the single source of truth for the `--iac-type` choices and the runner's dispatch. `tools/smoke_check.py` reads it too. (C0599)
- **`tf_eu_guard/constants.py::FRAMEWORK_FILTERS`**: `--framework` selects which regulatory regime to report on. It is unrelated to `--iac-type`, which selects what to scan. (C0603)
- **`tf_eu_guard/cli/app.py::prepare_scan_args`**: When neither a path nor `--checkov-json` is given, the scan path defaults to the current directory, because the pre-commit hook invokes the CLI with no positional arguments. (C0563)
- **`tf_eu_guard/checkov/json.py::_ALLOW_PARTIAL`**: Checkov parsing errors fail the scan by default. The CLI sets this flag only for `--allow-partial`, in which case they warn instead of fail. (C0516)
- **`tests/test_checkov_json_guards.py::test_checkov_json_gate_zero_resources_exits_3`**: When a gate is set, `--checkov-json` input is treated strictly (review finding TEG-09): a forged or empty file must not pass the gate, and input reporting zero or no trustworthy `resource_count` exits 3. The tests in tests/test_checkov_json_guards.py pin this, for example `test_checkov_json_gate_zero_resources_exits_3`, `test_checkov_json_gate_untrustworthy_resource_count_exits_3` and `test_checkov_json_every_gate_triggers_strict_mode`. (C0203)
- **`tests/test_changed_only.py::test_changed_files_lists_committed_and_staged_not_unstaged`**: `tf_eu_guard/changed.py::changed_files` lists committed and staged files but not unstaged ones, because detecting unstaged changes needs a worktree diff, which can run git filters. (C0191)
- **`tf_eu_guard/cli/paths.py::sarif_scan_root`**: In `terraform_plan` mode the scan target is a file, so its containing directory is the scan root that Checkov paths such as `/plan.json` are relative to. (C0572)

### Gating and suppression

- **`tf_eu_guard/cli/gating.py::apply_scan_gate (fail-on-unmapped)`**: When `--fail-on-unmapped` is set, the unmapped-severity Fail line is not printed, because `--fail-on-unmapped` reports the same findings below and two Fail lines would be printed. (C0570)
- **`tf_eu_guard/cli/gating.py::apply_scan_gate (unmapped notice)`**: Unmapped Checkov findings do not affect the gate unless `--unmapped-severity` or `--fail-on-unmapped` counts them, because severity is registry-authored. When a severity gate is used without `--fail-on-unmapped` and the gate otherwise passes, this policy is surfaced in CI output as a note. (C0571)
- **`tf_eu_guard/models.py::EnrichedFinding.suppressed`**: Findings suppressed inline (`#checkov:skip=ID:reason` or `checkov.io/skip`) are reported but never counted as active findings. (C0682)
- **`tests/test_t01_t07_gaps.py::test_k8s_skip_fail_on_suppressed_and_dev_report`**: Under the default gate, suppressed findings never fail the run: the exit is `EXIT_OK` when only suppressed findings match. `--fail-on-suppressed` opts in to failing on them (see also tests/test_suppressed.py). With `--baseline`, only suppressions the baseline does not already flag `suppressed` count. With `--fail-on-unmapped` or `--unmapped-severity` also set, suppressed unmapped findings count the same way (an array baseline records none). The Action's `fail-on-suppressed` input defaults to `auto`. (C0479)

### Baseline and requirement matrix

- **`tf_eu_guard/baseline.py::Baseline.covers_unmapped and tf_eu_guard/cli/pipeline.py::ScanFindings.baseline_covers_unmapped`**: The flag is False when the `--baseline` is an array-format report, which cannot record unmapped findings. Only object reports can. (C0515, C0581)
- **`tf_eu_guard/cli/pipeline.py::load_scan_findings (baseline matching)`**: Active findings are matched against every baseline key, mapped and unmapped, so a mapping change between scans (registry overlay or upgrade) does not make a known finding look new. (C0586)
- **`tf_eu_guard/cli/pipeline.py::ScanFindings.matrix_inputs`**: The field captures (active plus baselined, suppressed, waived) findings before `--changed-since` filtering, so the requirement matrix does not change with that flag. None means no filtering happened. (C0577)
- **`tf_eu_guard/cli/app.py::run_scan`**: Requirement-matrix rows follow `--framework`: all 15 for `all`, otherwise that framework only. Known (baselined) findings still fail their requirement, and `--changed-since` does not alter the matrix. (C0564)

### Waivers

- **`tests/test_waivers.py::test_waiver_beyond_max_days_is_not_applied`**: The waiver bounds (`--max-waiver-days` / `max_waiver_days`) exist as the fix for review finding TEG-01, where a waiver file committed into the scan root could switch the CI gate off. A waiver expiring beyond the limit (for example 9999-12-31) is not applied and warns. The bounds tests in tests/test_waivers.py, starting with `test_waiver_beyond_max_days_is_not_applied`, pin the regression. (C0509)
- **`tf_eu_guard/waivers.py::WaiverResult.too_long`**: The list holds waivers that matched a finding but expire beyond `today + max_days`; they are not applied. (C0773)
- **`tf_eu_guard/waivers.py::apply_waivers`**: If `today + max_days` overflows, the limit lies beyond every representable date and no waiver is too long. A waiver is reported as too long only when it decided the outcome, meaning nothing else in range applied. (C0776, C0777)

### Reports and output

- **`tf_eu_guard/constants.py::OUTPUT_FORMATS`**: `--output all` writes the dev, security and auditor HTML files together (see `--output-dir`). `--output sarif` emits a SARIF 2.1.0 document to stdout for GitHub Code Scanning. (C0602)
- **`tests/test_cli_scan.py::test_array_warning_not_printed_for_other_outputs`**: `--output all` writes HTML reports only, never a JSON report, so even with `--json-format array` it must not print the array deprecation warning. (C0259)
- **`tests/test_suppressed.py::test_html_reports_list_suppressed and tests/test_t01_t07_gaps.py::test_framework_filter_applies_to_suppressed_in_every_format`**: The dev HTML report has no `--output` choice of its own (`--output dev` prints the terminal report) and is written only by `--output all`. Tests that need it run `--output all` with `--output-dir` and glob `dev_report_*.html`. (C0468, C0481)
- **`tf_eu_guard/cli/reports.py::render_html_reports (destination)`**: `--output-file` overrides the destination only for a single format. With `--output all` every report goes to the output directory under its default name. (C0594)
- **`tf_eu_guard/cli/reports.py::render_html_reports (parent directories)`**: Parent directories of a custom `--output-file` are created for HTML outputs too, so `--output-file` behaves the same across report formats. (C0595)

### Pre-commit hook

- **`.pre-commit-hooks.yaml::tf-eu-guard::pass_filenames`**: The hook definition must set `pass_filenames: false`. Otherwise pre-commit appends every matched `.tf` file as a positional argument and the CLI errors out. This is the linchpin of the hook, and `tests/test_precommit_hook.py::test_hook_definition_wiring` asserts it. (C0341) Marked in code with `# ADR-0006`.
- **`tests/test_precommit_hook.py::test_hook_definition_wiring (entry and args)`**: The hook entry (`tf-eu-guard scan`) plus args must be exactly what the CLI can parse with no path. The HIGH-or-worse mapped-finding threshold stays explicit via `--fail-on-severity HIGH` in the args. (C0342, C0343)

## Consequences

- Do not change the meaning of exit codes 0 to 3 without revisiting this ADR; pipelines depend on telling findings (1) from tool failure (3) and bad input (2).
- Keep `RegistryValidationError` and `CheckovRuntimeError` mapped to exit 3 ahead of the invalid-input types, and raise `InvalidInputError`, not a bare `ValueError`, for user-input errors: a bare `ValueError` exits 3. Tests: `test_exit_code_for_explicit_types`, `test_bare_value_error_is_runtime_failure`, `test_registry_validation_error_stays_runtime_failure` and `test_no_bare_value_error_raised_outside_allowlist` in tests/test_cli_errors.py.
- The pre-commit hook must keep `pass_filenames: false` and an entry and args that parse with no path; `test_hook_definition_wiring` in tests/test_precommit_hook.py enforces this.
- Unmapped findings affect the gate only through `--unmapped-severity` or `--fail-on-unmapped`; do not make them count silently.
- The requirement matrix must not depend on `--changed-since`; baseline matching must use every baseline key.
- Waiver bounds must stay enforced (waivers past `--max-waiver-days` are not applied); `tests/test_waivers.py` pins this.
- `--output all` writes HTML reports only, and `--output-file` applies to single formats only.

## Source comments

<details><summary>C0191 - <code>tests/test_changed_only.py:65</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tests/test_changed_only.py#L65)

```text
# unstaged: needs a worktree diff, which can run filters
```

</details>

<details><summary>C0203 - <code>tests/test_checkov_json_guards.py:285</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tests/test_checkov_json_guards.py#L285)

```text
# --- Strict input when a gate is set (T-10, TEG-09) ---------------------------------
```

</details>

<details><summary>C0233 - <code>tests/test_cli_errors.py:246</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tests/test_cli_errors.py#L246)

```text
# An encode error outside output writing is an internal bug, not input.
```

</details>

<details><summary>C0259 - <code>tests/test_cli_scan.py:752</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tests/test_cli_scan.py#L752)

```text
# --output all writes HTML reports only, never a JSON report, so it must not warn.
```

</details>

<details><summary>C0341 - <code>tests/test_precommit_hook.py:72-73</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tests/test_precommit_hook.py#L72-L73)

```text
# The linchpin: without this, pre-commit appends every matched .tf file as
# a positional argument and the CLI errors out.
```

</details>

<details><summary>C0342 - <code>tests/test_precommit_hook.py:76</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tests/test_precommit_hook.py#L76)

```text
# The entry + args must be exactly what the CLI can parse with no path.
```

</details>

<details><summary>C0343 - <code>tests/test_precommit_hook.py:78</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tests/test_precommit_hook.py#L78)

```text
# Keep the hook's HIGH-or-worse mapped-finding threshold explicit.
```

</details>

<details><summary>C0468 - <code>tests/test_suppressed.py:200</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tests/test_suppressed.py#L200)

```text
# The dev HTML report is produced by --output all.
```

</details>

<details><summary>C0479 - <code>tests/test_t01_t07_gaps.py:54</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tests/test_t01_t07_gaps.py#L54)

```text
# default gate: suppressed findings never fail the run
```

</details>

<details><summary>C0481 - <code>tests/test_t01_t07_gaps.py:101</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tests/test_t01_t07_gaps.py#L101)

```text
# dev-html is only produced by --output all
```

</details>

<details><summary>C0509 - <code>tests/test_waivers.py:411</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tests/test_waivers.py#L411)

```text
# --- bounds (TEG-01) -----------------------------------------------------------
```

</details>

<details><summary>C0515 - <code>tf_eu_guard/baseline.py:34</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tf_eu_guard/baseline.py#L34)

```text
# Whether the document could record unmapped findings (object reports; not the array).
```

</details>

<details><summary>C0516 - <code>tf_eu_guard/checkov/json.py:15</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tf_eu_guard/checkov/json.py#L15)

```text
#: Set by the CLI for ``--allow-partial``: parsing errors then warn instead of fail.
```

</details>

<details><summary>C0563 - <code>tf_eu_guard/cli/app.py:53-54</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tf_eu_guard/cli/app.py#L53-L54)

```text
# Default to the current working directory when no path is given (the
# pre-commit hook invokes the CLI with no positional arguments).
```

</details>

<details><summary>C0564 - <code>tf_eu_guard/cli/app.py:73-74</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tf_eu_guard/cli/app.py#L73-L74)

```text
# Rows follow --framework: all 15 for 'all', otherwise that framework only.
# Known findings still fail the check; --changed-since does not alter the matrix.
```

</details>

<details><summary>C0566 - <code>tf_eu_guard/cli/errors.py:36-37</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tf_eu_guard/cli/errors.py#L36-L37)

```text
# The registry ships with the tool, so a malformed registry is a runtime
# failure rather than invalid user input (it is a ValueError subclass).
```

</details>

<details><summary>C0567 - <code>tf_eu_guard/cli/errors.py:40</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tf_eu_guard/cli/errors.py#L40)

```text
# An encode failure outside output writing is an internal bug, not input.
```

</details>

<details><summary>C0568 - <code>tf_eu_guard/cli/errors.py:45-46</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tf_eu_guard/cli/errors.py#L45-L46)

```text
# Remaining ValueErrors are raised by explicit argument validation
# (unsupported iac_type, wrong target kind, bad region list).
```
Note: superseded in 0.11.0. Only the types in `_INVALID_INPUT_ERRORS` (`tf_eu_guard/cli/errors.py`, `InvalidInputError` among them) map to exit 2; a bare `ValueError` exits 3 (see the decision above).

</details>

<details><summary>C0570 - <code>tf_eu_guard/cli/gating.py:78</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tf_eu_guard/cli/gating.py#L78)

```text
# --fail-on-unmapped reports the same findings below; do not print two Fail lines.
```

</details>

<details><summary>C0571 - <code>tf_eu_guard/cli/gating.py:103-105</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tf_eu_guard/cli/gating.py#L103-L105)

```text
# Unmapped Checkov findings do not affect the gate unless --unmapped-severity
# counts them, because severity is registry-authored. Surface that policy in
# CI output when a gate is used.
```

</details>

<details><summary>C0572 - <code>tf_eu_guard/cli/paths.py:38-39</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tf_eu_guard/cli/paths.py#L38-L39)

```text
# Plan mode scans a file, so its containing directory is the meaningful
# scan root for a finding such as ``/plan.json``.
```

</details>

<details><summary>C0577 - <code>tf_eu_guard/cli/pipeline.py:55-56</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tf_eu_guard/cli/pipeline.py#L55-L56)

```text
# (active + baselined, suppressed, waived) before --changed-since filtering; the
# requirement matrix must not change with that flag. None means no filtering.
```

</details>

<details><summary>C0581 - <code>tf_eu_guard/cli/pipeline.py:66</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tf_eu_guard/cli/pipeline.py#L66)

```text
# False when the --baseline is an array report, which cannot record unmapped findings.
```

</details>

<details><summary>C0586 - <code>tf_eu_guard/cli/pipeline.py:273-274</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tf_eu_guard/cli/pipeline.py#L273-L274)

```text
# A mapping change between scans (registry overlay or upgrade) must not make a
# known finding look new, so both sides match against every baseline key.
```

</details>

<details><summary>C0594 - <code>tf_eu_guard/cli/reports.py:303</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tf_eu_guard/cli/reports.py#L303)

```text
# --output-file only overrides the destination for a single format.
```

</details>

<details><summary>C0595 - <code>tf_eu_guard/cli/reports.py:308-309</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tf_eu_guard/cli/reports.py#L308-L309)

```text
# Keep --output-file behavior consistent across report formats: custom
# HTML destinations may point into a directory that does not exist yet.
```

</details>

<details><summary>C0599 - <code>tf_eu_guard/constants.py:12-14</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tf_eu_guard/constants.py#L12-L14)

```text
#: IaC types tf-eu-guard can scan, mapped to Checkov's ``--framework`` values.
#: The single source of truth for the CLI's ``--iac-type`` choices and the
#: runner's dispatch (tools/smoke_check.py reads it too).
```

</details>

<details><summary>C0600 - <code>tf_eu_guard/constants.py:17-28</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tf_eu_guard/constants.py#L17-L28)

```text
#: Documented exit codes (see README "CI/CD Gating"). They let a pipeline
#: tell "the scan found blocking issues" apart from "the tool itself
#: failed to run" — a distinction the old binary 0/1 exit conflated.
#:   0 = scan ran, no blocking findings
#:   1 = scan ran, blocking findings found (--fail-on-* threshold met)
#:   2 = invalid invocation or configuration (bad flags, unusable Checkov
#:       JSON input, missing scan target, an output destination that cannot
#:       be written or encoded)
#:   3 = scanner/runtime failure (Checkov itself crashed or timed out, the
#:       shipped registry is malformed or failed to load, unexpected
#:       internal error)
#: argparse's own rejection of bad flags also exits 2, matching this table.
```

</details>

<details><summary>C0602 - <code>tf_eu_guard/constants.py:37-39</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tf_eu_guard/constants.py#L37-L39)

```text
#: Report formats the CLI's ``--output`` accepts. ``all`` writes the dev,
#: security and auditor HTML files together (see ``--output-dir``); ``sarif``
#: emits a SARIF 2.1.0 document to stdout for GitHub Code Scanning.
```

</details>

<details><summary>C0603 - <code>tf_eu_guard/constants.py:42-43</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tf_eu_guard/constants.py#L42-L43)

```text
#: Compliance-regime filters for the CLI's ``--framework`` — which regulatory
#: regime to *report* on. Unrelated to ``--iac-type`` (what to scan).
```

</details>

<details><summary>C0682 - <code>tf_eu_guard/models.py:76-77</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tf_eu_guard/models.py#L76-L77)

```text
# Inline suppression (``#checkov:skip=ID:reason`` / ``checkov.io/skip``).
# Suppressed findings are reported but never counted as active findings.
```

</details>

<details><summary>C0773 - <code>tf_eu_guard/waivers.py:45</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tf_eu_guard/waivers.py#L45)

```text
# Matched a finding but expire beyond ``today + max_days``; not applied.
```

</details>

<details><summary>C0774 - <code>tf_eu_guard/waivers.py:90</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tf_eu_guard/waivers.py#L90)

```text
# exit 2 via the existing handler
```

</details>

<details><summary>C0776 - <code>tf_eu_guard/waivers.py:139</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tf_eu_guard/waivers.py#L139)

```text
# the limit lies beyond every representable date: nothing is too long
```

</details>

<details><summary>C0777 - <code>tf_eu_guard/waivers.py:151</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tf_eu_guard/waivers.py#L151)

```text
# Only a waiver that decided the outcome (nothing else in range applied) counts.
```

</details>
