# ADR-0012: Test-suite design constraints

- Status: Accepted
- Date: 2026-12-09
- Recorded from: in-code comments removed in 0.11.0 (see [the comment inventory](https://github.com/44aayush/tf-eu-guard/blob/4f9c76f/docs/comment-cleanup-inventory.md))

## Context

The test suite pins behaviour that is easy to break silently: the Docker Action end to end, registry mappings that fixtures depend on, golden report files, and guards that would otherwise pass vacuously. Several tests also work around host conditions (proxies, a real `gh` on PATH, Windows Git Bash, git index timestamps, PyYAML key parsing). The decisions below record why those tests are built the way they are, so a cleanup does not remove the property they protect.

## Decision

### Action end-to-end workflow

- **`.github/workflows/action-e2e.yml::docker-action-e2e`**: The workflow tests the Action itself (the Docker container and the composite steps). CLI coverage lives in the `example-scan` job of `ci.yml` and in the pytest suite. Assertions are on specific check IDs, not finding counts, because a count-only assertion would not catch a regression that dropped one check while another was added. (C0009)
- **`.github/workflows/action-e2e.yml::docker-action-e2e::Scan vulnerable Terraform fixture (sarif, gating disabled)`**: The scan runs with an empty `fail-on-severity`. If empty-value handling regressed, this step itself would fail with exit 2 (argparse rejecting the empty value). (C0016)
- **`.github/workflows/action-e2e.yml::docker-action-e2e::Scan vulnerable Terraform fixture (sarif, gating disabled)`**: `upload-reports` is set on the SARIF scan on purpose. It must be harmless for SARIF and must not try to upload the absent `reports/` directory. (C0017)
- **`.github/workflows/action-e2e.yml::docker-action-e2e::Assert specific check IDs in the Terraform SARIF`**: The regulatory metadata is the tool's purpose, so it must ride along in the SARIF properties. The step asserts that at least one result carries non-empty `properties.articles`. (C0019)
- **`.github/workflows/action-e2e.yml::docker-action-e2e::Scan with a custom SARIF output file`**: With a custom SARIF destination, that file, not the default path, must be the one consumed by the Code Scanning upload step. (C0020)
- **`.github/workflows/action-e2e.yml::docker-action-e2e::Scan with a custom single HTML report`**: A single HTML report with `output-file` must be written to that exact file, not under `output-dir`. This invocation leaves artifact upload disabled because two action invocations in one workflow run cannot reuse one artifact name (`action.yml` documents this for the `artifact-name` input). The comment attributes the limit to upload-artifact v4; it still holds for the pinned v7.0.2, whose [action.yml](https://github.com/actions/upload-artifact/blob/cf430e030ddbb5b0abf93d22962f4752f3646cd9/action.yml) fails on an existing artifact name unless `overwrite` is set (checked 2026-12-12). (C0025)
- **`.github/workflows/ci.yml::example-scan::Scan Terraform plan example (terraform_plan)`**: CI scans the file the README tells users to scan, `examples/vulnerable-aws-plan/plan.json`. That exercises the real end-to-end plan path (`checkov -f <plan.json> --framework terraform_plan`) and not the pre-shaped unit fixture. (C0065)

### Import path and tooling setup

- **`tests/conftest.py::REPO_ROOT`**: The `sys.path` insert must stay above the first `tf_eu_guard` import, or the no-editable-install fallback cannot work. (C0149) Marked in code with `# ADR-0012`.
- **`tests/test_hook_smoke_dispatch.py::TOOLS_DIR, tests/test_smoke_check.py::TOOLS_DIR`**: `tools/` is not a package, so tests put it on `sys.path` to import its modules. This also lets `--cov=tools` (set in `pyproject.toml` `addopts`) measure them. (C0323, C0452)

### Test environment isolation

- **`tests/emulator/stack.py::require_endpoint`**: The LocalStack health URL is opened with an empty `ProxyHandler`: the endpoint is local and an ambient `http_proxy` must not intercept it. (C0152)
- **`tests/emulator/test_plan_residency.py::pytestmark`**: The `datetime.utcnow` DeprecationWarning is ignored because botocore, a locked Checkov dependency, still calls `datetime.utcnow()` when signing. (C0153)
- **`tests/test_action.py::_run_action`**: When simulating a runner without `gh`, PATH is built from symlinks to only the tools used, because a real `gh` may sit beside the coreutils. (C0156)
- **`tests/test_action.py::_bash_or_skip`**: The tests skip on Windows. The scan script targets Linux runners only (Linux Docker), and Git Bash on Windows mangles the `-c` script, the `:`-joined PATH, drive paths and symlinks. (C0158)
- **`tests/test_precommit_hook.py::_run_precommit`**: The running interpreter's scripts directory is prepended to PATH so the `language: system` hook can resolve `tf-eu-guard`. (C0347)
- **`tests/test_precommit_hook.py::integration_skip`**: Only the subprocess-based integration tests are conditional. The hermetic wiring test always runs. (C0340)
- **`tests/test_provenance.py::_filter_repo`**: The index mtime is set to a nonzero value because git treats mtime 0 as "not racy". (C0358)
- **`tests/test_region_unset_finding.py::test_no_region_finding_waivable_and_baselined`**: The report carries the real wall-clock timestamp, so the test rewrites it to the pinned day (2026-06-01). The baseline must not post-date that day. (C0366)
- **`tests/test_ci_workflows.py::test_ci_workflow_keeps_workflow_call`**: The trigger is read with key `True` because PyYAML parses the bare key `on` as boolean `True`. (C0214)
- **`tests/test_markdown_style.py::test_markdown_has_no_html_styled_code`**: Files that are tracked but deleted in the working tree are skipped. (C0337)
- **`tests/test_sarif_report.py::test_outside_repo_fingerprints_differ_per_file`**: The no-roots case uses absolute paths (such as `/../a/x.tf`). With no scan or repository roots, in-repo-looking relative paths are normalized. (C0442)

### Tests that must not pass vacuously

- **`tests/test_ci_workflows.py::test_git_index_mode_detects_non_executable`**: Red proof: a 100644 index entry must fail the executable-bit assertion, so that check is not vacuous. (C0216)
- **`tests/test_ci_workflows.py::test_workflow_parser_finds_eu_ids`**: Guard the guard: a broken regex in `_workflow_expected_eu_ids` must not make the live-ID check vacuous. (C0230)
- **`tests/test_doc_counts.py::test_check_detects_a_stale_count`**: The test rewrites the README AWS mapping count to 38, the historical stale count `tools/check_doc_counts.py` exists to catch. (C0322)
- **`tests/test_checkov_json_guards.py::FORGED`**: The constant reproduces the forged file shape from review evidence E13 (no checks at all, zero resources), so the strict-input tests pin that regression. (C0204)
- **`tests/test_checkov_json_guards.py::test_checkov_json_gate_complete_input_passes`**: The test accepts exit code 0 or 1: a finding may trip the gate. What it pins is that complete input is accepted. (C0205)
- **`tests/test_cli_scan.py::test_cli_iac_type_choices_match_constants`**: The test asserts the usage-line metavar `{a,b,c}`, which is stable across Python versions, unlike the error text whose quoting changed in 3.14. It builds the expected value from `SUPPORTED_IAC_TYPES`, which keeps the constants module the single source of truth. (C0258)
- **`tests/test_registry.py::test_registry_has_expected_volume`**: The test asserts a wide range (20 to 300 entries). The floor guards against accidental mass deletion without being brittle to registry growth. The comment's "Phase 2 target was 15-20" is historical. (C0381)
- **`tests/test_registry.py::test_end2end_findings_are_all_mapped`**: The docs repeat the claim that a scan of `examples/end2end/` produces zero unmapped findings. The test makes it executable from the committed real-Checkov capture `tests/fixtures/checkov-end2end-tf.json`, so a registry edit that drops an end2end check fails CI instead of silently degrading the scan to unmapped. (C0386)
- **`tests/test_registry.py::EXPANSION_IDS`**: The CloudTrail, CodeBuild, ECS, ElastiCache and Aurora IDs were first confirmed from a historical Checkov 3.3.13 capture of the `examples/end2end/*.tf` fixtures, then authored. Runtime verification now uses live Checkov scans (pinned `checkov==3.4.5` in `pyproject.toml`). The tests guard the mapping, not the capture: if an entry is removed, the finding goes back to being unmapped. (C0388)

### Fixtures coupled to registry mappings and policy

- **`tests/test_cli_scan.py::test_scan_iac_type_and_framework_both_apply`**: The test uses `EUGUARD_NIS2_002`, a registry-mapped Kubernetes check that cites both NIS2 and GDPR, so `--framework` filtering is observable. (C0244)
- **`tests/test_cli_scan.py::test_scan_iac_type_selects_matching_element`**: The test uses `CKV_AWS_18` because it is registry-mapped. (C0247)
- **`tests/test_cli_scan.py::test_scan_terraform_plan_takes_path_not_checkov_json`**: The test uses `CKV_AWS_293` because it is registry-mapped. (C0249)
- **`tests/test_markdown_csv.py::test_counts_file_follows_framework`**: `CKV_AWS_273` is NIS2-only, `CKV_AWS_53` is GDPR-only and `CKV_AWS_16` is both; all are HIGH. (C0334)
- **`tests/test_region_unset_finding.py::_gcp_resources_output`**: The failed check is `CKV_GCP_62`, a mapped check, so plan mode still has findings. (C0370)
- **`tests/test_region_unset_finding.py::test_no_region_finding_waivable_and_baselined`**: The exit code stays 1 because `CKV_AWS_18` still fails; the waived `EUGUARD_POLICY_005` no longer does. (C0365)
- **`tests/test_suppressed.py::test_framework_filter_applies_to_suppressed, tests/test_t01_t07_gaps.py::test_framework_filter_applies_to_suppressed_in_every_format`**: The tests rely on `CKV_AWS_18` mapping to NIS2 only and `CKV_AWS_145` mapping to NIS2 and GDPR in `registry-aws.yaml`. Changing either mapping changes what the framework filter is expected to show. (C0471, C0482)
- **`tests/test_registry_semantics.py (Azure/GCP `TARGET_IDS` comparison)`**: `EUGUARD_*` IDs are excluded from the registry set: custom tf-eu-guard checks are not Checkov checks, and `tests/test_residency_azure.py` covers them. (C0398)
- **`tests/test_checkov_json_guards.py::_doc, tests/test_waivers.py::_source_root`**: The fake Checkov output includes a passed `EUGUARD_POLICY_001` provider-region result so the no-region finding `EUGUARD_POLICY_005` stays silent. Otherwise the pipeline injects it and disturbs the assertions. (C0200, C0508)
- **`tests/test_custom_checks.py::_eusc_policy`**: The `EUGUARD_POLICY_001` tests pin the strict `eusc` policy (the 0.7.x behaviour). The default `eu-eea` policy and custom allowlists are covered in `tests/test_residency.py`. (C0275)
- **`tests/test_report_context.py::_VOLATILE`**: The registry SHA-256 changes with every registry edit, so it is masked, but only after its keys (`registry_sha256` in JSON, the "Registry SHA-256" HTML cell). SARIF `partialFingerprints` are also 64-hex but deterministic, and must stay in the golden files. (C0405)
- **`tests/test_report_context.py::BASELINE_INPUT, BASELINE_FILE`**: The second golden input holds mapped and unmapped findings, inline-suppressed ones of each kind, and a passed `EUGUARD_POLICY_001` (so no region finding is injected). The baseline file lists one mapped and one unmapped finding of it. (C0406)

## Consequences

- Action end-to-end assertions stay on specific check IDs (and non-empty `properties.articles` in SARIF), not on counts. Do not replace them with count checks.
- `tests/conftest.py` keeps the `sys.path` insert above the first `tf_eu_guard` import; the pointer in code marks it.
- Fixtures that name registry-mapped check IDs (`CKV_AWS_18`, `CKV_AWS_145`, `CKV_AWS_273`, `CKV_AWS_53`, `CKV_AWS_16`, `CKV_AWS_293`, `CKV_GCP_62`, `EUGUARD_NIS2_002`) depend on those mappings. Changing a registry entry means rechecking these tests.
- `tests/test_registry.py::test_end2end_findings_are_all_mapped` and the `EXPANSION_IDS` tests fail when a registry edit drops a documented mapping; restore the mapping or update the docs claim.
- Keep the red-proof and guard-the-guard tests (`test_git_index_mode_detects_non_executable`, `test_workflow_parser_finds_eu_ids`, `test_check_detects_a_stale_count`, `FORGED` tests); they exist to keep the guards non-vacuous.
- Golden-file masking in `tests/test_report_context.py` must stay key-anchored so deterministic SARIF fingerprints remain in the goldens.
- Keep the host-isolation measures (empty `ProxyHandler`, symlinked PATH, Windows skip, mtime workaround) when refactoring those helpers.
- If the upload-artifact limit on reusing an artifact name is lifted, revisit the "custom single HTML report" step before enabling upload there.

## Source comments

<details><summary>C0009 - <code>.github/workflows/action-e2e.yml:3-9</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/.github/workflows/action-e2e.yml#L3-L9)

```text
# End-to-end test of the GitHub Action itself — the Docker container and
# the composite steps, not just the CLI (the CLI has its own coverage in
# ci.yml's example-scan job and the pytest suite).
#
# Assertions are on SPECIFIC check IDs, not finding counts: a count-only
# assertion wouldn't catch a regression that dropped one check while a
# different one was added.
```

</details>

<details><summary>C0016 - <code>.github/workflows/action-e2e.yml:47-49</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/.github/workflows/action-e2e.yml#L47-L49)

```text
# 1. Terraform source → SARIF, severity gating disabled. If the empty
#    fail-on-severity handling regressed, this step itself would fail
#    with exit 2 (argparse rejecting the empty value).
```

</details>

<details><summary>C0017 - <code>.github/workflows/action-e2e.yml:56-57</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/.github/workflows/action-e2e.yml#L56-L57)

```text
# upload-reports is intentionally harmless for SARIF: it must not
# try to upload the absent reports/ directory.
```

</details>

<details><summary>C0019 - <code>.github/workflows/action-e2e.yml:75-76</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/.github/workflows/action-e2e.yml#L75-L76)

```text
# The regulatory metadata is the tool's whole point — it must
# ride along in the SARIF properties.
```

</details>

<details><summary>C0020 - <code>.github/workflows/action-e2e.yml:81-82</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/.github/workflows/action-e2e.yml#L81-L82)

```text
# 1b. A custom SARIF destination must be the file consumed by the
#     Code Scanning upload step, rather than the default path.
```

</details>

<details><summary>C0025 - <code>.github/workflows/action-e2e.yml:170-173</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/.github/workflows/action-e2e.yml#L170-L173)

```text
# 4b. A single HTML report with output-file must be written to that
#     exact file, rather than under output-dir. This invocation leaves
#     artifact upload disabled because upload-artifact v4 does not allow
#     two action invocations in one workflow run to reuse one artifact name.
```

</details>

<details><summary>C0065 - <code>.github/workflows/ci.yml:456-458</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/.github/workflows/ci.yml#L456-L458)

```text
# Scan the file the README actually tells users to scan — the real
# end-to-end plan path (checkov -f <plan.json> --framework terraform_plan),
# not the pre-shaped unit fixture.
```

</details>

<details><summary>C0149 - <code>tests/conftest.py:14-15</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tests/conftest.py#L14-L15)

```text
# This insert must stay above the first ``tf_eu_guard`` import, or the
# no-editable-install fallback described above cannot work.
```

</details>

<details><summary>C0152 - <code>tests/emulator/stack.py:33</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tests/emulator/stack.py#L33)

```text
# No proxy: the endpoint is local and an ambient http_proxy must not intercept it.
```

</details>

<details><summary>C0153 - <code>tests/emulator/test_plan_residency.py:14</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tests/emulator/test_plan_residency.py#L14)

```text
# botocore (a locked Checkov dependency) still calls datetime.utcnow() when signing.
```

</details>

<details><summary>C0156 - <code>tests/test_action.py:364</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tests/test_action.py#L364)

```text
# A real gh may sit beside the coreutils, so PATH becomes symlinks to just the tools used.
```

</details>

<details><summary>C0158 - <code>tests/test_action.py:424-425</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tests/test_action.py#L424-L425)

```text
# The scan script targets Linux runners only (Linux Docker); Git Bash on
# Windows mangles the -c script, ':'-joined PATH, drive paths and symlinks.
```

</details>

<details><summary>C0200 - <code>tests/test_checkov_json_guards.py:40</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tests/test_checkov_json_guards.py#L40)

```text
# A provider region result, so the no-region finding (EUGUARD_POLICY_005) stays silent.
```

</details>

<details><summary>C0204 - <code>tests/test_checkov_json_guards.py:287</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tests/test_checkov_json_guards.py#L287)

```text
#: The shape of the forged file from REVIEW.md E13: no checks at all, zero resources.
```

</details>

<details><summary>C0205 - <code>tests/test_checkov_json_guards.py:430</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tests/test_checkov_json_guards.py#L430)

```text
# a finding may trip the gate; the input itself is accepted
```

</details>

<details><summary>C0214 - <code>tests/test_ci_workflows.py:332</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tests/test_ci_workflows.py#L332)

```text
# PyYAML reads the bare key `on` as True
```

</details>

<details><summary>C0216 - <code>tests/test_ci_workflows.py:375</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tests/test_ci_workflows.py#L375)

```text
# Red proof: a 100644 index entry must fail the executable-bit assertion.
```

</details>

<details><summary>C0230 - <code>tests/test_ci_workflows.py:664</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tests/test_ci_workflows.py#L664)

```text
# Guard the guard: a broken regex must not make the check below vacuous.
```

</details>

<details><summary>C0244 - <code>tests/test_cli_scan.py:366</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tests/test_cli_scan.py#L366)

```text
# a registry-mapped K8s check that cites both frameworks
```

</details>

<details><summary>C0247 - <code>tests/test_cli_scan.py:408</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tests/test_cli_scan.py#L408)

```text
# registry-mapped
```

</details>

<details><summary>C0249 - <code>tests/test_cli_scan.py:461</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tests/test_cli_scan.py#L461)

```text
# registry-mapped
```

</details>

<details><summary>C0258 - <code>tests/test_cli_scan.py:565-568</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tests/test_cli_scan.py#L565-L568)

```text
# The usage line renders the choices metavar as {a,b,c} — stable across
# Python versions, unlike the error text whose quoting format changed
# in 3.14. Asserting it against SUPPORTED_IAC_TYPES keeps the constants
# module the single source of truth.
```

</details>

<details><summary>C0275 - <code>tests/test_custom_checks.py:40-42</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tests/test_custom_checks.py#L40-L42)

```text
# --- EUGUARD_POLICY_001: residency policy enforcement (provider check) --
# The tests below pin the strict ``eusc`` policy (the 0.7.x behaviour); the
# default eu-eea policy and custom allowlists are covered in test_residency.py.
```

</details>

<details><summary>C0322 - <code>tests/test_doc_counts.py:44</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tests/test_doc_counts.py#L44)

```text
# 38 is the historical stale count this tool exists to catch
```

</details>

<details><summary>C0323 - <code>tests/test_hook_smoke_dispatch.py:19-20</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tests/test_hook_smoke_dispatch.py#L19-L20)

```text
# tools/ is not a package; put it on sys.path to import its modules (and let
# ``--cov=tools`` measure them).
```

</details>

<details><summary>C0334 - <code>tests/test_markdown_csv.py:122</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tests/test_markdown_csv.py#L122)

```text
# CKV_AWS_273 is NIS2-only, CKV_AWS_53 GDPR-only, CKV_AWS_16 both (all HIGH).
```

</details>

<details><summary>C0337 - <code>tests/test_markdown_style.py:23</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tests/test_markdown_style.py#L23)

```text
# tracked but deleted in the working tree
```

</details>

<details><summary>C0340 - <code>tests/test_precommit_hook.py:49-50</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tests/test_precommit_hook.py#L49-L50)

```text
# Only the subprocess-based integration tests are conditional; the hermetic
# wiring test below always runs.
```

</details>

<details><summary>C0347 - <code>tests/test_precommit_hook.py:162-163</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tests/test_precommit_hook.py#L162-L163)

```text
# Make the running interpreter's scripts (incl. tf-eu-guard) resolvable by
# the language: system hook.
```

</details>

<details><summary>C0358 - <code>tests/test_provenance.py:298</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tests/test_provenance.py#L298)

```text
# nonzero: git treats mtime 0 as "not racy"
```

</details>

<details><summary>C0365 - <code>tests/test_region_unset_finding.py:253</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tests/test_region_unset_finding.py#L253)

```text
# CKV_AWS_18 still fails; the region finding no longer does
```

</details>

<details><summary>C0366 - <code>tests/test_region_unset_finding.py:257</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tests/test_region_unset_finding.py#L257)

```text
# The report carries the real wall-clock timestamp; the baseline must not post-date the pinned day.
```

</details>

<details><summary>C0370 - <code>tests/test_region_unset_finding.py:361</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tests/test_region_unset_finding.py#L361)

```text
# a mapped check, so plan mode still has findings
```

</details>

<details><summary>C0381 - <code>tests/test_registry.py:52-53</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tests/test_registry.py#L52-L53)

```text
# Phase 2 target was 15-20; the shipped registry exceeds it. A floor guards
# against accidental mass-deletion without being brittle to future growth.
```

</details>

<details><summary>C0386 - <code>tests/test_registry.py:492-496</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tests/test_registry.py#L492-L496)

```text
# --- end2end stack: every check that fires is mapped (zero unmapped) ------------
# The claim "a scan of examples/end2end/ produces zero unmapped findings" is
# repeated across the docs. This test makes it executable from a committed
# real-Checkov capture, so a registry edit that drops an end2end check fails
# CI instead of silently degrading that scan to unmapped.
```

</details>

<details><summary>C0388 - <code>tests/test_registry.py:525-530</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tests/test_registry.py#L525-L530)

```text
# --- Registry expansion: CloudTrail / CodeBuild / ECS / ElastiCache / Aurora ---
# These IDs were originally confirmed from the historical Checkov 3.3.13
# capture of the corresponding examples/end2end/*.tf fixtures, then authored.
# Current runtime verification uses live Checkov 3.4.5 scans. The tests guard
# the mapping (not the capture): if an entry is removed, the finding goes back
# to being unmapped.
```

</details>

<details><summary>C0398 - <code>tests/test_registry_semantics.py:68</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tests/test_registry_semantics.py#L68)

```text
# Custom tf-eu-guard checks are not Checkov checks; test_residency_azure.py covers them.
```

</details>

<details><summary>C0405 - <code>tests/test_report_context.py:39-40</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tests/test_report_context.py#L39-L40)

```text
# Registry SHA-256 (changes with every registry edit). Anchored on its keys: SARIF
# partialFingerprints are 64-hex too, are deterministic, and must stay in the goldens.
```

</details>

<details><summary>C0406 - <code>tests/test_report_context.py:101-103</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tests/test_report_context.py#L101-L103)

```text
# Second golden input: mapped and unmapped findings, inline-suppressed ones of each kind and a
# passed EUGUARD_POLICY_001 (so no region finding is injected). The baseline lists one mapped
# and one unmapped finding of it.
```

</details>

<details><summary>C0442 - <code>tests/test_sarif_report.py:538</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tests/test_sarif_report.py#L538)

```text
# No roots: in-repo-looking relative paths are normalized, so use absolute ones.
```

</details>

<details><summary>C0452 - <code>tests/test_smoke_check.py:19-20</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tests/test_smoke_check.py#L19-L20)

```text
# tools/ is not a package; put it on sys.path to import its modules (and let
# ``--cov=tools`` measure them).
```

</details>

<details><summary>C0471 - <code>tests/test_suppressed.py:398</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tests/test_suppressed.py#L398)

```text
# CKV_AWS_18 maps to NIS2 only; CKV_AWS_145 maps to NIS2 and GDPR.
```

</details>

<details><summary>C0482 - <code>tests/test_t01_t07_gaps.py:111</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tests/test_t01_t07_gaps.py#L111)

```text
# CKV_AWS_18: NIS2 only. CKV_AWS_145: NIS2 and GDPR.
```

</details>

<details><summary>C0508 - <code>tests/test_waivers.py:366</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tests/test_waivers.py#L366)

```text
# A provider region result, so the no-region finding (EUGUARD_POLICY_005) stays silent.
```

</details>
