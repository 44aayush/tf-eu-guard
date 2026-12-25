# ADR-0001: Checkov integration constraints

- Status: Accepted
- Date: 2026-12-09
- Recorded from: in-code comments removed in 0.11.0 (see [the comment inventory](https://github.com/44aayush/tf-eu-guard/blob/4f9c76f/docs/comment-cleanup-inventory.md))

## Context

tf-eu-guard runs a pinned Checkov (`checkov==3.4.5` in `pyproject.toml`) as a subprocess and trusts its output only after validation. Checkov reads many environment variables, evaluates some of them at import time, emits differently shaped JSON per scan type, and places secret-derived values in its results. Several choices in the wrapper exist only because of how Checkov behaves, and they are easy to undo by accident because the code looks like it could be simpler. This ADR records those choices and the Checkov behaviour behind each.

## Decision

### Subprocess environment and working directory

- **`tf_eu_guard/checkov/process.py::CHECKOV_ENV_ALLOWLIST`**: Only allowlisted variables (plus the explicit `extra` of `checkov_environment`) reach Checkov. Checkov reads many configuration variables (`CKV_*`, `CHECKOV_*`, `BC_*`/`PRISMA_*` platform mode, `LOG_LEVEL`) and `GIT_*` can redirect its clones, so an allowlist stays safe when a new release adds more. The Windows entries are needed for Python and DNS to work. (C0527) Marked in code with `# ADR-0001`.
- **`tf_eu_guard/checkov/process.py::CHECKOV_ENV_ALLOWLIST`**: `CHECKOV_TERRAFORM_ALLOWED_MODULE_PREFIXES` and `VCS_ALLOWED_HOSTS` are allowed through because they only restrict where `--download-external-modules` may fetch from. (C0528)
- **`tf_eu_guard/checkov/process.py::CHECKOV_MODULE_DOWNLOAD_ENV`**: Credentials and proxy identity for Checkov's module loaders are kept only with `--download-external-modules`. `PROXY_HEADER_*` is an identity credential. (C0529)
- **`tf_eu_guard/checkov/process.py::trusted_checkov_workdir`**: Checkov's working directory defaults to the interpreter's `site-packages` (`purelib`); when that is not a directory, the fallback is the package's own directory, which is still package-relative and, unlike the scan target, controlled by tf-eu-guard. (C0531)
- **`tf_eu_guard/constants.py::DEFAULT_CHECKOV_TIMEOUT`**: The Checkov subprocess has a default wall-clock limit of 600 seconds; 0 disables it. (C0601)

### Scan scope parity with Checkov

- **`tf_eu_guard/checkov/process.py::CHECKOV_IGNORED_DIRECTORIES`**: The tuple (`node_modules`, `.terraform`, `.serverless`) mirrors the default of `CKV_IGNORED_DIRECTORIES` in `checkov.common.runners.base_runner` (matched on the entry's base name), plus Checkov's hidden-name rule (any entry whose name starts with `.`). The default is unchanged in the pinned Checkov 3.4.5. It is defined locally rather than imported because Checkov evaluates the environment variable at import time, and a user value must not change what these guards consider "scanned". (C0532) Marked in code with `# ADR-0001`.
- **`tf_eu_guard/checkov/process.py::SOURCE_SUFFIXES`**: Lists the file suffixes Checkov reads per IaC type; symlink checks only matter for these. (C0533)
- **`tf_eu_guard/checkov/process.py::_compile_exclude_patterns`**: `--exclude` patterns are compiled exactly as Checkov compiles `--skip-path`, so they have regex semantics. A pattern that is not a valid regex is skipped here because Checkov still applies the plain substring test to it (`_is_excluded` does the same). (C0534, C0207)

### Output validation fails closed

- **`tf_eu_guard/checkov/json.py::parsing_error_message`**: `summary.parsing_errors` is authoritative for the count. A non-empty `results.parsing_errors` list is also a failure if an output variant reports an inconsistent count. (C0518)
- **`tf_eu_guard/checkov/json.py::validate_scan_output`**: Checkov emits only summary fields when a source directory contains no files it can scan. That is treated as a scanner failure rather than a clean result, because the wrapper cannot claim that the requested source was inspected. (C0519) Marked in code with `# ADR-0001`.
- **`tf_eu_guard/checkov/json.py::decode_json_bytes`**: Checkov JSON with a UTF-16 BOM is decoded with the generic `utf-16` codec, which consumes the BOM and picks the byte order. (C0520)
- **`tf_eu_guard/checkov/json.py::validate_checkov_output`**: `skipped_checks` (findings suppressed by inline comments) and `passed_checks` (the requirement evidence matrix) are both accepted when missing; for `skipped_checks` the reason is that older outputs and fixtures omit it, and `passed_checks` is handled the same way. When present they are validated as strictly as `failed_checks`. (C0524)
- **`tf_eu_guard/cli/pipeline.py::load_scan_findings`**: `extract_failed_checks` also validates the Checkov output shape (it calls `validate_checkov_output`); in the current code it is called before the region predicates read `checkov_output`. (C0582)

### Inline suppressions and skip reasons

- **`tf_eu_guard/checkov/json.py::_NO_COMMENT_PLACEHOLDER`**: "No comment provided" is the placeholder Checkov writes when a skip comment carries no reason. It means no reason was given, so `suppression_reason` is `None` and no reason is invented. (C0526, C0462)
- **`tests/test_t01_t07_gaps.py::test_k8s_checkov_io_skip_is_reported_as_suppressed`**: A Kubernetes `checkov.io/skip` annotation without `=reason` still suppresses the check and is reported with no stated reason. (C0477)

### Checkov result shapes the code relies on

- **`tests/test_cli_scan.py::test_scan_kubernetes_fixture`**: Kubernetes resources are rendered as `Kind.namespace.name` (Checkov's resource naming). (C0254)
- **`tests/test_custom_checks.py::_run_secret_check`**: The helper sets `check.entity_type` by hand because Checkov's `scan_entity_conf` sets it in real runs. (C0307)
- **`tf_eu_guard/checks/nis2/secret_names.py::_is_reference_expression`**: Checkov hands checks unresolved Terraform expressions as text. It strips a lone `"${var.x}"` wrapper down to `var.x` and rewrites `try(var.x, null)` as `try(var.x,None)`, but keeps `prod-${var.env}-Hunter2` verbatim, so the predicate has to cope with bare expressions, wrapped ones and mixed strings. (C0547)
- **`tests/test_secret_shapes.py::REFERENCES`**: The `try(var.pw,None)` form is Checkov's normalised form of `try(var.pw, null)` and is listed as a reference. (C0448)
- **`tests/test_secrets_framework.py::SECRET_HASH`**: For secrets findings, Checkov's `resource` field is a hash of the secret. `checkov/json.py::_sanitize_extra_check` replaces it with the location (see ADR-0003). (C0449)

### Keeping the Checkov coverage inventory in step with the pin

- **`ci.yml::test::Check Checkov coverage doc against the installed Checkov`**: `docs/checkov-coverage.md` lists every check of the pinned Checkov as mapped, intentionally unmapped or untriaged. A Checkov bump must regenerate it. The step also fails on a registry ID Checkov no longer ships. (C0056)
- **`tests/test_registry.py::test_registry_ids_exist_in_checkov`**: Graph checks may sit directly in `graph_checks/` (Kubernetes) or in per-provider subdirectories (Terraform), so the test walks the directory recursively. (C0384)
- **`tests/test_registry.py::test_registry_ids_exist_in_checkov`**: Secrets check IDs are taken from `checkov.secrets.runner.SECRET_TYPE_TO_ID`, because Checkov generates its secrets checks from that table. (C0385)
- **`tools/generate_checkov_coverage.py::catalogue`**: Checkov is imported inside the function so the pure functions work without Checkov installed. The check-package imports are needed because importing the registries alone does not load the check modules. (C0800) Marked in code with `# ADR-0001`.
- **`action-e2e.yml::docker-action-e2e::Assert specific check IDs in the plan SARIF`**: Checkov passes provider blocks to checks in plan mode only for root-module providers, and only `constant_value` expressions. The fixture's region is `var.region`, so `EUGUARD_POLICY_001` does not fire. The README coverage table documents this limit. (Corrected 2026-12-25: this entry used to say that provider-level checks never run in plan mode.) (C0023)

## Consequences

- Do not replace `CHECKOV_ENV_ALLOWLIST` with a denylist or pass the parent environment through. Enforced by `test_checkov_env_allowlist_is_exact`, `test_checkov_environment_drops_git_variables` and `test_checkov_environment_drops_unknown_variables` in `tests/test_checkov_process.py`.
- Module-download credentials must stay tied to `--download-external-modules` (`test_checkov_environment_module_credentials_only_when_downloading`).
- Keep `CHECKOV_IGNORED_DIRECTORIES` as a local copy and re-check it against `base_runner` on every Checkov bump; do not import it from Checkov.
- A scan result without a `results` key must stay a failure, and so must one with parsing errors unless `--allow-partial` is given (then it is a warning that the result is incomplete). Enforced by `test_run_checkov_rejects_summary_only_empty_source_scan`, `test_run_checkov_rejects_parsing_errors_and_names_files` and the tests in `tests/test_checkov_json_guards.py`.
- UTF-16 handling is covered by `test_load_checkov_json_detects_bom` and `test_load_checkov_json_stdin_utf16_bom` in `tests/test_checkov_json.py`.
- A Checkov version bump needs a regenerated `docs/checkov-coverage.md` (`python tools/generate_checkov_coverage.py --check` runs in CI) and a pass of `test_registry_ids_exist_in_checkov`.
- Do not invent a suppression reason when Checkov reports "No comment provided" or a Kubernetes annotation has no `=reason`.

## Source comments

<details><summary>C0023 - <code>.github/workflows/action-e2e.yml:132-133</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/.github/workflows/action-e2e.yml#L132-L133)

```text
# Checkov's terraform_plan runner does not run provider-level checks;
# EUGUARD_POLICY_001 only fires on Terraform source (see README).
```

</details>

<details><summary>C0056 - <code>.github/workflows/ci.yml:339-341</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/.github/workflows/ci.yml#L339-L341)

```text
# docs/checkov-coverage.md lists every check of the pinned Checkov as
# mapped / intentionally unmapped / untriaged; a Checkov bump must
# regenerate it. Also fails on a registry ID Checkov no longer ships.
```

</details>

<details><summary>C0207 - <code>tests/test_checkov_process.py:545</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tests/test_checkov_process.py#L545)

```text
# regex semantics, as Checkov's --skip-path
```

</details>

<details><summary>C0254 - <code>tests/test_cli_scan.py:525</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tests/test_cli_scan.py#L525)

```text
# K8s resources render as Kind.namespace.name
```

</details>

<details><summary>C0307 - <code>tests/test_custom_checks.py:215</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tests/test_custom_checks.py#L215)

```text
# set by Checkov's scan_entity_conf in real runs
```

</details>

<details><summary>C0384 - <code>tests/test_registry.py:465-466</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tests/test_registry.py#L465-L466)

```text
# Graph checks may sit directly in graph_checks/ (kubernetes) or in
# per-provider subdirectories (terraform).
```

</details>

<details><summary>C0385 - <code>tests/test_registry.py:479</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tests/test_registry.py#L479)

```text
# Secrets checks are generated from Checkov's own type-to-ID table.
```

</details>

<details><summary>C0448 - <code>tests/test_secret_shapes.py:27</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tests/test_secret_shapes.py#L27)

```text
# Checkov's normalised form
```

</details>

<details><summary>C0449 - <code>tests/test_secrets_framework.py:22</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tests/test_secrets_framework.py#L22)

```text
# Checkov's ``resource`` for secrets
```

</details>

<details><summary>C0462 - <code>tests/test_suppressed.py:66</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tests/test_suppressed.py#L66)

```text
# Checkov's "No comment provided" placeholder means no reason was given.
```

</details>

<details><summary>C0477 - <code>tests/test_t01_t07_gaps.py:49</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tests/test_t01_t07_gaps.py#L49)

```text
# An annotation without "=reason" is suppressed with no stated reason.
```

</details>

<details><summary>C0518 - <code>tf_eu_guard/checkov/json.py:60-61</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tf_eu_guard/checkov/json.py#L60-L61)

```text
# The summary is authoritative for the count. A non-empty details list is
# also a failure if an output variant reports an inconsistent count.
```

</details>

<details><summary>C0519 - <code>tf_eu_guard/checkov/json.py:96-99</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tf_eu_guard/checkov/json.py#L96-L99)

```text
# Checkov emits only summary fields when a source directory contains no
# files it can scan. Treat that as a scanner failure rather than a clean
# result, because the wrapper cannot claim that the requested source was
# inspected.
```

</details>

<details><summary>C0520 - <code>tf_eu_guard/checkov/json.py:127</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tf_eu_guard/checkov/json.py#L127)

```text
# consumes the BOM and picks the byte order
```

</details>

<details><summary>C0524 - <code>tf_eu_guard/checkov/json.py:411-414</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tf_eu_guard/checkov/json.py#L411-L414)

```text
# ``skipped_checks`` holds findings suppressed by inline comments. Older
# outputs and fixtures omit it, so a missing key is accepted; a present
# one is validated as strictly as ``failed_checks``.
# ``passed_checks`` (the requirement evidence matrix) is validated the same way.
```

</details>

<details><summary>C0526 - <code>tf_eu_guard/checkov/json.py:503</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tf_eu_guard/checkov/json.py#L503)

```text
#: Checkov's placeholder when a skip comment carries no reason.
```

</details>

<details><summary>C0527 - <code>tf_eu_guard/checkov/process.py:25-29</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tf_eu_guard/checkov/process.py#L25-L29)

```text
# Only these variables reach Checkov (plus the explicit *extra* of
# :func:`checkov_environment`). Checkov reads many configuration variables
# (``CKV_*``, ``CHECKOV_*``, ``BC_*``/``PRISMA_*`` platform mode, ``LOG_LEVEL``)
# and ``GIT_*`` can redirect its clones; an allowlist stays safe when a new
# release adds more. The Windows entries are needed for Python and DNS to work.
```

</details>

<details><summary>C0528 - <code>tf_eu_guard/checkov/process.py:65</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tf_eu_guard/checkov/process.py#L65)

```text
# Only restrict where --download-external-modules may fetch from.
```

</details>

<details><summary>C0529 - <code>tf_eu_guard/checkov/process.py:71-72</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tf_eu_guard/checkov/process.py#L71-L72)

```text
# Credentials and proxy identity for Checkov's module loaders; kept only with
# --download-external-modules. PROXY_HEADER_* is an identity credential.
```

</details>

<details><summary>C0531 - <code>tf_eu_guard/checkov/process.py:151-152</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tf_eu_guard/checkov/process.py#L151-L152)

```text
# This fallback is still package-relative and, unlike the scan target, is
# controlled by tf-eu-guard.
```

</details>

<details><summary>C0532 - <code>tf_eu_guard/checkov/process.py:183-188</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tf_eu_guard/checkov/process.py#L183-L188)

```text
# Directories Checkov never descends into. Mirrors Checkov 3.3.x
# ``checkov.common.runners.base_runner`` (default of ``CKV_IGNORED_DIRECTORIES``,
# matched on the entry's base name) plus its hidden-name rule (any entry whose
# name starts with '.'). Defined here rather than imported because Checkov
# evaluates the environment variable at import time, and a user value must not
# change what these guards consider "scanned".
```

</details>

<details><summary>C0533 - <code>tf_eu_guard/checkov/process.py:191</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tf_eu_guard/checkov/process.py#L191)

```text
#: File suffixes Checkov reads per IaC type (symlink checks only matter for these).
```

</details>

<details><summary>C0534 - <code>tf_eu_guard/checkov/process.py:207</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tf_eu_guard/checkov/process.py#L207)

```text
# Checkov still applies the plain substring test below
```

</details>

<details><summary>C0547 - <code>tf_eu_guard/checks/nis2/secret_names.py:5-8</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tf_eu_guard/checks/nis2/secret_names.py#L5-L8)

```text
# Checkov hands the check unresolved Terraform expressions as text.  It strips
# a lone ``"${var.x}"`` wrapper down to ``var.x`` and rewrites ``try(var.x, null)``
# as ``try(var.x,None)``, but keeps ``prod-${var.env}-Hunter2`` verbatim, so the
# predicate has to cope with bare expressions, wrapped ones and mixed strings.
```

</details>

<details><summary>C0582 - <code>tf_eu_guard/cli/pipeline.py:219</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tf_eu_guard/cli/pipeline.py#L219)

```text
# also validates the shape
```

</details>

<details><summary>C0601 - <code>tf_eu_guard/constants.py:34</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tf_eu_guard/constants.py#L34)

```text
#: Default wall-clock limit (seconds) for the Checkov subprocess; 0 disables.
```

</details>

<details><summary>C0800 - <code>tools/generate_checkov_coverage.py:78-79</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tools/generate_checkov_coverage.py#L78-L79)

```text
# Imported here so the pure functions work without Checkov installed.
# Importing the registries alone does not load the check modules.
```

</details>
