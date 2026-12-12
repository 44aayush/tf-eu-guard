# ADR-0007: CI workflow hardening

- Status: Accepted
- Date: 2026-12-09
- Recorded from: in-code comments removed in 0.11.0 (see [the comment inventory](https://github.com/44aayush/tf-eu-guard/blob/4f9c76f/docs/comment-cleanup-inventory.md))

## Context

CI is the gate for lint, supply chain, wheel installation, tests, emulator tests and example scans, and publish.yml reuses it for release tags. Several of its rules look arbitrary in the YAML: pinned release binaries with checksums, hashed installs without dependency resolution, a zizmor configuration, and per-workflow concurrency groups. Most of them exist so that the CI tooling cannot change silently and so that the workflows can be called from each other. The reasons were recorded only as comments next to each step; this ADR keeps them.

## Decision

### Triggers and concurrency

- **`ci.yml::concurrency`**: CI runs once per ref. Superseded pull-request runs are cancelled; pushes to main and release-tag runs (publish.yml also calls this workflow) always finish. Every workflow must use a distinct concurrency group, because publish.yml calls ci.yml and a shared group would deadlock the call. (C0028, C0225)
- **`ci.yml::on.workflow_call`**: ci.yml is a reusable workflow so that publish.yml runs the same checks on a release tag as on main. It must stay callable. (C0029, C0212)
- **`test_ci_workflows.py::test_every_job_has_a_timeout_except_reusable_workflow_calls`**: Jobs that use a reusable workflow (`uses`) are exempt from the timeout rule because `timeout-minutes` is not allowed on a workflow call. (C0222)
- **`test_ci_workflows.py::test_every_job_has_an_explicit_name_equal_to_its_id_or_matrix_form`**: Every job has an explicit name equal to its id (or the matrix form). This keeps required-status-check names stable and satisfies zizmor. (C0223)

### Locked, non-resolving installs

- **`ci.yml::lint::Install locked dependencies`**: The lint job installs the same versions as the Docker image: the hashed runtime lock, then the project itself without resolving anything, then the hashed dev tools. requirements-dev.lock is constrained by requirements.lock. (C0032)
- **`ci.yml::test::Install locked dependencies`**: The lock is universal (platform markers), so the same hashed files install on every matrix Python (3.11 to 3.14). (C0051)
- **`test_ci_workflows.py::test_ci_jobs_install_from_hashed_locks_without_resolving`**: No CI job may resolve dependencies from PyPI at install time. Jobs install hashed locks and then the project with `--no-deps`. (C0215)
- **`ci.yml::lock-check::Regenerate the lock files`**: `tools/compile-locks.sh` runs here. uv keeps the versions already recorded in each lock, so the step only changes a file when pyproject.toml or a `*.in` file changed without the lock being refreshed. It is the same command CONTRIBUTING.md documents. (C0041)
- **`ci.yml::wheel-install::Create fresh wheel installation environment`**: The installed-wheel environment lives outside GITHUB_WORKSPACE (under `runner.temp`) because the smoke test rejects imports whose paths are under the checkout. (C0048)

### Workflow lint tooling

- **`ci.yml::lint::Lint with ruff`**: The ruff, ruff format and mypy commands in the lint job must stay identical to `.githooks/pre-commit`. They are identical today. (C0033)
- **`ci.yml::lint::Install hashed workflow-lint tooling (zizmor)`**: zizmor is pinned with hashes in requirements-ci.lock, like the other CI tools, and is installed into its own venv under `RUNNER_TEMP`, outside the project environment. (C0034, C0227)
- **`ci.yml::lint::Audit workflows and the Action with zizmor`**: zizmor runs offline (`--offline`, no token, no network) with `--persona auditor --min-severity informational`, so undocumented permissions and missing concurrency limits fail too. Settings live in `.github/zizmor.yml`. (C0035)
- **`zizmor.yml::rules.self-repository`**: The self-repository rule is disabled. `uses: ./` and `uses: ./.github/workflows/ci.yml` are the documented, universally supported spellings; the newer `$/` syntax is not understood by every tool yet. (C0107)
- **`ci.yml::lint::Install actionlint (pinned release, sha256-verified)`**: actionlint is a release binary rather than an action, so the sha256 checksum is the only trust anchor. Dependabot cannot bump it. Update the version and the checksum together from the release's checksums file. The test requires a pinned `ACTIONLINT_SHA256` checked with `sha256sum --check`. (C0036, C0228)
- **`ci.yml::image-scan::Install trivy (pinned release, sha256-verified)`**: trivy follows the same trust model as actionlint: update the version and the checksum together from the release's checksums file. (C0038)

### Dependency and ownership controls

- **`dependabot.yml::updates[].cooldown.default-days`**: Each ecosystem entry (github-actions, pip, docker) sets a 7-day cooldown so new releases age before Dependabot proposes them. This is supply-chain hygiene. (C0006, C0007, C0008)
- **`CODEOWNERS::/.github/`**: Workflows, the Action, the Dockerfile and the lock files form the supply chain and have an owner entry in CODEOWNERS (`/.github/`, `/action.yml`, `/Dockerfile`, `/requirements*.lock`). (C0005)
- **`ci.yml::supply-chain::Audit the runtime lock`**: The `pip-audit --ignore-vuln` entries (three at present) are bounded records in dependency-exceptions.json. The validation step before the audit makes expiry and workflow drift fatal. (C0044)

### Fixtures, emulator and expected check IDs

- **`action-e2e.yml::docker-action-e2e`**: The e2e fixtures are intentionally vulnerable, so their SARIF is not uploaded to this repository's Code Scanning on push or pull_request. The upload runs only for a manual `workflow_dispatch` run (to exercise the upload path), under distinct `e2e-*` categories so it can never be mistaken for a real scan of this repository's own code. (C0010)
- **`action-e2e.yml::docker-action-e2e::Scan vulnerable Terraform fixture (sarif, gating disabled)`**: `upload-sarif` is true only for `workflow_dispatch` and the category is `e2e-terraform-source`, for the same reason: the fixtures are intentionally vulnerable. (C0018)
- **`test_ci_workflows.py::test_workflow_expected_eu_ids_are_current_registered_checks`**: The EUGUARD check IDs that the workflows expect must be live, currently registered checks. (C0229)
- **`ci.yml::emulator::services.localstack`**: The opt-in LocalStack tier (`tests/emulator`) runs real Terraform plans and applies against an emulator, so plan-format drift and ground-truth read-backs are tested without a cloud account. The image is pinned by digest. The comment states that 4.9 is the last community tag that runs without an auth token; that is wrong (checked 2026-12-12): LocalStack requires a token from [2026.03.0](https://blog.localstack.cloud/localstack-for-aws-release-2026-03-0/), so 4.14.0 is the last versioned tag without one. 4.9 is still token-free. (C0057)
- **`ci.yml::emulator`**: The emulator job declares no `permissions` block and inherits the read-only workflow default. (C0232)

## Consequences

- Do not add a CI step that installs from PyPI without `--require-hashes` or without `--no-deps` for the project; `test_ci_jobs_install_from_hashed_locks_without_resolving` fails.
- Keep `workflow_call` on ci.yml and keep concurrency groups distinct per workflow; `test_publish_requires_tests_and_main_ancestry_before_building` and `test_workflows_limit_concurrency_and_only_cancel_pull_requests` check this.
- When bumping actionlint or trivy, change the version and the sha256 together; Dependabot does not do it. The trivy pin in publish.yml must match ci.yml (`test_publish_trivy_pin_matches_ci`, see ADR-0009).
- Every job needs an explicit name equal to its id (or the matrix form) and a timeout unless it calls a reusable workflow; `test_every_job_has_an_explicit_name_equal_to_its_id_or_matrix_form` and `test_every_job_has_a_timeout_except_reusable_workflow_calls` check this.
- Changing a lint command in ci.yml means changing `.githooks/pre-commit` as well; `test_ci_lint_runs_the_same_commands_as_the_dev_hook` checks both files.
- Adding a new `--ignore-vuln` to the audit step needs a bounded record in dependency-exceptions.json; the validation step fails on expiry and drift.
- Do not make action-e2e.yml upload SARIF on push or pull_request. The fixtures are intentionally vulnerable.
- Keep zizmor installed from the hashed `requirements-ci.lock` and run with `--persona auditor`; `test_lint_job_runs_zizmor_and_actionlint_pinned` checks both (it does not read `.github/zizmor.yml`).

## Source comments

<details><summary>C0005 - <code>.github/CODEOWNERS:11</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/.github/CODEOWNERS#L11)

```text
# Supply chain: workflows, the Action, the container image and the locks.
```

</details>

<details><summary>C0006 - <code>.github/dependabot.yml:7</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/.github/dependabot.yml#L7)

```text
# Let new releases age before proposing them (supply-chain hygiene).
```

</details>

<details><summary>C0007 - <code>.github/dependabot.yml:15</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/.github/dependabot.yml#L15)

```text
# Let new releases age before proposing them (supply-chain hygiene).
```

</details>

<details><summary>C0008 - <code>.github/dependabot.yml:24</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/.github/dependabot.yml#L24)

```text
# Let new releases age before proposing them (supply-chain hygiene).
```

</details>

<details><summary>C0010 - <code>.github/workflows/action-e2e.yml:11-15</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/.github/workflows/action-e2e.yml#L11-L15)

```text
# Code Scanning: the fixtures here are intentionally vulnerable, so their SARIF
# is NOT uploaded to this repository's Code Scanning on push or pull_request.
# The upload runs only for a manual workflow_dispatch run (to exercise the
# upload path), under distinct `e2e-*` categories so it can never be mistaken
# for a real scan of this repository's own code.
```

</details>

<details><summary>C0018 - <code>.github/workflows/action-e2e.yml:59-60</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/.github/workflows/action-e2e.yml#L59-L60)

```text
# Intentionally vulnerable fixtures: upload to Code Scanning only on
# a manual run, under a distinct category (see the header comment).
```

</details>

<details><summary>C0028 - <code>.github/workflows/ci.yml:7-9</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/.github/workflows/ci.yml#L7-L9)

```text
# One run per ref. Superseded pull-request runs are cancelled; pushes to main
# and release-tag runs (this workflow is also called by publish.yml) always
# finish.
```

</details>

<details><summary>C0029 - <code>.github/workflows/ci.yml:19</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/.github/workflows/ci.yml#L19)

```text
# Reused by publish.yml so a release tag runs the same checks as main.
```

</details>

<details><summary>C0032 - <code>.github/workflows/ci.yml:39-41</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/.github/workflows/ci.yml#L39-L41)

```text
# Same versions as the Docker image: the hashed runtime lock, the
# project itself without resolving anything, then the hashed dev tools
# (requirements-dev.lock is constrained by requirements.lock).
```

</details>

<details><summary>C0033 - <code>.github/workflows/ci.yml:46</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/.github/workflows/ci.yml#L46)

```text
# Keep these commands identical to .githooks/pre-commit.
```

</details>

<details><summary>C0034 - <code>.github/workflows/ci.yml:60-61</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/.github/workflows/ci.yml#L60-L61)

```text
# zizmor is pinned with hashes in requirements-ci.lock, like the other
# CI tools; it lives in its own venv outside the project environment.
```

</details>

<details><summary>C0035 - <code>.github/workflows/ci.yml:67-69</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/.github/workflows/ci.yml#L67-L69)

```text
# Offline (no token, no network) and with the strictest persona so
# undocumented permissions and missing concurrency limits fail too.
# Settings live in .github/zizmor.yml.
```

</details>

<details><summary>C0036 - <code>.github/workflows/ci.yml:74-76</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/.github/workflows/ci.yml#L74-L76)

```text
# Release binary rather than an action: the checksum below is the
# only trust anchor. Dependabot cannot bump it; update the version
# and checksum together from the release's checksums file.
```

</details>

<details><summary>C0038 - <code>.github/workflows/ci.yml:107-108</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/.github/workflows/ci.yml#L107-L108)

```text
# Same trust model as actionlint above: update the version and the
# checksum together from the release's checksums file.
```

</details>

<details><summary>C0041 - <code>.github/workflows/ci.yml:141-143</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/.github/workflows/ci.yml#L141-L143)

```text
# uv keeps the versions already recorded in each lock, so this only
# changes a file when pyproject.toml or a *.in file changed without
# the lock being refreshed. Same command as CONTRIBUTING.md.
```

</details>

<details><summary>C0044 - <code>.github/workflows/ci.yml:169-170</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/.github/workflows/ci.yml#L169-L170)

```text
# The three ignores are bounded records in dependency-exceptions.json;
# the validation step above makes expiry and workflow drift fatal.
```

</details>

<details><summary>C0048 - <code>.github/workflows/ci.yml:220-221</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/.github/workflows/ci.yml#L220-L221)

```text
# Keep the installed-wheel environment outside GITHUB_WORKSPACE. The
# smoke test rejects imports whose paths are under the checkout.
```

</details>

<details><summary>C0051 - <code>.github/workflows/ci.yml:294-295</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/.github/workflows/ci.yml#L294-L295)

```text
# The lock is universal (platform markers), so the same hashed files
# install on every matrix Python.
```

</details>

<details><summary>C0057 - <code>.github/workflows/ci.yml:351-354</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/.github/workflows/ci.yml#L351-L354)

```text
# Opt-in LocalStack tier (tests/emulator): real Terraform plans and applies
# against an emulator, so plan-format drift and ground-truth read-backs are
# tested without a cloud account. 4.9 is the last community tag that runs
# without an auth token.
```

</details>

<details><summary>C0107 - <code>.github/zizmor.yml:4-6</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/.github/zizmor.yml#L4-L6)

```text
# `uses: ./` and `uses: ./.github/workflows/ci.yml` are the documented,
# universally supported spellings; the newer `$/` syntax is not understood
# by every tool yet.
```

</details>

<details><summary>C0212 - <code>tests/test_ci_workflows.py:124</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tests/test_ci_workflows.py#L124)

```text
# ci.yml must be callable for the reuse above.
```

</details>

<details><summary>C0215 - <code>tests/test_ci_workflows.py:347</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tests/test_ci_workflows.py#L347)

```text
# No job may resolve dependencies from PyPI at install time again.
```

</details>

<details><summary>C0222 - <code>tests/test_ci_workflows.py:487</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tests/test_ci_workflows.py#L487)

```text
# not allowed on a workflow call
```

</details>

<details><summary>C0223 - <code>tests/test_ci_workflows.py:494</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tests/test_ci_workflows.py#L494)

```text
# Explicit names keep required-status-check names stable and satisfy zizmor.
```

</details>

<details><summary>C0225 - <code>tests/test_ci_workflows.py:512</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tests/test_ci_workflows.py#L512)

```text
# publish.yml calls ci.yml; a shared group would deadlock the call.
```

</details>

<details><summary>C0227 - <code>tests/test_ci_workflows.py:558</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tests/test_ci_workflows.py#L558)

```text
# zizmor is in the hashed CI lock and its input.
```

</details>

<details><summary>C0228 - <code>tests/test_ci_workflows.py:561</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tests/test_ci_workflows.py#L561)

```text
# actionlint is a release binary verified against a pinned sha256.
```

</details>

<details><summary>C0229 - <code>tests/test_ci_workflows.py:615</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tests/test_ci_workflows.py#L615)

```text
# --- EUGUARD IDs expected by the workflows must be live, current checks ------
```

</details>

<details><summary>C0232 - <code>tests/test_ci_workflows.py:777</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tests/test_ci_workflows.py#L777)

```text
# inherits the read-only workflow default
```

</details>
