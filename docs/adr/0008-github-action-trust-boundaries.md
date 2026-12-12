# ADR-0008: GitHub Action trust boundaries

- Status: Accepted
- Date: 2026-12-09
- Recorded from: in-code comments removed in 0.11.0 (see [the comment inventory](https://github.com/44aayush/tf-eu-guard/blob/4f9c76f/docs/comment-cleanup-inventory.md))

## Context

The composite Action scans a checkout that, in pull requests, is controlled by the author of the change. Checkov evaluates Terraform expressions from that code, the scan runs in a container, and the container's output is written back into the job. The Action therefore treats the checkout, the container output and every file the container writes as untrusted. The reasons for each guard were recorded only as comments in action.yml and its tests; this ADR keeps them.

## Decision

### Image selection

- **`action.yml::scan::Run tf-eu-guard scan::is_false`**: Image verification is switched off only by an explicit false value (`false`, `0`, `no`). Any other value, including a typo, keeps verification on. This matches the `verify-image` input description. (C0112)
- **`action.yml::scan::Run tf-eu-guard scan (image selection)`**: The Action prefers the release image published to GHCR by publish.yml, tagged with the action ref, or `sha-<commit>` when the ref is a full 40-hex commit SHA. The tag is mutable, so the pulled digest must carry a build-provenance attestation from that workflow (`gh attestation verify`) and the scan then runs by digest. A tag ref is verified with `--source-ref refs/tags/<ref>`, a commit SHA with `--source-digest`. If the pull, the digest lookup or the verification fails (ref is a branch, image not published yet, no `gh`, registry unreachable), a notice names the failed stage and never prints gh's own output, and the Action builds the image from its own source. An explicit `image` input (for example a `@sha256` digest) is used as given and never falls back. Marked in code with `# ADR-0008`. (C0114)

### Upload gating and symlink refusal

- **`action.yml::scan::Run tf-eu-guard scan (initial GITHUB_OUTPUT writes)`**: `upload-reports` and `upload-sarif` are written as false first, so every early exit leaves uploads disabled. The real values are written only after the scan, once the upload targets are checked. `test_upload_conditions_use_normalised_boolean_outputs` checks that the outputs start false before `docker run`. Marked in code with `# ADR-0008`. (C0113, C0155)
- **`action.yml::scan::Run tf-eu-guard scan::refuse_symlink`**: A refusal also sets the upload outputs to false, so the `always()` upload steps never publish a symlink target. (C0115)
- **`action.yml::scan::Run tf-eu-guard scan::refuse_symlink (message encoding)`**: The refusal message is percent-encoded like @actions/core (`%`, CR, LF) so a newline in a file name cannot start a workflow command. `test_action_refusal_message_neutralises_workflow_commands_in_filenames` pins that a file name must not add a second `::stop-commands::` line; the only one is the Action's own bracket with a 32-hex-digit token. Marked in code with `# ADR-0008`. (C0116, C0163)
- **`action.yml::scan::Run tf-eu-guard scan::not_regular`**: The upload steps follow symlinks and include every descendant of a matched directory, so each upload target must be absent or a regular file. The check runs even when nothing was written or the scan failed. (C0135)
- **`action.yml::scan::Run tf-eu-guard scan (report copy-back)`**: The checkout is attacker-controlled, so a committed symlink at any destination (directory or file) could redirect the report copy elsewhere. Every relative path is checked with `refuse_symlink_in_path` before copying. (C0138)
- **`tests/test_action.py::needs_gnu_cp`**: The copy-back step uses GNU `cp --remove-destination`, and the Action supports Linux runners only, so the test marker skips on macOS. (C0157)
- **`action.yml::Upload HTML reports as artifact`**: This step runs under `always()` because the reports are what a user wants to inspect when the severity gate failed the scan step. (C0139)

### Workflow-command injection and untrusted container output

- **`action.yml::scan::Run tf-eu-guard scan::stop_token`**: Container output is untrusted. Workflow-command processing is stopped with a random 32-hex-digit token (`::stop-commands::`) until the token is echoed back after the scan. Marked in code with `# ADR-0008`. (C0132)
- **`action.yml::scan::Run tf-eu-guard scan (summary and counts publishing)`**: The container processed untrusted input, so only well-formed count lines (`^[a-z_]+=[0-9]+$`) reach `$GITHUB_OUTPUT`, the summary and counts files may be absent when the scan failed early, and symlinks planted by the container are never followed on the host. `test_action_writes_job_summary_and_count_outputs` checks that injected lines do not appear. (C0134, C0160)
- **`tests/test_action.py::test_action_baselined_output_unchanged`**: With both groups non-empty, the `baselined` output stays the mapped count and the baselined-unmapped count is reported separately. (C0162)

### Untrusted checkout and configuration

- **`action.yml::scan::Run tf-eu-guard scan (discover-config)`**: The scanned directory is attacker-controlled in pull requests. The CLI reads `.tf-eu-guard.yaml` and `.tf-eu-guard-waivers.yaml` from the scan root only with `--discover`, which is off by default, and the Action adds `--discover` only when the `discover-config` input is true (default `false`). Marked in code with `# ADR-0008`. (C0126)
- **`action.yml::scan::Run tf-eu-guard scan::trusted_path`**: Every trusted file input (`trusted-config`, `trusted-waivers`, `trusted-baseline`) goes through `trusted_path`, which resolves the path with `readlink -f` first, because a link outside the checkout can point into it. (C0127)
- **`action.yml::scan::Run tf-eu-guard scan::trusted_path (workspace check)`**: A trusted file inside the checkout is controlled by the pull request, so a resolved path under the physical workspace is rejected with exit 2. `trusted-config`, `trusted-waivers` and `trusted-baseline` are mounted read-only at `/trusted/config.yaml`, `/trusted/waivers.yaml` and `/trusted/baseline.json`, and each is exclusive with its workspace-relative counterpart (`config`, `waivers`, `baseline`). (C0128)
- **`action.yml::scan::Run tf-eu-guard scan (commit detection)`**: `provenance.commit` is the HEAD of the scanned checkout. GITHUB_SHA is only the fallback, because it is not that commit under `pull_request_target` or a checkout with `ref:`, `repository:` or `path:`. git runs on the untrusted checkout with no fsmonitor and no hooks, and discovery stops at the workspace. (C0124)
- **`action.yml::scan::Run tf-eu-guard scan::git_safe`**: Because the checkout is untrusted, `git_safe` unsets inherited git redirection variables (`GIT_DIR`, `GIT_WORK_TREE` and others), refuses bare repositories planted inside the checkout (`safe.bareRepository=explicit`), and accepts HEAD only when the repository top level is the workspace or inside it. (C0125)
- **`tf_eu_guard/provenance.py::_COMMIT_ENV`**: `TF_EU_GUARD_COMMIT` is accepted only as a full git object id (SHA-1 or SHA-256). The Action passes its GITHUB_SHA in this variable. (C0684)

### Mounts and container hardening

- **`action.yml::scan::Run tf-eu-guard scan::out_host`**: The workspace is mounted read-only because the scanned code is untrusted. Every report is written under `/out` and copied back into the workspace after the scan, so later steps (artifact and SARIF upload) find them at the usual relative paths. (C0117)
- **`action.yml::scan::Run tf-eu-guard scan::out_rel`**: A user-supplied output location is mapped to a path under `/out`. A leading `$GITHUB_WORKSPACE/` (the workspace is mounted at its host path) or `/workspace/` (the old container path) is accepted as workspace-relative. Any other absolute path is rejected. (C0118)
- **`action.yml::scan::Run tf-eu-guard scan::ws_rel`**: Inputs read from the read-only workspace mount get the same validation as `out_rel`, and map to the host path, which is also the container path. (C0120)
- **`action.yml::scan::Run tf-eu-guard scan (output-file handling)`**: SARIF always lands in the workspace (default `tf-eu-guard.sarif`), not just on stdout, so later steps and the Code Scanning upload can consume it. (C0129)
- **`action.yml::scan::Run tf-eu-guard scan (docker run flags)`**: Checkov evaluates Terraform expressions from untrusted code (asteval), so the container has no network (Checkov runs with `--skip-download`), a read-only root filesystem, no capabilities, no privilege escalation and a read-only workspace. Only `/tmp` (tmpfs) and `/out` are writable. An empty tmpfs with mode `0555` is mounted over every `.git` directory in the workspace (symlinks excluded), including those of nested `path:` checkouts (a path that `--mount` could not express fails the step with exit 3), so code that escapes Checkov's expression evaluation cannot read the token `actions/checkout` persists in `.git/config`. A `.git` file (a worktree or submodule pointer) is not masked; `test_container_hides_workspace_git_dir`, `test_container_hides_nested_checkout_git_dirs` and `test_container_skips_git_tmpfs_for_git_file` (tests/test_action.py) pin these cases. The workspace is mounted at its host path so absolute runner paths in `path` and `checkov-json` resolve inside the container. `-e HOME=/tmp` is set because Python and Checkov need a writable HOME on a read-only root. `test_action_docker_run_is_hardened` checks the mounts and flags. Marked in code with `# ADR-0008`. (C0133, C0209, C0210)
- **`action.yml::scan::Run tf-eu-guard scan (docker run)`**: The Python runner executes the installed Checkov package from a trusted directory (`trusted_checkov_workdir` in `tf_eu_guard/checkov/process.py`) and ignores `.checkov.yml` filters in the checkout. The mounted workspace is available only as the scan target. (C0130)

### Exit code and inputs

- **`action.yml::scan::Run tf-eu-guard scan (status propagation)`**: The scan's exit code is the gate: 1 for findings at or above the threshold, 2 for a bad invocation, 3 for a tool failure (`EXIT_FINDINGS`, `EXIT_INVALID_INPUT`, `EXIT_RUNTIME_FAILURE` in `tf_eu_guard/constants.py`). It propagates, hence `set +e` around the run. (C0131)
- **`action.yml::scan::Run tf-eu-guard scan (fail-on-severity args)`**: An empty `fail-on-severity` input means no gating. The CLI also accepts an empty string with that meaning, but the Action omits the flag entirely because that is what the input description promises. (C0121)

## Consequences

- Do not mount the workspace read-write, add network access, capabilities or privilege escalation to the scan container, or write reports anywhere but `/out`; `test_action_docker_run_is_hardened` checks the flags and mounts.
- Any new path an output location or input can take must go through `out_rel` or `ws_rel`; absolute paths outside the workspace stay rejected.
- Every new early exit before the scan must leave `upload-reports` and `upload-sarif` false. `test_upload_conditions_use_normalised_boolean_outputs` checks the initial writes.
- Anything copied from the container into the host (summary, counts, reports) must refuse symlinks and validate its format. Do not forward container output to `$GITHUB_OUTPUT` without a format check.
- Messages that contain user-controlled file names must be percent-encoded, and the `::stop-commands::` bracket must stay around the container run.
- Do not make the Action read configuration or waivers from the scanned checkout by default: pass `--discover` only when `discover-config` is true (`test_action_passes_discover_only_when_enabled`). Keep `trusted-config`, `trusted-waivers` and `trusted-baseline` outside the physical workspace, and keep the `.git` tmpfs mask on the scan container (`test_container_hides_workspace_git_dir`).
- Do not replace the commit detection with GITHUB_SHA alone; it is only the fallback.
- The Action supports Linux runners only (GNU `cp --remove-destination`).

## Source comments

<details><summary>C0112 - <code>action.yml:211</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/action.yml#L211)

```text
# Verification is switched off only by an explicit false value.
```

</details>

<details><summary>C0113 - <code>action.yml:218-220</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/action.yml#L218-L220)

```text
# Normalised values for the upload steps' `if:` conditions. Both start
# false so every early exit leaves uploads disabled; the real values
# are written after the scan, once the upload targets are checked.
```

</details>

<details><summary>C0114 - <code>action.yml:228-236</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/action.yml#L228-L236)

```text
# Prefer the release image published to GHCR by publish.yml (tagged
# with the action ref, e.g. v0.10.2). The tag is mutable, so the pulled
# digest must carry a build-provenance attestation from that workflow
# (gh attestation verify) and the scan then runs by digest. If the pull,
# the digest lookup or the verification fails (ref is a branch or SHA,
# image not published yet, no gh, registry unreachable) the notice names
# the failed stage (never gh's own output) and the action falls back to
# building the image from the action's own source. An explicit `image`
# input (for example a @sha256 digest) is used as given and never falls back.
```
Note: since 0.11.0 a full commit SHA ref no longer goes straight to the fallback: it first pulls `sha-<commit>`, verified with `--source-digest`, and still falls back to a local build if that image is missing or fails a check (see the image selection decision above).

</details>

<details><summary>C0115 - <code>action.yml:275-276</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/action.yml#L275-L276)

```text
# Refusal: also disable the always() upload steps so a symlink target
# is never published.
```

</details>

<details><summary>C0116 - <code>action.yml:281</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/action.yml#L281)

```text
# Encode like @actions/core so a newline in the name cannot start a command.
```

</details>

<details><summary>C0117 - <code>action.yml:287-290</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/action.yml#L287-L290)

```text
# Writable output area. The workspace is mounted read-only (the scanned
# code is untrusted); every report is written under /out and copied
# back into the workspace after the scan, so later steps (artifact and
# SARIF upload) keep finding them at the usual relative paths.
```

</details>

<details><summary>C0118 - <code>action.yml:294-297</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/action.yml#L294-L297)

```text
# Map a user-supplied output location to a path under /out. A leading
# $GITHUB_WORKSPACE/ (the workspace is mounted at its host path) or
# /workspace/ (the old container path) is accepted as
# workspace-relative; any other absolute path is rejected.
```

</details>

<details><summary>C0120 - <code>action.yml:316-317</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/action.yml#L316-L317)

```text
# Same validation for inputs that read from the (read-only) workspace
# mount: map to the host path, which is also the container path.
```

</details>

<details><summary>C0121 - <code>action.yml:337-339</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/action.yml#L337-L339)

```text
# An empty fail-on-severity input means "no gating" — the CLI
# accepts '' with that meaning too, but omitting the flag entirely
# is what the input description promises.
```

</details>

<details><summary>C0124 - <code>action.yml:380-382</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/action.yml#L380-L382)

```text
# provenance.commit: the HEAD of the scanned checkout. GITHUB_SHA is not that commit under
# pull_request_target or a checkout with ref:/repository:/path:, so it is only the fallback.
# git runs on the untrusted checkout: no fsmonitor or hooks, and discovery stops at the workspace.
```

</details>

<details><summary>C0125 - <code>action.yml:392-394</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/action.yml#L392-L394)

```text
# The checkout is untrusted: drop any inherited git redirection, refuse bare repositories
# planted inside it, and accept the HEAD only when the repository's top level is the workspace
# (or inside it).
```

</details>

<details><summary>C0126 - <code>action.yml:431-432</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/action.yml#L431-L432)

```text
# The scanned directory is attacker-controlled in pull requests, so
# its .tf-eu-guard*.yaml files are ignored unless discovery is opted in.
```

</details>

<details><summary>C0127 - <code>action.yml:450</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/action.yml#L450)

```text
# Resolve symlinks first: a link outside the checkout can point into it.
```

</details>

<details><summary>C0128 - <code>action.yml:459</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/action.yml#L459)

```text
# A file inside the checkout is controlled by the pull request.
```

</details>

<details><summary>C0129 - <code>action.yml:487-488</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/action.yml#L487-L488)

```text
# SARIF always lands in the workspace (not just stdout) so later
# steps — and the Code Scanning upload below — can consume it.
```

</details>

<details><summary>C0130 - <code>action.yml:496-498</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/action.yml#L496-L498)

```text
# The Python runner executes the installed Checkov package from a
# trusted directory and ignores checkout .checkov.yml filters. Keep
# the mounted workspace available only as the scan target.
```

</details>

<details><summary>C0131 - <code>action.yml:500-502</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/action.yml#L500-L502)

```text
# The scan's exit code IS the gate (1 = findings at/above
# threshold, 2 = bad invocation, 3 = tool failure); let it
# propagate.
```

</details>

<details><summary>C0132 - <code>action.yml:504-505</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/action.yml#L504-L505)

```text
# The container output is untrusted: stop workflow-command processing
# until the random token is echoed back after the scan.
```

</details>

<details><summary>C0133 - <code>action.yml:515-521</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/action.yml#L515-L521)

```text
# Hardening: the scanned code is untrusted and Checkov evaluates
# Terraform expressions from it (asteval), so the container has no
# network (Checkov runs with --skip-download), a read-only root
# filesystem, no capabilities, no privilege escalation, and a
# read-only workspace. Only /tmp (tmpfs) and /out are writable. The
# workspace is mounted at its host path so absolute runner paths in
# `path` and `checkov-json` resolve inside the container.
```

</details>

<details><summary>C0134 - <code>action.yml:541-544</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/action.yml#L541-L544)

```text
# Publish the summary and counts. The container processed untrusted
# input, so only well-formed count lines reach $GITHUB_OUTPUT. Files
# are absent when the scan failed before writing them.
# The container can plant symlinks; never follow them on the host.
```

</details>

<details><summary>C0135 - <code>action.yml:560-562</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/action.yml#L560-L562)

```text
# The upload steps follow symlinks and include every descendant of a
# matched directory, so each upload target must be absent or a regular
# file. Runs even when nothing was written or the scan failed.
```

</details>

<details><summary>C0138 - <code>action.yml:606-607</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/action.yml#L606-L607)

```text
# The checkout is attacker-controlled: a committed symlink at any
# destination (directory or file) would redirect the copy elsewhere.
```

</details>

<details><summary>C0139 - <code>action.yml:620-621</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/action.yml#L620-L621)

```text
# always(): the reports are exactly what you want to inspect when
# the severity gate failed the scan step.
```

</details>

<details><summary>C0155 - <code>tests/test_action.py:182-183</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tests/test_action.py#L182-L183)

```text
# Uploads start disabled; the real values are written only after the
# upload-target check passes.
```

</details>

<details><summary>C0157 - <code>tests/test_action.py:416</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tests/test_action.py#L416)

```text
# The copy-back step uses GNU `cp --remove-destination`; the Action supports Linux runners only.
```

</details>

<details><summary>C0160 - <code>tests/test_action.py:574</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tests/test_action.py#L574)

```text
# Only validated lines are forwarded from the (untrusted) container output.
```

</details>

<details><summary>C0162 - <code>tests/test_action.py:585</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tests/test_action.py#L585)

```text
# Both groups non-empty: `baselined` stays the mapped count, the unmapped one is separate.
```

</details>

<details><summary>C0163 - <code>tests/test_action.py:988</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tests/test_action.py#L988)

```text
# The Action's own bracket (32 hex digits) is expected; a filename must not add another.
```

</details>

<details><summary>C0209 - <code>tests/test_ci_workflows.py:53</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tests/test_ci_workflows.py#L53)

```text
# The scanned workspace is read-only at its host path; only /out is writable.
```

</details>

<details><summary>C0210 - <code>tests/test_ci_workflows.py:59</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tests/test_ci_workflows.py#L59)

```text
# Python/Checkov need a writable HOME on a read-only root filesystem.
```

</details>

<details><summary>C0684 - <code>tf_eu_guard/provenance.py:19</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tf_eu_guard/provenance.py#L19)

```text
# A full git object id (SHA-1 or SHA-256); the Action passes its GITHUB_SHA in this variable.
```

</details>
