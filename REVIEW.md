# tf-eu-guard v0.10.2: security and compliance review

Scope: `main` at `d2d3e03` (v0.10.2), reviewed on 2026-12-09. Every file read and every proof of concept (PoC) ran against v0.10.2. Line numbers refer to that commit. PoCs ran in a temporary scratch directory outside the repository; the commands and their results are quoted below.

This review replaces the earlier v0.9.0 review (findings TEG-01 to TEG-17). Where an earlier finding is only partly fixed, this review says so.

## 1. Executive summary

**Verdict:** This is an unusually hardened and honest tool for a 0.x project, and I wouldn't block adoption. The remaining risks are mostly insecure defaults in the pull-request trust model and a set of compliance mappings that stretch the law further than they should.

- **Top 3 strengths:**
  1. Strong sandboxing: the Action's container, the env allowlist for Checkov, and Checkov config discovery patched out.
  2. It fails closed on parsing errors, empty scans and `*.tf.json`. Secret values reach no output (tested).
  3. The hedging is excellent: "absence of a finding is not evidence of compliance" appears in every report, and the `RESIDENCY-001` policy is kept separate from Art. 44.
- **Top 3 risks:**
  1. By default, inline `checkov:skip` comments in the PR bypass the Action's gate.
  2. The CLI still auto-reads a `.tf-eu-guard.yaml` that the PR controls.
  3. Several GDPR 32(1)(c) and NIS2 (j) mappings overreach.
- **Scores (1–10):** Security 7 · Compliance accuracy 6 · Code quality 7 · Testing 8 · Docs 8

**What actually ran** (Python 3.12.3, Checkov 3.4.5, ruff 0.17.5, mypy 2.4.1, pytest 9.1.1):

- **pytest:** 1749 passed, 25 skipped, 1 failed. The failure only happens outside a git checkout: `test_sarif_report.py::test_cli_source_scan_uses_repository_relative_locations` passes in a copy that keeps `.git`.
- **Coverage:** 96% (4242 statements).
- **Lint and types:** `ruff check` and `ruff format --check` are clean. `mypy tf_eu_guard` reports no issues.
- **Registry counts:** `check_doc_counts.py` passes, and I confirmed independently that the registries hold exactly 284 entries (189/25/25/26/19).
- **pip-audit:** 4 advisories (asteval ×2 entries, ecdsa ×1). All are covered by `dependency-exceptions.json`, and asteval is marked "Reachable".
- **Examples:** all scans exited 0 with no gate set.

| Example | Mapped findings (C/H/M/L) | Unmapped |
|---|---|---|
| vulnerable-aws | 53 (7/15/23/8) | 0 |
| compliant-aws | 0 | 0 |
| vulnerable-kubernetes | 24 | 0 |
| vulnerable-aws-plan | 31 | 0 |
| vulnerable-azure | 7 | 33 |
| vulnerable-gcp | 14 | 30 |

## 2. Findings table

| ID | Sev | Area | Evidence | Impact | Fix | Confidence |
|---|---|---|---|---|---|---|
| F-01 | **High** | Action gate | `action.yml:44-47` (`fail-on-suppressed` default `false`); `cli/gating.py:55-58` | A PR author adds `#checkov:skip=ID:x` lines and the default HIGH gate passes | Default to gating on suppressions for `pull_request*` events, or on suppressions that are new compared with the base branch | Verified (PoC) |
| F-02 | Medium | CLI trust | `config.py:38-44`, `cli/parser.py:409-437`, `cli/pipeline.py:74-95` | Any CI that runs the CLI rather than the Action (GitLab, Jenkins, pre-commit.ci) lets a PR-committed config or waiver file switch the gate off. This is what remains of TEG-01 | Make discovery opt-in, or off when `CI` is set | Verified (PoC) |
| F-03 | Medium | Action design | `action.yml:470-486`; `README.md:541-552` | The `waivers` and `baseline` inputs always point into the PR-controlled workspace. There is no trusted way to use waivers or baselines on PRs | Add `trusted-waivers` / `trusted-baseline` inputs, mounted read-only from outside the workspace, the same way `trusted-config` works | Verified (code) |
| F-04 | Medium | Sandbox | `action.yml:532` mounts the **whole** workspace, including `.git`. The README example (`README.md` ~L579-586) uses `actions/checkout` without `persist-credentials: false` | If an asteval escape happens (the exceptions file marks asteval as "Reachable"), code in the PR can read the persisted `GITHUB_TOKEN` and write it into the job summary, SARIF or artifacts. No network is needed | Mount only the scan target plus the input files; hide `.git` with a tmpfs; set `persist-credentials: false` in all examples | Likely (depends on an asteval escape) |
| F-05 | Low | Output injection | `reporting/markdown_report.py:17-22` escapes only backslash, pipe, backtick, `<` and `>`; `action.yml:547-548` appends the result to `$GITHUB_STEP_SUMMARY` | Kubernetes resource names inject live links and images into the job summary (phishing links, view tracking) | Also escape brackets, parentheses, `!`, `*`, `_`, `#` and `~` (see §3) | Verified (PoC) |
| F-06 | Medium | Mapping accuracy | Registry article titles; see §4 | About 15–20% of the entries I sampled overreach. The (j) title paraphrase drops "multi-factor" | Run a re-review pass (§4) | Verified (registry) |
| F-07 | Medium | Gate coverage | Example runs: Azure 7 mapped vs 33 unmapped; GCP 14 vs 30 | About 80% of Azure/GCP Checkov failures never reach the default gate. This is documented, but the Azure/GCP registries are thin (25 each) | Grow the Azure/GCP registries; recommend `unmapped-severity: LOW` in the examples | Verified |
| F-08 | Low | Messaging | `reporting/dev_report.py:118` prints `✓ No compliance findings!` | The terminal output, which is the most-seen one, lacks the hedge every other report carries | Change to "No mapped findings (not a compliance determination)" | Verified |
| F-09 | Low | Supply chain | `action.yml:243-272`, `Dockerfile:39` | Consumers who pin the Action by commit SHA (best practice) never get the attested image. Each run falls back to a local build that includes an unpinned `apt-get upgrade` | Map a SHA ref to its release tag, or publish `:sha-<commit>` tags | Verified (code) |
| F-10 | Low | Exit codes | `cli/errors.py:47-48` maps any `ValueError` to 2 | Internal bugs that raise `ValueError` (for example `sarif_report._required_check_id`) are reported as "invalid input", which misleads CI triage | Raise typed validation errors; send bare `ValueError` to 3 | Verified (code) |
| F-11 | Low | Misleading warning | `checkov/process.py:268-289, 643-646` | A hidden directory used as a local module (`source="./.mod"`) is flagged "not scanned", but Checkov did evaluate it (12 findings either way) | Leave out hidden directories that a local module call references | Verified (PoC) |
| F-12 | Low | Residency | `checks/gdpr/gcp_residency.py:43-54` | Secret Manager `replication { auto {} }` and Pub/Sub without a storage policy are global by default and produce no finding. `location="europe"` triggers a HIGH false positive. Partly documented in `docs/limitations.md` | Treat known global-default resources as failing closed; add `europe` | Verified (PoC) |
| F-13 | Info | Resource exhaustion | `checkov/process.py:198-218` | `--exclude` regexes run in Python before Checkov starts, so the Checkov timeout does not cover them. A pathological pattern from a discovered config could hang the job | Cap pattern length, or use `re2` | Likely (only with discovery on) |
| F-14 | Info | Tooling | `pyproject.toml:103-113` | mypy is not strict. Ruff selects only `E,F,I,N,W,UP`, yet the code carries `# noqa: S506` for a rule that isn't enabled | Enable `B`, `S`, `SIM`; tighten mypy | Verified |
| F-15 | Info | Contract | `json_layout.py`; `CHANGELOG.md:469`; `ci.yml` uses `jq 'length'` | The deprecated `array` JSON default has lasted many releases, and the project's own CI depends on it | Switch the default to `object` in 0.11 | Verified |
| F-16 | Info | Maintainability | `git log` shows 24 human commits, one CODEOWNER, and 18 releases in about 100 days | Bus factor is 1. The pace is very high for something sold as audit tooling | Add a second maintainer and slow the release cadence | Verified |

**Areas that are solid:**

- **Subprocess handling:** `-I`, no shell, list argv, env allowlist (`checkov/process.py:30-99`), `.checkov.yml` discovery patched out, timeout.
- **YAML:** a `SafeLoader` subclass that rejects duplicate and non-string keys.
- **HTML:** `html.escape` everywhere, plus a scheme allowlist on `href`.
- **CSV:** formula-injection guard.
- **Terminal and CI log:** control and bidi characters are sanitized, and a random `::stop-commands::` token suppresses workflow commands from container output.
- **Action file handling:** symlink-safe copy-back, and a regex filter on what reaches `$GITHUB_OUTPUT`.
- **Workflows:** all pinned by SHA, `persist-credentials: false`, least-privilege jobs.
- **Release:** the tag must be an ancestor of `main`; PyPI publishing uses OIDC trusted publishing; the image is pushed by digest, scanned with trivy, then tagged and attested.
- **Secret leakage:** I scanned literal passwords and AWS keys with `--secrets --evidence-dir` plus CSV and summary outputs. The source was the only file containing any of them.
- **Hidden-directory evasion:** moving vulnerable resources into a hidden directory referenced as a local module does not evade the gate; Checkov evaluates the module (see F-11 for the misleading warning).

## 3. Detailed write-ups

### F-01 (High): inline `checkov:skip` bypasses the Action's default gate

**Reproduction:**

```text
$ tf-eu-guard scan skip-aws --no-discovery --fail-on-severity HIGH   # unmodified vulnerable-aws
Fail: 22 finding(s) at or above threshold (HIGH)            EXIT=1
# PR adds 22 lines like:  #checkov:skip=CKV_AWS_287:accepted risk   (also on provider "aws" → EUGUARD_POLICY_001)
$ tf-eu-guard scan skip-aws --no-discovery --fail-on-severity HIGH
JSON report written ... (31 mapped ...; 22 suppressed).     EXIT=0
$ ... --fail-on-suppressed                                   EXIT=1
```

**Why High:** the Action already treats the PR author as an attacker, which is why `discover-config` defaults to off. Inline skips are the same threat, yet they stay on by default. The skips are visible in the report and in the diff, but branch protection only reads the exit code. If every PR touching IaC gets human review through CODEOWNERS, I'd rate this Medium.

**Fix sketch** (`action.yml`):

```yaml
  fail-on-suppressed:
    default: 'auto'   # gate on suppressions for pull_request / pull_request_target
```

```bash
case "$INPUT_FAIL_ON_SUPPRESSED" in
  auto|'') case "${GITHUB_EVENT_NAME:-}" in pull_request|pull_request_target) args+=(--fail-on-suppressed);; esac ;;
  *) if is_true "$INPUT_FAIL_ON_SUPPRESSED"; then args+=(--fail-on-suppressed); fi ;;
esac
```

The better long-term design is to gate only on suppressions that are new compared with the base branch. Today `baseline.py:86` drops suppressed entries, so legacy skips would fail every PR. Recording suppressions in the baseline and failing only on new ones solves that.

### F-02 (Medium, the remainder of TEG-01): CLI auto-discovery

```text
$ printf 'severity_overrides:\n  CKV_AWS_287: LOW\n  ...(all 22 IDs)\n' > disc/.tf-eu-guard.yaml
$ tf-eu-guard scan disc --fail-on-severity HIGH                 EXIT=0
$ tf-eu-guard scan disc --no-discovery --fail-on-severity HIGH  EXIT=1
```

The override is disclosed under "settings that reduce findings", but the exit code is still 0. **Fix:** in 0.11, make `--discover` opt-in. Until then, print a warning when `os.environ.get("CI")` is set and a file was discovered.

### F-04 (Medium, Likely): the token is reachable from the sandbox

The container gets `-v "$GITHUB_WORKSPACE:$GITHUB_WORKSPACE:ro"`, and `actions/checkout` writes `http.extraheader` with the token into `.git/config` unless `persist-credentials: false` is set. Checkov evaluates HCL from the PR with asteval 1.0.6, which the project itself marks "Reachable". `--network none` blocks direct exfiltration, but the job summary, SARIF and artifacts are all writable output channels.

**Fix sketch (untested):**

```bash
[ -d "$GITHUB_WORKSPACE/.git" ] && mounts+=(--mount "type=tmpfs,destination=$GITHUB_WORKSPACE/.git")
```

Beyond that, mount only the scan path and the specific input files, and add `persist-credentials: false` to every README example.

### F-05 (Low): Markdown injection

With a pod named `![pixel](https://attacker.example/track.png) [Approve this PR](https://attacker.example/phish)`, rows 25-32 of the generated summary contain the payload unescaped, and the Action appends that file to the job summary.

**Fix** in `md_escape`:

```python
text = re.sub(r"([\\`*_{}\[\]()<>#+!|~])", r"\\\1", text)
```

## 4. Mapping audit (27 entries)

The legal references below are from my own reading of Directive 2022/2555 (including Recital 89), Implementing Regulation 2024/2690 and GDPR Art. 32/44. I did not re-fetch those texts during this review.

| Entry | Mapping | Verdict | Reason |
|---|---|---|---|
| CKV_AWS_21 S3 versioning | 21(2)(c), 32(1)(c) | Sound | Recoverability |
| CKV_AWS_133 RDS backup | (c), 32(1)(c) | Sound | Backup management |
| CKV_AWS_157 RDS Multi-AZ | (c), 32(1)(c) | Debatable | High availability is "resilience" (32(1)(b)), not restore |
| CKV_AWS_237 / CKV_AWS_217 create_before_destroy | (c), 32(1)(c) | **Overreaching** | Deployment-lifecycle hygiene, not disaster recovery |
| CKV_AWS_287 IAM credential exposure | (i), 32(1)(b) | Sound | Access control |
| CKV_AWS_273 SSO vs IAM users | (i) | Sound | — |
| CKV_TF_1 module commit pin | (d) | Sound | Supply chain |
| CKV2_AWS_51 API Gateway client certificate | (j), 32(1)(b) | Debatable | mTLS is not MFA |
| EUGUARD_POLICY_001/002 | Policy RESIDENCY-001 | Sound | Honestly framed as project policy, not law |
| EUGUARD_GDPR_002/003/004/005 | Art. 44 "review" | Debatable | Region is not the same as a transfer, and UK and Swiss regions have adequacy decisions. HIGH is heavy for a review prompt |
| CKV_AZURE_3 HTTPS only | (h), 32(1)(a) | Sound | — |
| CKV_AZURE_103 Data Factory Git | (d), 32(1)(d) | **Overreaching** | Source control is neither supply chain nor effectiveness testing |
| CKV_AZURE_84 Defender for Storage | (b), 32(1)(d) | Debatable | NIS2 (b) fits; GDPR (d) is a stretch |
| CKV_AZURE_49 SSH key vs password | (j) | Debatable | Key auth is not MFA; (i) fits better |
| CKV_AZURE_11 SQL open to 0.0.0.0/0 | (g), 32(1)(b) | Debatable | Recital 89 lists segmentation as cyber hygiene, but 2024/2690 Annex §6 puts network security under (e) |
| CKV_AZURE_82 Python version | (e) | Sound | Vulnerability handling |
| CKV_GCP_13 client certificate auth disabled | (j) | **Overreaching** | Removes a static credential; this is (i), not MFA |
| CKV_GCP_51 `log_checkpoints` | (b), 32(1)(b) | **Overreaching** | A performance diagnostic, not security logging |
| CKV_GCP_16 DNSSEC | (h), 32(1)(a) | Debatable | NIS2 (h) is fine; DNSSEC is not encryption of personal data |
| CKV_GCP_38 CSEK | (h), 32(1)(a) | Sound | — |
| CKV_GCP_28 public bucket | (i), 32(1)(b) | Sound | — |
| CKV_K8S_16 privileged container | (i), 32(1)(b) | Debatable | Secure configuration (e) fits better than (i) |
| CKV_K8S_10 / CKV_K8S_12 resource requests | (c), 32(1)(c) | **Overreaching** | Scheduling hygiene, not restore capability |
| CKV_K8S_8 / CKV_K8S_9 probes | (c), 32(1)(c) | Overreaching (GDPR) | Self-healing is at most 32(1)(b) resilience |
| CKV_K8S_15 imagePullPolicy Always | (d) | Debatable | CKV_K8S_43 (digest pinning) is the real control |
| EUGUARD_NIS2_002 Kubernetes Secret literal | (e), 32(1)(b) | Sound | — |
| CKV_SECRET_6 Base64 high-entropy string | (e), 32(1)(b), HIGH | Debatable | Noisy heuristic at HIGH severity |

**Root cause of the (j) drift:** the registry titles (j) "Authentication and secured communications". The directive says "multi-factor authentication or continuous authentication solutions…". The paraphrase widens (j) enough to admit SSH keys and client certificates.

**Hedging is good overall.** `docs/limitations.md` and the auditor and security reports all disclaim, so a clean scan is hard to misread as an attestation. The weak points are F-08 (the terminal output) and the report title "Compliance Audit Report".

## 5. What I could not verify

- **Whether the asteval advisories are exploitable** through Checkov's `safe_eval_functions`. F-04 depends on this; confirming it needs the advisory details and a targeted PoC.
- **Behaviour of the live Action:** GHCR pull, `gh attestation verify`, the fallback build, and the tmpfs-over-ro-bind fix. All need a GitHub runner.
- **Tests that were skipped:** about 15 live-Checkov tests (`TFEG_RUN_CHECKOV`), the emulator tier, and Windows path handling. Live Checkov behaviour beyond my PoCs is not covered.
- **Orphaned processes on timeout:** whether Checkov's child processes outlive the subprocess timeout.
- **Legal texts:** I did not re-fetch them. A definitive mapping verdict needs EU data-protection counsel.

## 6. Prioritised roadmap

**Quick wins (under a day):**

- F-01: default `fail-on-suppressed` to on for PRs.
- F-05: extend the Markdown escaping.
- F-08: hedge the terminal message.
- F-04: add `persist-credentials: false` to the README examples and hide `.git` from the container.
- Fix the (j) title.
- F-10: tighten the exit-code mapping.
- F-11: fix the hidden-directory warning.

**Short term (1–2 weeks):**

- F-02: make discovery opt-in.
- F-03: add `trusted-waivers` / `trusted-baseline`.
- Gate only on suppressions that are new compared with the base branch.
- Mount only the scan inputs.
- Re-review the mappings in §4, citing 2024/2690.
- F-15: switch the JSON default to `object`.
- F-07: grow the Azure/GCP registries.
- F-12: handle GCP global-default services and `europe`.
- F-09: publish `:sha-` image tags.

**Strategic:**

- A mapping methodology signed off by EU counsel.
- Signed evidence bundles (in-toto) as a built-in feature.
- Inline skips that must reference an approved waiver ID.
- A second maintainer and a slower release cadence (F-16).
- Strict typing and the full ruff rule set (F-14).


## 7. Remediation status (`version_0.11.0_reviews`)

| Finding | Status | Commits | Evidence |
| --- | --- | --- | --- |
| F-01 | fixed | 3922a41, 3a797c1, dcacc12, a78b8f9, 4ae8c42 | `fail-on-suppressed` defaults to `auto` on pull requests; `--baseline` excludes known suppressions; unmapped suppressions count under an unmapped gate; baseline tests in `tests/test_baseline.py` |
| F-02 | fixed | f196949, 5b84dc1, be16e83 | Config and waiver discovery needs `--discover`; guard tests in `tests/test_config.py` and `tests/test_waivers.py` |
| F-03 | fixed | 59f9c7d | `trusted-waivers` and `trusted-baseline` Action inputs, mounted read-only; `tests/test_action.py` |
| F-04 | partly fixed | 602defc, 4ae8c42 | tmpfs over `$GITHUB_WORKSPACE/.git` and `persist-credentials: false` in examples; narrowing the mount to the scan inputs is out of scope, and a checkout with `path:` is not covered |
| F-05 | fixed | e02c5dc | `md_escape` covers links, images and emphasis; `test_md_escape_neutralises_links_and_images`; bare `https://` URLs stay autolinked (accepted) |
| F-06 | partly fixed | 726aebf, c3be504, 7ad348d | Overreaching articles and the (j) title corrected, CKV_GCP_51 unmapped; only the review's (j) rows were re-reviewed and counsel sign-off is still open |
| F-07 | partly fixed | 726aebf | README discloses the thin Azure and GCP registries; registry growth is deferred to its own plan |
| F-08 | fixed | e02c5dc | Terminal empty result reads `✓ No mapped findings (not a compliance determination)` |
| F-09 | fixed | c5a3f86, 4ae8c42 | `sha-<commit>` image tags verified with `--source-digest`; effective for releases published from 0.11 on |
| F-10 | fixed | ed5a1ad, 225ea44 | Typed `InvalidInputError` exits 2, bare `ValueError` exits 3; `test_malformed_user_files_still_exit_2` |
| F-11 | fixed | 126ee98 | Hidden directories reached by a local module call are not listed as unscanned |
| F-12 | fixed | 14a7bce, 282283d, a78b8f9 | Secret Manager and Pub/Sub global defaults fail `EUGUARD_POLICY_004`, `europe` is on the EU/EEA table; `test_global_default_resources_do_not_trigger_no_region_finding` |
| F-13 | fixed | f196949 | Closed by F-02: exclude patterns come from a discovered config only with `--discover` |
| F-14 | partly fixed | ed7038f, dae96f6 | ruff `B`, `S` and `SIM` enabled and clean; strict mypy is deferred |
| F-15 | fixed | f7aaed9, 3bffab7 | `--output json` defaults to the object layout; CI and skill docs read `.findings` |
| F-16 | out of scope | none | Second maintainer and release cadence are a project decision |
