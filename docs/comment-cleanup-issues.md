# Comment cleanup: draft issues

Each issue below tracks a hack whose "Excuse" comment was deleted in the 0.11.0
comment cleanup (see [ADR-0013](adr/0013-comment-policy-and-ratchet.md)). The hack
itself is unchanged; these issues are where it gets fixed. They are written to be
pasted into GitHub as-is (`gh issue create --title ... --body-file ...`).
Permalinks point at the last commit that still had the comment.

## 1. Retire the checkov_runner compatibility facade and its private re-exports

- **Location:** `tf_eu_guard/checkov_runner.py:7` ([permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tf_eu_guard/checkov_runner.py#L7))
- **Original comment (C0539):**

  ```text
  # Preserve the original module-level names for callers that imported them.
  ```

- **Why it is a hack:** tf_eu_guard/checkov_runner.py re-exports ~15 private names (subprocess, _CHECKOV_BOOTSTRAP, _validate_*, ...) only to preserve pre-split import paths; tests patch "tf_eu_guard.checkov_runner.subprocess.run", which actually patches the shared subprocess module.
- **Suggested fix:** Point tests and callers (cli/pipeline.py, tests/test_checkov_process.py, tests/test_checkov_json.py, tests/test_cli_errors.py, tests/test_residency.py) at tf_eu_guard.checkov.process / tf_eu_guard.checkov.json and patch tf_eu_guard.checkov.process.subprocess.run; then keep only the public __all__ names or delete the facade.
- **Labels:** `tech-debt`, `comment-cleanup`

## 2. Replace the double-assigned module-level `check` in checks/k8s/secrets_in_code.py

- **Location:** `tf_eu_guard/checks/k8s/secrets_in_code.py:134` ([permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tf_eu_guard/checks/k8s/secrets_in_code.py#L134))
- **Original comment (C0546):**

  ```text
  # Each check has its own ID (EUGUARD_NIS2_002 Secret manifests, EUGUARD_NIS2_003
  # container env vars).  Keep the historical ``check`` export for Checkov's external-check loader while making
  # the reassignment explicit to the type checker.
  ```

- **Why it is a hack:** `check` is annotated with a union, assigned K8sSecretManifestHardcodedSecrets(), then overwritten with K8sContainerEnvHardcodedSecrets(); the first instance survives only via registration side effects. Nothing in tests/ or tools/ reads `secrets_in_code.check`.
- **Suggested fix:** Bind each instance to its own name (e.g. secret_manifest_check, container_env_check), or confirm against Checkov 3.4.5 load_external_checks that no `check` attribute is needed and drop it; remove the type-checker workaround.
- **Labels:** `tech-debt`, `comment-cleanup`

## 3. Drop the test-only _exit_code_for alias from tf_eu_guard.cli

- **Location:** `tf_eu_guard/cli/__init__.py:10` ([permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tf_eu_guard/cli/__init__.py#L10))
- **Original comment (C0561):**

  ```text
  # Private name kept importable from ``tf_eu_guard.cli`` for tests.
  ```

- **Why it is a hack:** tf_eu_guard/cli/__init__.py keeps `_exit_code_for = exit_code_for` solely because tests/test_cli_errors.py imports the private name.
- **Suggested fix:** Import exit_code_for from tf_eu_guard.cli.errors in tests/test_cli_errors.py and delete the alias.
- **Labels:** `tech-debt`, `comment-cleanup`

## 4. Break the config.py <-> cli.parser import cycle

- **Location:** `tf_eu_guard/config.py:55` ([permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tf_eu_guard/config.py#L55))
- **Original comment (C0597):**

  ```text
  # Local import: the CLI package imports this module.
  ```

- **Why it is a hack:** load_config imports allowed_regions_arg, fail_on_severity_arg, max_waiver_days_arg etc. inside the function because the CLI package imports config.py.
- **Suggested fix:** Move the shared argument validators into a module with no CLI dependency (e.g. tf_eu_guard/cli/validators.py or tf_eu_guard/validators.py) imported by both parser.py and config.py at module top.
- **Labels:** `tech-debt`, `comment-cleanup`

## Follow-up surfaced by a stale comment

## 5. Decide the fate of the deprecated EUGUARD_GDPR_001 alias

- **Location:** `tf_eu_guard/mapping/registry-aws.yaml` (`EUGUARD_GDPR_001` entry; [permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tf_eu_guard/mapping/registry-aws.yaml#L898-L899))
- **Original comment (C0621, classified Stale):**

  ```text
  # Deprecated alias: 0.7.x --checkov-json files carry this ID. Identical mapping
  # to EUGUARD_POLICY_001; removed in the next release.
  ```

- **Why it matters:** `docs/DECISIONS.md` #10a keeps the alias "for one release" from 0.8.0, and the comment promised removal in the next release. The alias is still shipped in 0.10.2.
- **Suggested fix:** either remove the alias (and its custom-check registration) in 0.11.0 with a CHANGELOG entry, or update DECISIONS.md #10a to say how long it stays.
- **Labels:** `tech-debt`, `comment-cleanup`
