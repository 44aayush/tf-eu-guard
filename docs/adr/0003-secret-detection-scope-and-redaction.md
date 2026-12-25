# ADR-0003: Secret detection scope and redaction

- Status: Accepted
- Date: 2026-12-09
- Recorded from: in-code comments removed in 0.11.0 (see [the comment inventory](https://github.com/44aayush/tf-eu-guard/blob/4f9c76f/docs/comment-cleanup-inventory.md))

## Context

The `--secrets` option adds Checkov's secrets framework, and tf-eu-guard also ships its own secret checks for Terraform, CodeBuild and Kubernetes manifests. Two concerns recur: reports must never carry a secret value, and name- and shape-based detection must not flag references, identifiers or file pointers as plaintext secrets. The rules below were written as code comments. Several are deliberately conservative, which is why they are recorded here.

## Decision

### Redacting Checkov secrets results

- **`tf_eu_guard/checkov/json.py::_EXTRA_CHECK_FIELDS`**: Only `check_id`, `check_name`, `file_path`, `file_line_range` and `guideline` are copied from an extra (secrets) result. Checkov's secrets records also carry `code_block`, `details` and a hash in `resource`, all derived from the secret value, so any field not listed is dropped. (C0521) Marked in code with `# ADR-0003`.
- **`tf_eu_guard/checkov/json.py::_sanitize_extra_check`**: Checkov's secrets `resource` is a hash of the secret, so it is replaced with a location string, `secret@<file>:<line>`. (C0522)
- **`tf_eu_guard/mapping/registry-secrets.yaml::CKV_SECRET_* entries`**: The registry is used only with `--secrets`. It has one entry per check ID in Checkov 3.4.5's `SECRET_TYPE_TO_ID` table (`checkov/secrets/runner.py`). NIS2 Art. 21(2)(e) and GDPR Art. 32(1)(b) apply to every entry. Reports never carry secret values. (C0664)

### Sensitive-name matching

- **`tf_eu_guard/checks/nis2/secret_names.py::_SENSITIVE_TOKENS`**: Names are matched on complete underscore-delimited tokens, not substrings, so `MONKEY` is not a credential merely because it ends in `KEY`. (C0552)
- **`tf_eu_guard/checks/nis2/secret_names.py::_NON_SECRET_NAME_SUFFIXES`**: Only names that are unambiguously not secrets are excluded: public keys, key-name prefixes, lifetimes and lengths, and DynamoDB-style key schema attributes. `*_KEY_ID` is deliberately not excluded, so `AWS_ACCESS_KEY_ID` stays sensitive; the conservative choice is to exclude only what is unambiguous. (C0553) Marked in code with `# ADR-0003`.
- **`tf_eu_guard/checks/nis2/secret_names.py::is_sensitive_env_name`**: A generic identifier (a name ending in `_ID`) is not a secret, but names with an explicit credential token (for example `AWS_ACCESS_KEY_ID`) remain sensitive. (C0554)
- **`tf_eu_guard/checks/nis2/secret_names.py::is_secret_env_variable`**: A DSN is an https URL that embeds its key, so the plain-URL exemption does not apply to it; names with a `DSN` token are judged by `is_literal_secret_value`. (C0556)
- **`tf_eu_guard/checks/nis2/secret_names.py::_is_reference_expression`**: Outside Terraform namespaces a traversal counts as a reference only if it looks like a resource address: a `provider_type` root and at least three segments (type, name, attribute; an index counts as a segment). This rejects literals such as `db_admin.Password1`. (C0551)

### Kubernetes and CodeBuild

- **`tf_eu_guard/checks/k8s/secrets_in_code.py::K8sContainerEnvHardcodedSecrets.scan_container_conf`**: Container env entries are skipped when they use `valueFrom` (`secretKeyRef`/`configMapKeyRef`, the compliant form), when the value is not a string (numeric and boolean values are not secrets), or when it is empty or a `$(VAR)` reference. (C0542, C0543, C0544)
- **`tf_eu_guard/checks/k8s/secrets_in_code.py::K8sContainerEnvHardcodedSecrets.scan_container_conf`**: Env names ending in `_FILE` or `_PATH` are skipped unless the value embeds credentials, because that suffix is the standard convention for a pointer to a mounted secret file, not a literal secret. (C0545)
- **`tests/test_custom_checks.py::test_k8s_secret_manifest_clean_passes`**: A Kubernetes Secret manifest with no data at all (operator-managed) passes `EUGUARD_NIS2_002`. (C0315)
- **`tests/test_t01_t07_gaps.py::test_codebuild_env_defensive_shapes`**: A secret-manager typed CodeBuild variable (`SECRETS_MANAGER`, `PARAMETER_STORE`, per `_SECRET_REFERENCE_TYPES` in `checks/nis2/secrets_in_code.py`) is a reference, not plaintext, and passes. (C0499)

## Consequences

- Never add a field to `_EXTRA_CHECK_FIELDS` without confirming it is not derived from the secret value; `test_secret_value_never_in_report` in `tests/test_secrets_framework.py` checks that the value is absent from every output format.
- Keep the `resource` replacement in `_sanitize_extra_check`; no part of Checkov's hash may reach output.
- Do not loosen name matching to substrings, and do not add `*_KEY_ID` to `_NON_SECRET_NAME_SUFFIXES`. Add to the exclusion list only names that are unambiguously not secrets.
- Reference detection (`_is_reference_expression`, `is_reference_value`) is pinned by the `REFERENCES` and `LITERALS` tables in `tests/test_secret_shapes.py`; extend those tables when changing it.
- `registry-secrets.yaml` must track `SECRET_TYPE_TO_ID` of the pinned Checkov. `test_registry_ids_exist_in_checkov` in `tests/test_registry.py` checks only that every registry ID exists in Checkov; the reverse direction is pinned by the hard-coded count (19) and the article set in `test_every_secrets_registry_entry_validates` (`tests/test_secrets_framework.py`), which must be updated on a Checkov bump.
- Kubernetes env skips are covered by tests: `valueFrom`, empty values and `_FILE`/`_PATH` in `tests/test_custom_checks.py`, `$(VAR)` in `test_k8s_env_benign_and_references_pass` (`tests/test_secret_shapes.py`). The `_FILE`/`_PATH` skip does not apply when the value embeds credentials.

## Source comments

<details><summary>C0315 - <code>tests/test_custom_checks.py:453</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tests/test_custom_checks.py#L453)

```text
# no data at all (operator-managed)
```

</details>

<details><summary>C0499 - <code>tests/test_t01_t07_gaps.py:625</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tests/test_t01_t07_gaps.py#L625)

```text
# A secret-manager typed variable is a reference, not plaintext.
```

</details>

<details><summary>C0521 - <code>tf_eu_guard/checkov/json.py:276-278</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tf_eu_guard/checkov/json.py#L276-L278)

```text
#: The only fields copied from an extra (secrets) result. Checkov's secrets
#: records also carry ``code_block``, ``details`` and a hash in ``resource``,
#: all derived from the secret value, so anything not listed here is dropped.
```

</details>

<details><summary>C0522 - <code>tf_eu_guard/checkov/json.py:288</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tf_eu_guard/checkov/json.py#L288)

```text
# Checkov's secrets ``resource`` is a hash of the secret; use the location.
```

</details>

<details><summary>C0542 - <code>tf_eu_guard/checks/k8s/secrets_in_code.py:86</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tf_eu_guard/checks/k8s/secrets_in_code.py#L86)

```text
# secretKeyRef/configMapKeyRef — the compliant form
```

</details>

<details><summary>C0543 - <code>tf_eu_guard/checks/k8s/secrets_in_code.py:90</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tf_eu_guard/checks/k8s/secrets_in_code.py#L90)

```text
# numeric/boolean values are not secrets
```

</details>

<details><summary>C0544 - <code>tf_eu_guard/checks/k8s/secrets_in_code.py:92</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tf_eu_guard/checks/k8s/secrets_in_code.py#L92)

```text
# empty values and $(VAR) references
```

</details>

<details><summary>C0545 - <code>tf_eu_guard/checks/k8s/secrets_in_code.py:94-95</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tf_eu_guard/checks/k8s/secrets_in_code.py#L94-L95)

```text
# The _FILE / _PATH suffix is the standard convention for a
# pointer to a mounted secret file, not a literal secret.
```

</details>

<details><summary>C0551 - <code>tf_eu_guard/checks/nis2/secret_names.py:75-78</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tf_eu_guard/checks/nis2/secret_names.py#L75-L78)

```text
# Outside Terraform namespaces a traversal must look like a resource
# address: a ``provider_type`` root and at least three segments
# (type, name, attribute; an index counts as a segment).  This rejects
# literals such as ``db_admin.Password1``.
```

</details>

<details><summary>C0552 - <code>tf_eu_guard/checks/nis2/secret_names.py:86-87</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tf_eu_guard/checks/nis2/secret_names.py#L86-L87)

```text
# Match complete underscore-delimited tokens, not arbitrary substrings: a
# name such as ``MONKEY`` is not a credential merely because it ends in KEY.
```

</details>

<details><summary>C0553 - <code>tf_eu_guard/checks/nis2/secret_names.py:107-110</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tf_eu_guard/checks/nis2/secret_names.py#L107-L110)

```text
# Names that contain a sensitive token but are clearly not secrets: public
# keys, key-name prefixes, lifetimes/lengths and DynamoDB-style key schema
# attributes.  ``*_KEY_ID`` is deliberately NOT here (AWS_ACCESS_KEY_ID stays
# sensitive); the conservative choice is to exclude only what is unambiguous.
```

</details>

<details><summary>C0554 - <code>tf_eu_guard/checks/nis2/secret_names.py:151-152</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tf_eu_guard/checks/nis2/secret_names.py#L151-L152)

```text
# A generic identifier is not a secret; names with an explicit credential
# token (for example AWS_ACCESS_KEY_ID) remain sensitive.
```

</details>

<details><summary>C0556 - <code>tf_eu_guard/checks/nis2/secret_names.py:239-240</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tf_eu_guard/checks/nis2/secret_names.py#L239-L240)

```text
# A DSN is an https URL that embeds its key, so the plain-URL exemption
# does not apply to it.
```

</details>

<details><summary>C0664 - <code>tf_eu_guard/mapping/registry-secrets.yaml:1-7</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tf_eu_guard/mapping/registry-secrets.yaml#L1-L7)

```text
# =============================================================================
# Secrets Compliance Mapping Registry: Checkov secrets framework -> EU Regulations
# =============================================================================
# Only used with `--secrets`. One entry per check ID in Checkov 3.4.5's
# SECRET_TYPE_TO_ID table (checkov/secrets/runner.py). NIS2 Art. 21(2)(e) and
# GDPR Art. 32(1)(b) apply to every entry. Reports never carry secret values.
# =============================================================================
```

</details>
