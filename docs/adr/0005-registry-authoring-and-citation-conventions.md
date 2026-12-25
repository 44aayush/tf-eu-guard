# ADR-0005: Registry authoring and citation conventions

- Status: Accepted
- Date: 2026-12-09
- Recorded from: in-code comments removed in 0.11.0 (see [the comment inventory](https://github.com/44aayush/tf-eu-guard/blob/4f9c76f/docs/comment-cleanup-inventory.md))

## Context

The registry files under tf_eu_guard/mapping/ map Checkov check IDs to NIS2 and GDPR articles, and each entry is a legal claim. The reports and the coverage inventory depend on consistent article labels, on the registries loading completely, and on stated rules for what the inventory includes. Several of those rules were recorded only as comments at the top of registry files and in the mapping modules. This ADR keeps them in one place.

## Decision

### Ownership and review

- **`.github/CODEOWNERS::/tf_eu_guard/mapping/`**: Mapping changes are legal claims, so the repository owner reviews every change under `tf_eu_guard/mapping/` (and the NIS2/GDPR mapping docs). See the "Quality bar" in CONTRIBUTING.md. (C0004)

### Article citations and severity

- **`tf_eu_guard/mapping/registry-aws.yaml::file header`**: NIS2 Art. 21(2) and GDPR Art. 32(1)/44 article letters are verified against Directive (EU) 2022/2555 and Regulation (EU) 2016/679. The reasoning and verification status are in docs/nis2-mapping.md, docs/gdpr-mapping.md and docs/check-mapping-table.md. Severity is authored in the registry because Checkov leaves `severity` null (the pinned version is Checkov 3.4.5). (C0613)
- **`tf_eu_guard/mapping/registry-azure.yaml::file header`**: NIS2 Art. 21(2) and GDPR Art. 32(1)/44 article letters are verified against the Directive and the Regulation, and severity is authored in the registry because Checkov leaves it null. Check IDs must exist in Checkov's Terraform policy registry; `tests/test_registry.py::test_registry_ids_exist_in_checkov` enforces this (the comment's "Checkov 3.3.29" is superseded by the 3.4.5 pin). (C0643)
- **`tf_eu_guard/mapping/registry-gcp.yaml::file header`**: NIS2 Art. 21(2) and GDPR Art. 32(1)/44 article letters are verified against the Directive and the Regulation, and severity is authored in the registry because Checkov leaves it null. Check IDs must exist in Checkov's Terraform policy registry; `tests/test_registry.py::test_registry_ids_exist_in_checkov` enforces this (the comment's "Checkov 3.3.29" is superseded by the 3.4.5 pin). (C0649)
- **`tf_eu_guard/mapping/registry-kubernetes.yaml::file header`**: The registry maps `CKV_K8S_*` checks only, so it does not overlap the AWS, Azure and GCP provider registries, to NIS2 Art. 21(2) and GDPR Art. 32(1). The check IDs are the ones that actually fire against `examples/vulnerable-kubernetes`. Severities are authored here because Checkov leaves `severity` null, following the same risk and remediation pattern as `registry-aws.yaml`. (C0655)
- **`tf_eu_guard/mapping/requirements.py::NIS2_TITLES`**: Art. 21(2) letters (a) to (j) follow Directive (EU) 2022/2555. The titles are the registry's own article titles, reconciled to one wording per letter. (C0666)
- **`tf_eu_guard/mapping/requirements.py::ARTICLE_TITLES`**: Canonical article labels are kept in one table and used by every registry entry and report, so the auditor report does not inherit titles from whichever registry loaded first. (C0668)
- **`tests/test_registry.py::ARTICLE_RE`**: The pattern accepts `Art. N`, `Art. N(n)` and `Art. N(n)(x)`. The bare top-level form exists because GDPR Chapter V transfer articles (for example Art. 44) have no numbered paragraph. `Policy <id>` references use the same registry article field but are explicitly outside the regulatory article inventory. (C0379)
- **`tf_eu_guard/mapping/loader.py::_validate_entry`**: Overlay entries whose article is in the Policy framework and starts with "Policy " are user-defined, so any title is accepted for them instead of the canonical article title. (C0610)

### Registry loading

- **`tf_eu_guard/mapping/loader.py::EXPECTED_REGISTRY_NAMESPACES`**: The namespaces (aws, azure, gcp, kubernetes) are part of the runtime contract. A package missing one cannot produce a complete compliance report, even if the remaining YAML files are individually valid. (C0609)
- **`tf_eu_guard/mapping/loader.py::LoadedRegistry.files`**: The list holds every file read, bundled registries first and then overlays, in load order, because the provenance digest is computed over it. (C0612)
- **`tf_eu_guard/mapping/registry-aws.yaml::CKV_TF_1`**: The cloud-agnostic Checkov module checks (`CKV_TF_*`) live in `registry-aws.yaml` because the registry layout is one file per Terraform provider namespace and the packaged file list is fixed (`tests/test_packaging.py` lists it). Both checks fire on the module call itself, so they are reported even though Checkov does not download remote modules (see docs/limitations.md). They map to NIS2 Art. 21(2)(d). (C0642)

### Graph checks and section rationale in registry-aws.yaml

- **`tf_eu_guard/mapping/registry-aws.yaml::CKV2_AWS_29 and registry-aws.yaml::CKV2_AWS_20`**: Graph checks (CKV2_AWS_29 and CKV2_AWS_51 for API Gateway, CKV2_AWS_20 and CKV2_AWS_28 for ALB/ELBv2) are mapped, not deferred, because the loader keys findings by check ID, so graph findings are enriched the same way as resource-check findings. (C0632, C0635)
- **`tf_eu_guard/mapping/registry-aws.yaml::CKV2_AWS_10`**: The CloudTrail fixture (`examples/end2end/cloudtrail.tf`) is an account-level trail with coverage, integrity, delivery notification, log integration and encryption all left off. CKV2_AWS_10 is a graph check and is mapped because the loader keys findings by check ID. (C0636)
- **`tf_eu_guard/mapping/registry-aws.yaml::CKV_AWS_29`**: The ElastiCache fixture is a Redis replication group used as a session cache. The values it holds are session tokens, so they are simultaneously credentials and personal data. CKV2_AWS_50 is a graph check and is mapped because the loader keys findings by check ID. (C0639)
- **`tf_eu_guard/mapping/registry-aws.yaml::CKV_AWS_87`**: Redshift is a data warehouse that holds the analytics copy of personal data, so exposure and encryption gaps are GDPR-relevant. CKV_AWS_391 is a compound check (username and public access together). CKV_AWS_154 is a graph check and is mapped because the loader keys findings by check ID. (C0640)
- **`tf_eu_guard/mapping/registry-aws.yaml::CKV_AWS_192`**: A WAFv2 ACL that is present but carries no rules and no logging provides no protection. CKV2_AWS_31 is a graph check and is mapped because the loader keys findings by check ID. (C0641)
- **`tf_eu_guard/mapping/registry-aws.yaml::CKV_AWS_149`**: CKV_AWS_149 and the custom `EUGUARD_NIS2_001` check are two halves of one pattern. `EUGUARD_NIS2_001` flags the bad version (a literal password in `aws_db_instance`), and a properly configured Secrets Manager secret is the fix shown in the remediation. (C0634)

### Coverage inventory

- **`tf_eu_guard/mapping/coverage.py::RequirementCoverage.rationale`**: The rationale is free-text justification. For Manual and Not covered it is the documentation of why; for Partial it names what IaC covers and what it does not. (C0606)
- **`tf_eu_guard/mapping/coverage.py::RequirementCoverage.checks`**: The registry check IDs per requirement are populated at load time by `compute_coverage` and are never hand-typed. (C0607)
- **`tf_eu_guard/mapping/requirements.py::CoverageCategory.PROCESS_EVIDENCE`**: No resource check maps to the requirement and the tool's own repeatable CI runs are the evidence. It is distinct from PARTIAL, which implies mapped checks. (C0665)
- **`tf_eu_guard/mapping/requirements.py::REQUIREMENTS (classification)`**: Classifications and rationales are authored once as human judgements of what IaC can structurally show, but every check attributed to a requirement is computed from the live registries, so counts follow when a mapping is added or removed. Classifications were reconciled with docs/nis2-mapping.md and docs/gdpr-mapping.md; for example NIS2 (a) is documented there as organisational and intentionally out of scope, so it carries the honest label "manual" instead of silence. The original comment also cited (g), which `REQUIREMENTS` now classifies as PARTIAL. (C0669)
- **`tf_eu_guard/mapping/requirements.py::REQUIREMENTS (GDPR Art. 44)`**: GDPR Art. 44 is deliberately PARTIAL: the region configuration is evaluable (`EUGUARD_GDPR_002`/`EUGUARD_GDPR_003` for AWS, `EUGUARD_GDPR_004` for Azure and `EUGUARD_GDPR_005` for GCP flag known third-country provider and resource regions for transfer review), but the lawful-transfer analysis is not (docs/gdpr-mapping.md standard). `EUGUARD_POLICY_001`/`EUGUARD_POLICY_002` are separate project-policy controls and are intentionally not part of this regulatory inventory. (C0672)
- **`tests/test_coverage_model.py::test_every_registry_article_is_attributed`**: Supporting legal references such as the GDPR breach definition (Art. 4(12)) and Art. 33 are intentionally outside the Art. 32/44 coverage inventory. Articles with `Framework.POLICY` are reported alongside regulatory findings but are intentionally outside the NIS2/GDPR coverage inventory generated from this module. (C0267, C0268)

### Report identity and remediation text

- **`tests/test_cli_scan.py::test_region_policy_and_transfer_review_are_distinct_live_cli_findings`**: A GDPR-only report contains the third-country transfer review, not the separate project-policy finding for a commercial EU region. (C0239)
- **`tests/test_custom_checks.py::test_k8s_checks_identity`**: The container-env check `K8sContainerEnvHardcodedSecrets` has its own ID (`EUGUARD_NIS2_003`), distinct from the Secret-manifest check (`EUGUARD_NIS2_002`), so a report can tell the rules apart. (C0319)
- **`tests/test_registry_rubric.py::test_query_logging_remediations_clear_checkov`**: The query-logging remediations (`CKV2_AWS_27`, `CKV2_AWS_30`) start with a prose line followed by the HCL snippet. The live test (`TFEG_RUN_CHECKOV=1`) drops the first (prose) line, and the snippet alone, written to a `.tf` file, must pass the check it is attached to. (C0396)
- **`tf_eu_guard/mapping/requirements.py::GDPR_TITLES`**: GDPR requirement keys map to canonical short titles: Art. 32(1)(a) to (d), the Art. 4(12) and Art. 33 breach references, and Art. 44 (transfers), which the custom checks `EUGUARD_GDPR_002` to `EUGUARD_GDPR_005` map to.
- **Debatable mappings from the v0.10.2 review (re-judged 2026-12-12)**: Kept as mapped, because each reading is defensible against the legal text: `EUGUARD_GDPR_002` to `005` (Art. 44 covers any transfer to a third country; adequacy satisfies Chapter V, and HIGH matches the top fine tier), `CKV_AZURE_11` on 21(2)(g) (recital 89 names network segmentation as cyber hygiene), `CKV_K8S_15` on 21(2)(d) (integrity of third-party images, LOW), `CKV_K8S_16` on 21(2)(i) (least privilege) and `CKV_SECRET_6` at HIGH (on IaC files it flags secret-named literals, like `CKV_SECRET_1` to `5`). Changed: `CKV_AZURE_84` and `CKV_GCP_16` GDPR mappings moved to Art. 32(1)(b). Counsel sign-off is still open.

## Consequences

- Every change under `tf_eu_guard/mapping/` is a legal claim and needs the owner review in `.github/CODEOWNERS`; follow the "Quality bar" in CONTRIBUTING.md.
- Keep article letters and titles consistent with `ARTICLE_TITLES` and `NIS2_TITLES` in `requirements.py`. `test_registry_titles_match_canonical_article_table` in tests/test_registry.py checks registry titles against the table.
- Do not hand-type check counts or check lists in coverage data; they come from `compute_coverage`. Edit classifications and rationales only with a reconciled doc reference.
- Keep all four registry namespaces and the packaged file list in step (`test_runtime_registry_rejects_missing_namespace` in tests/test_registry.py and the file list in tests/test_packaging.py).
- Check IDs added to a registry must exist in the pinned Checkov (`test_registry_ids_exist_in_checkov`). Graph checks are mapped like any other check ID.
- Project-policy entries (`Policy <id>` articles, `EUGUARD_POLICY_*`) must stay out of the regulatory coverage inventory; `test_every_registry_article_is_attributed` allows only the listed supporting references.
- The `CKV2_AWS_27` and `CKV2_AWS_30` remediations keep the prose-line-then-snippet shape so the snippet can be tested alone.

## Source comments

<details><summary>C0004 - <code>.github/CODEOWNERS:1-2</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/.github/CODEOWNERS#L1-L2)

```text
# Mapping changes are legal claims; the owner reviews every one of them.
# See the "Quality bar" in CONTRIBUTING.md.
```

</details>

<details><summary>C0239 - <code>tests/test_cli_scan.py:186-187</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tests/test_cli_scan.py#L186-L187)

```text
# A GDPR-only report contains the third-country review, not the separate
# project-policy finding for the commercial EU region.
```

</details>

<details><summary>C0267 - <code>tests/test_coverage_model.py:118-119</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tests/test_coverage_model.py#L118-L119)

```text
# Supporting legal references such as GDPR's breach definition are
# intentionally outside the Art. 32/44 coverage inventory.
```

</details>

<details><summary>C0268 - <code>tests/test_coverage_model.py:123-125</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tests/test_coverage_model.py#L123-L125)

```text
# Project-policy controls are reported alongside regulatory
# findings but are intentionally outside the NIS2/GDPR coverage
# inventory generated by this module.
```

</details>

<details><summary>C0319 - <code>tests/test_custom_checks.py:529</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tests/test_custom_checks.py#L529)

```text
# The container-env check has its own ID so a report can tell the rules apart.
```

</details>

<details><summary>C0379 - <code>tests/test_registry.py:34-37</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tests/test_registry.py#L34-L37)

```text
# "Art. 21(2)(i)", "Art. 32(1)(a)", the sub-point-less "Art. 21(2)", or a bare
# top-level article like "Art. 44" (GDPR Chapter V transfers have no numbered
# paragraph). Project policy references use the same registry article field but
# are explicitly outside the regulatory article inventory.
```

</details>

<details><summary>C0396 - <code>tests/test_registry_rubric.py:187</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tests/test_registry_rubric.py#L187)

```text
# first line is prose
```

</details>

<details><summary>C0606 - <code>tf_eu_guard/mapping/coverage.py:47-48</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tf_eu_guard/mapping/coverage.py#L47-L48)

```text
#: Free-text justification; for Manual/Not covered this IS the
#: documentation of why, for Partial it names what IaC covers vs. not.
```

</details>

<details><summary>C0607 - <code>tf_eu_guard/mapping/coverage.py:50-51</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tf_eu_guard/mapping/coverage.py#L50-L51)

```text
#: Registry check IDs mapped to this requirement — populated at load
#: time by :func:`compute_coverage`, never hand-typed.
```

</details>

<details><summary>C0609 - <code>tf_eu_guard/mapping/loader.py:39-41</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tf_eu_guard/mapping/loader.py#L39-L41)

```text
# These namespaces are part of the runtime contract: a package with one of
# them missing cannot produce a complete compliance report, even if the YAML
# files that remain are individually valid.
```

</details>

<details><summary>C0610 - <code>tf_eu_guard/mapping/loader.py:158</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tf_eu_guard/mapping/loader.py#L158)

```text
# overlay policy articles are user-defined; any title is fine
```

</details>

<details><summary>C0612 - <code>tf_eu_guard/mapping/loader.py:265</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tf_eu_guard/mapping/loader.py#L265)

```text
# every file read, bundled first then overlays, in load order (provenance digest)
```

</details>

<details><summary>C0613 - <code>tf_eu_guard/mapping/registry-aws.yaml:1-9</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tf_eu_guard/mapping/registry-aws.yaml#L1-L9)

```text
# =============================================================================
# AWS Compliance Mapping Registry: Checkov Check ID -> EU Regulations
# =============================================================================
# NIS2 Art. 21(2) and GDPR Art. 32(1)/44 mappings for Checkov AWS checks.
# Article letters verified against Directive (EU) 2022/2555 and Regulation
# (EU) 2016/679 — see docs/nis2-mapping.md, docs/gdpr-mapping.md and
# docs/check-mapping-table.md for the reasoning and verification status.
# Severity is authored here (Checkov 3.4.5 leaves `severity` null).
# =============================================================================
```

</details>

<details><summary>C0632 - <code>tf_eu_guard/mapping/registry-aws.yaml:3087-3091</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tf_eu_guard/mapping/registry-aws.yaml#L3087-L3091)

```text
# -----------------------------------------------------------------------------
# API Gateway  (apigateway.tf)  ->  tracing / logging / caching / deployment hygiene
# -----------------------------------------------------------------------------
# Graph checks CKV2_AWS_29 / CKV2_AWS_51 are mapped below, not deferred: the
# loader keys findings by check ID, so graph findings enrich the same way.
```

</details>

<details><summary>C0634 - <code>tf_eu_guard/mapping/registry-aws.yaml:3355-3361</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tf_eu_guard/mapping/registry-aws.yaml#L3355-L3361)

```text
# -----------------------------------------------------------------------------
# Secrets Manager  (secretsmanager.tf)  ->  secret encryption / rotation
# -----------------------------------------------------------------------------
# CKV_AWS_149 and the custom EUGUARD_NIS2_001 check are two halves of one
# pattern: EUGUARD_NIS2_001 flags the *bad* version (a literal password in
# aws_db_instance), and a properly configured Secrets Manager secret is the
# *fix* — see the remediation below.
```

</details>

<details><summary>C0635 - <code>tf_eu_guard/mapping/registry-aws.yaml:3423-3427</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tf_eu_guard/mapping/registry-aws.yaml#L3423-L3427)

```text
# -----------------------------------------------------------------------------
# ALB / ELBv2  (alb.tf)  ->  transport encryption / logging / availability / hardening
# -----------------------------------------------------------------------------
# Graph checks CKV2_AWS_20 / CKV2_AWS_28 are mapped below, not deferred: the
# loader keys findings by check ID, so graph findings enrich the same way.
```

</details>

<details><summary>C0636 - <code>tf_eu_guard/mapping/registry-aws.yaml:3687-3692</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tf_eu_guard/mapping/registry-aws.yaml#L3687-L3692)

```text
# -----------------------------------------------------------------------------
# CloudTrail  (cloudtrail.tf)  ->  audit logging / integrity / cryptography
# -----------------------------------------------------------------------------
# Account-level trail: coverage, integrity, delivery notification, log
# integration and encryption all left off. CKV2_AWS_10 is a graph check; the
# loader keys findings by check ID, so graph findings enrich the same way.
```

</details>

<details><summary>C0639 - <code>tf_eu_guard/mapping/registry-aws.yaml:4077-4083</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tf_eu_guard/mapping/registry-aws.yaml#L4077-L4083)

```text
# -----------------------------------------------------------------------------
# ElastiCache  (elasticache.tf)  ->  encryption / auth / availability
# -----------------------------------------------------------------------------
# Redis replication group used as a session cache: the values it holds are
# session tokens, so they are simultaneously credentials and personal data.
# CKV2_AWS_50 is a graph check; the loader keys findings by check ID, so graph
# findings enrich the same way.
```

</details>

<details><summary>C0640 - <code>tf_eu_guard/mapping/registry-aws.yaml:4195-4201</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tf_eu_guard/mapping/registry-aws.yaml#L4195-L4201)

```text
# -----------------------------------------------------------------------------
# Redshift  (redshift.tf)  ->  exposure / encryption / logging / routing
# -----------------------------------------------------------------------------
# Data warehouse: holds the analytics copy of personal data, so exposure and
# encryption gaps are GDPR-relevant. CKV_AWS_391 is a compound check (username
# and public access together); CKV_AWS_154 is a graph check. The loader keys
# findings by check ID, so graph findings enrich the same way.
```

</details>

<details><summary>C0641 - <code>tf_eu_guard/mapping/registry-aws.yaml:4337-4342</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tf_eu_guard/mapping/registry-aws.yaml#L4337-L4342)

```text
# -----------------------------------------------------------------------------
# WAFv2  (waf.tf)  ->  edge protection / detection evidence
# -----------------------------------------------------------------------------
# An ACL that is present but carries no rules and no logging provides no
# protection. CKV2_AWS_31 is a graph check; the loader keys findings by check
# ID, so graph findings enrich the same way.
```

</details>

<details><summary>C0642 - <code>tf_eu_guard/mapping/registry-aws.yaml:4433-4440</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tf_eu_guard/mapping/registry-aws.yaml#L4433-L4440)

```text
# -----------------------------------------------------------------------------
# Terraform module supply chain  (any *.tf with a module block)  ->  NIS2 Art. 21(2)(d)
# -----------------------------------------------------------------------------
# Cloud-agnostic Checkov module checks (CKV_TF_*), kept in this file because the
# registry layout is one file per Terraform provider namespace and the packaged
# file list is fixed. Both fire on the module call itself, so they are reported
# even though Checkov does not download remote modules (see docs/limitations.md).
# -----------------------------------------------------------------------------
```

</details>

<details><summary>C0643 - <code>tf_eu_guard/mapping/registry-azure.yaml:1-8</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tf_eu_guard/mapping/registry-azure.yaml#L1-L8)

```text
# =============================================================================
# Azure Compliance Mapping Registry: Checkov Check ID -> EU Regulations
# =============================================================================
# NIS2 Art. 21(2) and GDPR Art. 32(1)/44 mappings for Checkov Azure checks.
# Article letters verified against Directive (EU) 2022/2555 and Regulation
# (EU) 2016/679. Severity is authored here (Checkov leaves it null).
# Check IDs confirmed to exist in Checkov 3.3.29's Terraform policy registry.
# =============================================================================
```

</details>

<details><summary>C0649 - <code>tf_eu_guard/mapping/registry-gcp.yaml:1-8</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tf_eu_guard/mapping/registry-gcp.yaml#L1-L8)

```text
# =============================================================================
# GCP Compliance Mapping Registry: Checkov Check ID -> EU Regulations
# =============================================================================
# NIS2 Art. 21(2) and GDPR Art. 32(1)/44 mappings for Checkov GCP checks.
# Article letters verified against Directive (EU) 2022/2555 and Regulation
# (EU) 2016/679. Severity is authored here (Checkov leaves it null).
# Check IDs confirmed to exist in Checkov 3.3.29's Terraform policy registry.
# =============================================================================
```

</details>

<details><summary>C0655 - <code>tf_eu_guard/mapping/registry-kubernetes.yaml:1-9</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tf_eu_guard/mapping/registry-kubernetes.yaml#L1-L9)

```text
# =============================================================================
# Kubernetes Compliance Mapping Registry: Checkov Check ID -> EU Regulations
# =============================================================================
# NIS2 Art. 21(2) and GDPR Art. 32(1) mappings for Checkov Kubernetes checks
# (CKV_K8S_* namespace — no overlap with the AWS/Azure/GCP provider registries).
# Check IDs are those that actually fire against examples/vulnerable-kubernetes;
# severities are authored here (Checkov leaves `severity` null), following the
# same risk/remediation authoring pattern as registry-aws.yaml.
# =============================================================================
```

</details>

<details><summary>C0665 - <code>tf_eu_guard/mapping/requirements.py:23-24</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tf_eu_guard/mapping/requirements.py#L23-L24)

```text
#: No resource check maps here; the tool's own repeatable CI runs are
#: the evidence. Distinct from PARTIAL, which implies mapped checks.
```

</details>

<details><summary>C0666 - <code>tf_eu_guard/mapping/requirements.py:30-32</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tf_eu_guard/mapping/requirements.py#L30-L32)

```text
#: NIS2 Art. 21(2) letter -> canonical short title. Letters follow
#: Directive (EU) 2022/2555 Art. 21(2)(a)–(j); titles are the registry's
#: own article titles, reconciled to one wording per letter.
```

</details>

<details><summary>C0668 - <code>tf_eu_guard/mapping/requirements.py:59-61</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tf_eu_guard/mapping/requirements.py#L59-L61)

```text
#: Canonical article labels used by every registry entry and report. Keeping
#: these in one table prevents the auditor report from inheriting whichever
#: registry happened to be loaded first.
```

</details>

<details><summary>C0669 - <code>tf_eu_guard/mapping/requirements.py:74-83</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tf_eu_guard/mapping/requirements.py#L74-L83)

```text
# ---------------------------------------------------------------------------
# The inventory. Authored once: classifications and rationales are human
# judgements (they encode what IaC can structurally show), but every
# *check* attributed to a requirement below is computed from the live
# registries — if a mapping is added or removed, the counts follow.
# Classifications were reconciled with docs/nis2-mapping.md and
# docs/gdpr-mapping.md: e.g. (a)/(g) are documented there as
# "organisational, intentionally out of scope", which here is the honest
# label "manual" rather than silence.
# ---------------------------------------------------------------------------
```

</details>

<details><summary>C0672 - <code>tf_eu_guard/mapping/requirements.py:248-252</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tf_eu_guard/mapping/requirements.py#L248-L252)

```text
# Custom check EUGUARD_GDPR_002: known third-country provider region ->
# transfer review signal. EUGUARD_POLICY_001/002 are separate project-policy
# control and is intentionally not part of this regulatory inventory.
# Deliberately the honest mid category: the config is evaluable, the
# lawful-transfer analysis is not (docs/gdpr-mapping.md standard).
```

</details>

<details><summary>GDPR_TITLES note - <code>tf_eu_guard/mapping/requirements.py:41-43</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/4f9c76fa9250b847cfe16e5a7d2db46ccd764069/tf_eu_guard/mapping/requirements.py#L41-L43)

```text
#: GDPR requirement key -> canonical short title. Art. 32(1)(a)–(d) plus
#: the breach-notification/definition references used by registry risk text and
#: Art. 44 (transfers — covered by the custom EUGUARD_GDPR_002 check).
```

</details>
