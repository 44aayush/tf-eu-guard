# ADR-0002: Residency policy and fail-closed region handling

- Status: Accepted
- Date: 2026-12-09
- Recorded from: in-code comments removed in 0.11.0 (see [the comment inventory](https://github.com/44aayush/tf-eu-guard/blob/4f9c76f/docs/comment-cleanup-inventory.md))

## Context

The residency checks decide whether a deployment target is acceptable, and they run as a CI gate. A wrong "pass" is worse than a wrong "fail", so unknown or unprovable regions must not pass silently. The code also separates two questions: the project's residency policy (which regions are allowed) and the GDPR Chapter V third-country review (which regions are known third countries). The region tables are classification data, not legal conclusions, and several of them were verified against external sources on specific dates. These decisions were recorded as comments in the region tables, the residency helpers and their tests.

## Decision

### Policies and allowlists

- **`tf_eu_guard/regions.py::EU_EEA_REGIONS`**: EU/EEA regions (commercial ones plus EUSC) are the default residency policy, `eu-eea`. The `eusc` policy narrows the allowlist to `EUSC_REGIONS`. (C0689)
- **`tf_eu_guard/regions.py::EUSC_REGIONS`**: The set was verified against botocore partition data on 2026-09-08. The EUSC partition currently has one region, `eusc-de-east-1` (Brandenburg, Germany). When AWS launches another EUSC region it must be added here; until then the missing region fails closed. (C0687)
- **`tf_eu_guard/residency.py::allowed_regions_from_env`**: EUSC is an AWS partition, so under the `eusc` policy only AWS uses `EUSC_REGIONS`; Azure and GCP use their EU/EEA tables. Any unrecognised policy value falls back to the strictest allowlist (for AWS `EUSC_REGIONS`, for Azure and GCP an empty allowlist). (C0770, C0771) Marked in code with `# ADR-0002`.
- **`tf_eu_guard/regions.py::EU_EEA_REGIONS and tf_eu_guard/regions.py::EUSC_REGIONS`**: The codes most likely to be mistaken for acceptable targets stay documented, but need no separate enforcement because anything off the active allowlist fails. The commercial EU/EEA `eu-*` regions (eu-central-1, eu-west-1, eu-west-3, eu-north-1, eu-south-1..2) are GDPR-permissible for EU residents, are on the default `eu-eea` allowlist, and fail under `--residency-policy eusc` because they are not part of the Sovereign Cloud. `eu-west-2` (London) and `eu-central-2` (Zurich) carry an `eu-` prefix but are GDPR third countries and are on no allowlist. `eu-isoe-west-1` is the air-gapped AWS ISO-E partition, not commercial AWS. (C0724)
- **`tests/test_custom_checks.py::_COMMERCIAL_EU_PREFIXED_REGIONS and tests/test_custom_checks.py::_EUSC_REGIONS`**: Under the `eusc` policy (pinned by the autouse fixture `_eusc_policy`) every `eu`-prefixed region in the AWS commercial partition fails (verified against the AWS "Regions and Zones" reference and botocore partition data, 2026-09). The six EU/EEA ones are GDPR-permissible but not part of the Sovereign Cloud, and London and Zurich are GDPR third countries on top of that. The only acceptable targets are EUSC partition regions. When AWS launches a new `eu-` region it must be added to the test list to force the classification decision. (C0276, C0277)
- **`tests/test_custom_checks.py::test_region_literal_pass_fail and tests/test_custom_checks.py::test_region_aliased_providers_live`**: Commercial EU regions (for example `aws.frankfurt`) are GDPR-permissible but outside the Sovereign Cloud, so the `eusc` policy fails them. (C0282, C0303)
- **`tests/test_residency.py::test_default_policy_provider_and_clean_fixture_live`**: Under the default `eu-eea` policy a commercial EU region such as eu-central-1 passes. Under the `eusc` policy only `EUSC_REGIONS` are allowed, so the eu-central-1 provider fails. (C0436)
- **`tests/test_residency.py::test_cli_propagates_policy_to_subprocess_env`**: The CLI always passes the residency policy to the Checkov subprocess explicitly (`POLICY_ENV_VAR`, `eu-eea` by default). An ambient policy value in the caller's environment, for example `eusc`, must not leak through. (C0432) Marked in code with `# ADR-0002`.

### Region classification

- **`tests/test_custom_checks.py::test_region_literal_pass_fail`**: The AWS `eu-` prefix is a geographic label, not EU membership. `eu-west-2` (London, UK) fails because the UK left the EU (Brexit), and `eu-central-2` (Zurich, Switzerland) fails because Switzerland is not an EU member. (C0290, C0291, C0292)
- **`tests/test_custom_checks.py::test_region_aliased_providers_live`**: `eu`-prefixed third countries (`aws.london`, `aws.zurich`) must produce findings on each provider's own alias. (C0302)
- **`tf_eu_guard/regions.py::UNCLASSIFIED_AWS_REGIONS`**: `eu-isoe-west-1` is an isolated (ISO-E) partition region located in Europe. Calling it a third-country transfer would be an unsupported legal claim, so `EUGUARD_GDPR_002`/`EUGUARD_GDPR_003` leave it UNKNOWN. It is on no residency allowlist, so the residency policy checks (`EUGUARD_POLICY_001`/`EUGUARD_POLICY_002`) still fail it. It is listed in this set so `tools/check_region_drift.py` treats it as accounted for. (C0718)
- **`tests/test_custom_checks.py::test_region_literal_pass_fail (eu-isoe-west-1 case)`**: `eu-isoe-west-1` shares the `eu-` prefix but belongs to an air-gapped partition, not commercial AWS, and fails. (C0294)
- **`tf_eu_guard/regions.py::KNOWN_AWS_REGIONS`**: The set must stay in sync with botocore; `tools/check_region_drift.py` reports drift. It is a classification table, not a legal conclusion: a failed transfer-review check means Chapter V safeguards need review. Region codes not listed, including unresolved variables and malformed strings, stay UNKNOWN for that check instead of being labelled third countries. (C0719)
- **`tf_eu_guard/regions.py::AZURE_KNOWN_LOCATIONS`**: The set adds known third-country locations (the UK and Switzerland are GDPR third countries) to the EU/EEA locations. It is a classification table, not a legal conclusion, and locations not listed stay UNKNOWN for the Chapter V check. (C0701)
- **`tf_eu_guard/regions.py::GCP_KNOWN_LOCATIONS`**: The set adds known third-country locations (London and Zurich are GDPR third countries) to the EU/EEA locations. Locations not listed stay UNKNOWN for the Chapter V check. (C0715)
- **`tf_eu_guard/regions.py::AZURE_EU_EEA_LOCATIONS`**: Azure `location` values are compared in normalised form (lower case, no spaces, hyphens or underscores), so "West Europe" equals "westeurope". The table follows the Microsoft Learn Azure regions list (verified 2026-11-27). Newer EU regions that are not on that list (`finlandcentral`, `greececentral`) are left out on purpose: they fail the residency policy check, the safe direction for a fail-closed gate, until they are verified, and they are not classified as third countries for the Chapter V review. (C0696) Marked in code with `# ADR-0002`.
- **`tf_eu_guard/regions.py::GCP_EU_EEA_LOCATIONS`**: The table follows the Google Cloud regions and zones page (verified 2026-11-27). Regions, zones and multi-regions are compared in normalised form (lower case, a zone maps to its region, "EU" equals "eu"). Dual-regions such as `eur4` could not be verified, so they are left out: they fail the residency policy check (fail closed) and stay undecided for the Chapter V review. `europe`, the Artifact Registry multi-region, is also listed; its source is Google's Artifact Registry repository locations page (https://docs.cloud.google.com/artifact-registry/docs/repositories/repo-locations), verified 2026-12-10. It is a classification table, not a legal conclusion. (C0702) Marked in code with `# ADR-0002`.

### Fail-closed and UNKNOWN handling

- **`tests/test_custom_checks.py::test_region_literal_pass_fail`**: Invalid or non-existent region strings fail closed. EUSC region codes are pinned exactly, so a near-miss such as `eusc-de-1` fails. (C0295, C0296)
- **`tests/test_custom_checks.py::test_region_literal_pass_fail and tests/test_custom_checks.py::test_region_aliased_providers_live`**: Unresolved variable references fail closed: a deployment target that cannot be proven statically is flagged, not waved through. This includes an unresolved region variable with no default. Checkov renders a bare reference as raw text (`var.region`) without a `${}` wrapper, so the test covers both forms. (C0297, C0305) Marked in code with `# ADR-0002`.
- **`tf_eu_guard/checks/gdpr/aws_residency.py::EURegionEnforcement.scan_provider_conf`**: A provider block with no `region` returns UNKNOWN because the region is inherited at apply time. A blank or non-string region also returns UNKNOWN because it gives no usable signal either way. (C0298, C0540, C0541)
- **`tf_eu_guard/checks/regions_conf.py::collect_regions`**: An unresolved Backup vault ARN (variable or interpolation) names no region, so it yields no region reference. S3 replication destinations are not resolvable statically, so `aws_s3_bucket_replication_configuration` destinations yield no region either. (C0560, C0430)

### Unset-region findings

- **`tf_eu_guard/cli/pipeline.py::load_scan_findings`**: For Terraform the unset-region warning stays in the CI log because it carries the plan-mode hint. The same condition also becomes one registry-backed finding per cloud so a gate can act on it. (C0583)
- **`tf_eu_guard/cli/pipeline.py::load_scan_findings (region-unset finding injection)`**: Region-unset findings are appended only after both the AWS and GCP predicates ran, so one injected finding cannot steer the other. (C0584) Marked in code with `# ADR-0002`.
- **`tf_eu_guard/mapping/registry-aws.yaml::EUGUARD_POLICY_005 and tf_eu_guard/mapping/registry-gcp.yaml::EUGUARD_POLICY_006`**: `EUGUARD_POLICY_005` (no AWS provider region in source) and `EUGUARD_POLICY_006` (no GCP provider region or resource location in source) are injected by the scan pipeline (`residency.aws_region_unset_finding` and `residency.gcp_region_unset_finding`). They are not Checkov check classes. (C0620, C0654)
- **`tf_eu_guard/residency.py::_MODULE_PREFIX`**: Only the resource-type segment counts: leading `module.<name>[index].` hops are skipped so a module called `aws_bridge` does not look like an AWS resource. `data.` sources are still matched, as they were before. (C0367, C0368, C0768)
- **`tf_eu_guard/residency.py::_GCP_GLOBAL_IAM_PARENTS`**: Global GCP resource types have no region, location or zone argument, so a scan with only such resources says nothing about where anything deploys. They never count as evidence of an unset region (`EUGUARD_POLICY_006`). Entries are type names without the `google_` prefix, matched in full. IAM types are listed by parent family because many other `google_*_iam_*` types (Cloud Run, Compute instances and subnetworks, Dataplex, and others) take an optional location, region or zone that falls back to the provider, so they stay counted. The families were checked against the provider docs for a missing location argument. (C0769)
- **`tests/test_region_unset_finding.py::_GLOBAL_GCP_RESOURCES, tests/test_region_unset_finding.py::_LOCATED_GCP_RESOURCES and tests/test_region_unset_finding.py::_NEW_GLOBAL_GCP_TYPES`**: Global, location-less GCP resource types never imply an unset region, while types that carry an optional location, region or zone falling back to the provider stay counted. `_NEW_GLOBAL_GCP_TYPES` lists compute types whose provider docs (resource pages on the provider's main branch) show no top-level region, location or zone argument. `google_compute_instance_template` (optional region), `google_compute_image` (storage_locations) and `google_compute_snapshot` (storage_locations, zone) are deliberately not listed. (C0374, C0375, C0376)
- **`tf_eu_guard/residency.py::_unset_region_resources`**: If the custom checks did not run, or were not part of the file, the absence of a policy result says nothing about the region, so no unset-region resources are reported. (C0772)
- **`tests/test_region_unset_finding.py::test_gcp_no_region_finding_matches_warning`**: An `EUGUARD` result for another cloud (`EUGUARD_POLICY_003`) proves the custom checks ran, so the GCP warning and finding treat the custom checks as loaded. (C0372)
- **`tests/test_residency.py::test_gcp_region_unset_warning_checkov_json_semantics`**: For `--checkov-json` input with no `EUGUARD_*` result at all, the custom checks may not have run, so `residency.gcp_region_unset_warning` returns None instead of warning. Any `EUGUARD_*` result, even for another cloud, shows that they ran. (C0438)
- **`tests/test_residency.py::test_region_warning_live_scan_without_any_euguard_result_fires`**: With no provider block every `EUGUARD` check is UNKNOWN and Checkov omits it, so a live scan (which loads the custom checks itself) can legitimately have no `EUGUARD_*` result. `residency.aws_region_unset_warning(custom_checks_loaded=True)` must still fire in that case. (C0437)

### Region locations

The region tables in `tf_eu_guard/regions.py` carry codes only. These are the locations recorded
for the codes that are easy to misread:

| Code | Location |
| --- | --- |
| `eusc-de-east-1` | AWS European Sovereign Cloud (Brandenburg, Germany) |
| `eu-central-1` | Frankfurt, Germany |
| `eu-north-1` | Stockholm, Sweden |
| `eu-south-1` | Milan, Italy |
| `eu-south-2` | Aragon, Spain |
| `eu-west-1` | Dublin, Ireland |
| `eu-west-3` | Paris, France |
| `northeurope` | Ireland |
| `westeurope` | Netherlands |
| `belgiumcentral` | Brussels |
| `denmarkeast` | Copenhagen |
| `europe-west1` | Belgium |
| `europe-west3` | Frankfurt |
| `europe-west4` | Netherlands |
| `europe-west8` | Milan |
| `europe-west9` | Paris |
| `europe-west10` | Berlin |
| `europe-west12` | Turin |
| `europe-north1` | Finland |
| `europe-north2` | Stockholm |
| `europe-central2` | Warsaw |
| `europe-southwest1` | Madrid |
| `eu` | multi-region |
| `europe-west2` | London |
| `europe-west6` | Zurich |
| `ap-east-2` | Taipei |
| `ap-southeast-6` | New Zealand |
| `eu-central-2` | Zurich, Switzerland |
| `eu-west-2` | London, United Kingdom |

## Consequences

- Do not change the default policy (`eu-eea`) or the `eusc` narrowing in `regions.py` and `residency.allowed_regions_from_env` without revisiting this ADR.
- Unrecognised policy values, invalid custom region lists, unresolved variables and invalid region strings must keep failing closed. Make "unknown" results explicit UNKNOWN, not PASS.
- Adding a region to `EUSC_REGIONS`, `KNOWN_AWS_REGIONS` or the Azure and GCP tables needs a verification source and date. Run `tools/check_region_drift.py` for AWS drift.
- `tests/test_custom_checks.py::_COMMERCIAL_EU_PREFIXED_REGIONS` is meant to break when AWS adds an `eu-` region; update it together with the classification decision.
- Do not label a region a third country without a supported legal basis; keep `eu-isoe-west-1` UNKNOWN for `EUGUARD_GDPR_002`/`EUGUARD_GDPR_003` while it fails the residency policy.
- `EUGUARD_POLICY_005` and `EUGUARD_POLICY_006` are injected by the pipeline, not Checkov check classes; a new region-unset predicate must not be influenced by another one.
- Enforcing tests: `test_region_literal_pass_fail`, `test_region_undecidable_is_unknown`, `test_region_aliased_providers_live` (tests/test_custom_checks.py), `test_cli_propagates_policy_to_subprocess_env` (tests/test_residency.py) and the tests in tests/test_region_unset_finding.py.

## Source comments

<details><summary>C0276 - <code>tests/test_custom_checks.py:51-56</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tests/test_custom_checks.py#L51-L56)

```text
# Every "eu"-prefixed region in AWS's commercial partition (verified against
# the AWS "Regions and Zones" reference and botocore's partition data,
# 2026-09). Under this project's EUSC-only policy ALL of them fail: the six
# EU/EEA ones are GDPR-permissible but not part of the Sovereign Cloud, and
# London/Zurich are GDPR third countries on top of that. When AWS launches
# a new eu- region, add it here to force the classification decision.
```

</details>

<details><summary>C0277 - <code>tests/test_custom_checks.py:68-69</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tests/test_custom_checks.py#L68-L69)

```text
# The only acceptable deployment targets: regions of the AWS European
# Sovereign Cloud (EUSC partition in botocore's endpoint data).
```

</details>

<details><summary>C0282 - <code>tests/test_custom_checks.py:80-81</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tests/test_custom_checks.py#L80-L81)

```text
# Commercial EU regions: GDPR-permissible, but outside the Sovereign
# Cloud — this project's policy fails them.
```

</details>

<details><summary>C0290 - <code>tests/test_custom_checks.py:89</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tests/test_custom_checks.py#L89)

```text
# "eu-" is a geographic label, not EU membership
```

</details>

<details><summary>C0291 - <code>tests/test_custom_checks.py:90</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tests/test_custom_checks.py#L90)

```text
# London, UK (Brexit)
```

</details>

<details><summary>C0292 - <code>tests/test_custom_checks.py:91</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tests/test_custom_checks.py#L91)

```text
# Zurich, Switzerland
```

</details>

<details><summary>C0294 - <code>tests/test_custom_checks.py:96</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tests/test_custom_checks.py#L96)

```text
# Air-gapped partition sharing the eu- prefix — not commercial AWS
```

</details>

<details><summary>C0295 - <code>tests/test_custom_checks.py:98</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tests/test_custom_checks.py#L98)

```text
# Invalid / non-existent region strings fail closed
```

</details>

<details><summary>C0296 - <code>tests/test_custom_checks.py:100</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tests/test_custom_checks.py#L100)

```text
# wrong EUSC code — pinned exactly
```

</details>

<details><summary>C0297 - <code>tests/test_custom_checks.py:101-104</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tests/test_custom_checks.py#L101-L104)

```text
# Unresolved variable references fail closed: a deployment target
# that can't be proven statically is flagged, not waved through.
# Checkov renders a bare reference as raw text ("var.region") —
# no ${} wrapper.
```

</details>

<details><summary>C0298 - <code>tests/test_custom_checks.py:118</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tests/test_custom_checks.py#L118)

```text
# no region → inherited at apply time
```

</details>

<details><summary>C0302 - <code>tests/test_custom_checks.py:199</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tests/test_custom_checks.py#L199)

```text
# eu-prefixed third countries must produce findings on their own alias.
```

</details>

<details><summary>C0303 - <code>tests/test_custom_checks.py:202</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tests/test_custom_checks.py#L202)

```text
# Commercial EU region: GDPR-permissible, but outside the Sovereign Cloud.
```

</details>

<details><summary>C0305 - <code>tests/test_custom_checks.py:206</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tests/test_custom_checks.py#L206)

```text
# Unresolved variable with no default: fail closed, don't silently pass.
```

</details>

<details><summary>C0367 - <code>tests/test_region_unset_finding.py:288</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tests/test_region_unset_finding.py#L288)

```text
# Only the resource-type segment counts: a module called aws_bridge is not an AWS resource.
```

</details>

<details><summary>C0368 - <code>tests/test_region_unset_finding.py:307</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tests/test_region_unset_finding.py#L307)

```text
# data sources counted before, kept consistent
```

</details>

<details><summary>C0372 - <code>tests/test_region_unset_finding.py:401</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tests/test_region_unset_finding.py#L401)

```text
# an EUGUARD result for another cloud (policy 003) proves the custom checks ran
```

</details>

<details><summary>C0374 - <code>tests/test_region_unset_finding.py:536</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tests/test_region_unset_finding.py#L536)

```text
# --- global (location-less) GCP resource types never imply an unset region ---
```

</details>

<details><summary>C0375 - <code>tests/test_region_unset_finding.py:554</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tests/test_region_unset_finding.py#L554)

```text
# Types that carry an optional location, region or zone (falling back to the provider) stay counted.
```

</details>

<details><summary>C0376 - <code>tests/test_region_unset_finding.py:572-574</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tests/test_region_unset_finding.py#L572-L574)

```text
# Compute types whose provider docs (resource pages on the provider's main branch) show no top-level
# region, location or zone argument. Not listed: google_compute_instance_template (optional region),
# google_compute_image (storage_locations) and google_compute_snapshot (storage_locations, zone).
```

</details>

<details><summary>C0430 - <code>tests/test_residency.py:116</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tests/test_residency.py#L116)

```text
# S3 replication destinations are not resolvable statically.
```

</details>

<details><summary>C0432 - <code>tests/test_residency.py:190</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tests/test_residency.py#L190)

```text
# ambient value must not leak
```

</details>

<details><summary>C0436 - <code>tests/test_residency.py:280</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tests/test_residency.py#L280)

```text
# eu-central-1 provider fails only under the eusc policy.
```

</details>

<details><summary>C0437 - <code>tests/test_residency.py:351-352</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tests/test_residency.py#L351-L352)

```text
# No provider block: every EUGUARD check is UNKNOWN and omitted, so a live scan (which
# loads the custom checks itself) legitimately has no EUGUARD_* result.
```

</details>

<details><summary>C0438 - <code>tests/test_residency.py:410</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tests/test_residency.py#L410)

```text
# --checkov-json without any EUGUARD_* result: the custom checks may not have run.
```

</details>

<details><summary>C0540 - <code>tf_eu_guard/checks/gdpr/aws_residency.py:80</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tf_eu_guard/checks/gdpr/aws_residency.py#L80)

```text
# Region not set on this provider block → inherited at apply time.
```

</details>

<details><summary>C0541 - <code>tf_eu_guard/checks/gdpr/aws_residency.py:84</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tf_eu_guard/checks/gdpr/aws_residency.py#L84)

```text
# Blank / non-string → no usable signal either way.
```

</details>

<details><summary>C0560 - <code>tf_eu_guard/checks/regions_conf.py:90</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tf_eu_guard/checks/regions_conf.py#L90)

```text
# An unresolved ARN (variable or interpolation) names no region.
```

</details>

<details><summary>C0583 - <code>tf_eu_guard/cli/pipeline.py:221-222</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tf_eu_guard/cli/pipeline.py#L221-L222)

```text
# The warning stays for the CI log (it carries the plan-mode hint); the same condition
# also becomes one registry-backed finding per cloud, so a gate can act on it.
```

</details>

<details><summary>C0584 - <code>tf_eu_guard/cli/pipeline.py:236</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tf_eu_guard/cli/pipeline.py#L236)

```text
# Appended after both predicates ran, so one injected finding cannot steer the other.
```

</details>

<details><summary>C0620 - <code>tf_eu_guard/mapping/registry-aws.yaml:858-870</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tf_eu_guard/mapping/registry-aws.yaml#L858-L870)

```text
# -----------------------------------------------------------------------------
# Custom tf-eu-guard checks (Phase 3)  ->  EU-specific requirements not covered
# by stock Checkov policies. Implemented under tf_eu_guard/checks/ and loaded via
# `--external-checks-dir tf_eu_guard/checks` (wired into checkov_runner.py).
#   EUGUARD_POLICY_001  provider-level residency policy (eu-eea | eusc | custom)
#   EUGUARD_POLICY_002  resource-level regions (region arg, replicas, copy vaults)
#   EUGUARD_POLICY_005  no AWS provider region in source: injected by the scan pipeline
#                       (residency.aws_region_unset_finding), not a Checkov check class
#   EUGUARD_GDPR_001    DEPRECATED alias of EUGUARD_POLICY_001 (0.7.x JSON)
#   EUGUARD_GDPR_002    known third-country provider region: Chapter V review
#   EUGUARD_GDPR_003    known third-country resource region: Chapter V review
#   EUGUARD_NIS2_001    hardcoded secrets in IaC (NIS2 secure development)
# -----------------------------------------------------------------------------
```

</details>

<details><summary>C0654 - <code>tf_eu_guard/mapping/registry-gcp.yaml:441-447</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tf_eu_guard/mapping/registry-gcp.yaml#L441-L447)

```text
# -----------------------------------------------------------------------------
# Custom tf-eu-guard checks (checks/gdpr/gcp_residency.py)
#   EUGUARD_POLICY_004  provider region / resource location within the residency policy
#   EUGUARD_POLICY_006  no GCP provider region or resource location in source: injected by the
#                       scan pipeline (residency.gcp_region_unset_finding), not a Checkov check class
#   EUGUARD_GDPR_005    known third-country GCP location: Chapter V review
# -----------------------------------------------------------------------------
```

</details>

<details><summary>C0687 - <code>tf_eu_guard/regions.py:12-16</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tf_eu_guard/regions.py#L12-L16)

```text
# Regions of the AWS European
# Sovereign Cloud. Verified against botocore's partition data on 2026-09-08
# (the EUSC partition's region code is ``eusc-de-east-1`` — Brandenburg,
# Germany). When AWS launches a second EUSC region, add it here — a missing
# region fails closed until then.
```

</details>

<details><summary>C0689 - <code>tf_eu_guard/regions.py:23-24</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tf_eu_guard/regions.py#L23-L24)

```text
# EU/EEA regions: commercial ones plus EUSC. This is the default residency
# policy (``eu-eea``); the ``eusc`` policy narrows it to EUSC_REGIONS.
```

</details>

<details><summary>C0696 - <code>tf_eu_guard/regions.py:39-46</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tf_eu_guard/regions.py#L39-L46)

```text
# Azure locations. Azure `location` values are compared in normalised form
# (lower case, no spaces, hyphens or underscores): "West Europe" == "westeurope".
# Source: Microsoft Learn, Azure regions list
# (https://learn.microsoft.com/en-us/azure/reliability/regions-list), verified 2026-11-27.
# Newer EU regions that are not on that list (finlandcentral, greececentral) are
# deliberately left out: they fail the residency policy check, the safe direction for a
# fail-closed gate, until they are verified, and they are not classified as
# third countries for the Chapter V review.
```

</details>

<details><summary>C0701 - <code>tf_eu_guard/regions.py:68-70</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tf_eu_guard/regions.py#L68-L70)

```text
# EU/EEA locations plus known third-country ones (the UK and Switzerland are
# GDPR third countries). A classification table, not a legal conclusion;
# locations not listed stay UNKNOWN for the Chapter V check.
```

</details>

<details><summary>C0702 - <code>tf_eu_guard/regions.py:125-131</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tf_eu_guard/regions.py#L125-L131)

```text
# Source: Google Cloud regions and zones
# (https://docs.cloud.google.com/compute/docs/regions-zones), verified 2026-11-27.
# GCP locations. Regions, zones and multi-regions are compared in normalised
# form (lower case; a zone maps to its region; "EU" == "eu"). Dual-regions such
# as `eur4` could not be verified, so they are left out: they fail the
# residency policy check (fail closed) and stay undecided for the Chapter V
# review. A classification table, not a legal conclusion.
```

</details>

<details><summary>C0715 - <code>tf_eu_guard/regions.py:149-150</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tf_eu_guard/regions.py#L149-L150)

```text
# EU/EEA locations plus known third-country ones (London and Zurich are GDPR
# third countries). Locations not listed stay UNKNOWN for the Chapter V check.
```

</details>

<details><summary>C0718 - <code>tf_eu_guard/regions.py:201-206</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tf_eu_guard/regions.py#L201-L206)

```text
# Regions AWS lists that are deliberately NOT classified as known third
# countries. eu-isoe-west-1 is an isolated (ISO-E) partition region located in
# Europe; calling it a third-country transfer would be an unsupported legal
# claim, so GDPR_002/003 leave it UNKNOWN. It is on no residency allowlist, so
# the residency policy checks (POLICY_001/002) still FAIL it. Listed here so
# tools/check_region_drift.py treats it as accounted for.
```

</details>

<details><summary>C0719 - <code>tf_eu_guard/regions.py:209-214</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tf_eu_guard/regions.py#L209-L214)

```text
# Keep in sync with botocore: tools/check_region_drift.py reports drift.
# Region codes known to AWS but outside the EU/EEA allowlist above. This is a
# classification table, not a legal conclusion: a failed transfer-review
# check means that Chapter V safeguards need review. Region codes not known
# here (including unresolved variables and malformed strings) remain UNKNOWN
# for that check rather than being labelled third countries.
```

</details>

<details><summary>C0724 - <code>tf_eu_guard/regions.py:259-267</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tf_eu_guard/regions.py#L259-L267)

```text
# Regions deliberately NOT on the allowlist, kept documented because they are
# the codes most likely to be mistaken for acceptable targets (no separate
# enforcement needed — anything off the allowlist fails):
#   eu-central-1..2, eu-west-1..3, eu-north-1, eu-south-1..2
#                     Commercial "Europe" regions — GDPR-permissible for EU
#                     residents, but NOT part of the Sovereign Cloud.
#   eu-west-2         London, United Kingdom — GDPR third country (Brexit).
#   eu-central-2      Zurich, Switzerland — GDPR third country (never a member).
#   eu-isoe-west-1    AWS ISO-E — air-gapped partition, not commercial AWS.
```

</details>

<details><summary>C0768 - <code>tf_eu_guard/residency.py:44-46</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tf_eu_guard/residency.py#L44-L46)

```text
# Only the resource-type segment counts: leading `module.<name>[index].` hops are skipped so a
# module called aws_bridge does not look like an AWS resource. `data.` sources are kept, as
# they matched before.
```

</details>

<details><summary>C0769 - <code>tf_eu_guard/residency.py:49-55</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tf_eu_guard/residency.py#L49-L55)

```text
# Global GCP resource types: none of these has a region, location or zone argument, so a scan
# with only such resources says nothing about where anything deploys. They never count as
# evidence of an unset region (EUGUARD_POLICY_006). Each entry is a type name without the
# `google_` prefix, matched in full. The IAM types are listed by parent family: many other
# `google_*_iam_*` types (Cloud Run, Compute instances and subnetworks, Dataplex, ...) do take an
# optional location, region or zone that falls back to the provider, so they stay counted. The
# families below were checked against the provider docs for a missing location argument.
```

</details>

<details><summary>C0770 - <code>tf_eu_guard/residency.py:134</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tf_eu_guard/residency.py#L134)

```text
# EUSC is an AWS partition: Azure and GCP use their EU/EEA tables.
```

</details>

<details><summary>C0771 - <code>tf_eu_guard/residency.py:136</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tf_eu_guard/residency.py#L136)

```text
# Any unrecognised value: strictest allowlist.
```

</details>

<details><summary>C0772 - <code>tf_eu_guard/residency.py:168-169</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tf_eu_guard/residency.py#L168-L169)

```text
# The custom checks did not run (or were not part of this file): the absence of a
# policy result says nothing about the region.
```

</details>

<details><summary>Region location labels - <code>tf_eu_guard/regions.py:14-218</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/4f9c76fa9250b847cfe16e5a7d2db46ccd764069/tf_eu_guard/regions.py#L14-L218)

```text
"eusc-de-east-1",  # AWS European Sovereign Cloud (Brandenburg, Germany)
"eu-central-1",  # Frankfurt, Germany
"eu-north-1",  # Stockholm, Sweden
"eu-south-1",  # Milan, Italy
"eu-south-2",  # Aragon, Spain
"eu-west-1",  # Dublin, Ireland
"eu-west-3",  # Paris, France
"northeurope",  # Ireland
"westeurope",  # Netherlands
"belgiumcentral",  # Brussels
"denmarkeast",  # Copenhagen
"europe-west1",  # Belgium
"europe-west3",  # Frankfurt
"europe-west4",  # Netherlands
"europe-west8",  # Milan
"europe-west9",  # Paris
"europe-west10",  # Berlin
"europe-west12",  # Turin
"europe-north1",  # Finland
"europe-north2",  # Stockholm
"europe-central2",  # Warsaw
"europe-southwest1",  # Madrid
"eu",  # multi-region
"europe-west2",  # London
"europe-west6",  # Zurich
"ap-east-2",  # Taipei
"ap-southeast-6",  # New Zealand
"eu-central-2",  # Zurich, Switzerland
"eu-west-2",  # London, United Kingdom
```

</details>

<details><summary>Region case labels - <code>tests/test_custom_checks.py:64-72</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/4f9c76fa9250b847cfe16e5a7d2db46ccd764069/tests/test_custom_checks.py#L64-L72)

```text
("eusc-de-east-1", CheckResult.PASSED),  # Brandenburg, Germany
("eu-central-1", CheckResult.FAILED),  # Frankfurt
("eu-west-1", CheckResult.FAILED),  # Ireland
("eu-west-3", CheckResult.FAILED),  # Paris
("eu-north-1", CheckResult.FAILED),  # Stockholm
("eu-south-1", CheckResult.FAILED),  # Milan
("eu-south-2", CheckResult.FAILED),  # Spain
```

</details>
