# Roadmap

Shipped features are listed first, then planned work. Planned items have no
dates or order. Detailed designs for them live in the maintainer's
working notes; the descriptions here are the short form.

## Shipped

### Mapping and checks

- NIS2 Article 21 and GDPR Article 32 mapping, with a requirement-level
  coverage inventory ([`regulatory-coverage.md`](regulatory-coverage.md))
- AWS, Azure and GCP Terraform registries
- Kubernetes support: a manifest-directory scan with its own registry and
  custom checks
- Terraform plan mode (`terraform show -json` files)
- Custom `EUGUARD_*` checks for gaps Checkov does not cover, including
  provider- and resource-level region residency checks

### Reports and CI

- Dev (terminal and HTML), security and auditor reports
- SARIF 2.1.0 for GitHub Code Scanning, with rule help, tags, severity scores
  and fingerprints
- Severity and finding gates for CI, a GitHub Action, and a pre-commit hook
- Container image with provenance and SBOM attestations

### 0.8.0

- Suppression reporting: inline `checkov:skip` comments appear in every report
  with their reason, and `--fail-on-suppressed` can gate on them
- Configurable residency policy (`--residency-policy`, `--allowed-regions`),
  with `eu-eea` as the new default
- Versioned JSON object format (`--json-format object`, schema in
  `tests/schemas/report.schema.json`); the array format is deprecated
- `--exclude` / `--skip-path`, `--allow-partial`, and `--online` for Checkov
- Checks on `--checkov-json` input (parsing errors, version mismatch, missing
  custom checks)
- Offline-by-default scans (Checkov runs with `--skip-download`), a hardened
  Action container, and hash-checked dependency locks
- More AWS regions and a drift check against botocore

### 0.8.1

- OCI image labels link the GHCR package to the repository

### 0.9.0

- Waiver file with owner, reason and expiry, and a "Waived" report section
- Project configuration file, custom and overlay registries
- Baseline and changed-only mode
- List unmapped findings and gate on them
- Requirement evidence matrix in the auditor report and JSON
- Evidence bundle with provenance (`--evidence-dir`)
- Secret scanning through Checkov's secrets framework
- Terraform variable files and `--download-external-modules`
- Markdown and CSV outputs, job summary and Action inputs/outputs
- Versioned JSON schema (v2) and a `diff` command
- Stable Python API (`tf_eu_guard.scan`)
- `explain` subcommand for registry entries

## Planned

These items were deferred from 0.9.0. The N-xx labels are feature IDs from the 0.7.1 review.

### Compliance depth

- Residency engine for Azure, GCP and plan mode, with adequacy-decision
  classification (N-06)
- More regulatory frameworks: Implementing Regulation (EU) 2024/2690, ENISA
  guidance, DORA technical controls, ISO/IEC 27001 Annex A, BSI C5, national
  NIS2 profiles (N-07). Earlier notes listed ISO 27001 and NIST CSF; NIST CSF is
  not currently planned.
- Per-mapping confidence field and a frequency report (N-08)
- Scope GDPR findings by data classification (N-19)

### Inputs and integrations

- More IaC inputs: Helm, Kustomize, CloudFormation, ARM and Bicep, Dockerfiles,
  GitHub Actions workflows (N-09)
- Remaining CI integrations, such as a pull-request comment (N-11)

### Output and API

- Remaining output formats (N-12)
- Registry published in other tools' formats (N-17)
- Report localisation (N-20)

CRA and DORA remain out of scope as product frameworks, as stated in the
README; DORA's technical controls appear above only as a mapping layer.

## Open items

Unfinished work from the
[0.10.2 review](https://github.com/44aayush/tf-eu-guard/blob/4f9c76f/REVIEW.md)
and the 0.11.0 comment cleanup. The F-xx labels are finding IDs from that review.
C0025 and C0057 are comment IDs cited in the [ADRs](adr/README.md).

### Mappings and coverage

- Counsel sign-off on the article mappings (F-06)
- Re-review the other mapping verdicts that section 4 of the review marks
  Debatable; only its (j) rows were re-reviewed (F-06). The Overreaching
  articles have been corrected. The Debatable entries still unchanged are
  `EUGUARD_GDPR_002` to `005`, `CKV_AZURE_84`, `CKV_AZURE_11`, `CKV_GCP_16`,
  `CKV_K8S_15`, `CKV_K8S_16` and `CKV_SECRET_6`
- Grow the Azure and GCP registries (F-07)

### Code and tooling

- Strict mypy (F-14)
- Remove the 56 prose comment lines still in `tools/comment-baseline.json`
- Delete the seven tautological docstrings (the `__init__.py` files of
  `checks`, `mapping` and `reporting`, `cli/app.py::main`, and `_render` in the
  auditor, dev HTML and security reports)
- Reword the Checkov 3.3.29 history note in the
  `tests/test_registry_semantics.py` docstring
- Correct "Checkov 3.3.x" inside the `CHECKOV_BOOTSTRAP` string in
  `tf_eu_guard/checkov/process.py`

### Claims to verify

- C0025 (ADR-0012): two Action invocations in one run cannot reuse an artifact
  name with the pinned upload-artifact release
- C0057 (ADR-0007): LocalStack 4.9 is the last community tag that runs without
  an auth token

### Behaviour and documentation

- Mount only the scan inputs into the Action container instead of the whole
  workspace; a checkout with `path:` is not covered by the `.git` tmpfs (F-04)
- Review the baseline keys used for unmapped suppressions (the detail was lost
  with the review ledger; re-check before acting)
- The `docker run` recipe in `SECURITY.md` needs a `.git` directory in the
  scanned path
- The `--unmapped-severity` help text says the flag has no effect without
  `--fail-on-severity` or `--fail-on-any`, but it also makes
  `--fail-on-suppressed` count suppressed unmapped findings
- `--fail-on-weakening` is deferred until there is a source-trust model
