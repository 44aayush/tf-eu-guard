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
  `tf_eu_guard/schemas/report.schema.json`); the array format is deprecated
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

### 0.10.0

- Azure and GCP region residency checks; the resource-level ones also run in
  plan mode
- `--unmapped-severity` counts unmapped findings at a chosen severity in the
  severity gates, and `--max-waiver-days` refuses waivers that expire too far ahead
- Generated Checkov coverage inventory ([`checkov-coverage.md`](checkov-coverage.md))
- Opt-in emulator tests against LocalStack

### 0.10.2

- Debian security updates applied when the container image is built

### 0.11.0

- `--output json` prints the versioned object by default
- Config and waiver files in the scan root are read only with `--discover`
- Trusted waiver and baseline inputs for the Action, and suppression gating on
  pull requests by default
- Release images also tagged by commit SHA, so an Action pinned to a commit can
  verify its image
- Corrected NIS2 and GDPR article mappings; the `EUGUARD_GDPR_001` alias is removed

## Planned

These items were deferred from 0.9.0. The N-xx labels are feature IDs from the 0.7.1 review.

### Compliance depth

- Residency checks in plan mode for provider regions set through variables or in
  child modules (literal root-module regions are already checked), and
  adequacy-decision classification (N-06)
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
[0.10.2 review](https://github.com/44aayush/tf-eu-guard/blob/4f9c76fa9250b847cfe16e5a7d2db46ccd764069/REVIEW.md).
The F-xx labels are finding IDs from that review.

- Counsel sign-off on the article mappings (F-06)
- Grow the Azure and GCP registries (F-07)
- The Action mounts the whole workspace read-only into the scan container. Mounting
  only the scan inputs (the F-04 remainder) needs a design first: local modules
  outside `path` would stop resolving and their findings would be lost
- `--fail-on-weakening` is deferred until there is a source-trust model
