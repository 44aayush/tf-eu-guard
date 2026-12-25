# Architecture Decision Records

Each ADR records decisions that the code cannot express on its own: security
trade-offs, regulatory interpretations, fail-closed behaviour, Checkov quirks,
ordering constraints. ADR-0001 to ADR-0012 were recorded in 0.11.0 from in-code
comments (see [ADR-0013](0013-comment-policy-and-ratchet.md)); code that is easy to
break by accident carries a one-line `# ADR-NNNN` pointer to the relevant record.

Format: Context / Decision / Consequences, plus the verbatim source comments with
permalinks. New ADRs take the next free number.

Review labels in these records refer to two reviews kept in git history: `TEG-nn` and `E13`
to the [v0.9.0 review](https://github.com/44aayush/tf-eu-guard/blob/5916b3d617b2c6ea0897bde8f3031179c2c06f27/REVIEW.md), `F-nn` to the
[v0.10.2 review](https://github.com/44aayush/tf-eu-guard/blob/4f9c76fa9250b847cfe16e5a7d2db46ccd764069/REVIEW.md).

| ADR | Title |
| --- | --- |
| [0001](0001-checkov-integration-constraints.md) | Checkov integration constraints |
| [0002](0002-residency-policy-and-fail-closed-region-handling.md) | Residency policy and fail-closed region handling |
| [0003](0003-secret-detection-scope-and-redaction.md) | Secret detection scope and redaction |
| [0004](0004-report-output-contracts-and-untrusted-output.md) | Report output contracts and untrusted output |
| [0005](0005-registry-authoring-and-citation-conventions.md) | Registry authoring and citation conventions |
| [0006](0006-cli-behaviour-contracts.md) | CLI behaviour contracts |
| [0007](0007-ci-workflow-hardening.md) | CI workflow hardening |
| [0008](0008-github-action-trust-boundaries.md) | GitHub Action trust boundaries |
| [0009](0009-release-pipeline-guards.md) | Release pipeline guards |
| [0010](0010-packaging-image-and-lock-files.md) | Packaging, image and lock files |
| [0011](0011-developer-tooling-and-smoke-guards.md) | Developer tooling and smoke guards |
| [0012](0012-test-suite-design-constraints.md) | Test-suite design constraints |
| [0013](0013-comment-policy-and-ratchet.md) | Comment policy and the comment ratchet |
