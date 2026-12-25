# NIS2 Article 21 Mapping

**Regulation**: Directive (EU) 2022/2555 (NIS2), Article 21 — *Cybersecurity
risk-management measures*. Transposition deadline: 17 October 2024.

Article 21(1) requires essential and important entities to take *appropriate and
proportionate* technical, operational and organisational measures, taking into
account the state of the art, cost of implementation, and the entity's size and
exposure. Article 21(2) lists the minimum measures, points (a)–(j).

This document maps the subset of those measures that are **verifiable from
Terraform infrastructure configuration** to the Checkov checks in
[`registry-aws.yaml`](../tf_eu_guard/mapping/registry-aws.yaml). See
[`check-mapping-table.md`](check-mapping-table.md) for the full matrix.

> **Scope & honesty.** tf-eu-guard verifies *infrastructure configuration only*.
> NIS2 Article 21 is largely about **policies and procedures**: governance,
> training, supply-chain contracts, incident-response playbooks. No linter
> can assess these. Passing every check below is necessary evidence but does not
> prove compliance. Point (a) risk analysis is organisational and intentionally out of
> scope. Points (d) supply-chain security and (g) cyber hygiene/training are mostly
> organisational and only partly evidenced by configuration checks
> (see [regulatory-coverage.md](regulatory-coverage.md)).

---

### NIS2 Article 21(2)(b) — Incident handling

**Legal requirement** (paraphrased):
> Measures for the detection, analysis, containment, response to, and recovery from
> cybersecurity incidents.

**Infrastructure controls** — you cannot analyse an incident you never recorded.
The linter checks that the telemetry needed for detection and forensics exists:

| Check | Control |
|-------|---------|
| CKV_AWS_18 | S3 server access logging enabled |
| CKV_AWS_129 | RDS engine logs exported to CloudWatch |
| CKV2_AWS_11 | VPC flow logging enabled on all VPCs |

**Evidence**: A green result demonstrates that object-access, database, and
network-flow telemetry is being captured, the raw material for detecting and
reconstructing an incident.

**Limitations**: Logging ≠ monitoring. NIS2 (b) also expects alerting, triage, and a
documented response process (detection tooling such as GuardDuty, SIEM correlation,
on-call procedures). Those are not represented by these checks. The reference stack
has no CloudTrail/GuardDuty resources, so those controls appear as *absent* rather
than *failing*.

---

### NIS2 Article 21(2)(c) — Business continuity, backup management and disaster recovery

**Legal requirement** (paraphrased):
> Business continuity measures such as backup management and disaster recovery, and
> crisis management.

**Infrastructure controls**:

| Check | Control |
|-------|---------|
| CKV_AWS_133 | RDS backup retention configured (point-in-time restore) |
| CKV_AWS_293 | RDS deletion protection enabled |
| CKV_AWS_21 | S3 object versioning enabled |

**Evidence**: Non-zero RDS backup retention and S3 versioning give demonstrable
recovery points; deletion protection prevents a single mistaken `destroy` from
causing irreversible data loss.

**Limitations**: The checks confirm that backups/versioning are *enabled*, not that
restores are *tested*, that RPO/RTO targets are met, or that backups are stored in a
separate failure domain. Multi-AZ (CKV_AWS_157) and cross-region replication
(CKV_AWS_144) are strong (c) candidates not yet in the registry; see the mapping
table's expansion list.

---

### NIS2 Article 21(2)(e) — Security in acquisition, development and maintenance

**Legal requirement** (paraphrased):
> Security in network and information systems acquisition, development and
> maintenance, including vulnerability handling and disclosure.

**Infrastructure controls** — the IaC-relevant slice covers secure development
practice in the Terraform itself, plus timely patching of managed components:

| Check | Control |
|-------|---------|
| EUGUARD_NIS2_001 | No hardcoded secrets in selected Terraform fields (**custom** Phase 3 check) |
| CKV_AWS_226 | RDS auto minor version upgrades — timely patching |

`EUGUARD_NIS2_001` is a **custom tf-eu-guard check** (added in Phase 3, implemented
in [`tf_eu_guard/checks/nis2/secrets_in_code.py`](../tf_eu_guard/checks/nis2/secrets_in_code.py)).
Its supported Terraform shapes are deliberately narrow:

| Terraform shape | Fields inspected |
|---|---|
| `aws_db_instance` | `password` |
| `aws_rds_cluster` | `master_password` |
| `aws_redshift_cluster` | `master_password` |
| `aws_docdb_cluster` | `master_password` |
| `aws_elasticache_replication_group` | `auth_token` |
| `aws_codebuild_project` | sensitive-name plaintext `environment.environment_variable` entries |

The provider `access_key`/`secret_key`, EC2 `user_data`, and Lambda
`environment.variables` shapes are explicitly outside this custom check. They are
covered by the independently mapped stock checks `CKV_AWS_41`, `CKV_AWS_46`, and
`CKV_AWS_45`, respectively. The real CLI fixture at
[`tests/fixtures/secret-shapes`](../tests/fixtures/secret-shapes) asserts one
finding for every supported shape, one mapped replacement finding for each of
these unsupported shapes, and no duplicate `EUGUARD_NIS2_001` finding. This
scope separation avoids claiming that the custom check inspects a Terraform
configuration shape it does not inspect.

Reference detection: function calls and indexed traversals whose arguments contain
a Terraform reference (`jsondecode(data.x.y.z)["k"]`, `random_password.db[0].result`,
`var.m["db"]`, `try(var.pw, null)`, `sensitive(var.pw)`) are indirections. A bare
dotted value outside the Terraform namespaces (`var`, `local`, `data`, `module`,
`each`, `count`, `path`) must look like a resource address (`aws_xxx.name.attr`, at
least three segments), so `db_admin.Password1` is a literal. A string with literal
text outside its `${...}` interpolations (`prod-${var.env}-Hunter2`) is a literal.
Fixtures: [`tests/fixtures/secret-shapes-refs`](../tests/fixtures/secret-shapes-refs).

For the CodeBuild shape and for Kubernetes `EUGUARD_NIS2_003`, sensitive names
include `PASS`, `PASSPHRASE`, `DSN`, `CONNECTION_STRING`/`CONN_STR`, `PAT` and
`WEBHOOK` in addition to password/token/secret/key tokens. `PUBLIC_KEY`,
`*_KEY_PREFIX`, `*_TTL`, `*_LENGTH`, `PARTITION_KEY`, `SORT_KEY`, `HASH_KEY` and
`RANGE_KEY` are never treated as secrets (`*_KEY_ID` such as `AWS_ACCESS_KEY_ID`
is still flagged). Values are inspected too: `scheme://user:password@host` (any
variable name, including `https://user:token@host`) and Slack webhook URLs are
flagged; plain URLs without credentials stay exempt. Kubernetes `Secret`
manifests with a top-level `sops` block, or only `ENC[...]` values, are skipped.
Fixtures: [`tests/fixtures/secret-shapes-k8s`](../tests/fixtures/secret-shapes-k8s).

For supported fields, a literal credential is rejected instead of being sourced
from a secrets manager or a `sensitive` variable resolved at apply time. The
shared predicate recognises both Terraform's `${...}` interpolation form and
normalised traversals such as `data.*`, `var.*`, and managed resource references.
Committing secrets to code is a canonical insecure-development failure; keeping
them out of the IaC is the "security in ... development" that (e)
requires. The live CodeBuild reference and literal fixtures exercise both sides
of this boundary. `CKV_AWS_226` is also mapped for RDS patch maintenance; its
registry remediation enables `auto_minor_version_upgrade` on the DB instance.

**Evidence / limitations**: Running tf-eu-guard is itself part of secure
development, because it is a security gate in the IaC pipeline. But (e) also covers SDLC
process, dependency/vulnerability management, and disclosure handling, which are out
of scope for a configuration linter.

---

### NIS2 Article 21(2)(f) — Assessing the effectiveness of risk-management measures

**Legal requirement** (paraphrased):
> Policies and procedures to assess the effectiveness of cybersecurity
> risk-management measures.

**Infrastructure controls**: No single resource check maps here. Instead, the tool
itself provides (f) evidence: running tf-eu-guard on every pull request and in CI
produces a repeatable, timestamped assessment of the effectiveness of the controls
above. This mirrors GDPR Art. 32(1)(d) ("regularly testing, assessing and
evaluating"). See `.github/workflows/ci.yml`.

**Limitations**: Automated config assessment is one input to (f); it does not replace
periodic audits, penetration tests, or management review.

---

### NIS2 Article 21(2)(h) — Policies and procedures on the use of cryptography and encryption

**Legal requirement** (paraphrased):
> Policies and procedures regarding the use of cryptography and, where appropriate,
> encryption.

**Infrastructure controls** — encryption at rest for data stores:

| Check | Control |
|-------|---------|
| CKV_AWS_16 | RDS storage encrypted at rest |
| CKV_AWS_145 | S3 buckets encrypted with KMS by default |

**Evidence**: KMS-backed encryption gives auditable key management and rotation; a
green result shows data at rest is encrypted with managed keys.

**Limitations**: These checks cover encryption *at rest* for S3/RDS. Encryption *in
transit* (TLS enforcement), EBS volume encryption, and key-rotation policy are not
yet represented. (h) also expects a documented cryptography policy, which is an
organisational artefact.

---

### NIS2 Article 21(2)(i) — Human resources security, access control policies and asset management

**Legal requirement** (paraphrased):
> Human resources security, access control policies and asset management.

**Infrastructure controls** — this is the tool's strongest coverage area. Least
privilege, no standing over-permissive identities, and no public exposure of assets:

| Check | Control |
|-------|---------|
| CKV_AWS_62 | No `*:*` full-admin policies |
| CKV_AWS_274 | No use of AWS-managed AdministratorAccess |
| CKV_AWS_286 | No privilege-escalation actions |
| CKV_AWS_287 | No credential-exposure actions |
| CKV_AWS_288 | No data-exfiltration actions |
| CKV_AWS_273 | Access via SSO, not standing IAM users |
| CKV_AWS_40 | Policies attached to groups/roles, not users |
| CKV_AWS_9 | Password policy with rotation/strength |
| CKV_AWS_161 | RDS uses IAM authentication |
| CKV_AWS_17 | RDS not publicly accessible |
| CKV_AWS_20 | S3 not public-readable |
| CKV_AWS_130 | Subnets do not auto-assign public IPs |

**Evidence**: Each finding is a concrete, least-privilege or exposure violation with a
file/line reference, which gives an auditable access-control inventory.

**Limitations**: Access control also depends on *who* the principals are and *how*
joiners/movers/leavers are managed (HR security), which the configuration cannot show.

---

### NIS2 Article 21(2)(j) — Multi-factor or continuous authentication and secured communications

**Legal requirement** (paraphrased):
> The use of multi-factor authentication or continuous authentication solutions, and
> secured voice, video and text communications, where appropriate.

**Infrastructure controls**: `CKV2_AWS_22` (IAM user has no console access, forcing
federated/programmatic access) is the closest IaC signal and is an expansion
candidate. True MFA enforcement lives in IAM Identity Center / account settings that
Terraform in this stack does not declare.

**Limitations**: MFA state is largely an account/identity-provider setting rather than
a per-resource attribute, so a resource-config linter has limited visibility into (j).

---

## Summary of registry coverage against NIS2 Art. 21(2)

| Point | Covered? | Checks |
|-------|----------|--------|
| (a) risk analysis | ✗ organisational | — |
| (b) incident handling | ✓ partial | 3 |
| (c) business continuity / backup | ✓ | 3 |
| (d) supply-chain security | ✗ organisational | — |
| (e) secure acquisition/dev/maintenance | ✓ (secrets + patching) | EUGUARD_NIS2_001 + CKV_AWS_226 |
| (f) assessing effectiveness | ◐ process evidence (CI usage) | tool itself |
| (g) cyber hygiene / training | ✗ organisational | — |
| (h) cryptography / encryption | ◐ partial (technical slice only) | 2 |
| (i) access control / asset mgmt | ✓ strong | 12 |
| (j) MFA / secured comms | ◐ candidate | (CKV2_AWS_22) |

✓ covered · ◐ partial/candidate · ✗ out of scope for a config linter
