# tf-eu-guard <VERSION> report

Target: checkov-json:scan.json

| Severity | Findings |
| --- | ---: |
| Critical | 0 |
| High | 0 |
| Medium | 2 |
| Low | 0 |
| Info | 0 |

**Settings that reduce findings:**

- baseline: baseline.json \(unknown date, 1 known finding\(s\) matched, 1 unmapped\)

| Severity | Check | Resource | Location | Articles |
| --- | --- | --- | --- | --- |
| MEDIUM | CKV\_AWS\_40 | aws\_iam\_user\_policy.deploy\_user\_admin | /iam.tf:5 | NIS2 Art. 21\(2\)\(i\) |
| MEDIUM | CKV\_AWS\_145 | aws\_s3\_bucket.data | /storage.tf:1 | GDPR Art. 32\(1\)\(a\), NIS2 Art. 21\(2\)\(h\) |

Unmapped: 1 | Suppressed: 2 | Waived: 0 | Baselined: 1 | Baselined unmapped: 1
