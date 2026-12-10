# tf-eu-guard <VERSION> report

Target: checkov-json:scan.json

| Severity | Findings |
| --- | ---: |
| Critical | 20 |
| High | 17 |
| Medium | 26 |
| Low | 10 |
| Info | 0 |

| Severity | Check | Resource | Location | Articles |
| --- | --- | --- | --- | --- |
| CRITICAL | CKV2\_AWS\_40 | aws\_iam\_user\_policy.deploy\_user\_admin | /iam.tf:21 | GDPR Art. 32\(1\)\(b\), NIS2 Art. 21\(2\)\(i\) |
| CRITICAL | CKV\_AWS\_286 | aws\_iam\_user\_policy.deploy\_user\_admin | /iam.tf:21 | GDPR Art. 32\(1\)\(b\), NIS2 Art. 21\(2\)\(i\) |
| CRITICAL | CKV\_AWS\_287 | aws\_iam\_user\_policy.deploy\_user\_admin | /iam.tf:21 | GDPR Art. 32\(1\)\(b\), NIS2 Art. 21\(2\)\(i\) |
| CRITICAL | CKV\_AWS\_288 | aws\_iam\_user\_policy.deploy\_user\_admin | /iam.tf:21 | GDPR Art. 32\(1\)\(b\), NIS2 Art. 21\(2\)\(i\) |
| CRITICAL | CKV\_AWS\_289 | aws\_iam\_user\_policy.deploy\_user\_admin | /iam.tf:21 | GDPR Art. 32\(1\)\(b\), NIS2 Art. 21\(2\)\(i\) |
| CRITICAL | CKV\_AWS\_62 | aws\_iam\_user\_policy.deploy\_user\_admin | /iam.tf:21 | GDPR Art. 32\(1\)\(b\), NIS2 Art. 21\(2\)\(i\) |
| CRITICAL | CKV\_AWS\_63 | aws\_iam\_user\_policy.deploy\_user\_admin | /iam.tf:21 | GDPR Art. 32\(1\)\(b\), NIS2 Art. 21\(2\)\(i\) |
| CRITICAL | CKV2\_AWS\_40 | aws\_iam\_user\_policy.deploy\_user\_iam\_escalation | /iam.tf:39 | GDPR Art. 32\(1\)\(b\), NIS2 Art. 21\(2\)\(i\) |
| CRITICAL | CKV\_AWS\_286 | aws\_iam\_user\_policy.deploy\_user\_iam\_escalation | /iam.tf:39 | GDPR Art. 32\(1\)\(b\), NIS2 Art. 21\(2\)\(i\) |
| CRITICAL | CKV\_AWS\_287 | aws\_iam\_user\_policy.deploy\_user\_iam\_escalation | /iam.tf:39 | GDPR Art. 32\(1\)\(b\), NIS2 Art. 21\(2\)\(i\) |
| CRITICAL | CKV\_AWS\_289 | aws\_iam\_user\_policy.deploy\_user\_iam\_escalation | /iam.tf:39 | GDPR Art. 32\(1\)\(b\), NIS2 Art. 21\(2\)\(i\) |
| CRITICAL | CKV\_AWS\_288 | aws\_iam\_user\_policy.readonly\_user\_actually\_full\_s3 | /iam.tf:62 | GDPR Art. 32\(1\)\(b\), NIS2 Art. 21\(2\)\(i\) |
| CRITICAL | CKV\_AWS\_289 | aws\_iam\_user\_policy.readonly\_user\_actually\_full\_s3 | /iam.tf:62 | GDPR Art. 32\(1\)\(b\), NIS2 Art. 21\(2\)\(i\) |
| CRITICAL | CKV\_AWS\_24 | aws\_security\_group.web\_sg | /network.tf:12 | GDPR Art. 32\(1\)\(b\), NIS2 Art. 21\(2\)\(i\) |
| CRITICAL | CKV\_AWS\_24 | aws\_security\_group.admin\_sg | /network.tf:43 | GDPR Art. 32\(1\)\(b\), NIS2 Art. 21\(2\)\(i\) |
| CRITICAL | CKV\_AWS\_25 | aws\_security\_group.admin\_sg | /network.tf:43 | GDPR Art. 32\(1\)\(b\), NIS2 Art. 21\(2\)\(i\) |
| CRITICAL | CKV\_AWS\_25 | aws\_security\_group.db\_sg | /network.tf:58 | GDPR Art. 32\(1\)\(b\), NIS2 Art. 21\(2\)\(i\) |
| CRITICAL | CKV\_AWS\_17 | aws\_db\_instance.app\_db | /rds.tf:6 | GDPR Art. 32\(1\)\(b\), NIS2 Art. 21\(2\)\(i\) |
| CRITICAL | CKV\_AWS\_20 | aws\_s3\_bucket.data | /s3.tf:6 | GDPR Art. 32\(1\)\(b\), NIS2 Art. 21\(2\)\(i\) |
| CRITICAL | CKV\_AWS\_70 | aws\_s3\_bucket\_policy.data\_public\_policy | /s3.tf:26 | GDPR Art. 32\(1\)\(b\), NIS2 Art. 21\(2\)\(i\) |
| HIGH | CKV\_AWS\_273 | aws\_iam\_user.deploy\_user | /iam.tf:11 | NIS2 Art. 21\(2\)\(i\) |
| HIGH | CKV\_AWS\_290 | aws\_iam\_user\_policy.deploy\_user\_admin | /iam.tf:21 | GDPR Art. 32\(1\)\(b\), NIS2 Art. 21\(2\)\(i\) |
| HIGH | CKV\_AWS\_355 | aws\_iam\_user\_policy.deploy\_user\_admin | /iam.tf:21 | GDPR Art. 32\(1\)\(b\), NIS2 Art. 21\(2\)\(i\) |
| HIGH | CKV\_AWS\_355 | aws\_iam\_user\_policy.deploy\_user\_iam\_escalation | /iam.tf:39 | GDPR Art. 32\(1\)\(b\), NIS2 Art. 21\(2\)\(i\) |
| HIGH | CKV\_AWS\_273 | aws\_iam\_user.readonly\_user | /iam.tf:58 | NIS2 Art. 21\(2\)\(i\) |
| HIGH | CKV\_AWS\_290 | aws\_iam\_user\_policy.readonly\_user\_actually\_full\_s3 | /iam.tf:62 | GDPR Art. 32\(1\)\(b\), NIS2 Art. 21\(2\)\(i\) |
| HIGH | CKV\_AWS\_355 | aws\_iam\_user\_policy.readonly\_user\_actually\_full\_s3 | /iam.tf:62 | GDPR Art. 32\(1\)\(b\), NIS2 Art. 21\(2\)\(i\) |
| HIGH | CKV\_AWS\_133 | aws\_db\_instance.app\_db | /rds.tf:6 | GDPR Art. 32\(1\)\(c\), NIS2 Art. 21\(2\)\(c\) |
| HIGH | CKV\_AWS\_16 | aws\_db\_instance.app\_db | /rds.tf:6 | GDPR Art. 32\(1\)\(a\), NIS2 Art. 21\(2\)\(h\) |
| HIGH | CKV2\_AWS\_6 | aws\_s3\_bucket.data | /s3.tf:6 | GDPR Art. 32\(1\)\(b\) |
| HIGH | CKV\_AWS\_379 | aws\_s3\_bucket\_acl.data\_acl | /s3.tf:10 | GDPR Art. 32\(1\)\(a\), NIS2 Art. 21\(2\)\(h\) |
| HIGH | CKV\_AWS\_53 | aws\_s3\_bucket\_public\_access\_block.data\_pab | /s3.tf:15 | GDPR Art. 32\(1\)\(b\) |
| HIGH | CKV\_AWS\_54 | aws\_s3\_bucket\_public\_access\_block.data\_pab | /s3.tf:15 | GDPR Art. 32\(1\)\(b\) |
| HIGH | CKV\_AWS\_55 | aws\_s3\_bucket\_public\_access\_block.data\_pab | /s3.tf:15 | GDPR Art. 32\(1\)\(b\) |
| HIGH | CKV\_AWS\_56 | aws\_s3\_bucket\_public\_access\_block.data\_pab | /s3.tf:15 | GDPR Art. 32\(1\)\(b\) |
| HIGH | CKV2\_AWS\_6 | aws\_s3\_bucket.logs | /s3.tf:45 | GDPR Art. 32\(1\)\(b\) |
| HIGH | CKV2\_AWS\_6 | aws\_s3\_bucket.backup\_non\_eu | /s3.tf:51 | GDPR Art. 32\(1\)\(b\) |
| MEDIUM | CKV\_AWS\_40 | aws\_iam\_user\_policy.deploy\_user\_admin | /iam.tf:21 | NIS2 Art. 21\(2\)\(i\) |
| MEDIUM | CKV\_AWS\_40 | aws\_iam\_user\_policy.deploy\_user\_iam\_escalation | /iam.tf:39 | NIS2 Art. 21\(2\)\(i\) |
| MEDIUM | CKV\_AWS\_40 | aws\_iam\_user\_policy.readonly\_user\_actually\_full\_s3 | /iam.tf:62 | NIS2 Art. 21\(2\)\(i\) |
| MEDIUM | CKV2\_AWS\_11 | aws\_vpc.main | /network.tf:3 | NIS2 Art. 21\(2\)\(b\) |
| MEDIUM | CKV2\_AWS\_12 | aws\_vpc.main | /network.tf:3 | NIS2 Art. 21\(2\)\(i\) |
| MEDIUM | CKV\_AWS\_260 | aws\_security\_group.web\_sg | /network.tf:12 | NIS2 Art. 21\(2\)\(i\) |
| MEDIUM | CKV\_AWS\_382 | aws\_security\_group.web\_sg | /network.tf:12 | NIS2 Art. 21\(2\)\(i\) |
| MEDIUM | CKV\_AWS\_260 | aws\_security\_group.admin\_sg | /network.tf:43 | NIS2 Art. 21\(2\)\(i\) |
| MEDIUM | CKV\_AWS\_118 | aws\_db\_instance.app\_db | /rds.tf:6 | NIS2 Art. 21\(2\)\(b\) |
| MEDIUM | CKV\_AWS\_129 | aws\_db\_instance.app\_db | /rds.tf:6 | NIS2 Art. 21\(2\)\(b\) |
| MEDIUM | CKV\_AWS\_157 | aws\_db\_instance.app\_db | /rds.tf:6 | GDPR Art. 32\(1\)\(b\), NIS2 Art. 21\(2\)\(c\) |
| MEDIUM | CKV\_AWS\_161 | aws\_db\_instance.app\_db | /rds.tf:6 | GDPR Art. 32\(1\)\(b\), NIS2 Art. 21\(2\)\(i\) |
| MEDIUM | CKV\_AWS\_226 | aws\_db\_instance.app\_db | /rds.tf:6 | NIS2 Art. 21\(2\)\(e\) |

... and 23 more

Unmapped: 0 | Suppressed: 0 | Waived: 0 | Baselined: 0 | Baselined unmapped: 0
