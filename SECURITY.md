# Security Policy

## Reporting a vulnerability

Please report suspected vulnerabilities privately. Use the repository's
[GitHub private security advisory form](https://github.com/44aayush/tf-eu-guard/security/advisories/new)
instead of opening a public issue or pull request. Do not include exploit
details in public discussions. If the private form is unavailable, open a
minimal public issue requesting a private reporting route without including
the vulnerability details.

Include, where possible:

- the affected version, commit, or installation method;
- the impact and a short description of the attack path;
- a minimal reproduction or sanitized configuration; and
- relevant logs or stack traces with sensitive values removed.

We aim to acknowledge reports within **3 business days**, provide an initial
assessment within **7 business days**, and share status updates at least every
**14 days** while an issue remains open. Fix and disclosure timing depends on
severity and complexity; we will coordinate disclosure with the reporter and
notify them when a fix or mitigation is available.

## Supported versions

tf-eu-guard is a `0.x` (beta) project. Only the latest released minor line,
currently `0.11.x`, receives security fixes, and within it only the latest
patch release. When `0.12.0` is released it becomes the supported line and
`0.11.x` stops receiving fixes. Please update before reporting a
version-specific issue when possible.

| Version | Security support |
| --- | --- |
| Latest released minor line (`0.11.x`; latest patch release only) | Supported |
| Earlier `0.x` lines | Unsupported |
| `main` / unreleased code | Development only; fixes may land here before a release |

## Network behaviour of scans

`tf-eu-guard scan` runs Checkov with `--skip-download`, so a scan makes no
network request by default (Checkov would otherwise call the Prisma Cloud
platform for guideline metadata). `--online` allows that request. In both
modes only an allowlist of variables reaches Checkov (`PATH`, `HOME`, locale,
proxy and CA-bundle settings, and essential system variables), so `BC_*`, `PRISMA_*`
and `CKV_*` variables are never seen, platform API keys are never used and
no results are uploaded. Scanned code is never run as a program, but Checkov
evaluates Terraform expressions from it in a restricted interpreter (asteval),
and remote Terraform modules are not downloaded unless
--download-external-modules is given. Scan untrusted code, such as pull requests
from forks, with the GitHub Action, which runs the container without network access, with a
read-only filesystem and with all capabilities dropped, and with an empty tmpfs over every `.git` directory in the workspace, including those of
checkouts with `path:`, which hides credentials that `actions/checkout` persisted there
(`persist-credentials: false` on the checkout is the primary fix). To do the same locally:

```bash
hide_git=()
[ -d .git ] && hide_git=(--mount type=tmpfs,destination=/scan/.git,tmpfs-size=65536,tmpfs-mode=0555)
docker run --rm --network none --read-only --tmpfs /tmp "${hide_git[@]}" \
  --cap-drop ALL --security-opt no-new-privileges \
  -v "$PWD:/scan:ro" ghcr.io/44aayush/tf-eu-guard:<version> /scan
```

Docker cannot create the mount point on a read-only volume, so the `.git` mask is added only
when the directory exists. Nested repositories need one `--mount` each.

## Safe handling of credentials and live infrastructure

- Never include passwords, API tokens, private keys, cloud credentials,
  kubeconfigs, Terraform state, personal data, or other secrets in a report.
- Redact logs and configuration, and use a minimal reproducible example with
  synthetic values.
- Test only in an isolated environment that you own or are authorized to use;
  do not probe, modify, or run proof-of-concept code against live infrastructure.
- If a credential may have been exposed, revoke or rotate it immediately, then
  report the incident through the private channel with only redacted details.
