# Waiver file

A waiver is a reviewed acceptance of one mapped finding. A waived finding no longer
counts toward `--fail-on-severity`, `--fail-on-any` or `--fail-on-suppressed`, but it
stays visible: every report (dev terminal, dev/security/auditor HTML, JSON, SARIF)
lists it with its owner, reason and expiry, and the requirement matrix counts it as
waived.

## File

`--waivers FILE`, or, with `--discover`, `.tf-eu-guard-waivers.yaml` in the scan root (the scanned
directory, or the parent directory of a Terraform plan file). Discovery is off by default and
happens only for source scans; with `--checkov-json` and no `--waivers` nothing is read. An explicit
`--config FILE` also disables discovery (so a trusted config cannot be undercut by a
waiver file in the scanned code); `--waivers` and the config's `waivers:` key still apply.
Without `--discover` the file is ignored and named on stderr. `--no-discovery` wins over
`--discover`; use `--discover` only when you trust the scanned code.

```yaml
schema_version: 1
waivers:
  - check_id: CKV_AWS_18          # required, case-sensitive
    resource: aws_s3_bucket.logs  # required, exact Checkov resource address
    file: "modules/**/*.tf"       # optional, glob on file_path (leading "/" stripped, POSIX separators)
    owner: platform-team          # required, non-empty
    reason: Access logs bucket; logging it would recurse.  # required, non-empty
    expires: 2027-03-31           # required, YAML date or ISO string
```

Unknown keys, missing required keys, duplicate keys, a `schema_version` other than 1
or an unparsable date exit 2. A `--waivers` file that does not exist also exits 2.

## Matching

A waiver matches a finding when check ID and resource are equal and, if `file` is
set, the glob matches the finding's file path (`fnmatch`; `*` also crosses `/`, so `**`
works). A waiver applies to active findings and to findings suppressed by an inline
`checkov:skip`; a reviewed waiver on an inline-suppressed finding is the authorisation
`--fail-on-suppressed` asks for. Unmapped findings cannot be waived: waivers are
reviewed acceptances of mapped compliance gaps.

A waiver is valid through its `expires` date. After that the finding is active again
and stderr says `Waiver expired on <date>: <check_id> <resource> (owner <owner>)`.
stderr also reports `N finding(s) waived by <path>` and warns about waivers that
matched nothing.

## Bounds

A waiver without `file` matches its check and resource in every file, so each one prints
`Warning: waiver for <check_id> <resource> has no file pattern; it matches that resource in every file`
when the file is loaded. Add a `file` glob to narrow it.

`--max-waiver-days N` (config key `max_waiver_days`, Action input `max-waiver-days`, API keyword
`max_waiver_days`; whole number, at least 1) refuses a waiver that expires more than N days from today,
so `expires: 9999-12-31` cannot waive a finding forever. Such a waiver is not applied, its finding
stays active and counts toward the gate, and stderr says
`Warning: waiver for <check_id> <resource> expires <date>, more than <N> days ahead (--max-waiver-days); not applied`.
Without the option there is no limit.

## Trust

The waiver file in the scanned checkout can be edited by anyone who can edit the code.
See [limitations](limitations.md).
