# ADR-0004: Report output contracts and untrusted output

- Status: Accepted
- Date: 2026-12-09
- Recorded from: in-code comments removed in 0.11.0 (see [the comment inventory](https://github.com/44aayush/tf-eu-guard/blob/4f9c76f/docs/comment-cleanup-inventory.md))

## Context

tf-eu-guard writes the same findings as terminal text, JSON, SARIF, CSV, Markdown and three HTML reports, usually inside CI pipelines that parse stdout or ingest SARIF. Finding text (resource names, file paths, Checkov guidelines, Checkov stderr) comes from scanned content and is untrusted. The decisions below keep machine-readable stdout parseable, keep unmapped and suppressed findings visible, stop untrusted text from becoming a link, workflow command or formula, and keep SARIF acceptable to GitHub Code Scanning.

## Decision

### Machine-readable stdout stays pure

- **`tf_eu_guard/cli/reports.py::render_json_report`**: The bare JSON array has no room for metadata and stdout must stay pure, so weakening settings go to stderr. In object format the unmapped findings are carried in the document, so no stderr note is printed. In array format the unmapped count goes to stderr, so pipelines parsing stdout are unaffected while humans still see it. (C0588, C0589, C0590) Marked in code with `# ADR-0004`.
- **`tests/test_cli_gating.py::test_unmapped_severity_with_baseline_only_new_fail`**: With `--json-format array`, stdout stays pure JSON and the weakening-settings list is printed on stderr. (C0235)
- **`tf_eu_guard/cli/reports.py::render_sarif_report`**: SARIF follows the same stdout-purity policy as `--output json`: the unmapped note goes to stderr. (C0591)
- **`tests/test_t01_t07_gaps.py::test_sarif_stdout_notes_unmapped_on_stderr_only`**: When SARIF goes to stdout, stdout stays parseable as SARIF and the unmapped-findings notice goes to stderr. (C0495)
- **`tf_eu_guard/cli/reports.py::render_markdown_csv_outputs`**: CSV has no room for metadata, so weakening settings go to stderr; Markdown carries its own section. (C0596)
- **`tests/test_markdown_csv.py::test_summary_file_written_alongside_json`**: When `--summary-file` is used with JSON output, stdout stays pure JSON. (C0332)
- **`tf_eu_guard/cli/pipeline.py::ScanFindings.weakening_settings`**: Holds human-readable settings that reduce findings; every report prints them. (C0573)

### Unmapped and suppressed findings are never hidden

- **`tf_eu_guard/mapping/enrichment.py::split_findings`**: A finding with no EU compliance mapping is kept raw so reports can show it as present-but-unmapped rather than absent. (C0608)
- **`tf_eu_guard/reporting/dev_report.py::generate_dev_report`**: When only suppressed, waived or baselined findings remain, the report says so instead of presenting a clean bill of health. When there are no mapped findings but unmapped Checkov findings exist, it says the scan is not clean instead of printing the "no findings" success banner. (C0731, C0732)
- **`tests/test_suppressed.py::test_dev_report_lists_suppressed_section`**: The dev report lists suppressed findings in their own section but counts only active findings in "Total Findings". (C0467)
- **`tf_eu_guard/reporting/sarif_report.py::_suppressions`**: An inline suppression is emitted as `{kind: inSource}` with a `justification` only when a reason was stated. A suppression with no reason is still a suppression, but no justification is invented. (C0469)

### Untrusted text in terminal, CSV and error output

- **`tf_eu_guard/cli/errors.py::handle_scan_error`**: Relayed Checkov stderr echoes scanned content, so each line is sanitized and indented so that no line starts with `::` (a GitHub workflow command). (C0569) Marked in code with `# ADR-0004`.
- **`tf_eu_guard/reporting/dev_report.py::generate_dev_report`**: The console is created with `soft_wrap=True` and `emoji=False`. `soft_wrap` stops Rich from re-wrapping a line, which could move text to column 0; `emoji=False` prevents `:code:` substitution inside untrusted names. (C0729) Marked in code with `# ADR-0004`.
- **`tf_eu_guard/reporting/dev_report.py::generate_dev_report`**: Guideline links go through `safe_guideline`: a `javascript:` guideline must not become a clickable link in terminal markup either, and Rich `[link=...]` interpolates the value raw, without markup escaping. (C0740) Marked in code with `# ADR-0004`.
- **`tests/test_untrusted_output.py::test_dev_report_neutralises_workflow_commands`**: Workflow-command sequences in untrusted finding text (resource, file path) are escaped, not dropped: the text stays visible but cannot be interpreted. (C0502)
- **`tests/test_untrusted_output.py::test_csv_report_neutralises_untrusted_cells`**: `render_csv` escapes untrusted text rather than dropping it; the content stays, but no line starts with `::` (a workflow command) and no terminal escape character survives. (C0503)
- **`tests/test_markdown_csv.py::test_csv_neutralises_formula_cells`**: Formula cells are neutralised by prefixing a quote. A leading CR is escaped to a literal backslash-r, which is not a formula either. (C0331)

### HTML reports

- **`tf_eu_guard/reporting/html_common.py::finding_card`**: Guideline links go through `safe_guideline` because `esc()` neutralises markup, not URL schemes; a `javascript:` or `data:` guideline must not render as a clickable link. (C0742) Marked in code with `# ADR-0004`.
- **`tf_eu_guard/reporting/styles.py::CSP_META`**: The self-contained HTML reports carry a restrictive Content-Security-Policy. They use embedded CSS (including style attributes) and no scripts, images or other external resources. The policy is `default-src 'none'; style-src 'unsafe-inline'; img-src data:; base-uri 'none'; form-action 'none'`, so apart from inline styles only `data:` images are permitted. The test also requires that no resource loads (no `src`/`srcset`, `<link>`, `@import` or `url()`); the only URLs are user-facing documentation hrefs. (C0762, C0409) Marked in code with `# ADR-0004`.
- **`tf_eu_guard/reporting/styles.py::FRAMEWORK_DOC`**: Mapping-document links are public GitHub URLs because the repository's `docs/` files are not in the distribution and the links must work for an installed wheel. The installed version selects the matching source tag. The auditor report links these but does not turn the untrusted Checkov guideline into an external link; `tests/test_reports.py` asserts there is no `docs.prismacloud.io` href. (C0764, C0425)
- **`tf_eu_guard/reporting/styles.py::SECURITY_CSS`**: Each report has its own layout-specific embedded stylesheet (security groups by severity, auditor by article, dev by file); they are deliberately not merged into one base stylesheet. (C0765)
- **`tf_eu_guard/reporting/styles.py::SEVERITY_COLOR`**: Accessible, print-friendly palette that works on white backgrounds and in PDF export. (C0759)
- **`tf_eu_guard/reporting/styles.py::BADGE_TEXT_COLOR`**: Badge text colour is chosen per severity so the text/background pair reaches at least 4.5:1 (WCAG AA). White fails on the light HIGH, MEDIUM and INFO fills. (C0761)
- **`tf_eu_guard/reporting/dev_html_report.py::_render`**: Findings are grouped by file, with files sorted alphabetically for a stable, navigable layout. (C0728)
- **`tf_eu_guard/reporting/security_report.py::_render`**: Findings are grouped by severity (CRITICAL to INFO) and sorted within each group by file, then check ID. (C0756)
- **`tf_eu_guard/reporting/sorting.py::unmapped_sort_key`**: The key ends with the finding serialised as JSON with sorted keys, a deterministic final tie-breaker for any custom fields Checkov may add to a raw result. (C0757)

### SARIF document

- **`tf_eu_guard/reporting/sarif_report.py::SARIF_SCHEMA_URI`**: Output targets the OASIS SARIF 2.1.0 schema (what Code Scanning ingests); the constant is also the `$schema` value written into the document. (C0743)
- **`tf_eu_guard/reporting/sarif_report.py::_ERROR`**: CRITICAL and HIGH map to `error` and LOW and INFO to `note` (`_NOTE`); MEDIUM maps to `warning`. Code Scanning renders `error` and `warning` prominently and `note` as informational. (C0744)
- **`tf_eu_guard/reporting/sarif_report.py::SECURITY_SEVERITY`**: Code Scanning ranks alerts by `properties.security-severity`, a string holding a CVSS-like 0.0-10.0 score. GitHub's bands are critical above 9.0, high 7.0-8.9, medium 4.0-6.9, low 0.1-3.9. CRITICAL (9.5), HIGH (8.0), MEDIUM (5.5) and LOW (3.0) sit inside their bands; INFO is "0.0", below the low band, and INFO results are `note`-level. Rules with no registry mapping carry no `security-severity` (they have no registry severity and are `note`-level), so GitHub falls back to ranking them by `level`. (C0745)
- **`tf_eu_guard/reporting/sarif_report.py::FINGERPRINT_KEY`**: The `partialFingerprints` key is `tfEuGuard/v1`; the suffix is the hash recipe version. (C0746) Marked in code with `# ADR-0004`.
- **`tf_eu_guard/reporting/sarif_report.py::_fingerprint`**: The hash covers only check ID, resource and repo-relative path, so moving a finding's lines does not change its fingerprint. For a result outside the repository the path part is `_outside_path_key` (relative to the scan root, or basename plus a hash of the absolute path), so different outside files get different fingerprints. (C0441)
- **`tf_eu_guard/reporting/sarif_report.py::build_sarif`**: One rule is emitted per `check_id` and one result per finding. The rule registry is built before results, so rule indexes are a lookup into the sorted, complete rule set rather than a position that could go stale. (C0755, C0439)
- **`tf_eu_guard/reporting/sarif_report.py::ROOT_URI_BASE_ID`**: Results whose source file is outside the repository get a file-level fallback location relative to `%SRCROOT%`, because GitHub requires `locations` on every result. (C0747)
- **`tf_eu_guard/reporting/sarif_report.py::_physical_location`**: Checkov emits `[start, end]`. Invalid, zero, negative, reversed, short or non-integer ranges deliberately degrade to a file-level location. (C0754)
- **`tf_eu_guard/reporting/sarif_report.py::_artifact_uri`**: Path separators are kept (and the Windows drive colon when no root context is available), but spaces and URI delimiters such as `#` and `?` are percent-encoded. (C0753)

### SARIF path handling

- **`tf_eu_guard/reporting/sarif_report.py::_posix_root`**: Roots are resolved with `resolve(strict=False)`, which also removes lexical `..` components and follows existing symlinks, so the repository-boundary check is effective for both traversal and symlink escapes. (C0748) Marked in code with `# ADR-0004`.
- **`tf_eu_guard/reporting/sarif_report.py::_posix_artifact_path`**: A real absolute Checkov path stays absolute only when it is already inside a known root; otherwise a leading slash is the conventional Checkov spelling for a scan-root-relative path. With no boundary to relativize against, the path is normalised to relative form rather than emitting a leading slash or traversal component. (C0751, C0752)
- **`tf_eu_guard/reporting/sarif_report.py::_windows_artifact_path`**: Checkov's leading slash means "relative to the scan root", but a drive-qualified path is an actual absolute path and is accepted only when it falls under the repository. With no root context the historical behaviour is kept, but a path with a `..` traversal is not emitted. (C0749, C0750)

### Report files, public API and provenance

- **`tf_eu_guard/cli/reports.py::render_html_reports`**: Default report names use a microsecond UTC timestamp (sorts chronologically) plus a random suffix, so concurrent scans in the same clock tick do not share a name. Reports default to a `reports/` directory with unique names so concurrent scans do not overwrite each other. The directory is created only when a default path is used, so an explicit `--output-file` leaves no empty `reports/` behind. (C0592, C0593)
- **`tests/test_cli_scan.py::test_scan_html_reports`**: `--output all` writes dev, security and auditor HTML reports, and repeated runs do not overwrite earlier ones (two of each after two runs). (C0240)
- **`tests/test_reports.py::_no_zero_line_ref`**: A location is rendered as `file:lines`, or bare `file` when Checkov gives no line range, never `file:0-0`. (C0412)
- **`tf_eu_guard/__init__.py::REPORT_SCHEMA_PATH`**: Points at the JSON Schema of `--output json --json-format object` (not the bare array); the schema is shipped in the wheel. (C0513)
- **`tf_eu_guard/provenance.py::git_commit`**: Every exception is swallowed and `None` returned: a scan must never fail over provenance. The commit lookup does not use `git status` (no dirty suffix) because status can run git filters. (C0686, C0349)
- **`tests/test_provenance.py::test_checkov_json_run_records_no_commit`**: With `--checkov-json`, `provenance.commit` is `None`: the fixture sits inside this git repo and its commit must not be claimed as the scan's. (C0353)

## Consequences

- Anything written to stdout in `json`, `sarif` or `csv` output must stay parseable; put notes on stderr. Tests: `test_sarif_stdout_notes_unmapped_on_stderr_only`, `test_summary_file_written_alongside_json`.
- Untrusted finding text must go through `safe_guideline`, the workflow-command escaping and the CSV formula guard before it is rendered. Tests: `tests/test_untrusted_output.py`, `test_safe_guideline_unit_gate` and the `javascript_guideline` tests in `tests/test_reports.py`, `test_unsafe_guideline_is_omitted_from_sarif`.
- Do not relax the HTML Content-Security-Policy or add external resources to the HTML reports; `test_html_reports_carry_csp_and_reference_nothing_external` enforces this.
- Changing the SARIF fingerprint recipe requires a new `tfEuGuard/vN` key; `test_fingerprints_are_stable_and_distinguish_resources` and `test_outside_repo_fingerprints_differ_per_file` pin the current behaviour.
- Keep the SARIF repository-boundary logic in `_posix_root` and the artifact-path helpers intact; changes need the traversal and symlink cases re-tested.
- A report must not present a scan as clean when only suppressed, waived, baselined or unmapped findings remain (`test_dev_report_is_not_clean_when_only_suppressed`).
- `SECURITY_SEVERITY` maps INFO to "0.0", which is outside GitHub's low band (0.1-3.9). Do not describe all values as in-band when editing it.

## Source comments

<details><summary>C0235 - <code>tests/test_cli_gating.py:312</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tests/test_cli_gating.py#L312)

```text
# the array format keeps stdout pure and prints the settings list on stderr
```

</details>

<details><summary>C0240 - <code>tests/test_cli_scan.py:295</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tests/test_cli_scan.py#L295)

```text
# two each of dev, security, auditor; no overwrite
```

</details>

<details><summary>C0331 - <code>tests/test_markdown_csv.py:79</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tests/test_markdown_csv.py#L79)

```text
# a leading CR is escaped to a literal backslash-r, which is no formula either
```

</details>

<details><summary>C0332 - <code>tests/test_markdown_csv.py:97</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tests/test_markdown_csv.py#L97)

```text
# stdout stays pure JSON
```

</details>

<details><summary>C0349 - <code>tests/test_provenance.py:67</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tests/test_provenance.py#L67)

```text
# no status: it can run filters
```

</details>

<details><summary>C0353 - <code>tests/test_provenance.py:146</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tests/test_provenance.py#L146)

```text
# The fixture sits inside this git repo; its commit must not be claimed as the scan's.
```

</details>

<details><summary>C0409 - <code>tests/test_report_hardening.py:84</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tests/test_report_hardening.py#L84)

```text
# No resource loads: the only URLs are user-facing documentation hrefs.
```

</details>

<details><summary>C0412 - <code>tests/test_reports.py:124</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tests/test_reports.py#L124)

```text
# A rendered location is "file:lines" or bare "file" — never "file:0-0".
```

</details>

<details><summary>C0425 - <code>tests/test_reports.py:468-469</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tests/test_reports.py#L468-L469)

```text
# Auditor includes a versioned public mapping-document link, but does
# not turn the untrusted Checkov guideline into an external link.
```

</details>

<details><summary>C0439 - <code>tests/test_sarif_report.py:89-90</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tests/test_sarif_report.py#L89-L90)

```text
# Same check_id as the first finding on another resource: one rule,
# two results.
```

</details>

<details><summary>C0441 - <code>tests/test_sarif_report.py:521</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tests/test_sarif_report.py#L521)

```text
# Line moves do not change the fingerprint.
```

</details>

<details><summary>C0467 - <code>tests/test_suppressed.py:168</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tests/test_suppressed.py#L168)

```text
# The summary counts only the active finding.
```

</details>

<details><summary>C0469 - <code>tests/test_suppressed.py:298</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tests/test_suppressed.py#L298)

```text
# No stated reason: still suppressed, but no invented justification.
```

</details>

<details><summary>C0495 - <code>tests/test_t01_t07_gaps.py:543</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tests/test_t01_t07_gaps.py#L543)

```text
# stdout stays pure SARIF
```

</details>

<details><summary>C0502 - <code>tests/test_untrusted_output.py:86</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tests/test_untrusted_output.py#L86)

```text
# escaped, not dropped
```

</details>

<details><summary>C0503 - <code>tests/test_untrusted_output.py:167</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tests/test_untrusted_output.py#L167)

```text
# escaped, not dropped
```

</details>

<details><summary>C0513 - <code>tf_eu_guard/__init__.py:14</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tf_eu_guard/__init__.py#L14)

```text
#: JSON Schema of ``--output json --json-format object``, shipped in the wheel.
```

</details>

<details><summary>C0569 - <code>tf_eu_guard/cli/errors.py:64</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tf_eu_guard/cli/errors.py#L64)

```text
# Checkov stderr echoes scanned content: indent so no line starts with "::".
```

</details>

<details><summary>C0573 - <code>tf_eu_guard/cli/pipeline.py:47</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tf_eu_guard/cli/pipeline.py#L47)

```text
# Human-readable settings that reduce findings; every report prints them.
```

</details>

<details><summary>C0588 - <code>tf_eu_guard/cli/reports.py:198</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tf_eu_guard/cli/reports.py#L198)

```text
# The bare array has no room for metadata; stdout must stay pure.
```

</details>

<details><summary>C0589 - <code>tf_eu_guard/cli/reports.py:212</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tf_eu_guard/cli/reports.py#L212)

```text
# the object carries unmapped findings itself
```

</details>

<details><summary>C0590 - <code>tf_eu_guard/cli/reports.py:213-215</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tf_eu_guard/cli/reports.py#L213-L215)

```text
# Machine-readable stdout stays a pure findings array; the unmapped count
# goes to stderr so pipelines parsing stdout are unaffected while humans
# still see it.
```
Note: since 0.11.0 this applies only to the deprecated `--json-format array`; the default object carries unmapped findings in the document.

</details>

<details><summary>C0591 - <code>tf_eu_guard/cli/reports.py:268-269</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tf_eu_guard/cli/reports.py#L268-L269)

```text
# Same stdout-purity policy as --output json: the unmapped note goes to
# stderr.
```

</details>

<details><summary>C0592 - <code>tf_eu_guard/cli/reports.py:283-284</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tf_eu_guard/cli/reports.py#L283-L284)

```text
# Microseconds sort chronologically; the random suffix prevents concurrent
# scans in the same clock tick from sharing a name.
```

</details>

<details><summary>C0593 - <code>tf_eu_guard/cli/reports.py:287-290</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tf_eu_guard/cli/reports.py#L287-L290)

```text
# Default to reports/ directory. Unique names prevent scans running
# concurrently from overwriting one another.
# The directory is created only when a default path is actually used, so
# an explicit --output-file leaves no empty reports/ behind.
```

</details>

<details><summary>C0596 - <code>tf_eu_guard/cli/reports.py:363</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tf_eu_guard/cli/reports.py#L363)

```text
# CSV has no room for metadata; markdown carries its own section
```

</details>

<details><summary>C0608 - <code>tf_eu_guard/mapping/enrichment.py:25-26</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tf_eu_guard/mapping/enrichment.py#L25-L26)

```text
# No EU compliance mapping — keep the raw finding so reports can
# show it as present-but-unmapped rather than absent.
```

</details>

<details><summary>C0686 - <code>tf_eu_guard/provenance.py:61</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tf_eu_guard/provenance.py#L61)

```text
# never fail a scan over provenance
```

</details>

<details><summary>C0728 - <code>tf_eu_guard/reporting/dev_html_report.py:149</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tf_eu_guard/reporting/dev_html_report.py#L149)

```text
# Group by file; files sorted alphabetically for a stable, navigable layout.
```

</details>

<details><summary>C0729 - <code>tf_eu_guard/reporting/dev_report.py:93-94</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tf_eu_guard/reporting/dev_report.py#L93-L94)

```text
# soft_wrap: never let Rich re-wrap a line, which could move text to column 0;
# emoji=False: no :code: substitution inside untrusted names
```

</details>

<details><summary>C0731 - <code>tf_eu_guard/reporting/dev_report.py:131</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tf_eu_guard/reporting/dev_report.py#L131)

```text
# Only suppressed/waived findings — not a clean bill of health.
```

</details>

<details><summary>C0732 - <code>tf_eu_guard/reporting/dev_report.py:143-144</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tf_eu_guard/reporting/dev_report.py#L143-L144)

```text
# Unmapped findings only — the scan is NOT clean, say so explicitly
# instead of printing the "no findings" success banner.
```

</details>

<details><summary>C0740 - <code>tf_eu_guard/reporting/dev_report.py:242-244</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tf_eu_guard/reporting/dev_report.py#L242-L244)

```text
# Guideline link — scheme-validated: a javascript: guideline must
# not become a clickable link in terminal markup either, and Rich
# [link=...] interpolates the value raw (no markup escaping).
```

</details>

<details><summary>C0742 - <code>tf_eu_guard/reporting/html_common.py:141-142</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tf_eu_guard/reporting/html_common.py#L141-L142)

```text
# Scheme-validated: a javascript:/data: guideline must not render as a
# clickable link (esc() alone neutralizes markup, not URL schemes).
```

</details>

<details><summary>C0743 - <code>tf_eu_guard/reporting/sarif_report.py:37-38</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tf_eu_guard/reporting/sarif_report.py#L37-L38)

```text
#: The OASIS SARIF 2.1.0 schema this output targets (what Code Scanning
#: ingests). Also the ``$schema`` value written into the document itself.
```

</details>

<details><summary>C0744 - <code>tf_eu_guard/reporting/sarif_report.py:43-44</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tf_eu_guard/reporting/sarif_report.py#L43-L44)

```text
#: Severities that map to each SARIF level. Code Scanning renders ``error``
#: and ``warning`` prominently; ``note`` is informationally visible.
```

</details>

<details><summary>C0745 - <code>tf_eu_guard/reporting/sarif_report.py:58-63</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tf_eu_guard/reporting/sarif_report.py#L58-L63)

```text
#: GitHub Code Scanning ranks alerts by ``properties.security-severity``, a
#: string holding a CVSS-like 0.0-10.0 score. GitHub's bands are critical
#: > 9.0, high 7.0-8.9, medium 4.0-6.9, low 0.1-3.9; each value below sits
#: inside its band. Rules with no registry mapping carry no
#: ``security-severity`` at all (they have no registry severity, and are
#: ``note``-level), so GitHub falls back to ranking them by ``level``.
```

</details>

<details><summary>C0746 - <code>tf_eu_guard/reporting/sarif_report.py:72</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tf_eu_guard/reporting/sarif_report.py#L72)

```text
#: ``partialFingerprints`` key; the suffix is the hash recipe version.
```

</details>

<details><summary>C0747 - <code>tf_eu_guard/reporting/sarif_report.py:75-76</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tf_eu_guard/reporting/sarif_report.py#L75-L76)

```text
#: File-level fallback location for results whose source file is outside
#: the repository (``locations`` is required by GitHub for every result).
```

</details>

<details><summary>C0748 - <code>tf_eu_guard/reporting/sarif_report.py:211-213</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tf_eu_guard/reporting/sarif_report.py#L211-L213)

```text
# ``resolve(strict=False)`` also removes lexical ``..`` components and
# follows existing symlinks, so the repository-boundary check below is
# effective for both traversal and symlink escapes.
```

</details>

<details><summary>C0749 - <code>tf_eu_guard/reporting/sarif_report.py:238-240</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tf_eu_guard/reporting/sarif_report.py#L238-L240)

```text
# Checkov's leading slash means "relative to the scan root". A drive
# qualified path, however, is an actual absolute path and can only be
# accepted when it falls under the repository.
```

</details>

<details><summary>C0750 - <code>tf_eu_guard/reporting/sarif_report.py:266-267</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tf_eu_guard/reporting/sarif_report.py#L266-L267)

```text
# With no root context, keep the historical behavior but make a path
# traversal harmless by declining to emit it.
```

</details>

<details><summary>C0751 - <code>tf_eu_guard/reporting/sarif_report.py:290-292</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tf_eu_guard/reporting/sarif_report.py#L290-L292)

```text
# A real absolute Checkov path should remain absolute only when it
# is already inside a known root. Otherwise a leading slash is the
# conventional Checkov spelling for a scan-root-relative path.
```

</details>

<details><summary>C0752 - <code>tf_eu_guard/reporting/sarif_report.py:311-312</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tf_eu_guard/reporting/sarif_report.py#L311-L312)

```text
# There is no boundary to relativize against. Normalize to a relative
# path rather than emitting a leading slash or traversal component.
```

</details>

<details><summary>C0753 - <code>tf_eu_guard/reporting/sarif_report.py:350-351</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tf_eu_guard/reporting/sarif_report.py#L350-L351)

```text
# Keep path separators, and the Windows drive colon when no root context
# is available, but encode spaces and URI delimiters such as '#' and '?'.
```

</details>

<details><summary>C0754 - <code>tf_eu_guard/reporting/sarif_report.py:379-380</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tf_eu_guard/reporting/sarif_report.py#L379-L380)

```text
# Checkov emits [start, end]. Invalid, zero, negative, reversed, short,
# or non-integer ranges deliberately degrade to a file-level location.
```

</details>

<details><summary>C0755 - <code>tf_eu_guard/reporting/sarif_report.py:511-512</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tf_eu_guard/reporting/sarif_report.py#L511-L512)

```text
# Build the rule registry before results. Rule indexes are then a lookup
# derived from the sorted, complete rule set rather than a stale position.
```

</details>

<details><summary>C0756 - <code>tf_eu_guard/reporting/security_report.py:178</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tf_eu_guard/reporting/security_report.py#L178)

```text
# Group findings by severity (CRITICAL -> INFO); sort within by file then check id.
```

</details>

<details><summary>C0757 - <code>tf_eu_guard/reporting/sorting.py:76-77</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tf_eu_guard/reporting/sorting.py#L76-L77)

```text
# JSON with sorted keys is a deterministic final tie-breaker for any custom
# fields Checkov may add to a raw result.
```

</details>

<details><summary>C0759 - <code>tf_eu_guard/reporting/styles.py:26-27</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tf_eu_guard/reporting/styles.py#L26-L27)

```text
# Accessible, print-friendly palette (works on white backgrounds and in PDF export)
# for the HTML reports.
```

</details>

<details><summary>C0761 - <code>tf_eu_guard/reporting/styles.py:46-47</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tf_eu_guard/reporting/styles.py#L46-L47)

```text
# Text color per severity badge, chosen so the text/background pair reaches at
# least 4.5:1 (WCAG AA). White fails on the light HIGH/MEDIUM/INFO fills.
```

</details>

<details><summary>C0762 - <code>tf_eu_guard/reporting/styles.py:56-58</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tf_eu_guard/reporting/styles.py#L56-L58)

```text
# Restrictive Content-Security-Policy for the self-contained HTML reports.
# They use embedded CSS (including style attributes) and no scripts, images
# or other external resources, so everything else is denied.
```

</details>

<details><summary>C0764 - <code>tf_eu_guard/reporting/styles.py:67-69</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tf_eu_guard/reporting/styles.py#L67-L69)

```text
# Public documentation links must work for users running an installed wheel;
# the repository's docs/ files are not included in the distribution. The
# report's installed version selects its matching source tag.
```

</details>

<details><summary>C0765 - <code>tf_eu_guard/reporting/styles.py:76-78</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tf_eu_guard/reporting/styles.py#L76-L78)

```text
# Per-report embedded stylesheets. Each is layout-specific (the security
# report groups by severity, the auditor report by article, the dev HTML
# report by file) — deliberately NOT merged into one base stylesheet.
```

</details>
