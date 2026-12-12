# Contributing to tf-eu-guard

Thanks for helping improve tf-eu-guard.

For suspected vulnerabilities, use the private process in
[SECURITY.md](SECURITY.md) rather than opening a public issue or pull request.

## Ways to contribute

1. Registry expansion: map more Checkov checks to NIS2/GDPR articles (the most useful contribution)
2. New custom checks for EU-specific patterns upstream Checkov doesn't cover
3. Report improvements, such as better visualizations and export formats
4. Bug fixes and docs

For registry expansion, please open an issue first describing the checks you
want to map. That avoids duplicate work and lets us settle article choices
before you spend time on a PR.

## Proposing a new mapping

The registry is split per *namespace* in `tf_eu_guard/mapping/`. Today that
means one file per cloud provider for Terraform checks, plus a separate file for the
Kubernetes check namespace:

| File | Namespace |
|------|-----------|
| `registry-aws.yaml` | AWS (188 mappings — covers Terraform source *and* plan JSON, since the same `CKV_AWS_*` IDs fire in both modes) |
| `registry-azure.yaml` | Azure (25 mappings) |
| `registry-gcp.yaml` | GCP (24 mappings) |
| `registry-kubernetes.yaml` | Kubernetes `CKV_K8S_*` (26 mappings) |

Check IDs are globally unique keys, so a mapping works for every IaC type its
check ID fires under — only genuinely disjoint namespaces (like K8s) get their
own file. When adding a new IaC target, diff the IDs that actually fire
against the registry and author only the gap (see
`docs/DECISIONS.md` #8–9).

> The mapping counts in this table, the README and `docs/` are verified
> against the registry files by `tools/check_doc_counts.py` (CI runs it, and
> so does the test suite). Don't hand-type counts anywhere else. If you need
> to cite one, the check will enforce it.

### Schema

Every entry must have these fields (validated in CI by
`tf_eu_guard.mapping.loader.validate_all`):

```yaml
CKV_AWS_18:
  check_name: "Ensure the S3 bucket has access logging enabled"
  articles:                          # at least one; framework is NIS2, GDPR, or POLICY
    - framework: NIS2
      article: "Art. 21(2)(b)"       # format: "Art. N(P)(letter)", "Art. N", or "Policy NAME"
      title: "Incident handling"
    - framework: GDPR
      article: "Art. 32(1)(b)"
      title: "Confidentiality, integrity and availability"
  risk: "Plain-language explanation citing the specific legal requirement."
  remediation: |
    resource "aws_s3_bucket" "example" {
      # copy-pasteable Terraform
    }
  severity: MEDIUM                   # CRITICAL | HIGH | MEDIUM | LOW
```

### Quality bar

- Risk explanations must cite specific legal text. Name the article and the
  requirement it imposes instead of restating the check. Cross-check sub-point
  letters against the directive/regulation (see `docs/nis2-mapping.md` and
  `docs/gdpr-mapping.md` for verified citations).
- Remediation must be copy-paste Terraform code, not a prose description.
- Verify the Checkov ID against a real scan. Run
  `checkov -d <dir> --framework terraform --quiet -o json` against a stack that
  triggers the check and confirm the ID appears. A mispredicted ID is a
  silent miss: the finding will never be enriched. (The test suite enforces
  that every registry ID exists in the installed Checkov.)

### Test requirements

Add a fixture that triggers your new check and assert it appears in the output:

1. Add or extend a Terraform file under `examples/` that fails the check.
2. Add an assertion in `tests/` that the check ID is present in the enriched
   output of that example (see `tests/test_registry.py` for patterns).

Run the full suite before opening a PR:

```bash
bash install_and_test.sh
```

(creates a venv, installs dev extras, runs pytest with coverage, smoke-tests
a scan of `examples/vulnerable-aws/` and exits non-zero on any failure). Choose the
interpreter with `PYTHON=python3.12 bash install_and_test.sh`.

## Emulator tests (opt-in)

`tests/emulator/` runs real Terraform against a LocalStack endpoint to test plan-mode scanning with
real plans (for example a region supplied only by `AWS_REGION`) and to compare findings with state read
back through boto3. It is skipped unless `TFEG_RUN_EMULATOR=1` is set and `terraform` is on PATH, so the
default suite is unchanged. To run it locally:

```bash
docker run -d --rm --name teg-emu -p 127.0.0.1:4566:4566 -e SERVICES=s3,sqs,dynamodb,sts,iam \
  localstack/localstack@sha256:59373b4a27dba3ec15c4db0b7455f0cb68c8a42300e2cbbe362b440f9a131697
TFEG_RUN_EMULATOR=1 pytest tests/emulator -p no:cacheprovider -o addopts=""
docker stop teg-emu
```

`TFEG_EMULATOR_ENDPOINT` overrides the default `http://127.0.0.1:4566`. The fixture's
`.terraform.lock.hcl` pins the AWS provider for `linux_amd64` only; set `TF_PLUGIN_CACHE_DIR` to avoid
re-downloading it. The emulator wiring (`localstack_override.tf`) is copied into a temporary directory
and never lives in a scanned fixture. A clean emulator run says nothing about legal compliance.

## Dependency lock and supply-chain checks

Three hashed lock files are committed, and CI and the Docker image install them
with `--require-hashes`:

| File | Input | Used for |
| --- | --- | --- |
| `requirements.lock` | `pyproject.toml` | runtime (Docker image, tests, example scans) |
| `requirements-dev.lock` | `requirements-dev.in` | pytest, ruff, mypy and friends; constrained by `requirements.lock` |
| `requirements-ci.lock` | `requirements-ci.in` | build, SBOM, pip-audit and `uv` itself |

Regenerate all three after changing `pyproject.toml` or a `*.in` file:

```bash
pip install --require-hashes -r requirements-ci.lock   # provides the pinned uv, in a venv
tools/compile-locks.sh             # keeps existing pins, adds or changes only what is needed
tools/compile-locks.sh --upgrade   # moves every pin to the newest allowed version
```

The runtime and dev locks are universal (`uv pip compile --universal`): they
carry platform and Python-version markers, so one file installs on Python
3.11.5 to 3.14 on any platform (CI tests Linux only). The CI
tooling lock is resolved for Python 3.12, the Docker image's version. The `lock-check` CI job runs the same
script and fails on `git diff --exit-code`, so commit the regenerated files.
Keep the dev tools in `requirements-dev.in` in step with the `dev` extra in
`pyproject.toml`. To work like CI locally:

```bash
pip install --require-hashes -r requirements.lock -r requirements-dev.lock
pip install --no-deps -e .
```

Then run the CI supply-chain steps (exception check, `pip-audit`, SBOM) before
committing a dependency change.

## Smoke checks (regression guard)

A past bug (commit `c7e68f6`) shipped a broken `terraform_plan` scan path that
silently returned 0 findings while unit tests and CI both stayed green. The
CI smoke test scanned a hand-shaped fixture instead of the real example. To
prevent that, the expected mapped-finding
counts for every vulnerable/compliant example pair live in
`tools/smoke_baselines.json`, the single source of truth read by CI
(`.github/workflows/ci.yml`), by `tools/smoke_check.py`, and by the local
Claude Code hook (below).

Run the smoke check for one IaC type (takes seconds; scope to one type,
not `all`, when iterating):

```bash
python3 tools/smoke_check.py --iac-type terraform
python3 tools/smoke_check.py --iac-type terraform_plan
python3 tools/smoke_check.py --iac-type kubernetes
```

It exits `0` when counts match the baseline, `2` when a vulnerable example
returns too few findings or a compliant one returns any (the message includes
the actual and expected counts), and `1` on unexpected errors. It also prints
a non-fatal note when a count is above baseline — if the change is
intentional, update `tools/smoke_baselines.json` in the same PR.

When adding a new IaC type or example fixture:

1. add its expected count to `tools/smoke_baselines.json`,
2. extend the path→iac-type mapping in `tools/hook_smoke_dispatch.py`
   (examples are mapped by their directory name; registries and custom
   checks by their file location),
3. wire it into the CI smoke steps.

Do all three in the same commit. Skipping them brings back the silent 0 the guard exists to catch.

### Claude Code hook (for contributors using Claude Code)

The repo ships a `PostToolUse` hook (`.claude/settings.json`) that runs
`tools/hook_smoke_dispatch.py` after every `Edit`/`Write`/`MultiEdit`. The
dispatcher maps the edited file path to the IaC types it can affect
(`tf_eu_guard/checkov/*.py` and `tf_eu_guard/cli/*.py` → all types;
`tf_eu_guard/validators.py` → all types; `registry-kubernetes.yaml` →
kubernetes only; `examples/vulnerable-aws-plan/**` → terraform_plan; etc.)
and runs only those smoke checks. A failing check exits `2`, which surfaces
the failure message in the Claude Code session even though the edit already
landed. Unrelated edits (README, tests, docs) trigger nothing, so the
hook stays fast.

If you don't use Claude Code, running `tools/smoke_check.py` by hand (or
relying on CI) gives you the same guard. The hook only automates that script.

## Release settings (maintainer action)

`.github/workflows/publish.yml` runs the full CI workflow and verifies that the
tagged commit is an ancestor of `origin/main` before building. The workflow cannot
enforce repository settings, so the maintainer must also configure the `pypi`
environment (Settings, Environments) to:

- require at least one reviewer before the publish job runs, and
- restrict deployment branches and tags to the `v*` tag pattern.

Also protect `v*` tags with a tag ruleset so only maintainers can create them.

## Proposing a custom check

Custom `EUGUARD_*` checks live in `tf_eu_guard/checks/`. They must:
- target an EU-specific requirement stock Checkov doesn't cover,
- have a registry mapping (severity, articles, risk, remediation), and
- fire against a fixture in `examples/`.

## Comments

Code explains itself. A comment that says *what* the code does is deleted; a
comment that says *why not* something else goes to an ADR in `docs/adr/`.

Allowed in code: tool directives (`noqa`, `type: ignore`, `shellcheck`, shebangs and
so on, listed in `ALLOWLIST` in `tools/check_comments.py`) and a one-line
`# ADR-NNNN` pointer where the code is easy to break by accident. Everything else
is a prose comment and is counted by the comment ratchet, which runs in CI, in the
pre-commit hook (on the staged files) and in the pre-push hook (on the tip commit
of each pushed ref). Enable both hooks with `bash tools/install-git-hooks.sh`.

- Lower the baseline after removing comments:
  `python tools/check_comments.py --update`. It only ever lowers.
- Request an exception: explain why in the PR, run
  `python tools/check_comments.py --update --allow-increase` and let the reviewer
  approve the `tools/comment-baseline.json` diff. Alternatively propose a new
  directive pattern in `ALLOWLIST`.

See [ADR-0013](docs/adr/0013-comment-policy-and-ratchet.md) for the rubric. The
`/delete-comment` skill (`.claude/skills/delete-comment/SKILL.md`) walks through
classifying and removing comments.

## Labels

Look for `good first issue` on the issue tracker for entry-point tasks — mostly
registry expansion where the legal reasoning is already agreed.
