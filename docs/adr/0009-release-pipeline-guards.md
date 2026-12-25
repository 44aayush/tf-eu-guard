# ADR-0009: Release pipeline guards

- Status: Accepted
- Date: 2026-12-09
- Recorded from: in-code comments removed in 0.11.0 (see [the comment inventory](https://github.com/44aayush/tf-eu-guard/blob/4f9c76f/docs/comment-cleanup-inventory.md))

## Context

publish.yml turns a version tag into a PyPI release, a GitHub release with an SBOM, and a GHCR image that the GitHub Action pulls. A half-finished or unreviewed release is worse than no release, and PyPI publishing uses OIDC trusted publishing. The workflow is therefore split into jobs with separate permissions, and each artifact is checked before the next step uses it. The reasons were recorded only as comments in publish.yml and its tests; this ADR keeps them.

## Decision

### Job structure and gating

- **`publish.yml::build / publish / release-sbom`**: Build, publish and SBOM release are separate trust boundaries. The build job never receives PyPI's OIDC permission, and the publish job consumes only the already-built artifact. (C0070)
- **`publish.yml::concurrency`**: Release runs are never cancelled (`cancel-in-progress: false`) because a half-finished publish is worse than a queued one. The group (`publish-${{ github.ref }}`) differs from ci.yml's so the reusable CI call does not wait on its own caller. Marked in code with `# ADR-0009`. (C0072)
- **`test_ci_workflows.py::test_workflows_limit_concurrency_and_only_cancel_pull_requests`**: The publish workflow sets `cancel-in-progress` to false so a release is never cancelled. Other workflows cancel only `pull_request` runs. (C0224)
- **`publish.yml::verify-tag`**: The tagged commit must be an ancestor of `origin/main`. A tag pushed from an unreviewed branch must never reach PyPI or GHCR. (C0073)
- **`publish.yml::tests`**: The tests job calls the full ci.yml (lint, supply chain, wheel smoke test, test matrix, example scans) for the tagged commit. It must pass before anything is built. (C0076)

### Build and SBOM

- **`publish.yml::build::Create isolated release tooling environment`**: The release tooling venv lives in `RUNNER_TEMP`. `build` creates an sdist first, and a venv inside the checkout contains absolute-path symlinks that Python 3.12 and later refuse to extract from that sdist. (C0081)
- **`publish.yml::release-sbom::Attach SBOM to the GitHub release`**: A tag push does not create a GitHub release automatically. The step creates it with `gh release create --verify-tag` when it is missing, then uploads the SBOM. (C0090)

### GHCR image

- **`publish.yml::image`**: The job publishes the Action's container image to GHCR with SBOM and provenance attestations. action.yml pulls `ghcr.io/<owner>/tf-eu-guard:<action ref>`, or `:sha-<commit>` when the action ref is a full commit SHA, and falls back to a local build when the pull fails. The source comment names only the pull; action.yml also falls back when the digest lookup or the attestation verification fails (see ADR-0008, C0114). (C0091)
- **`publish.yml::image::Compute image name`**: The owner is lower-cased because GHCR repository names must be lower case. (C0097)
- **`publish.yml::image::Build and push image by digest (untagged)`**: The image is built once and pushed by digest only; no tag points at it yet. A failed scan leaves an untagged digest in GHCR that no tag points to, and the tag is created only after the scan passes. Output syntax: https://docs.docker.com/build/exporters/image-registry/. Marked in code with `# ADR-0009`. (C0100)
- **`publish.yml::image::Install trivy (pinned release, sha256-verified)`**: The trivy version and checksum must equal those in the `image-scan` job of ci.yml; `test_publish_trivy_pin_matches_ci` enforces it. Update both together from the release's checksums file. (C0102)
- **`publish.yml::image::Scan the pushed digest for fixable HIGH and CRITICAL vulnerabilities`**: Trivy reads the registry credentials that `docker/login-action` wrote to the Docker config earlier in the job, so `TRIVY_USERNAME` and `TRIVY_PASSWORD` are not set. (C0103)
- **`publish.yml::image::Tag the scanned digest`**: `imagetools create` copies a single-source image index unchanged, but wraps a single manifest in a new index (`--prefer-index` defaults to true). The build is an index only because `sbom` and `provenance` are on, and the next step (Verify the tag resolves to the scanned digest) catches any drift. The step creates two tags, `<ref>` and `sha-<commit>` (the tagged commit), and the verify step checks that both resolve to the scanned digest. (C0104)

## Consequences

- Do not give the build job `id-token: write`; only the publish job holds the OIDC permission, and it must consume the uploaded artifact rather than rebuild.
- Do not set `cancel-in-progress: true` on publish.yml, and do not give it the same concurrency group as ci.yml; `test_workflows_limit_concurrency_and_only_cancel_pull_requests` checks both.
- Keep `verify-tag` and the `tests` call ahead of `build` and `image` in `needs`; `test_publish_requires_tests_and_main_ancestry_before_building` checks the ordering.
- Do not tag the image before the trivy scan passes. Scan and tag by the pushed digest, and keep the verify step after `imagetools create`.
- Change the trivy version and checksum in publish.yml and ci.yml together (`test_publish_trivy_pin_matches_ci`).
- Keep the release venv outside the checkout (`RUNNER_TEMP`).
- The GHCR tag layout (`<owner>/tf-eu-guard:<ref>` and `<owner>/tf-eu-guard:sha-<commit>`) is also what action.yml pulls and verifies (see ADR-0008); change both together.

## Source comments

<details><summary>C0070 - <code>.github/workflows/publish.yml:3-5</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/.github/workflows/publish.yml#L3-L5)

```text
# Build, publish, and release the SBOM as separate trust boundaries. The
# build job never receives PyPI's OIDC permission and the publish job consumes
# only the already-built artifact.
```

</details>

<details><summary>C0072 - <code>.github/workflows/publish.yml:15-17</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/.github/workflows/publish.yml#L15-L17)

```text
# Release runs are never cancelled: a half-finished publish is worse than a
# queued one. The group differs from ci.yml's so the reusable call below does
# not wait on its own caller.
```

</details>

<details><summary>C0073 - <code>.github/workflows/publish.yml:25-26</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/.github/workflows/publish.yml#L25-L26)

```text
# Release tags must sit on main's history; a tag pushed from an unreviewed
# branch must never reach PyPI or GHCR.
```

</details>

<details><summary>C0076 - <code>.github/workflows/publish.yml:48-49</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/.github/workflows/publish.yml#L48-L49)

```text
# The full CI workflow (lint, supply chain, wheel smoke test, test matrix,
# example scans) must pass for the tagged commit before anything is built.
```

</details>

<details><summary>C0081 - <code>.github/workflows/publish.yml:75-77</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/.github/workflows/publish.yml#L75-L77)

```text
# Keep the virtualenv outside the checkout. build creates an sdist first,
# and a venv inside the checkout contains absolute-path symlinks that
# Python 3.12+ refuses to extract from that sdist.
```

</details>

<details><summary>C0090 - <code>.github/workflows/publish.yml:150</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/.github/workflows/publish.yml#L150)

```text
# A tag push does not automatically create a GitHub release.
```

</details>

<details><summary>C0091 - <code>.github/workflows/publish.yml:158-160</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/.github/workflows/publish.yml#L158-L160)

```text
# Publish the Action's container image to GHCR with SBOM and provenance
# attestations. action.yml pulls ghcr.io/<owner>/tf-eu-guard:<action ref>
# and falls back to a local build when the pull fails.
```

</details>

<details><summary>C0097 - <code>.github/workflows/publish.yml:180</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/.github/workflows/publish.yml#L180)

```text
# GHCR repository names must be lower case.
```

</details>

<details><summary>C0100 - <code>.github/workflows/publish.yml:191-194</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/.github/workflows/publish.yml#L191-L194)

```text
# Build once and push by digest only: no tag points at the image yet.
# A failed scan below leaves an untagged digest in GHCR that no tag points
# to; the tag is created only after the scan passes. Output syntax:
# https://docs.docker.com/build/exporters/image-registry/
```

</details>

<details><summary>C0102 - <code>.github/workflows/publish.yml:208-210</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/.github/workflows/publish.yml#L208-L210)

```text
# Version and checksum must stay equal to ci.yml's image-scan job
# (enforced by test_publish_trivy_pin_matches_ci); update both together
# from the release's checksums file.
```

</details>

<details><summary>C0103 - <code>.github/workflows/publish.yml:221-222</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/.github/workflows/publish.yml#L221-L222)

```text
# Trivy reads the registry credentials docker/login-action wrote to the
# Docker config earlier in this job, so no TRIVY_USERNAME/TRIVY_PASSWORD.
```

</details>

<details><summary>C0104 - <code>.github/workflows/publish.yml:229-232</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/.github/workflows/publish.yml#L229-L232)

```text
# imagetools create copies a single-source image index unchanged, but wraps
# a single manifest in a new index (--prefer-index defaults to true). The
# build is an index only because sbom and provenance are on; the verify
# step below catches any drift.
```

</details>

<details><summary>C0224 - <code>tests/test_ci_workflows.py:508</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tests/test_ci_workflows.py#L508)

```text
# never cancel a release
```

</details>
