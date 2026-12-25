# ADR-0010: Packaging, image and lock files

- Status: Accepted
- Date: 2026-12-09
- Recorded from: in-code comments removed in 0.11.0 (see [the comment inventory](https://github.com/44aayush/tf-eu-guard/blob/4f9c76f/docs/comment-cleanup-inventory.md))

## Context

The project ships as a wheel, as a Docker image used by the GitHub Action, and with three hash-pinned lock files that CI, the image and release tooling install from. The locks must serve several Python versions and platforms, and the image must pass a vulnerability gate that depends on what Debian and Docker Hub have published. The Python versions, the build backend source and the metadata source each have a reason that is not visible from the files alone. These reasons were recorded only as comments; this ADR keeps them.

## Decision

### Lock files

- **`tools/compile-locks.sh`**: `tools/compile-locks.sh` regenerates every hashed lock, and CI (`lock-check`) fails when `git diff` is not empty, so the committed locks cannot drift from their inputs. `requirements.lock` is universal (platform markers) and resolved from Python 3.11.5, so one file serves the 3.11 to 3.14 CI matrix on Linux, installs on other platforms, and the Docker image (Python 3.12). 3.11.5 is the floor because soupsieve 4 needs it; resolving from 3.11.0 would also pin a vulnerable soupsieve 2.x (the lock now pins soupsieve 4.1.1). `requirements-dev.lock` holds the test and lint tools and is constrained by `requirements.lock`. `requirements-ci.lock` holds build and supply-chain tooling and is resolved for the Docker/CI Python (3.12). uv keeps the versions already recorded in an existing lock, so a run only changes pins when an input changed; `--upgrade` moves them. The script requires uv; the pinned uv version is in `requirements-ci.lock`. (C0795)
- **`tools/compile-locks.sh::compile_lock`**: `UV_CUSTOM_COMPILE_COMMAND` spells out the uv options, so the header uv writes into each lock names the command and keeps the Python version visible. `test_lock_python_versions_match_the_dockerfile` parses that header and compares it with the Dockerfile. (C0796)
- **`test_ci_workflows.py::test_lock_python_versions_match_the_dockerfile (requirements-ci.lock)`**: `requirements-ci.lock` is resolved for exactly the image's Python version (3.12). The test comment calls it the image-only tooling lock, but CI (lint, lock-check, supply-chain, wheel-install) and publish.yml's build job also install it, all on Python 3.12. (C0219)
- **`test_ci_workflows.py::test_lock_python_versions_match_the_dockerfile (universal locks)`**: `requirements.lock` and `requirements-dev.lock` are universal and start at the oldest supported Python (the `requires-python` minimum in pyproject.toml), so the image's interpreter must fall inside their range. (C0220)

### Docker image

- **`Dockerfile::build::python -m build --wheel --no-isolation`**: The wheel is built with `--no-isolation` because the build backend comes from the hash-locked environment installed from `requirements-ci.lock` earlier in the stage. pip must not create an unpinned, network-isolated build environment. Marked in code with `# ADR-0010`. (C0108)
- **`Dockerfile::ARG VERSION / LABEL`**: The OCI labels link the GHCR package to the repository (Packages sidebar). publish.yml overrides the version label with the release tag and adds the revision label at build time; the `ARG VERSION` default keeps local builds correctly labelled. (C0109)
- **`Dockerfile::runtime stage apt-get upgrade`**: The runtime stage runs `apt-get upgrade` to take Debian security fixes newer than the pinned base. Docker Hub rebuilds `python:3.12-slim` on its own schedule, and the image-scan gate fails on any fixable HIGH or CRITICAL finding. Refresh the `FROM` digest when upstream catches up. (C0110)
- **`test_ci_workflows.py::test_runtime_stage_applies_debian_security_updates`**: The build stage must not run `apt-get` because it is not shipped. Security updates are applied in the runtime stage. (C0231)

### Package metadata

- **`tf_eu_guard/__init__.py::__version__`**: pyproject.toml is the single source of truth for the version. `__version__` is read from the installed distribution metadata generated from it, and is `0+unknown` for a source tree that is not installed. (C0511)
- **`test_project_metadata.py::test_license_is_spdx_string_with_license_file`**: pyproject.toml uses an SPDX license expression and therefore must not also carry a `License ::` classifier, per PEP 639. (C0348)

## Consequences

- Never edit a lock file by hand. Change pyproject.toml or a `*.in` file and run `tools/compile-locks.sh`; the `lock-check` job fails on any diff.
- Do not lower the resolution floor of `requirements.lock` below 3.11.5 without revisiting the soupsieve reason.
- The `FROM` Python version in the Dockerfile and the `--python-version` of `requirements-ci.lock` must match, and the image Python must be inside the range of the universal locks; `test_lock_python_versions_match_the_dockerfile` checks it.
- Do not remove `--no-isolation` from the wheel build or install build tooling from outside the hashed lock.
- Do not add `apt-get` to the Docker build stage. Keep the runtime-stage `apt-get upgrade` before pip installs and before `USER tfeguard` (`test_runtime_stage_applies_debian_security_updates`).
- Do not add a hard-coded version in `tf_eu_guard/__init__.py`; the version lives in pyproject.toml only.
- Do not add a `License ::` classifier next to the SPDX `license` expression.

## Source comments

<details><summary>C0108 - <code>Dockerfile:13-14</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/Dockerfile#L13-L14)

```text
# The build backend is supplied by the hash-locked CI environment above. Do
# not let pip create an unpinned network-isolated build environment.
```

</details>

<details><summary>C0109 - <code>Dockerfile:22-24</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/Dockerfile#L22-L24)

```text
# Links the GHCR package to the repository (Packages sidebar). publish.yml
# overrides the version label with the release tag and adds the revision label
# at build time; the default below keeps local builds correctly labelled.
```

</details>

<details><summary>C0110 - <code>Dockerfile:36-38</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/Dockerfile#L36-L38)

```text
# Take Debian security fixes that are newer than the pinned base. Docker Hub
# rebuilds python:3.12-slim on its own schedule, and the image-scan gate fails
# on any fixable HIGH/CRITICAL. Refresh the FROM digest when upstream catches up.
```

</details>

<details><summary>C0219 - <code>tests/test_ci_workflows.py:461</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tests/test_ci_workflows.py#L461)

```text
# The image-only tooling lock is resolved for exactly the image's Python.
```

</details>

<details><summary>C0220 - <code>tests/test_ci_workflows.py:463-464</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tests/test_ci_workflows.py#L463-L464)

```text
# Runtime and dev locks are universal and start at the oldest supported
# Python, so the image's interpreter must be inside their range.
```

</details>

<details><summary>C0231 - <code>tests/test_ci_workflows.py:759</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tests/test_ci_workflows.py#L759)

```text
# build stage is not shipped
```

</details>

<details><summary>C0348 - <code>tests/test_project_metadata.py:23</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tests/test_project_metadata.py#L23)

```text
# PEP 639: a license expression must not be combined with a License classifier.
```

</details>

<details><summary>C0511 - <code>tf_eu_guard/__init__.py:8-9</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tf_eu_guard/__init__.py#L8-L9)

```text
# pyproject.toml is the single source of truth; installed callers obtain
# the version from the distribution metadata generated from it.
```

</details>

<details><summary>C0795 - <code>tools/compile-locks.sh:1-18</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tools/compile-locks.sh#L1-L18)

```text
#!/usr/bin/env bash
# Regenerate every hashed lock file. CI runs this same script and fails when
# `git diff` is not empty, so the committed locks cannot drift from their inputs.
#
#   requirements.lock      runtime dependencies from pyproject.toml. Universal
#                          (platform markers), resolved from Python 3.11.5, so
#                          one file serves the CI matrix (3.11-3.14 on Linux),
#                          installs on other platforms, and the Docker image
#                          (Python 3.12). 3.11.5 is
#                          the floor because soupsieve 4 needs it; resolving from
#                          3.11.0 would also pin a vulnerable soupsieve 2.x.
#   requirements-dev.lock  test and lint tools, constrained by requirements.lock.
#   requirements-ci.lock   build and supply-chain tooling, resolved for the
#                          Docker/CI Python (3.12).
#
# uv keeps the versions already recorded in an existing lock, so a run only
# changes pins when an input changed. Pass --upgrade to move them.
# Requires uv; the pinned version is in requirements-ci.lock.
```

</details>

<details><summary>C0796 - <code>tools/compile-locks.sh:22-24</code></summary>

[permalink](https://github.com/44aayush/tf-eu-guard/blob/d2d3e0324aea8698a558a53d0bb30864f7c49f2a/tools/compile-locks.sh#L22-L24)

```text
# The header uv writes into each lock names this command; spelling out the
# options keeps the Python version visible there (tests/test_ci_workflows.py
# compares it with the Dockerfile).
```

</details>
