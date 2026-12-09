FROM python:3.12-slim@sha256:191083cdf6c7bda8c76158983163ead5d5cf7b77cf3033e805bb0f5296f51b4b AS build

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    SOURCE_DATE_EPOCH=0

WORKDIR /src
COPY requirements-ci.lock /tmp/requirements-ci.lock
RUN python -m pip install --no-cache-dir --require-hashes -r /tmp/requirements-ci.lock \
    && rm -f /tmp/requirements-ci.lock

# The build backend is supplied by the hash-locked CI environment above. Do
# not let pip create an unpinned network-isolated build environment.
COPY pyproject.toml README.md /src/
COPY tf_eu_guard /src/tf_eu_guard
RUN python -m build --wheel --no-isolation --outdir /dist


FROM python:3.12-slim@sha256:191083cdf6c7bda8c76158983163ead5d5cf7b77cf3033e805bb0f5296f51b4b

# Links the GHCR package to the repository (Packages sidebar). publish.yml
# overrides the version label with the release tag and adds the revision label
# at build time; the default below keeps local builds correctly labelled.
ARG VERSION=0.10.0
LABEL org.opencontainers.image.title="tf-eu-guard" \
      org.opencontainers.image.description="EU compliance security linter for Terraform and Kubernetes: NIS2 and GDPR mapping" \
      org.opencontainers.image.source="https://github.com/44aayush/tf-eu-guard" \
      org.opencontainers.image.licenses="MIT" \
      org.opencontainers.image.version="${VERSION}"

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

# Take Debian security fixes that are newer than the pinned base. Docker Hub
# rebuilds python:3.12-slim on its own schedule, and the image-scan gate fails
# on any fixable HIGH/CRITICAL. Refresh the FROM digest when upstream catches up.
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get upgrade -y --no-install-recommends \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /src
COPY requirements.lock /tmp/requirements.lock
RUN python -m pip install --no-cache-dir --require-hashes -r /tmp/requirements.lock \
    && rm -f /tmp/requirements.lock
COPY --from=build /dist/tf_eu_guard-*.whl /tmp/
RUN python -m pip install --no-cache-dir --no-deps /tmp/tf_eu_guard-*.whl \
    && rm -f /tmp/tf_eu_guard-*.whl \
    && useradd --create-home --uid 10001 tfeguard

USER tfeguard
ENTRYPOINT ["tf-eu-guard", "scan"]
