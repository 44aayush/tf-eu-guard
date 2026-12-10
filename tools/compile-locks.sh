#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."

compile_lock() {
  local python_version="$1" output="$2" input="$3"
  shift 3
  UV_CUSTOM_COMPILE_COMMAND="tools/compile-locks.sh (uv pip compile --universal --python-version ${python_version} ${input} -> ${output})" \
    uv pip compile --universal --generate-hashes --no-emit-index-url --strip-extras --quiet \
    --python-version "${python_version}" --output-file "${output}" "${input}" "$@"
}

extra=("$@")
compile_lock 3.11.5 requirements.lock pyproject.toml "${extra[@]}"
compile_lock 3.11.5 requirements-dev.lock requirements-dev.in "${extra[@]}"
compile_lock 3.12 requirements-ci.lock requirements-ci.in --allow-unsafe "${extra[@]}"
