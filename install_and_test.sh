#!/usr/bin/env bash

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

PYTHON="${PYTHON:-python3}"
MIN_PY="3.11"

PY_VER=$($PYTHON -c 'import sys; print(f"{sys.version_info.major}.{sys.version_info.minor}")')
if [ "$(printf '%s\n' "$MIN_PY" "$PY_VER" | sort -V | head -n1)" != "$MIN_PY" ]; then
  echo "Error: Python $MIN_PY+ required, found $PY_VER"
  exit 1
fi
echo "Using Python $PY_VER"

if [ -z "${VIRTUAL_ENV:-}" ]; then
  echo "Creating virtual environment..."
  $PYTHON -m venv .venv
  if [ -f .venv/bin/activate ]; then
    # shellcheck disable=SC1091
    source .venv/bin/activate
  elif [ -f .venv/Scripts/activate ]; then
    # shellcheck disable=SC1091
    source .venv/Scripts/activate
  else
    echo "Error: could not find the venv activation script"
    exit 1
  fi
fi

echo "Installing tf-eu-guard..."
python -m pip install --upgrade pip --quiet
python -m pip install -e ".[dev]"

echo "Running tests..."
pytest --cov=tf_eu_guard --cov-report=term-missing -q

echo "Running smoke test (scan examples/vulnerable-aws/)..."
tf-eu-guard scan examples/vulnerable-aws/ --output json > /dev/null

echo "All checks passed."
