#!/usr/bin/env sh
set -eu
cd "$(dirname "$0")/../backend"
python -m pytest -q tests/test_api.py
python -m compileall -q app
