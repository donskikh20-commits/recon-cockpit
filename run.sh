#!/usr/bin/env bash
# Boot ReconCockpit locally. Usage: ./run.sh  (then open http://127.0.0.1:8765)
set -e
cd "$(dirname "$0")"
[ -d .venv ] || python3 -m venv .venv
./.venv/bin/pip install -q -r requirements.txt
./.venv/bin/python -m app.seed          # idempotent demo data
exec ./.venv/bin/uvicorn app.server:app --host 127.0.0.1 --port 8765 "$@"
