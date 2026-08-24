#!/usr/bin/env bash
# Launch ReconCockpit as a native desktop window (pywebview). No browser.
set -e
cd "$(dirname "$0")"
[ -d .venv ] || python3 -m venv .venv
./.venv/bin/pip install -q -r requirements.txt
exec ./.venv/bin/python -m app.desktop
