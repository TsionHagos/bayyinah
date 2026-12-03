#!/bin/sh
# Bayyinah — one-time setup on a macOS workstation.
# Creates the tool's own virtual environment and installs the pinned dependencies.
# Requires Python 3.11 (install from python.org or `brew install python@3.11`).
set -eu
TOOL_DIR="$(cd "$(dirname "$0")" && pwd)"
cd "$TOOL_DIR"

PY="${PYTHON:-python3.11}"
if ! command -v "$PY" >/dev/null 2>&1; then
  echo "Python 3.11 was not found as '$PY'."
  echo "Install it (https://www.python.org/downloads/ or 'brew install python@3.11'),"
  echo "or re-run as: PYTHON=/full/path/to/python3.11 ./setup.sh"
  exit 1
fi

echo "Creating virtual environment with $("$PY" --version)…"
"$PY" -m venv .venv
.venv/bin/python -m pip install --upgrade pip >/dev/null
echo "Installing pinned dependencies…"
.venv/bin/pip install -r requirements.lock
echo
echo "Setup complete. Start the tool with:  ./run.sh"
echo "Then open the printed address (http://localhost:8501)."
