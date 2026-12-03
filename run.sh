#!/bin/sh
set -eu
TOOL_DIR="$(cd "$(dirname "$0")" && pwd)"
VENV_PYTHON="$TOOL_DIR/.venv/bin/python"

if [ ! -x "$VENV_PYTHON" ]; then
  echo "The tool's environment is missing. Create it first:"
  echo "  cd \"$TOOL_DIR\" && python3.11 -m venv .venv && .venv/bin/pip install -r requirements.lock"
  exit 1
fi

cd "$TOOL_DIR"
unset VIRTUAL_ENV PYTHONPATH PYTHONHOME
exec "$VENV_PYTHON" -m streamlit run app.py "$@"
