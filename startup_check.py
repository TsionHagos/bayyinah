import importlib.util
import sys
from pathlib import Path

import streamlit as st

TOOL_DIR = Path(__file__).resolve().parent
REQUIRED_MODULES = {"ccl_chromium_reader": "ccl_chromium_reader", "jinja2": "Jinja2"}


def missing_modules() -> list[str]:
    return [package for module, package in REQUIRED_MODULES.items() if importlib.util.find_spec(module) is None]


def setup_message(missing: list[str]) -> str:
    return (
        f"This copy of Python cannot find {', '.join(missing)}, which the tool needs. "
        f"Streamlit was started with **{sys.executable}** (Python {sys.version.split()[0]}), "
        "not with the tool's own environment. Close this tab, stop the server with Ctrl+C, "
        "and start the tool with the launcher below — it always uses the tool's .venv."
    )


def stop_if_environment_is_wrong() -> None:
    missing = missing_modules()
    if not missing:
        return
    st.set_page_config(page_title="Setup needed")
    st.title("Setup needed")
    st.error(setup_message(missing))
    st.code(f'cd "{TOOL_DIR}"\n./run.sh', language="bash")
    st.caption("If the .venv folder does not exist yet, run.sh prints the command that creates it.")
    st.stop()
