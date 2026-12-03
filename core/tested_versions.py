"""The environment the tool was built and validated against (feature 15).

This is a transparency record, not a claim that every build of each app was exercised. The app versions are the
ones present on the build machine where the test suite was run; the 'basis' says how each format was actually
validated (synthetic fixtures, Chrome-written IndexedDB, or WebKit-generated data). Recorded in case.json at
case creation and shown in the report appendix so schema-dependent parsing is transparent, not hidden.
"""
import platform

from core import TOOL_VERSION

BUILD_OS = "macOS 15.7.3 (24G...)"

TESTED_COMPONENTS = (
    {"component": "macOS", "version": "15.7.3", "basis": "build and test machine"},
    {"component": "Google Chrome", "version": "158.0.8127.107",
     "basis": "Chromium SQLite/LevelDB formats; IndexedDB fixture written by headless Chrome"},
    {"component": "Microsoft Edge", "version": "same Chromium format family (not installed on build machine)",
     "basis": "shares Chrome's Chromium storage formats"},
    {"component": "Safari", "version": "26.2",
     "basis": "WebKit formats validated against data written by the system WebKit (WKWebView)"},
    {"component": "ChatGPT (Electron export / web)", "version": "26.1123.92249",
     "basis": "mapping-graph conversation schema; synthetic fixtures"},
    {"component": "Claude (Electron / web)", "version": "18.19841.1",
     "basis": "chat_messages conversation schema; synthetic fixtures"},
)

ADAPTER_VALIDATION = (
    {"adapter": "chatgpt_mapping/v1", "app": "ChatGPT",
     "validated_against": "mapping graph with current_node, branches and user_editable_context"},
    {"adapter": "claude_chat_messages/v1", "app": "Claude",
     "validated_against": "chat_messages list with index ordering, content blocks and attachments"},
)


def tested_environment() -> dict:
    return {
        "tool_version": TOOL_VERSION,
        "build_os": BUILD_OS,
        "python": platform.python_version(),
        "components": [dict(row) for row in TESTED_COMPONENTS],
        "adapters": [dict(row) for row in ADAPTER_VALIDATION],
    }
