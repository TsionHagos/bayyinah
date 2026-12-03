from html import escape
from pathlib import Path
from typing import Callable

from core.branding import SHELL_CSS, footer_html, top_bar_html
from core.case import ANALYSIS_FILE, read_json

STEP_LABELS = ("Case Setup", "Identification", "Acquisition", "Analysis", "Reporting")

STREAMLIT_CSS = """
[data-testid="stHeader"], [data-testid="stToolbar"], [data-testid="stDecoration"] { display: none !important; }
[data-testid="stMain"] { overflow-x: clip; }
[data-testid="stMainBlockContainer"] { padding-top: 0 !important; padding-bottom: 0 !important; }
[data-testid="stElementContainer"]:has(.shell-topbar) { position: sticky; top: 0; z-index: 999; }
[data-testid="stElementContainer"]:has(.shell-topbar) + [data-testid="stElementContainer"] { margin-top: 1.25rem; }
.shell-topbar, .shell-footer { width: 100vw; margin-left: calc(50% - 50vw); }
.shell-footer { margin-top: 3.5rem; }
.shell-topbar svg, .shell-footer svg { max-width: none; }
.shell-topbar ol, .shell-footer ul { margin: 0; padding: 0; }
.shell-footer li, .shell-topbar li { margin: 0; padding: 0; font-size: inherit; font-family: inherit; }
.shell-footer dl, .shell-footer dt, .shell-footer dd, .shell-footer p { font-size: inherit; font-family: inherit;
  margin-bottom: 0; }
h1, h2, h3 { font-family: Georgia, serif !important; letter-spacing: -0.01em; }
.std { font: 600 0.7rem/1 -apple-system, BlinkMacSystemFont, sans-serif; letter-spacing: 0.12em;
  text-transform: uppercase; color: #4a4f5a; }
"""


def step_state(number: int, done: set[int], view: int, unlocked: bool) -> str:
    if number == view:
        return "is-current"
    if number in done:
        return "is-done"
    return "is-open" if unlocked else "is-locked"


def step_html(number: int, label: str, state: str, done: bool) -> str:
    tick = '<span class="tick" aria-hidden="true">✓</span>' if done else ""
    current = ' aria-current="step"' if state == "is-current" else ""
    notes = [text for flag, text in ((done, "completed"), (state == "is-locked", "locked")) if flag]
    hidden = f'<span class="sr-only"> ({", ".join(notes)})</span>' if notes else ""
    return f'<li><span class="shell-step {state}"{current}>{tick}{number}. {escape(label)}{hidden}</span></li>'


def stepper_html(done: set[int], view: int, is_unlocked: Callable[[int], bool]) -> str:
    steps = "".join(step_html(n, label, step_state(n, done, view, is_unlocked(n)), n in done)
                    for n, label in enumerate(STEP_LABELS, start=1))
    return f'<nav aria-label="Investigation stages"><ol class="shell-nav">{steps}</ol></nav>'


def evidence_hash(case_dir: Path | None) -> str:
    if case_dir is None or not (case_dir / ANALYSIS_FILE).exists():
        return ""
    return str(read_json(case_dir / ANALYSIS_FILE).get("evidence_set_sha256", ""))


def top_bar_block(case_id: str, done: set[int], view: int, is_unlocked: Callable[[int], bool]) -> str:
    css = f"<style>{SHELL_CSS}{STREAMLIT_CSS}</style>"
    return css + top_bar_html(stepper_html(done, view, is_unlocked), case_id)


def footer_block(case_id: str, case_dir: Path | None) -> str:
    return footer_html(case_id, evidence_hash(case_dir))
